// Dokimos guest supervisor implementation (see daemon.h).

#import "daemon.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

extern char **environ;

namespace {

double now_mono() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) / 1e9;
}

bool read_full(int fd, void *buf, size_t n) {
  uint8_t *p = static_cast<uint8_t *>(buf);
  size_t got = 0;
  while (got < n) {
    ssize_t r = read(fd, p + got, n - got);
    if (r <= 0) {
      if (r < 0 && errno == EINTR) continue;
      return false;
    }
    got += static_cast<size_t>(r);
  }
  return true;
}

bool write_full(int fd, const void *buf, size_t n) {
  const uint8_t *p = static_cast<const uint8_t *>(buf);
  size_t sent = 0;
  while (sent < n) {
    ssize_t r = write(fd, p + sent, n - sent);
    if (r <= 0) {
      if (r < 0 && errno == EINTR) continue;
      return false;
    }
    sent += static_cast<size_t>(r);
  }
  return true;
}

// 4-byte big-endian length + JSON, matching dokimos/guest/protocol.py.
bool write_message(Connection &conn, NSDictionary *message) {
  NSData *json = [NSJSONSerialization dataWithJSONObject:message options:0 error:nil];
  if (json == nil) return false;
  uint32_t n = static_cast<uint32_t>(json.length);
  uint8_t header[4] = {static_cast<uint8_t>(n >> 24), static_cast<uint8_t>(n >> 16),
                       static_cast<uint8_t>(n >> 8), static_cast<uint8_t>(n)};
  std::lock_guard<std::mutex> guard(conn.write_lock);
  return write_full(conn.fd, header, 4) && write_full(conn.fd, json.bytes, n);
}

bool read_message(int fd, NSDictionary **out) {
  uint8_t header[4];
  if (!read_full(fd, header, 4)) return false;
  uint32_t n = (header[0] << 24) | (header[1] << 16) | (header[2] << 8) | header[3];
  if (n == 0 || n > 8u * 1024u * 1024u) return false;
  std::vector<uint8_t> body(n);
  if (!read_full(fd, body.data(), n)) return false;
  NSData *data = [NSData dataWithBytes:body.data() length:n];
  id decoded = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
  if (![decoded isKindOfClass:[NSDictionary class]]) return false;
  *out = static_cast<NSDictionary *>(decoded);
  return true;
}

void send_ok(std::shared_ptr<Connection> conn, long rid, id result) {
  write_message(*conn, @{@"type" : @"response", @"id" : @(rid), @"ok" : @YES, @"result" : result ?: @{}});
}

void send_error(std::shared_ptr<Connection> conn, long rid, NSString *cls, NSString *message) {
  write_message(*conn,
                @{@"type" : @"response",
                  @"id" : @(rid),
                  @"ok" : @NO,
                  @"error" : @{@"class" : cls, @"message" : message ?: @""}});
}

NSDictionary *event_json(const Event &event) {
  return @{
    @"type" : @"event",
    @"seq" : @(event.seq),
    @"event" : @(event.kind.c_str()),
    @"t_guest" : @(event.t_guest),
    @"t_host" : @(event.t_host),
    @"data" : event.data ?: @{}
  };
}

// Find an installed app's executable by bundle id, scanning the container store.
NSString *find_app_executable(NSString *bundle_id, NSString **out_bundle_path) {
  NSFileManager *fm = [NSFileManager defaultManager];
  NSString *root = @"/private/var/containers/Bundle/Application";
  for (NSString *container in [fm contentsOfDirectoryAtPath:root error:nil]) {
    NSString *dir = [root stringByAppendingPathComponent:container];
    for (NSString *entry in [fm contentsOfDirectoryAtPath:dir error:nil]) {
      if (![entry.pathExtension isEqualToString:@"app"]) continue;
      NSString *app_path = [dir stringByAppendingPathComponent:entry];
      NSDictionary *info = [NSDictionary
          dictionaryWithContentsOfFile:[app_path stringByAppendingPathComponent:@"Info.plist"]];
      if ([info[@"CFBundleIdentifier"] isEqualToString:bundle_id]) {
        if (out_bundle_path != nil) *out_bundle_path = app_path;
        return [app_path stringByAppendingPathComponent:info[@"CFBundleExecutable"]];
      }
    }
  }
  return nil;
}

}  // namespace

Daemon::Daemon(int port, std::string token, std::string agent_path)
    : port_(port), token_(std::move(token)), agent_path_(std::move(agent_path)) {}

Daemon::~Daemon() {
  if (listen_fd_ >= 0) close(listen_fd_);
}

int Daemon::run() {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return 1;
  int yes = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
  struct sockaddr_in addr = {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(static_cast<uint16_t>(port_));
  if (bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) return 2;
  if (listen(fd, 8) != 0) return 3;
  listen_fd_ = fd;
  while (true) {
    int client = accept(fd, nullptr, nullptr);
    if (client < 0) {
      if (errno == EINTR) continue;
      return 4;
    }
    auto conn = std::make_shared<Connection>();
    conn->fd = client;
    {
      std::lock_guard<std::mutex> guard(hub_lock_);
      conns_.push_back(conn);
    }
    std::thread([this, conn] { serve(conn); }).detach();
  }
}

void Daemon::serve(std::shared_ptr<Connection> conn) {
  @autoreleasepool {
    while (true) {
      NSDictionary *message = nil;
      if (!read_message(conn->fd, &message)) break;
      if ([message[@"type"] isEqual:@"request"]) handle_request(conn, message);
    }
  }
  close(conn->fd);
  std::lock_guard<std::mutex> guard(hub_lock_);
  conns_.erase(std::remove(conns_.begin(), conns_.end(), conn), conns_.end());
}

void Daemon::emit(const std::string &kind, NSDictionary *data) {
  std::lock_guard<std::mutex> guard(hub_lock_);
  Event event;
  event.seq = next_seq_++;
  event.kind = kind;
  event.t_guest = now_mono();
  event.t_host = event.t_guest;
  event.data = data ?: @{};
  last_event_at_ = event.t_guest;
  if (kind == kind::kRenderCommit && !ring_.empty() && ring_.back().kind == kind::kRenderCommit) {
    ring_.back() = event;  // coalesce render activity
  } else {
    ring_.push_back(event);
    while (ring_.size() > kRingCapacity) {
      ring_.erase(ring_.begin());
      Event dropped;
      dropped.seq = next_seq_++;
      dropped.kind = kind::kDropped;
      dropped.t_guest = now_mono();
      dropped.t_host = dropped.t_guest;
      dropped.data = @{@"n" : @1};
      ring_.push_back(dropped);
    }
  }
  broadcast(event);
}

void Daemon::broadcast(const Event &event) {
  NSDictionary *message = event_json(event);
  for (auto &conn : conns_) {
    if (conn->authed && conn->is_host) write_message(*conn, message);
  }
}

void Daemon::handle_request(std::shared_ptr<Connection> conn, NSDictionary *message) {
  NSNumber *id_field = message[@"id"];
  long rid = id_field != nil ? id_field.longValue : 0;
  NSString *method = message[@"method"];
  NSDictionary *params = [message[@"params"] isKindOfClass:[NSDictionary class]] ? message[@"params"] : @{};

  if (!conn->authed) {
    if (![method isEqual:@"hello"]) {
      send_error(conn, rid, @"environment", @"handshake required");
      return;
    }
    NSString *token = params[@"token"];
    if (![token isKindOfClass:[NSString class]] || ![token isEqualToString:@(token_.c_str())]) {
      send_error(conn, rid, @"environment", @"bad token");
      return;
    }
    NSNumber *protocol = params[@"protocol"];
    if (protocol != nil && protocol.intValue != kProtocolVersion) {
      send_error(conn, rid, @"environment", @"protocol mismatch");
      return;
    }
    conn->authed = true;
    NSString *role = params[@"role"];
    conn->is_host = ![role isEqual:@"agent"];
    uint64_t replay_from = [params[@"replay_from_seq"] unsignedLongLongValue];
    NSString *guest = [NSProcessInfo processInfo].hostName;
    std::lock_guard<std::mutex> guard(hub_lock_);
    send_ok(conn, rid,
            @{@"protocol" : @(kProtocolVersion), @"guest" : guest, @"seq" : @(next_seq_ - 1)});
    if (conn->is_host) {
      for (const Event &event : ring_) {
        if (event.seq > replay_from) write_message(*conn, event_json(event));
      }
    }
    return;
  }

  if ([method isEqual:@"ping"]) {
    send_ok(conn, rid, @{});
  } else if ([method isEqual:@"start"]) {
    send_ok(conn, rid, @{@"ok" : @YES});
  } else if ([method isEqual:@"snapshot"]) {
    std::lock_guard<std::mutex> guard(hub_lock_);
    send_ok(conn, rid, snapshot_json());
  } else if ([method isEqual:@"emit"]) {
    NSString *event = params[@"event"];
    NSDictionary *data = [params[@"data"] isKindOfClass:[NSDictionary class]] ? params[@"data"] : @{};
    if ([event isKindOfClass:[NSString class]]) emit([event UTF8String], data);
    send_ok(conn, rid, @{});
  } else if ([method isEqual:@"launch"]) {
    NSString *bundle = params[@"bundle_id"];
    pid_t pid = -1;
    std::string reason;
    if ([bundle isKindOfClass:[NSString class]] && launch_target([bundle UTF8String], &pid, &reason)) {
      send_ok(conn, rid, @{@"pid" : @(pid), @"alive" : @YES});
    } else {
      send_error(conn, rid, @"environment",
                 reason.empty() ? @"launch failed" : @(reason.c_str()));
    }
  } else if ([method isEqual:@"converge"]) {
    double sustain = [params[@"sustain"] doubleValue];
    if (sustain <= 0) sustain = 0.15;
    double budget = [params[@"budget"] doubleValue];
    if (budget <= 0) budget = 5.0;
    double deadline = now_mono() + budget;
    bool settled = false;
    while (now_mono() < deadline) {
      bool quiet = false;
      {
        std::lock_guard<std::mutex> guard(hub_lock_);
        quiet = target_alive_ && (now_mono() - last_event_at_ >= sustain);
      }
      if (quiet) {
        settled = true;
        break;
      }
      usleep(20000);
    }
    send_ok(conn, rid, settled ? @{@"settled" : @YES} : @{@"settled" : @NO, @"reason" : @"still changing"});
  } else if ([method isEqual:@"act"]) {
    send_ok(conn, rid, @{@"ok" : @NO, @"reason" : @"actuation not implemented (M3)"});
  } else if ([method isEqual:@"read"]) {
    send_error(conn, rid, @"dokimos", @"read not implemented (M6)");
  } else {
    send_error(conn, rid, @"dokimos",
               [NSString stringWithFormat:@"no such method: %@", method]);
  }
}

NSDictionary *Daemon::snapshot_json() {
  NSDictionary *process = @{
    @"pid" : target_pid_ > 0 ? @(target_pid_) : [NSNull null],
    @"alive" : @(target_alive_),
    @"since" : @(target_since_),
    @"exit_reason" : target_exit_reason_.empty() ? [NSNull null] : @(target_exit_reason_.c_str())
  };
  return @{
    @"process" : process,
    @"scenes" : @[],
    @"foreground" : foreground_.empty() ? [NSNull null] : @(foreground_.c_str()),
    @"lock" : lock_known_ ? @(locked_) : [NSNull null],
    @"trees" : @[],
    @"settled" : @(target_alive_ && (now_mono() - last_event_at_ >= 0.15)),
    @"seq" : @(next_seq_ - 1),
    @"updated_at" : @(last_event_at_)
  };
}

void Daemon::on_process_started(pid_t pid, const std::string &bundle) {
  {
    std::lock_guard<std::mutex> guard(hub_lock_);
    target_alive_ = true;
    target_pid_ = pid;
    target_bundle_ = bundle;
    target_since_ = now_mono();
    target_exit_reason_.clear();
    foreground_ = bundle;
  }
  emit(kind::kProcessStarted, @{@"pid" : @(pid), @"bundle_id" : @(bundle.c_str())});
  emit(kind::kForeground, @{@"bundle" : @(bundle.c_str())});
}

void Daemon::on_process_exited(pid_t pid, int status) {
  std::string reason;
  if (WIFSIGNALED(status)) {
    reason = std::string("signal ") + strsignal(WTERMSIG(status));
  } else {
    reason = std::string("exit ") + std::to_string(WEXITSTATUS(status));
  }
  {
    std::lock_guard<std::mutex> guard(hub_lock_);
    if (target_pid_ == pid) {
      target_alive_ = false;
      target_exit_reason_ = reason;
      foreground_.clear();
    }
  }
  emit(kind::kProcessExited, @{@"pid" : @(pid), @"reason" : @(reason.c_str())});
  emit(kind::kForeground, @{@"bundle" : [NSNull null]});
}

void Daemon::set_lock(bool locked) {
  {
    std::lock_guard<std::mutex> guard(hub_lock_);
    lock_known_ = true;
    locked_ = locked;
  }
  emit(kind::kLockState, @{@"locked" : @(locked)});
}

void Daemon::set_foreground(const std::string &bundle) {
  {
    std::lock_guard<std::mutex> guard(hub_lock_);
    foreground_ = bundle;
  }
  emit(kind::kForeground, @{@"bundle" : @(bundle.c_str())});
}

bool Daemon::launch_target(const std::string &bundle, pid_t *out_pid, std::string *out_reason) {
  @autoreleasepool {
    NSString *bundle_id = @(bundle.c_str());
    NSString *bundle_path = nil;
    NSString *executable = find_app_executable(bundle_id, &bundle_path);
    if (executable == nil) {
      *out_reason = "app bundle not found for " + bundle;
      return false;
    }
    NSMutableDictionary *env = [[[NSProcessInfo processInfo] environment] mutableCopy];
    NSString *agent = @(agent_path_.c_str());
    NSString *existing = env[@"DYLD_INSERT_LIBRARIES"];
    env[@"DYLD_INSERT_LIBRARIES"] =
        existing.length > 0 ? [NSString stringWithFormat:@"%@:%@", agent, existing] : agent;
    env[@"DOKIMOS_SUP_PORT"] = [@(port_) stringValue];
    env[@"DOKIMOS_SUP_TOKEN"] = @(token_.c_str());
    env[@"DOKIMOS_SUP_BUNDLE"] = bundle_id;

    std::string exec_path = executable.UTF8String;
    std::vector<char *> argv;
    argv.push_back(const_cast<char *>(exec_path.c_str()));
    argv.push_back(nullptr);
    std::vector<std::string> env_strings;
    std::vector<char *> envp;
    for (NSString *key in env) {
      NSString *value = env[key];
      env_strings.push_back(std::string([key UTF8String]) + "=" + std::string([value UTF8String]));
    }
    for (std::string &pair : env_strings) envp.push_back(const_cast<char *>(pair.c_str()));
    envp.push_back(nullptr);

    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_START_SUSPENDED);
    pid_t pid = -1;
    int rc = posix_spawn(&pid, exec_path.c_str(), nullptr, &attr, argv.data(), envp.data());
    posix_spawnattr_destroy(&attr);
    if (rc != 0) {
      *out_reason = "posix_spawn failed: " + std::string(strerror(rc));
      return false;
    }
    kill(pid, SIGCONT);  // dyld runs, the agent constructor fires before main
    *out_pid = pid;
    on_process_started(pid, bundle);
    std::thread([this, pid] {
      int status = 0;
      if (waitpid(pid, &status, 0) == pid) on_process_exited(pid, status);
    }).detach();
    return true;
  }
}
