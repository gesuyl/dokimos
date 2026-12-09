// Dokimos guest supervisor — a resident root daemon (spec §2, §4, §16).
//
// Owns: the launched target's lifecycle, lock/foreground observation, the event
// ring, and the framed-JSON control socket the host client talks to. The injected
// per-app agent (dokimos-agent.dylib) pushes events back here via `emit`.
//
// Value types use Foundation (NSDictionary) only for JSON; the concurrency and
// containers are libc++.

#import <Foundation/Foundation.h>

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

// Event kinds (spec §5) — the wire values, shared with dokimos/guest/events.py.
namespace kind {
inline constexpr const char *kProcessStarted = "process_started";
inline constexpr const char *kProcessExited = "process_exited";
inline constexpr const char *kSceneState = "scene_state";
inline constexpr const char *kRenderCommit = "render_commit";
inline constexpr const char *kTreeChanged = "tree_changed";
inline constexpr const char *kAlertPresented = "alert_presented";
inline constexpr const char *kLockState = "lock_state";
inline constexpr const char *kForeground = "foreground";
inline constexpr const char *kLog = "log";
inline constexpr const char *kNet = "net";
inline constexpr const char *kConverge = "converge";
inline constexpr const char *kDropped = "dropped";
}  // namespace kind

inline constexpr int kProtocolVersion = 1;
inline constexpr size_t kRingCapacity = 1024;

struct Event {
  uint64_t seq = 0;
  std::string kind;
  double t_guest = 0;
  double t_host = 0;
  NSDictionary *data = nil;
};

// One control connection (host or agent).
struct Connection {
  int fd = -1;
  bool authed = false;
  bool is_host = false;  // host connections receive the broadcast
  std::mutex write_lock;
};

class Daemon {
 public:
  Daemon(int port, std::string token, std::string agent_path);
  ~Daemon();

  int run();  // accept loop; returns on fatal error

  void emit(const std::string &kind, NSDictionary *data);

  // Lifecycle hooks (called from the launch/lock/foreground observers).
  void on_process_started(pid_t pid, const std::string &bundle);
  void on_process_exited(pid_t pid, int status);
  void set_lock(bool locked);
  void set_foreground(const std::string &bundle);

 private:
  void serve(std::shared_ptr<Connection> conn);
  void broadcast(const Event &event);  // hub_lock held
  void handle_request(std::shared_ptr<Connection> conn, NSDictionary *message);
  NSDictionary *snapshot_json();  // hub_lock held
  bool launch_target(const std::string &bundle, pid_t *out_pid, std::string *out_reason);

  int port_;
  std::string token_;
  std::string agent_path_;
  int listen_fd_ = -1;

  // One lock guards the ring + connections + snapshot state (coarse but simple;
  // there is one host at a time and the guests are on the local host).
  std::mutex hub_lock_;
  std::vector<Event> ring_;
  std::vector<std::shared_ptr<Connection>> conns_;
  uint64_t next_seq_ = 1;
  double last_event_at_ = 0;

  // Snapshot state.
  bool target_alive_ = false;
  pid_t target_pid_ = -1;
  std::string target_bundle_;
  double target_since_ = 0;
  std::string target_exit_reason_;
  bool lock_known_ = false;
  bool locked_ = false;
  std::string foreground_;
};
