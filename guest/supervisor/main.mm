// Dokimos guest supervisor entry point: env, signals, lock observation, run.

#import "daemon.h"

#import <notify.h>

#include <csignal>
#include <cstdlib>
#include <dispatch/dispatch.h>
#include <string>
#include <thread>

static Daemon *g_daemon = nullptr;

static std::string env_or(const char *key, const char *fallback) {
  const char *value = getenv(key);
  return value != nullptr && *value != '\0' ? std::string(value) : std::string(fallback);
}

static std::string read_token() {
  NSString *path = @(env_or("DOKIMOS_TOKEN_FILE", "/var/jb/var/dokimos/token").c_str());
  NSString *token = [NSString stringWithContentsOfFile:path
                                              encoding:NSUTF8StringEncoding
                                                 error:nil];
  token = [token stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
  if (token.length > 0) return std::string(token.UTF8String);
  return env_or("DOKIMOS_TOKEN", "dokimos");
}

// com.apple.springboard.lockstate holds 0 (unlocked) / 1 (locked).
static void observe_lock(int *out_token) {
  int token = 0;
  if (notify_register_dispatch("com.apple.springboard.lockstate", &token,
                               dispatch_get_main_queue(), ^(int t) {
                                 uint64_t state = 0;
                                 if (notify_get_state(t, &state) == NOTIFY_STATUS_OK && g_daemon) {
                                   g_daemon->set_lock(state != 0);
                                 }
                               }) != NOTIFY_STATUS_OK) {
    return;
  }
  uint64_t state = 0;
  if (notify_get_state(token, &state) == NOTIFY_STATUS_OK && g_daemon) {
    g_daemon->set_lock(state != 0);
  }
  *out_token = token;
}

int main() {
  @autoreleasepool {
    signal(SIGPIPE, SIG_IGN);

    int port = std::atoi(env_or("DOKIMOS_PORT", "29100").c_str());
    std::string token = read_token();
    std::string agent = env_or("DOKIMOS_AGENT", "/var/jb/usr/lib/dokimos-agent.dylib");

    Daemon daemon(port, token, agent);
    g_daemon = &daemon;

    // Deterministic pidfile so the host can stop exactly this daemon.
    NSString *pidfile = @(env_or("DOKIMOS_PID_FILE", "/var/jb/var/dokimos/guestd.pid").c_str());
    [[NSString stringWithFormat:@"%d", (int)getpid()]
        writeToFile:pidfile
         atomically:YES
           encoding:NSUTF8StringEncoding
              error:nil];

    int lock_token = -1;
    observe_lock(&lock_token);

    // If the listener cannot come up (e.g. the port is already held), exit rather
    // than linger as a zombie in dispatch_main.
    std::thread([&daemon] { std::exit(daemon.run()); }).detach();
    dispatch_main();  // drives the notify dispatch queue; never returns
  }
  return 0;
}
