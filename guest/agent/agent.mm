// Dokimos per-app agent — injected at launch, runs from the constructor,
// before the app's main (spec §3, §4). No Foundation: just enough to connect to
// the supervisor and push one ground-truth `log` event proving injection.

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_fd = -1;

static bool write_all(int fd, const void *buf, size_t n) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t sent = 0;
  while (sent < n) {
    ssize_t r = write(fd, p + sent, n - sent);
    if (r <= 0) {
      if (r < 0 && errno == EINTR) continue;
      return false;
    }
    sent += (size_t)r;
  }
  return true;
}

static void send_frame(int fd, const char *json) {
  size_t n = strlen(json);
  uint8_t header[4] = {(uint8_t)(n >> 24), (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n};
  if (write_all(fd, header, 4)) write_all(fd, json, n);
}

static void emit_log(const char *line) {
  if (g_fd < 0) return;
  char message[1024];
  snprintf(message, sizeof(message),
           "{\"type\":\"request\",\"id\":2,\"method\":\"emit\","
           "\"params\":{\"event\":\"log\",\"data\":{\"line\":\"%s\"}}}",
           line);
  send_frame(g_fd, message);
}

__attribute__((constructor)) static void dokimos_agent_init(void) {
  const char *port_text = getenv("DOKIMOS_SUP_PORT");
  const char *token = getenv("DOKIMOS_SUP_TOKEN");
  const char *bundle = getenv("DOKIMOS_SUP_BUNDLE");
  if (port_text == NULL || token == NULL) return;

  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return;
  struct sockaddr_in addr = {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)atoi(port_text));
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

  bool connected = false;
  for (int attempt = 0; attempt < 50; attempt++) {
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
      connected = true;
      break;
    }
    usleep(100000);  // the supervisor may still be starting up
  }
  if (!connected) {
    close(fd);
    return;
  }
  g_fd = fd;

  char hello[1024];
  snprintf(hello, sizeof(hello),
           "{\"type\":\"request\",\"id\":1,\"method\":\"hello\",\"params\":{"
           "\"role\":\"agent\",\"protocol\":1,\"token\":\"%s\",\"bundle\":\"%s\"}}",
           token, bundle != NULL ? bundle : "");
  send_frame(fd, hello);

  char line[512];
  snprintf(line, sizeof(line), "agent: constructed before main (pid=%d)", (int)getpid());
  emit_log(line);
}
