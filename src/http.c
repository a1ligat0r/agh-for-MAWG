#define _POSIX_C_SOURCE 200809L
#include "http.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <sys/time.h>
#include <arpa/inet.h>
int http_get(const char *url, const char *auth, char *out, size_t cap) {
  if (strncmp(url, "http://", 7))
    return -2;
  const char *p = url + 7, *slash = strchr(p, '/');
  char host[256], path[1024], header[512] = "";
  size_t hn = slash ? (size_t)(slash - p) : strlen(p);
  if (!hn || hn >= sizeof(host))
    return -1;
  memcpy(host, p, hn);
  host[hn] = 0;
  snprintf(path, sizeof(path), "%s", slash ? slash : "/");
  char *colon = strrchr(host, ':');
  char *port = "80";
  if (colon) {
    *colon++ = 0;
    port = colon;
  }
  if (auth && *auth)
    snprintf(header, sizeof(header), "Authorization: Basic %s\r\n", auth);
  struct addrinfo hints = {0}, *res = NULL;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(host, port, &hints, &res))
    return -1;
  int fd = -1;
  for (struct addrinfo *a = res; a; a = a->ai_next) {
    fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
    if (fd >= 0) {
      struct timeval tv = {.tv_sec = 8, .tv_usec = 0};
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    if (fd >= 0 && connect(fd, a->ai_addr, a->ai_addrlen) == 0)
      break;
    if (fd >= 0)
      close(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  if (fd < 0)
    return -1;
  char req[2048];
  int n = snprintf(
      req, sizeof(req),
      "GET %s HTTP/1.0\r\nHost: %s\r\nAccept: application/json\r\n%sConnection: close\r\n\r\n",
      path, host, header);
  if (n < 0 || n >= (int)sizeof(req) || write(fd, req, (size_t)n) != n) {
    close(fd);
    return -1;
  }
  size_t used = 0;
  char buf[4096];
  ssize_t r;
  while ((r = read(fd, buf, sizeof(buf))) > 0) {
    if (used + (size_t)r >= cap) {
      close(fd);
      return -1;
    }
    memcpy(out + used, buf, (size_t)r);
    used += (size_t)r;
  }
  close(fd);
  out[used] = 0;
  char *body = strstr(out, "\r\n\r\n");
  if (!body)
    return -1;
  *body = 0;
  if (!strstr(out, " 200 "))
    return -1;
  size_t offset = (size_t)(body + 4 - out);
  memmove(out, out + offset, used - offset + 1);
  return 0;
}
int http_serve(int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0)
    return -1;
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in a = {.sin_family = AF_INET,
                          .sin_port = htons((unsigned short)port),
                          .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  if (bind(fd, (struct sockaddr *)&a, sizeof(a)) || listen(fd, 8)) {
    close(fd);
    return -1;
  }
  return fd;
}
