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
#include <errno.h>
static int timed_out(int e) { return e == ETIMEDOUT || e == EAGAIN || e == EWOULDBLOCK || e == EINPROGRESS; }

int http_get(const char *url, const char *auth, char *out, size_t cap, int *status) {
  if (status)
    *status = 0;
  if (strncmp(url, "http://", 7))
    return HTTP_E_SCHEME; /* https:// and anything else */
  const char *p = url + 7, *slash = strchr(p, '/');
  size_t hn = slash ? (size_t)(slash - p) : strlen(p);
  char host[264], hostport[264], port[8] = "80", path[1024], header[512] = "";
  if (!hn || hn >= sizeof(hostport))
    return HTTP_E_CONNECT;
  memcpy(hostport, p, hn);
  hostport[hn] = 0;
  if (hostport[0] == '[') { /* IPv6 literal: [::1]:3000 */
    char *rb = strchr(hostport, ']');
    if (!rb || (size_t)(rb - hostport - 1) >= sizeof(host))
      return HTTP_E_CONNECT;
    memcpy(host, hostport + 1, (size_t)(rb - hostport - 1));
    host[rb - hostport - 1] = 0;
    if (rb[1] == ':' && rb[2] && strlen(rb + 2) < sizeof(port))
      snprintf(port, sizeof(port), "%s", rb + 2);
  } else {
    if (hn >= sizeof(host))
      return HTTP_E_CONNECT;
    snprintf(host, sizeof(host), "%s", hostport);
    char *colon = strrchr(host, ':');
    if (colon) {
      *colon++ = 0;
      if (!*colon || strlen(colon) >= sizeof(port))
        return HTTP_E_CONNECT;
      snprintf(port, sizeof(port), "%s", colon);
    }
  }
  snprintf(path, sizeof(path), "%s", slash ? slash : "/");
  if (auth && *auth)
    snprintf(header, sizeof(header), "Authorization: Basic %s\r\n", auth);
  struct addrinfo hints = {0}, *res = NULL;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(host, port, &hints, &res))
    return HTTP_E_CONNECT;
  int fd = -1, cerr = 0;
  for (struct addrinfo *a = res; a; a = a->ai_next) {
    fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
    if (fd >= 0) {
      struct timeval tv = {.tv_sec = 8, .tv_usec = 0};
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
      if (connect(fd, a->ai_addr, a->ai_addrlen) == 0)
        break;
      cerr = errno;
      close(fd);
    }
    fd = -1;
  }
  freeaddrinfo(res);
  if (fd < 0)
    return timed_out(cerr) ? HTTP_E_IO : HTTP_E_CONNECT;
  char req[2048];
  int n = snprintf(req, sizeof(req),
                   "GET %s HTTP/1.0\r\nHost: %s\r\nAccept: application/json\r\n%sConnection: close\r\n\r\n",
                   path, hostport, header);
  if (n < 0 || n >= (int)sizeof(req) || send(fd, req, (size_t)n, MSG_NOSIGNAL) != n) {
    close(fd);
    return HTTP_E_IO;
  }
  size_t used = 0;
  char buf[4096];
  ssize_t r;
  while ((r = read(fd, buf, sizeof(buf))) > 0) {
    if (used + (size_t)r >= cap) {
      close(fd);
      return HTTP_E_TOOBIG;
    }
    memcpy(out + used, buf, (size_t)r);
    used += (size_t)r;
  }
  close(fd);
  if (r < 0 && !used)
    return HTTP_E_IO;
  out[used] = 0;
  char *body = strstr(out, "\r\n\r\n");
  int st = 0;
  if (!body || sscanf(out, "HTTP/%*d.%*d %d", &st) != 1)
    return r < 0 ? HTTP_E_IO : HTTP_E_BAD;
  if (status)
    *status = st;
  if (st != 200)
    return HTTP_E_STATUS;
  if (r < 0) /* cut off mid-body: do not parse a truncated page */
    return HTTP_E_IO;
  size_t offset = (size_t)(body + 4 - out);
  memmove(out, out + offset, used - offset + 1);
  return HTTP_OK;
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
