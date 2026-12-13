#ifndef AGH_HTTP_H
#define AGH_HTTP_H
#include <stddef.h>
/* http_get result codes */
enum {
  HTTP_OK = 0,
  HTTP_E_CONNECT = -1, /* DNS failure, refused, unreachable */
  HTTP_E_SCHEME = -2,  /* only plain http:// is supported */
  HTTP_E_IO = -3,      /* timeout or I/O error while talking to the server */
  HTTP_E_TOOBIG = -4,  /* response does not fit into the buffer */
  HTTP_E_BAD = -5,     /* not an HTTP response */
  HTTP_E_STATUS = -6   /* HTTP status other than 200 (see *status) */
};
int http_get(const char *url, const char *auth, char *out, size_t cap, int *status);
int http_serve(int port);
#endif
