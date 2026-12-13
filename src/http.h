#ifndef AGH_HTTP_H
#define AGH_HTTP_H
#include <stddef.h>
int http_get(const char *url, const char *auth, char *out, size_t cap);
int http_serve(int port);
#endif
