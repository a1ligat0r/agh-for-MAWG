#ifndef AGH_JSON_H
#define AGH_JSON_H
#include <stddef.h>
typedef struct {
  int start, end, size, parent;
} jt_token;
int jt_parse(const char *s, jt_token *t, int cap);
int jt_skip(const jt_token *t, int count, int i);
int jt_eq(const char *s, const jt_token *t, int i, const char *value);
int jt_copy(const char *s, const jt_token *t, int i, char *out, size_t cap);
int jt_object_get(const char *s, const jt_token *t, int count, int obj, const char *key);
#endif
