#include "json.h"
#include <stdlib.h>
#include <string.h>

static int hex_digit(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

int jt_parse(const char *s, jt_token *t, int cap) {
    int n = 0, parent = -1;
    size_t i = 0;
    char *closers;

    if (!s || !t || cap <= 0) return -1;
    closers = malloc((size_t)cap);
    if (!closers) return -1;

    while (s[i]) {
        unsigned char c = (unsigned char)s[i];

        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
            c == ':' || c == ',') {
            i++;
            continue;
        }

        if (c == ']' || c == '}') {
            if (parent < 0 || closers[parent] != (char)c) {
                free(closers);
                return -1;
            }
            t[parent].end = (int)i + 1;
            parent = t[parent].parent;
            i++;
            continue;
        }

        if (n >= cap) {
            free(closers);
            return -1;
        }

        if (c == '{' || c == '[') {
            t[n] = (jt_token){.start = (int)i, .end = -1,
                              .size = 0, .parent = parent};
            if (parent >= 0) t[parent].size++;
            closers[n] = c == '{' ? '}' : ']';
            parent = n++;
            i++;
            continue;
        }

        if (c == '"') {
            size_t start = ++i;
            int escaped = 0;

            while (s[i]) {
                unsigned char ch = (unsigned char)s[i];
                if (ch < 0x20) {
                    free(closers);
                    return -1;
                }
                if (escaped) {
                    if (ch == 'u') {
                        for (int k = 1; k <= 4; k++) {
                            if (!s[i + (size_t)k] ||
                                !hex_digit((unsigned char)s[i + (size_t)k])) {
                                free(closers);
                                return -1;
                            }
                        }
                        i += 5;
                        escaped = 0;
                        continue;
                    }
                    if (ch != '"' && ch != '\\' && ch != '/' &&
                        ch != 'b' && ch != 'f' && ch != 'n' &&
                        ch != 'r' && ch != 't') {
                        free(closers);
                        return -1;
                    }
                    escaped = 0;
                    i++;
                    continue;
                }
                if (ch == '\\') {
                    escaped = 1;
                    i++;
                    continue;
                }
                if (ch == '"') break;
                i++;
            }

            if (!s[i] || escaped) {
                free(closers);
                return -1;
            }
            t[n] = (jt_token){.start = (int)start, .end = (int)i,
                              .size = 0, .parent = parent};
            if (parent >= 0) t[parent].size++;
            n++;
            i++;
            continue;
        }

        {
            size_t start = i;
            while (s[i] && s[i] != ',' && s[i] != ']' && s[i] != '}' &&
                   s[i] != ':' && s[i] != ' ' && s[i] != '\t' &&
                   s[i] != '\r' && s[i] != '\n') {
                i++;
            }
            if (i == start) {
                free(closers);
                return -1;
            }
            t[n] = (jt_token){.start = (int)start, .end = (int)i,
                              .size = 0, .parent = parent};
            if (parent >= 0) t[parent].size++;
            n++;
        }
    }

    free(closers);
    return parent == -1 ? n : -1;
}

int jt_skip(const jt_token *t, int count, int i) {
    if (i < 0 || i >= count) return count;
    int end = t[i].end, j = i + 1;
    while (j < count && t[j].start < end) j++;
    return j;
}

int jt_eq(const char *s, const jt_token *t, int i, const char *v) {
    return i >= 0 && (int)strlen(v) == t[i].end - t[i].start &&
           !memcmp(s + t[i].start, v, (size_t)(t[i].end - t[i].start));
}

int jt_copy(const char *s, const jt_token *t, int i, char *out, size_t cap) {
    if (i < 0 || cap == 0) return -1;
    size_t n = (size_t)(t[i].end - t[i].start);
    if (n >= cap) return -1;
    memcpy(out, s + t[i].start, n);
    out[n] = 0;
    return (int)n;
}

int jt_object_get(const char *s, const jt_token *t, int count, int obj,
                  const char *key) {
    if (obj < 0 || obj >= count) return -1;
    int i = obj + 1;
    while (i < count && t[i].parent == obj) {
        int value = i + 1;
        if (value >= count) return -1;
        if (jt_eq(s, t, i, key)) return value;
        i = jt_skip(t, count, value);
    }
    return -1;
}
