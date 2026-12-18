#define _GNU_SOURCE
#include "domains.h"
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
  char **v;
  size_t n;
} strset;

typedef struct {
  int active; /* 0 = accept all */
  strset exact, suffix, has;
  char rev[72];
  char *text; /* the validated body as received, to detect "nothing changed" */
} filter;

static filter cur; /* all-zero = accept all */

static void set_free(strset *s) {
  for (size_t i = 0; i < s->n; i++)
    free(s->v[i]);
  free(s->v);
  s->v = NULL;
  s->n = 0;
}

static void filter_free(filter *f) {
  set_free(&f->exact);
  set_free(&f->suffix);
  set_free(&f->has);
  free(f->text);
  memset(f, 0, sizeof(*f));
}

static int cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static int set_add(strset *s, const char *v) {
  char **nv = realloc(s->v, sizeof(*nv) * (s->n + 1));
  if (!nv)
    return -1;
  s->v = nv;
  s->v[s->n] = strdup(v);
  if (!s->v[s->n])
    return -1;
  s->n++;
  return 0;
}

/* sort and drop duplicates */
static void set_normalize(strset *s) {
  if (s->n < 2)
    return;
  qsort(s->v, s->n, sizeof(*s->v), cmp);
  size_t w = 1;
  for (size_t i = 1; i < s->n; i++) {
    if (strcmp(s->v[i], s->v[w - 1]) == 0)
      free(s->v[i]);
    else
      s->v[w++] = s->v[i];
  }
  s->n = w;
}

static int set_has(const strset *s, const char *v) {
  if (!s->n)
    return 0;
  return bsearch(&v, s->v, s->n, sizeof(*s->v), cmp) != NULL;
}

static int valid_rev(const char *r) {
  size_t n = strlen(r);
  if (n == 0 || n > 64)
    return 0;
  for (size_t i = 0; i < n; i++)
    if (!isxdigit((unsigned char)r[i]))
      return 0;
  return 1;
}

/* a pattern value: printable ASCII, no spaces, at most DF_MAX_VALUE bytes; stored lower-cased,
 * without a trailing dot */
static int clean_value(char *v) {
  size_t n = strlen(v);
  if (n == 0 || n > DF_MAX_VALUE)
    return 0;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)v[i];
    if (c <= ' ' || c >= 0x7f)
      return 0;
    v[i] = (char)tolower(c);
  }
  while (n > 1 && v[n - 1] == '.')
    v[--n] = 0;
  return n > 0;
}

/* returns 0 and fills *out, or -1 for an invalid text */
static int parse(const char *text, filter *out) {
  memset(out, 0, sizeof(*out));
  size_t len = strlen(text);
  if (len > DF_MAX_BODY)
    return -1;
  char *copy = strdup(text);
  if (!copy)
    return -1;
  out->text = strdup(text);
  if (!out->text) {
    free(copy);
    return -1;
  }
  int accept_all = 0, bad = 0;
  size_t patterns = 0;
  char *save = NULL;
  for (char *line = strtok_r(copy, "\n", &save); line && !bad; line = strtok_r(NULL, "\n", &save)) {
    char *hash = strchr(line, '#');
    if (hash)
      *hash = 0;
    char *sp = NULL;
    char *kw = strtok_r(line, " \t\r", &sp);
    if (!kw)
      continue;
    char *val = strtok_r(NULL, " \t\r", &sp);
    char *extra = val ? strtok_r(NULL, " \t\r", &sp) : NULL;
    if (!strcmp(kw, "accept-all")) {
      if (val)
        bad = 1;
      accept_all = 1;
    } else if (!strcmp(kw, "rev")) {
      if (!val || extra || !valid_rev(val))
        bad = 1;
      else
        snprintf(out->rev, sizeof(out->rev), "%s", val);
    } else if (!strcmp(kw, "exact") || !strcmp(kw, "suffix") || !strcmp(kw, "has")) {
      if (!val || extra || !clean_value(val) || ++patterns > DF_MAX_PATTERNS) {
        bad = 1;
      } else {
        strset *s = kw[0] == 'e' ? &out->exact : kw[0] == 's' ? &out->suffix : &out->has;
        if (set_add(s, val) != 0)
          bad = 1;
      }
    } else {
      bad = 1;
    }
  }
  free(copy);
  if (bad || (accept_all && patterns)) { /* accept-all next to patterns is a contradiction */
    filter_free(out);
    return -1;
  }
  out->active = accept_all ? 0 : 1;
  set_normalize(&out->exact);
  set_normalize(&out->suffix);
  return 0;
}

static int match_in(const filter *f, const char *name) {
  if (!f->active)
    return 1;
  if (set_has(&f->exact, name))
    return 1;
  if (f->suffix.n) {
    for (const char *p = name; *p; p++)
      if (p == name || p[-1] == '.')
        if (set_has(&f->suffix, p))
          return 1;
  }
  for (size_t i = 0; i < f->has.n; i++)
    if (strstr(name, f->has.v[i]))
      return 1;
  return 0;
}

int domain_filter_match(const char *name) { return match_in(&cur, name); }
int domain_filter_active(void) { return cur.active; }
const char *domain_filter_rev(void) { return cur.rev; }
size_t domain_filter_count(void) { return cur.exact.n + cur.suffix.n + cur.has.n; }

static void path_of(const char *state_path, char *out, size_t cap) {
  snprintf(out, cap, "%s.domains", state_path);
}

static int persist(const char *text, const char *state_path) {
  char path[300], tmp[310];
  path_of(state_path, path, sizeof(path));
  snprintf(tmp, sizeof(tmp), "%s.tmp", path);
  FILE *f = fopen(tmp, "w");
  if (!f)
    return -1;
  size_t n = strlen(text);
  int ok = fwrite(text, 1, n, f) == n && fflush(f) == 0 && fsync(fileno(f)) == 0;
  if (fclose(f) != 0)
    ok = 0;
  if (!ok || rename(tmp, path) != 0) {
    unlink(tmp);
    return -1;
  }
  return 0;
}

int domain_filter_replace(const char *text, state_db *db, const char *state_path, int *changed) {
  if (changed)
    *changed = 0;
  filter next;
  if (parse(text, &next) != 0)
    return -1;
  const char *prev = cur.text ? cur.text : "";
  if (strcmp(prev, next.text) == 0) { /* identical: nothing to persist, nothing to re-read */
    filter_free(&next);
    return 0;
  }
  if (persist(next.text, state_path) != 0) {
    filter_free(&next);
    return -2;
  }
  filter_free(&cur);
  cur = next;
  if (changed)
    *changed = 1;
  if (db) {
    for (size_t i = 0; i < db->count;) {
      if (!match_in(&cur, db->rows[i].domain)) {
        db->rows[i] = db->rows[--db->count];
        db->seq++;
      } else
        i++;
    }
  }
  return 0;
}

int domain_filter_load(const char *state_path) {
  char path[300];
  path_of(state_path, path, sizeof(path));
  FILE *f = fopen(path, "r");
  if (!f)
    return 0;
  char *buf = malloc(DF_MAX_BODY + 1);
  if (!buf) {
    fclose(f);
    return -1;
  }
  size_t n = fread(buf, 1, DF_MAX_BODY, f);
  fclose(f);
  buf[n] = 0;
  filter next;
  int rc = parse(buf, &next);
  free(buf);
  if (rc != 0)
    return -1; /* a damaged file: fall back to accept-all, MAWG pushes the filter again */
  filter_free(&cur);
  cur = next;
  return 0;
}
