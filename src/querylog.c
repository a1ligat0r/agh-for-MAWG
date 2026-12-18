#define _GNU_SOURCE
#include "querylog.h"
#include "domains.h"
#include "json.h"
#include "subnets.h"
#include <arpa/inet.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define LOCK(l)                                                                                    \
  do {                                                                                             \
    if (l)                                                                                         \
      pthread_mutex_lock(l);                                                                       \
  } while (0)
#define UNLOCK(l)                                                                                  \
  do {                                                                                             \
    if (l)                                                                                         \
      pthread_mutex_unlock(l);                                                                     \
  } while (0)

int ql_routable(const char *ip) {
  struct in_addr a;
  if (inet_pton(AF_INET, ip, &a) != 1)
    return 0;
  uint32_t v = ntohl(a.s_addr);
  unsigned b0 = v >> 24;
  if (b0 == 0 || b0 == 10 || b0 == 127 || b0 >= 224)
    return 0;
  if ((v >> 16) == 0xA9FEu || (v >> 20) == 0xAC1u || (v >> 16) == 0xC0A8u)
    return 0;
  return 1;
}

int ql_blocked_reason(const char *reason) {
  return !strncmp(reason, "Filtered", 8) || !strncmp(reason, "Rewrite", 7);
}

int64_t ql_parse_time_ns(const char *s) {
  struct tm tm = {0};
  char *end = strptime(s, "%Y-%m-%dT%H:%M:%S", &tm);
  if (!end)
    return -1;
  int64_t frac = 0;
  if (*end == '.') {
    end++;
    int digits = 0;
    while (*end >= '0' && *end <= '9') {
      if (digits < 9) {
        frac = frac * 10 + (*end - '0');
        digits++;
      }
      end++;
    }
    for (; digits < 9; digits++)
      frac *= 10;
  }
  long offset = 0;
  if (*end == '+' || *end == '-') {
    int sign = *end == '+' ? 1 : -1, hh = 0, mm = 0;
    if (sscanf(end + 1, "%2d:%2d", &hh, &mm) == 2)
      offset = sign * (hh * 3600 + mm * 60);
  } else if (*end != 'Z' && *end != 0) {
    return -1;
  }
  int64_t sec = (int64_t)timegm(&tm) - offset;
  /* the upper bound (year ~2255) keeps sec * 1e9 inside int64: the input is not trusted */
  return (sec < 0 || sec > 9000000000LL) ? -1 : sec * 1000000000LL + frac;
}

int64_t ql_parse_time(const char *s) {
  int64_t ns = ql_parse_time_ns(s);
  return ns < 0 ? -1 : ns / 1000000000LL;
}

/* jt_copy() returns the copied length (>= 0) or -1: success is NOT "== 0". */
static int getval(const char *j, const jt_token *t, int n, int obj, const char *k, char *out,
                  size_t cap) {
  int x = jt_object_get(j, t, n, obj, k);
  return x < 0 ? -1 : jt_copy(j, t, x, out, cap);
}

static void lower(char *s) {
  for (; *s; s++)
    if (*s >= 'A' && *s <= 'Z')
      *s = (char)(*s + 32);
}

static void entry(const char *j, const jt_token *t, int n, int i, state_db *db,
                  pthread_mutex_t *lk, int ttl, int64_t now, char *oldest_raw, size_t oldest_cap,
                  ql_stats *st) {
  char ts[64] = "", type[32] = "", reason[48] = "", domain[256] = "";
  if (getval(j, t, n, i, "time", ts, sizeof(ts)) < 0) {
    st->bad++;
    return;
  }
  int64_t ns = ql_parse_time_ns(ts);
  if (ns < 0) { /* never stamp "now" instead: TTL and age-out depend on the real time */
    st->bad++;
    return;
  }
  int64_t seen = ns / 1000000000LL;
  /* The page cursor is the OLDEST entry at full precision: a busy second holds dozens of
   * entries, and a cursor kept at second precision makes the next page re-read them. */
  if (!st->oldest_ns || ns < st->oldest_ns) {
    st->oldest_ns = ns;
    st->oldest = seen;
    if (oldest_raw && oldest_cap)
      snprintf(oldest_raw, oldest_cap, "%s", ts);
  }
  if (seen > st->newest)
    st->newest = seen;

  int q = jt_object_get(j, t, n, i, "question");
  if (q < 0)
    return;
  int name = jt_object_get(j, t, n, q, "name");
  if (name < 0)
    name = jt_object_get(j, t, n, q, "host");
  int typ = jt_object_get(j, t, n, q, "type");
  if (typ >= 0)
    jt_copy(j, t, typ, type, sizeof(type));
  if (strcmp(type, "A"))
    return;
  st->questions++;
  getval(j, t, n, i, "reason", reason, sizeof(reason));
  if (ql_blocked_reason(reason)) {
    st->blocked++;
    return;
  }
  if (name >= 0)
    jt_copy(j, t, name, domain, sizeof(domain));
  size_t dl = strlen(domain);
  if (dl && domain[dl - 1] == '.')
    domain[--dl] = 0;
  lower(domain);
  if (!dl) {
    st->bad++;
    return;
  }
  /* MAWG tells the collector which names its groups can match: keep only those pairs, so the
   * table does not fill up with every other answer of the network */
  LOCK(lk);
  int pass = domain_filter_match(domain);
  UNLOCK(lk);
  if (!pass) {
    st->filtered++;
    return;
  }
  int ans = jt_object_get(j, t, n, i, "answer");
  if (ans < 0)
    return;
  for (int a = ans + 1; a < n && t[a].parent == ans; a = jt_skip(t, n, a)) {
    char at[32] = "", ip[64] = "";
    int ai = jt_object_get(j, t, n, a, "type"), av = jt_object_get(j, t, n, a, "value");
    if (ai >= 0)
      jt_copy(j, t, ai, at, sizeof(at));
    if (av >= 0)
      jt_copy(j, t, av, ip, sizeof(ip));
    if (strcmp(at, "A"))
      continue;
    struct in_addr tmp;
    if (inet_pton(AF_INET, ip, &tmp) != 1)
      continue;
    st->answers++;
    if (!ql_routable(ip)) {
      st->reserved++;
      continue;
    }
    if (seen < now - ttl) {
      st->stale++;
      continue;
    }
    LOCK(lk);
    if (!subnet_filter_match(ip)) {
      state_observe(db, domain, ip, seen);
      st->accepted++;
    }
    UNLOCK(lk);
  }
}

int ql_process(const char *j, state_db *db, pthread_mutex_t *lk, int ttl, int64_t now,
               char *oldest_raw, size_t oldest_cap, ql_stats *st) {
  if (oldest_raw && oldest_cap)
    oldest_raw[0] = 0;
  size_t len = strlen(j);
  if (len > (size_t)(INT_MAX - 2) * 2)
    return -1;
  int cap = (int)(len / 2 + 2);
  jt_token *t = calloc((size_t)cap, sizeof(*t));
  if (!t)
    return -1;
  int n = jt_parse(j, t, cap);
  if (n < 1) {
    free(t);
    return -1;
  }
  int arr = jt_object_get(j, t, n, 0, "data");
  if (arr < 0)
    arr = jt_object_get(j, t, n, 0, "entries");
  if (arr < 0) {
    free(t);
    return -2;
  }
  for (int i = arr + 1; i < n && t[i].parent == arr; i = jt_skip(t, n, i)) {
    st->entries++;
    entry(j, t, n, i, db, lk, ttl, now, oldest_raw, oldest_cap, st);
  }
  free(t);
  return (int)st->entries;
}
