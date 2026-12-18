#ifndef AGH_QUERYLOG_H
#define AGH_QUERYLOG_H
#include "state.h"
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

/* Per-page counters. Zero it before every ql_process() call. */
typedef struct {
  unsigned long long entries, questions, answers, accepted;
  unsigned long long blocked, reserved, stale, bad, filtered; /* filtered: dropped by the domain filter */
  int64_t newest, oldest; /* log timestamps (unix seconds) of the page, 0 = none parsed */
  int64_t oldest_ns;      /* full-precision timestamp of the oldest entry (the page cursor) */
} ql_stats;

/* Public unicast IPv4 only: no 0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16, 224/4+. */
int ql_routable(const char *ip);
/* AGH itself blocked or rewrote the answer (reason Filtered* / Rewrite*): the address is fake. */
int ql_blocked_reason(const char *reason);
/* "2026-12-13T20:05:00.123456789+03:00" / "...Z" -> unix seconds, -1 when unparsable. */
int64_t ql_parse_time(const char *s);
/* Same, in unix nanoseconds (the fractional part of the log timestamp is kept), -1 on failure. */
int64_t ql_parse_time_ns(const char *s);

/* Feed one /control/querylog response into the table. The last-seen stamp of a pair is always
 * the log timestamp of the entry, never the poll time. `lk` (may be NULL) guards db and the
 * subnet filter. oldest_raw receives the raw timestamp of the oldest entry of the page (the
 * older_than cursor for the next page).
 * Returns the number of entries, -1 on parse error, -2 when there is no data array. */
int ql_process(const char *json, state_db *db, pthread_mutex_t *lk, int ttl, int64_t now,
               char *oldest_raw, size_t oldest_cap, ql_stats *st);
#endif
