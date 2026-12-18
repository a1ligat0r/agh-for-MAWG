#define _GNU_SOURCE
#include "domains.h"
#include "querylog.h"
#include "subnets.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void iso(int64_t t, char *out, size_t cap) {
  time_t tt = (time_t)t;
  struct tm tm;
  gmtime_r(&tt, &tm);
  strftime(out, cap, "%Y-%m-%dT%H:%M:%S", &tm);
}

static int find(const state_db *db, const char *domain, const char *ip, int64_t *seen) {
  for (size_t i = 0; i < db->count; i++)
    if (!strcmp(db->rows[i].domain, domain) && !strcmp(db->rows[i].ip, ip)) {
      if (seen)
        *seen = db->rows[i].seen;
      return 1;
    }
  return 0;
}

static void test_helpers(void) {
  assert(ql_parse_time("2026-12-09T20:05:00Z") == 1796846700);
  assert(ql_parse_time("2026-12-09T20:05:00.123000000Z") == 1796846700);
  assert(ql_parse_time("2026-12-09T23:05:00.5+03:00") == 1796846700);
  assert(ql_parse_time("2026-12-09T14:35:00-05:30") == 1796846700);
  assert(ql_parse_time("вчера") == -1);
  assert(ql_parse_time("") == -1);
  assert(ql_parse_time("2026-12-09T20:05:00junk") == -1);
  /* a corrupted year must not overflow sec * 1e9 */
  assert(ql_parse_time_ns("9999-12-31T23:59:59Z") == -1);
  assert(ql_parse_time_ns("3457-01-01T00:00:00Z") == -1);
  assert(ql_parse_time_ns("1969-12-31T23:59:59Z") == -1);
  assert(ql_parse_time_ns("2200-01-01T00:00:00Z") > 0);

  const char *no[] = {"0.0.0.0", "0.1.2.3", "127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255",
                      "192.168.0.1", "169.254.1.1", "224.0.0.1", "239.1.1.1", "240.0.0.1",
                      "255.255.255.255", "garbage", ""};
  const char *yes[] = {"1.1.1.1", "8.8.8.8", "93.184.216.34", "151.101.1.1", "172.15.0.1",
                       "172.32.0.1", "100.64.0.1", "192.169.0.1"};
  for (size_t i = 0; i < sizeof(no) / sizeof(*no); i++)
    assert(!ql_routable(no[i]));
  for (size_t i = 0; i < sizeof(yes) / sizeof(*yes); i++)
    assert(ql_routable(yes[i]));
  assert(ql_blocked_reason("FilteredBlackList"));
  assert(ql_blocked_reason("FilteredSafeSearch"));
  assert(ql_blocked_reason("Rewrite"));
  assert(ql_blocked_reason("RewriteEtcHosts"));
  assert(!ql_blocked_reason("NotFilteredNotFound"));
  assert(!ql_blocked_reason("NotFilteredAllowList"));
  assert(!ql_blocked_reason(""));
}

static void test_page_cursor_precision(void) {
  /* Several entries inside one second (newest first, as AGH returns them): the cursor for the
   * next page must be the OLDEST of them, not the first one met. */
  state_db *db = calloc(1, sizeof(*db));
  char base[64], json[2048], oldest_raw[96];
  int64_t now = (int64_t)time(NULL);
  iso(now - 20, base, sizeof(base));
  snprintf(json, sizeof(json),
           "{\"data\":["
           "{\"time\":\"%s.900000000Z\",\"question\":{\"name\":\"a.example\",\"type\":\"A\"},\"answer\":[{\"type\":\"A\",\"value\":\"93.184.216.1\"}]},"
           "{\"time\":\"%s.500000000Z\",\"question\":{\"name\":\"b.example\",\"type\":\"A\"},\"answer\":[{\"type\":\"A\",\"value\":\"93.184.216.2\"}]},"
           "{\"time\":\"%s.100000001Z\",\"question\":{\"name\":\"c.example\",\"type\":\"A\"},\"answer\":[{\"type\":\"A\",\"value\":\"93.184.216.3\"}]}"
           "]}",
           base, base, base);
  ql_stats st;
  memset(&st, 0, sizeof(st));
  assert(ql_process(json, db, NULL, 86400, now, oldest_raw, sizeof(oldest_raw), &st) == 3);
  assert(strstr(oldest_raw, ".100000001Z") != NULL);
  assert(st.oldest == now - 20 && st.newest == now - 20);
  assert(ql_parse_time_ns("2026-12-09T20:05:00.5Z") == 1796846700500000000LL);
  assert(ql_parse_time_ns("2026-12-09T20:05:00.123456789012Z") == 1796846700123456789LL);
  assert(ql_parse_time_ns("2026-12-09T20:05:00Z") == 1796846700000000000LL);
  free(db);
}

int main(void) {
  test_helpers();
  test_page_cursor_precision();
  static state_db db;
  char path[128];
  snprintf(path, sizeof(path), "/tmp/agh-for-mawg-qltest-%ld.db", (long)getpid());
  unlink(path);
  state_load(&db, path);
  int64_t now = (int64_t)time(NULL);
  int ttl = 86400;
  char recent[64], older[64], old3d[64], blk[64], odd[64];
  iso(now - 90, recent, sizeof(recent));
  iso(now - 600, older, sizeof(older));
  iso(now - 3 * 86400, old3d, sizeof(old3d));
  iso(now - 120, blk, sizeof(blk));
  iso(now - 130, odd, sizeof(odd));

  char json[8192];
  snprintf(json, sizeof(json),
    "{\"oldest\":\"ignored\",\"data\":["
    /* 1 plain A, mixed-case name with trailing dot */
    "{\"time\":\"%s.123456789Z\",\"reason\":\"NotFilteredNotFound\",\"question\":{\"name\":\"Site.Example.ORG.\",\"type\":\"A\"},"
    " \"answer\":[{\"type\":\"A\",\"value\":\"93.184.216.34\"}]},"
    /* 2 CNAME chain, two A answers */
    "{\"time\":\"%s\",\"question\":{\"name\":\"mixed.example.com\",\"type\":\"A\"},"
    " \"answer\":[{\"type\":\"CNAME\",\"value\":\"cdn.example.com.\"},{\"type\":\"A\",\"value\":\"151.101.1.1\"},{\"type\":\"A\",\"value\":\"151.101.65.1\"}]},"
    /* 3 three days old: outside the 24h TTL */
    "{\"time\":\"%s\",\"question\":{\"name\":\"old.example.net\",\"type\":\"A\"},\"answer\":[{\"type\":\"A\",\"value\":\"198.51.100.1\"}]},"
    /* 4 blocked by AGH with 0.0.0.0 */
    "{\"time\":\"%s\",\"reason\":\"FilteredBlackList\",\"question\":{\"name\":\"ads.example.com\",\"type\":\"A\"},\"answer\":[{\"type\":\"A\",\"value\":\"0.0.0.0\"}]},"
    /* 5 rewrite to LAN, 6 loopback */
    "{\"time\":\"%s\",\"reason\":\"Rewrite\",\"question\":{\"name\":\"nas.home.arpa\",\"type\":\"A\"},\"answer\":[{\"type\":\"A\",\"value\":\"192.168.1.10\"}]},"
    "{\"time\":\"%s\",\"question\":{\"name\":\"lo.example.com\",\"type\":\"A\"},\"answer\":[{\"type\":\"A\",\"value\":\"127.0.0.1\"}]},"
    /* 7 AAAA question: ignored */
    "{\"time\":\"%s\",\"question\":{\"name\":\"v6.example.com\",\"type\":\"AAAA\"},\"answer\":[{\"type\":\"AAAA\",\"value\":\"2001:db8::1\"}]},"
    /* 8 unparsable time: skipped, never stamped with the poll time */
    "{\"time\":\"yesterday\",\"question\":{\"name\":\"badtime.example.com\",\"type\":\"A\"},\"answer\":[{\"type\":\"A\",\"value\":\"93.184.216.40\"}]},"
    /* 9 hostile name with escaped quote/backslash: kept, must not break anything */
    "{\"time\":\"%s\",\"question\":{\"name\":\"a\\\"b\\\\c.example\",\"type\":\"A\"},\"answer\":[{\"type\":\"A\",\"value\":\"93.184.216.41\"}]}"
    "]}",
    recent, older, old3d, blk, blk, blk, blk, odd);

  char oldest_raw[96];
  ql_stats st;
  memset(&st, 0, sizeof(st));
  int n = ql_process(json, &db, NULL, ttl, now, oldest_raw, sizeof(oldest_raw), &st);
  assert(n == 9);
  assert(st.entries == 9);

  // REGRESSION: last-seen is the log timestamp, not the poll time. (The first version compared
  // jt_copy()'s length with == 0 and stamped every pair with "now".)
  int64_t seen = 0;
  assert(find(&db, "site.example.org", "93.184.216.34", &seen));
  assert(seen == now - 90 || seen == now - 91 || seen == now - 89);
  assert(find(&db, "mixed.example.com", "151.101.1.1", &seen));
  assert(seen < now - 500 && seen > now - 700);
  assert(find(&db, "mixed.example.com", "151.101.65.1", NULL));

  assert(!find(&db, "old.example.net", "198.51.100.1", NULL)); // stale
  assert(!find(&db, "ads.example.com", "0.0.0.0", NULL));      // blocked by AGH
  assert(!find(&db, "nas.home.arpa", "192.168.1.10", NULL));   // rewrite
  assert(!find(&db, "lo.example.com", "127.0.0.1", NULL));     // loopback
  assert(!find(&db, "badtime.example.com", "93.184.216.40", NULL));
  assert(!find(&db, "v6.example.com", "2001:db8::1", NULL));
  assert(find(&db, "a\\\"b\\\\c.example", "93.184.216.41", NULL));
  assert(db.count == 4);

  assert(st.bad == 1);
  assert(st.stale == 1);
  assert(st.blocked == 2);   // ads + rewrite
  assert(st.reserved == 1);  // loopback (the blocked ones are dropped before the address check)
  assert(st.questions == 7); // A questions with a valid timestamp (not the AAAA, not the bad-time one)
  // page boundaries come from the entries' own timestamps
  assert(st.newest >= now - 91 && st.newest <= now - 89);
  assert(st.oldest == now - 3 * 86400 || st.oldest == now - 3 * 86400 - 1 || st.oldest == now - 3 * 86400 + 1);
  assert(strncmp(oldest_raw, old3d, 10) == 0);

  // MAWG-pushed subnet exclusions still apply before insertion
  assert(subnet_filter_replace("93.184.216.0/24\n", &db, path) == 0);
  assert(!find(&db, "site.example.org", "93.184.216.34", NULL));
  memset(&st, 0, sizeof(st));
  ql_process(json, &db, NULL, ttl, now, oldest_raw, sizeof(oldest_raw), &st);
  assert(!find(&db, "site.example.org", "93.184.216.34", NULL));
  assert(find(&db, "mixed.example.com", "151.101.1.1", NULL));

  // the domain filter drops pairs before they are stored and counts them
  {
    int changed = 0;
    state_db *fdb = calloc(1, sizeof(*fdb));
    assert(domain_filter_replace("suffix example.com\nexact nas.home.arpa\n", fdb, path, &changed) == 0 && changed);
    memset(&st, 0, sizeof(st));
    ql_process(json, fdb, NULL, ttl, now, oldest_raw, sizeof(oldest_raw), &st);
    assert(find(fdb, "mixed.example.com", "151.101.1.1", NULL));
    assert(find(fdb, "mixed.example.com", "151.101.65.1", NULL));
    assert(!find(fdb, "site.example.org", "93.184.216.34", NULL)); /* example.org is not example.com */
    assert(!find(fdb, "a\\\"b\\\\c.example", "93.184.216.41", NULL));
    assert(st.filtered >= 2);
    assert(domain_filter_replace("accept-all\n", fdb, path, &changed) == 0 && changed);
    free(fdb);
    char dom[160];
    snprintf(dom, sizeof(dom), "%s.domains", path);
    unlink(dom);
    snprintf(dom, sizeof(dom), "%s.domains.tmp", path);
    unlink(dom);
  }

  // empty log and error shapes
  memset(&st, 0, sizeof(st));
  assert(ql_process("{\"data\":[],\"oldest\":\"\"}", &db, NULL, ttl, now, oldest_raw, sizeof(oldest_raw), &st) == 0);
  assert(oldest_raw[0] == 0);
  assert(ql_process("{\"hello\":1}", &db, NULL, ttl, now, oldest_raw, sizeof(oldest_raw), &st) == -2);
  assert(ql_process("<html>", &db, NULL, ttl, now, oldest_raw, sizeof(oldest_raw), &st) == -2); // a login page: not a query log
  assert(ql_process("", &db, NULL, ttl, now, oldest_raw, sizeof(oldest_raw), &st) == -1);
  assert(ql_process("{\"data\":[{\"time\":\"2026", &db, NULL, ttl, now, oldest_raw, sizeof(oldest_raw), &st) == -1);

  unlink(path);
  char sub[160];
  snprintf(sub, sizeof(sub), "%s.subnets", path);
  unlink(sub);
  puts("querylog tests: ok");
  return 0;
}
