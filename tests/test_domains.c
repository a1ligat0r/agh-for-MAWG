#define _GNU_SOURCE
#include "domains.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static state_db db;
static char path[128];

static int apply(const char *text) {
  int changed = 0;
  int rc = domain_filter_replace(text, &db, path, &changed);
  return rc == 0 ? (changed ? 1 : 0) : rc * 10; /* 0 same, 1 changed, -10 invalid, -20 not persisted */
}

static void add_row(const char *domain) {
  observation *o = &db.rows[db.count++];
  snprintf(o->domain, sizeof(o->domain), "%s", domain);
  snprintf(o->ip, sizeof(o->ip), "93.184.216.1");
  o->seen = 1000;
}

static void remove_files(void) {
  char f[160];
  snprintf(f, sizeof(f), "%s.domains", path);
  unlink(f);
  snprintf(f, sizeof(f), "%s.domains.tmp", path);
  unlink(f);
}

int main(void) {
  snprintf(path, sizeof(path), "/tmp/agh-domains-test-%ld.db", (long)getpid());
  remove_files();

  /* no filter: everything passes (standalone use, old MAWG) */
  assert(!domain_filter_active());
  assert(domain_filter_match("anything.example") && domain_filter_match(""));

  /* the three primitives */
  assert(apply("rev abc123\nsuffix example.com\nexact www.exact.org\nhas youtube\n") == 1);
  assert(domain_filter_active() && domain_filter_count() == 3);
  assert(strcmp(domain_filter_rev(), "abc123") == 0);
  assert(domain_filter_match("example.com"));            /* suffix: the name itself */
  assert(domain_filter_match("a.b.example.com"));        /* and any subdomain */
  assert(!domain_filter_match("badexample.com"));        /* but not a different label */
  assert(!domain_filter_match("example.com.evil.org"));  /* nor a longer name */
  assert(!domain_filter_match("example.org"));
  assert(domain_filter_match("www.exact.org"));          /* exact: only that name */
  assert(!domain_filter_match("a.www.exact.org"));
  assert(!domain_filter_match("exact.org"));
  assert(domain_filter_match("www.youtube.com"));        /* has: substring */
  assert(domain_filter_match("music.youtube-nocookie.com"));
  assert(!domain_filter_match("googlevideo.com"));
  assert(!domain_filter_match(""));

  /* the same text again: nothing changes (no persist, no re-read of the log window) */
  assert(apply("rev abc123\nsuffix example.com\nexact www.exact.org\nhas youtube\n") == 0);

  /* normalisation: case, trailing dot, duplicates, comments, blank lines, CRLF, tabs */
  assert(apply("# watched names\r\nsuffix\tExample.COM.   # trailing comment\r\n\r\n  exact  WWW.Exact.Org \n") == 1);
  assert(domain_filter_count() == 2 && domain_filter_match("a.example.com") && domain_filter_match("www.exact.org"));
  assert(apply("suffix Example.COM.\nsuffix example.com\nexact WWW.Exact.Org.\n") == 1);
  assert(domain_filter_count() == 2); /* duplicates collapse */
  assert(domain_filter_match("a.example.com") && domain_filter_match("www.exact.org"));

  /* an invalid text is rejected as a whole and leaves the active filter untouched */
  const char *bad[] = {"bogus example.com\n", "suffix\n", "suffix a b\n", "rev zz\n", "rev\n", "accept-all x\n",
                       "suffix example.com\naccept-all\n", "exact bad name\n", "exact \x01x\n", "has \xc3\xa9\n"};
  for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
    assert(apply(bad[i]) == -10);
    assert(domain_filter_count() == 2 && domain_filter_match("a.example.com") && !domain_filter_match("other.org"));
  }
  char longv[400];
  memset(longv, 'a', sizeof(longv));
  longv[300] = 0;
  char text[600];
  snprintf(text, sizeof(text), "suffix %s\n", longv);
  assert(apply(text) == -10); /* longer than a DNS name */

  /* an empty list means "accept nothing"; accept-all clears the filter */
  assert(apply("rev 1\n") == 1);
  assert(domain_filter_active() && domain_filter_count() == 0 && !domain_filter_match("example.com"));
  assert(apply("rev 2\naccept-all\n") == 1);
  assert(!domain_filter_active() && domain_filter_match("example.com"));
  assert(strcmp(domain_filter_rev(), "2") == 0);

  /* pruning: rows that stop matching are removed when the filter is installed */
  memset(&db, 0, sizeof(db));
  add_row("a.example.com");
  add_row("cdn.other.net");
  add_row("www.youtube.com");
  add_row("ads.tracker.io");
  assert(apply("suffix example.com\nhas youtube\n") == 1);
  assert(db.count == 2 && db.seq == 2);
  for (size_t i = 0; i < db.count; i++)
    assert(strcmp(db.rows[i].domain, "cdn.other.net") && strcmp(db.rows[i].domain, "ads.tracker.io"));
  assert(apply("suffix example.com\nhas youtube\n") == 0 && db.count == 2 && db.seq == 2); /* unchanged */

  /* persistence: the text is written atomically and loaded at start */
  char f[160];
  snprintf(f, sizeof(f), "%s.domains", path);
  assert(access(f, R_OK) == 0);
  assert(apply("accept-all\n") == 1);
  FILE *fp = fopen(f, "w");
  assert(fp);
  fputs("rev ff\nsuffix persisted.example\nexact x.y.z\n", fp);
  fclose(fp);
  assert(domain_filter_load(path) == 0);
  assert(domain_filter_active() && domain_filter_count() == 2 && strcmp(domain_filter_rev(), "ff") == 0);
  assert(domain_filter_match("a.persisted.example") && !domain_filter_match("example.com"));
  fp = fopen(f, "w"); /* a damaged file must not leave a half-parsed filter behind */
  fputs("suffix ok.example\nthis is garbage\n", fp);
  fclose(fp);
  assert(domain_filter_load(path) == -1);
  assert(domain_filter_active() && domain_filter_match("a.persisted.example")); /* previous one kept */
  remove_files();
  assert(domain_filter_load(path) == 0); /* no file: nothing to load, filter stays as it is */

  /* a filter that cannot be persisted is not applied */
  char *saved = strdup(path);
  snprintf(path, sizeof(path), "/nonexistent-dir/agh.db");
  assert(apply("suffix cannot-persist.example\n") == -20);
  assert(domain_filter_match("a.persisted.example") && !domain_filter_match("cannot-persist.example"));
  snprintf(path, sizeof(path), "%s", saved);
  free(saved);

  /* pattern limit */
  size_t cap = (size_t)DF_MAX_PATTERNS * 24 + 64;
  char *big = malloc(cap);
  size_t u = 0;
  for (int i = 0; i < DF_MAX_PATTERNS; i++)
    u += (size_t)snprintf(big + u, cap - u, "suffix d%d.example\n", i);
  assert(apply(big) == 1 && domain_filter_count() == DF_MAX_PATTERNS);
  assert(domain_filter_match("a.d65535.example") && domain_filter_match("d0.example") && !domain_filter_match("d65536.example"));
  snprintf(big + u, cap - u, "suffix one-too-many.example\n");
  assert(apply(big) == -10 && domain_filter_count() == DF_MAX_PATTERNS);
  free(big);

  /* light fuzz of the parser: random lines must never crash or half-apply */
  unsigned long x = 88172645463325252UL;
  const char *alpha = "abcxyz09.-_*# \t\r\nexactsuffixhasrevaccept-all";
  size_t al = strlen(alpha);
  for (int it = 0; it < 20000; it++) {
    char buf[300];
    size_t n = 0;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    size_t want = x % 280;
    while (n < want) {
      x ^= x << 13; x ^= x >> 7; x ^= x << 17;
      buf[n++] = alpha[x % al];
    }
    buf[n] = 0;
    (void)apply(buf);
  }

  remove_files();
  puts("domain filter tests: ok");
  return 0;
}
