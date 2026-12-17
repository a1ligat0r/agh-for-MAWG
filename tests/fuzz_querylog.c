#define _GNU_SOURCE
#include "querylog.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Deterministic mutational fuzz of ql_process: the response of AdGuard Home is untrusted input.
 * Random byte flips, deletions, insertions, truncations and block copies of a valid page. Meant
 * to run under ASan/UBSan (the CI sanitizer job does); without them it only checks that nothing
 * crashes. FUZZ_ITERS overrides the iteration count (default 20000). */

static unsigned long rng = 88172645463325252UL;

static unsigned long rnd(void) {
  rng ^= rng << 13;
  rng ^= rng >> 7;
  rng ^= rng << 17;
  return rng;
}

static const char *seed =
    "{\"oldest\":\"2026-12-15T10:00:00.123456789Z\",\"data\":["
    "{\"answer\":[{\"type\":\"CNAME\",\"value\":\"x.example.\",\"ttl\":60},"
    "{\"type\":\"A\",\"value\":\"93.184.216.34\",\"ttl\":300}],\"client\":\"192.168.1.5\","
    "\"client_info\":{\"whois\":{},\"name\":\"n\",\"disallowed\":false},\"elapsedMs\":\"1.2\","
    "\"question\":{\"class\":\"IN\",\"name\":\"Site.Example.ORG.\",\"type\":\"A\"},"
    "\"reason\":\"NotFilteredNotFound\",\"rules\":[],\"status\":\"NOERROR\","
    "\"time\":\"2026-12-15T10:00:00.123456789+03:00\",\"upstream\":\"u\",\"cached\":false},"
    "{\"answer\":null,\"question\":{\"name\":\"a\\\"b\\\\c.example\",\"type\":\"A\"},"
    "\"reason\":\"Rewrite\",\"time\":\"2026-12-15T09:59:59Z\"},"
    "{\"answer\":[{\"type\":\"A\",\"value\":\"0.0.0.0\"},{\"type\":\"A\",\"value\":{\"x\":1}}],"
    "\"question\":{\"name\":\"z.example\",\"type\":\"A\"},\"time\":\"x\"}]}";

int main(void) {
  size_t n = strlen(seed);
  static state_db db;
  state_load(&db, "/nonexistent");
  long ok = 0, rejected = 0;
  int64_t now = (int64_t)time(NULL);
  long iters = getenv("FUZZ_ITERS") ? atol(getenv("FUZZ_ITERS")) : 20000;
  const char *specials = "{}[]\":,\\0";
  for (long it = 0; it < iters; it++) {
    char *b = malloc(n + 64);
    if (!b)
      return 1;
    memcpy(b, seed, n + 1);
    size_t len = n;
    int muts = 1 + (int)(rnd() % 6);
    for (int m = 0; m < muts; m++) {
      unsigned long kind = rnd() % 5;
      size_t p = (size_t)(rnd() % len);
      switch (kind) {
      case 0:
        b[p] = (char)(rnd() % 256);
        break;
      case 1:
        if (len > 2) {
          memmove(b + p, b + p + 1, len - p);
          len--;
        }
        break;
      case 2:
        memmove(b + p + 1, b + p, len - p + 1);
        b[p] = specials[rnd() % 9];
        len++;
        break;
      case 3:
        len = 1 + p;
        break;
      default:
        if (len > 8) {
          size_t q = (size_t)(rnd() % (len - 4));
          size_t d = (size_t)(rnd() % (len - 4));
          memmove(b + d, b + q, 4);
        }
        break;
      }
      b[len] = 0;
    }
    char oldest[96];
    ql_stats st;
    memset(&st, 0, sizeof(st));
    if (ql_process(b, &db, NULL, 86400, now, oldest, sizeof(oldest), &st) >= 0)
      ok++;
    else
      rejected++;
    free(b);
  }
  printf("fuzz done: %ld iterations, %ld parsed, %ld rejected, table rows %zu\n", iters, ok,
         rejected, db.count);
  return 0;
}
