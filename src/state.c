#include "state.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <stdlib.h>
int state_load(state_db *db, const char *path) {
  memset(db, 0, sizeof(*db));
  db->epoch = (uint32_t)time(NULL) ^ 0x41474831u;
  FILE *f = fopen(path, "r");
  if (!f)
    return 0;
  char line[512], d[DOMAIN_MAX + 1], ip[IPV4_MAX];
  long long seen;
  if (fgets(line, sizeof(line), f)) {
    unsigned e = 0;
    unsigned long long seq = 0;
    long long cur = 0;
    if (sscanf(line, "AGH1 %u %llu %lld", &e, &seq, &cur) == 3) {
      db->epoch = e;
      db->seq = seq;
      db->cursor = cur;
    }
  }
  while (fgets(line, sizeof(line), f) && db->count < STATE_MAX) {
    struct in_addr probe;
    /* a hand-edited or truncated file must not inject garbage rows */
    if (sscanf(line, "%254s %15s %lld", d, ip, &seen) == 3 && seen > 0 &&
        inet_pton(AF_INET, ip, &probe) == 1) {
      observation *o = &db->rows[db->count++];
      snprintf(o->domain, sizeof(o->domain), "%s", d);
      snprintf(o->ip, sizeof(o->ip), "%s", ip);
      o->seen = seen;
    }
  }
  fclose(f);
  return 0;
}
int state_save(const state_db *db, const char *path) {
  char tmp[512];
  if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
    return -1;
  FILE *f = fopen(tmp, "w");
  if (!f)
    return -1;
  fprintf(f, "AGH1 %u %llu %lld\n", db->epoch, (unsigned long long)db->seq, (long long)db->cursor);
  for (size_t i = 0; i < db->count; i++)
    fprintf(f, "%s %s %lld\n", db->rows[i].domain, db->rows[i].ip, (long long)db->rows[i].seen);
  int failed = 0;
  if (fflush(f) != 0)
    failed = 1;
  if (fsync(fileno(f)) != 0)
    failed = 1;
  if (fclose(f) != 0)
    failed = 1;
  if (failed) {
    unlink(tmp);
    return -1;
  }
  if (rename(tmp, path)) {
    unlink(tmp);
    return -1;
  }
  return 0;
}
int state_observe(state_db *db, const char *domain, const char *ip, int64_t seen) {
  if (!domain || !ip || !*domain || !*ip)
    return 0;
  for (size_t i = 0; i < db->count; i++)
    if (!strcmp(db->rows[i].domain, domain) && !strcmp(db->rows[i].ip, ip)) {
      if (seen > db->rows[i].seen) {
        if (seen - db->rows[i].seen >= STATE_REFRESH_SEC)
          db->seq++;
        db->rows[i].seen = seen;
      }
      return 0;
    }
  if (db->count == STATE_MAX) {
    size_t oldest = 0;
    for (size_t i = 1; i < db->count; i++)
      if (db->rows[i].seen < db->rows[oldest].seen)
        oldest = i;
    if (seen <= db->rows[oldest].seen)
      return 0; /* the new pair is older than everything we hold */
    db->rows[oldest] = db->rows[--db->count];
    db->seq++;
  }
  observation *o = &db->rows[db->count++];
  snprintf(o->domain, sizeof(o->domain), "%s", domain);
  snprintf(o->ip, sizeof(o->ip), "%s", ip);
  o->seen = seen;
  db->seq++;
  return 1;
}
