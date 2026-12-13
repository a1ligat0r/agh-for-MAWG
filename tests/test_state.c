#include "state.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int has(const state_db *db, const char *domain) {
  for (size_t i = 0; i < db->count; i++)
    if (strcmp(db->rows[i].domain, domain) == 0)
      return 1;
  return 0;
}

int main(void) {
  static state_db db, restored;
  char path[128];
  snprintf(path, sizeof(path), "/tmp/agh-for-mawg-test-%ld.db", (long)getpid());
  unlink(path);
  assert(state_load(&db, path) == 0);
  int64_t now = (int64_t)time(NULL);
  assert(state_observe(&db, "one.example", "192.0.2.1", now) == 1);
  assert(db.count == 1);
  assert(state_observe(&db, "one.example", "192.0.2.1", now) == 0);
  assert(db.count == 1);

  // A small refresh moves last-seen but not seq (no dump churn on every re-query);
  // a refresh of STATE_REFRESH_SEC or more does.
  uint64_t seq0 = db.seq;
  assert(state_observe(&db, "one.example", "192.0.2.1", now + 5) == 0);
  assert(db.rows[0].seen == now + 5);
  assert(db.seq == seq0);
  assert(state_observe(&db, "one.example", "192.0.2.1", now + 5 + STATE_REFRESH_SEC) == 0);
  assert(db.seq == seq0 + 1);
  // last-seen never moves backwards
  assert(state_observe(&db, "one.example", "192.0.2.1", now - 1000) == 0);
  assert(db.rows[0].seen == now + 5 + STATE_REFRESH_SEC);

  assert(state_save(&db, path) == 0);
  assert(state_load(&restored, path) == 0);
  assert(restored.count == 1);
  assert(restored.epoch == db.epoch);
  assert(restored.seq == db.seq);
  assert(strcmp(restored.rows[0].domain, "one.example") == 0);
  assert(strcmp(restored.rows[0].ip, "192.0.2.1") == 0);

  // The fixed-size table never grows past its memory budget. When it is full the OLDEST row is
  // evicted for a newer pair, even if nothing has expired yet (a table of fresh rows used to
  // silently drop every new pair).
  for (size_t i = 0; i < STATE_MAX; i++) {
    char domain[64];
    snprintf(domain, sizeof(domain), "d%zu.example", i);
    state_observe(&db, domain, "198.51.100.1", now - 3600 + (int64_t)i);
  }
  assert(db.count == STATE_MAX);
  assert(!has(&db, "one.example") || db.count == STATE_MAX);
  assert(state_observe(&db, "fresh.example", "203.0.113.8", now) == 1);
  assert(db.count == STATE_MAX);
  assert(has(&db, "fresh.example"));
  // the evicted row was the oldest one that was in the table
  int missing = 0;
  for (size_t i = 0; i < STATE_MAX; i++) {
    char domain[64];
    snprintf(domain, sizeof(domain), "d%zu.example", i);
    if (!has(&db, domain))
      missing++;
  }
  assert(missing >= 1);
  // one.example was already in the table, so the 2048th filler evicted d0 and fresh.example
  // evicted d1: strictly oldest-first, the newer fillers survive
  assert(!has(&db, "d0.example"));
  assert(!has(&db, "d1.example"));
  assert(has(&db, "d2.example"));

  // A pair older than everything we hold is not worth a slot.
  assert(state_observe(&db, "ancient.example", "203.0.113.9", now - 10 * 86400) == 0);
  assert(!has(&db, "ancient.example"));
  assert(db.count == STATE_MAX);

  unlink(path);
  puts("state tests: ok");
  return 0;
}
