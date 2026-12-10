#include "state.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int main(void) {
    state_db db, restored;
    char path[128];
    snprintf(path, sizeof(path), "/tmp/agh-for-mawg-test-%ld.db", (long)getpid());
    unlink(path);
    assert(state_load(&db, path) == 0);
    int64_t now = (int64_t)time(NULL);
    assert(state_observe(&db, "one.example", "192.0.2.1", now, 86400) == 1);
    assert(db.count == 1);
    assert(state_observe(&db, "one.example", "192.0.2.1", now, 86400) == 0);
    assert(db.count == 1);
    assert(state_observe(&db, "one.example", "192.0.2.1", now + 5, 86400) == 0);
    assert(db.rows[0].seen == now + 5);
    assert(state_save(&db, path) == 0);
    assert(state_load(&restored, path) == 0);
    assert(restored.count == 1);
    assert(restored.epoch == db.epoch);
    assert(restored.seq == db.seq);
    assert(strcmp(restored.rows[0].domain, "one.example") == 0);
    assert(strcmp(restored.rows[0].ip, "192.0.2.1") == 0);

    // The fixed-size table never grows past its memory budget. An expired
    // oldest observation is replaced when a new pair arrives.
    for (size_t i = 0; i < STATE_MAX; i++) {
        char domain[64];
        snprintf(domain, sizeof(domain), "d%zu.example", i);
        state_observe(&db, domain, "198.51.100.1", now - 90000, 86400);
    }
    assert(db.count == STATE_MAX);
    assert(state_observe(&db, "fresh.example", "203.0.113.8", now, 86400) == 1);
    assert(db.count == STATE_MAX);
    int found = 0;
    for (size_t i = 0; i < db.count; i++)
        if (strcmp(db.rows[i].domain, "fresh.example") == 0) found = 1;
    assert(found);
    unlink(path);
    puts("state tests: ok");
    return 0;
}
