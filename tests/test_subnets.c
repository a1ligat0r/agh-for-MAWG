#include "subnets.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    state_db db;
    memset(&db, 0, sizeof(db));
    snprintf(db.rows[0].domain, sizeof(db.rows[0].domain), "inside.example");
    snprintf(db.rows[0].ip, sizeof(db.rows[0].ip), "203.0.113.9");
    db.rows[0].seen = 100;
    snprintf(db.rows[1].domain, sizeof(db.rows[1].domain), "outside.example");
    snprintf(db.rows[1].ip, sizeof(db.rows[1].ip), "198.51.100.7");
    db.rows[1].seen = 100;
    db.count = 2;
    const char *path = "/tmp/agh-for-mawg-subnet-test.db";
    unlink(path);

    assert(subnet_filter_replace("203.0.112.0/22\n", &db, path) == 0);
    assert(subnet_filter_count() == 1);
    assert(subnet_filter_match("203.0.113.9"));
    assert(!subnet_filter_match("198.51.100.7"));
    assert(db.count == 1);
    assert(strcmp(db.rows[0].domain, "outside.example") == 0);

    assert(subnet_filter_replace("203.0.112.0/22\n", &db, path) == 0);
    assert(db.count == 1); /* unchanged filter does not touch the state */
    assert(subnet_filter_replace("bad-cidr\n", &db, path) != 0);
    assert(subnet_filter_count() == 1); /* invalid replacement is atomic */
    unlink(path);
    puts("subnet tests: ok");
    return 0;
}
