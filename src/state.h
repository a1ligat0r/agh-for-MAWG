#ifndef AGH_STATE_H
#define AGH_STATE_H
#include <stddef.h>
#include <stdint.h>
#define STATE_MAX 2048
#define DOMAIN_MAX 254
#define IPV4_MAX 16
typedef struct {
  char domain[DOMAIN_MAX + 1];
  char ip[IPV4_MAX];
  int64_t seen;
} observation;
typedef struct {
  observation rows[STATE_MAX];
  size_t count;
  int64_t cursor;
  uint32_t epoch;
  uint64_t seq;
} state_db;
int state_load(state_db *db, const char *path);
int state_save(const state_db *db, const char *path);
int state_observe(state_db *db, const char *domain, const char *ip, int64_t seen, int ttl);
#endif
