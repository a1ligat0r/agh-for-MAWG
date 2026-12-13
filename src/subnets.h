#ifndef AGH_SUBNETS_H
#define AGH_SUBNETS_H
#include <stddef.h>
#include "state.h"

/* Replaces the in-memory IPv4 exclusion set. Caller serializes access with
 * the collector state mutex. Input is one CIDR per line.
 * Returns 0, -1 for an invalid list, -2 when the set could not be persisted. */
int subnet_filter_replace(const char *text, state_db *db, const char *state_path);
int subnet_filter_load(state_db *db, const char *state_path);
int subnet_filter_match(const char *ip);
size_t subnet_filter_count(void);

#endif
