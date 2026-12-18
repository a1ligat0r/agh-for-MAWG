#ifndef AGH_DOMAINS_H
#define AGH_DOMAINS_H
#include "state.h"
#include <stddef.h>

/* Domain filter: MAWG tells the collector which names its groups can ever match, so the table
 * holds only those pairs instead of every DNS answer of the network.
 *
 * The filter must never be narrower than MAWG's own matching, so only three safe primitives exist:
 *   exact  <name>      the name equals <name>
 *   suffix <name>      the name equals <name> or ends with ".<name>"
 *   has    <text>      the name contains <text> (a prefilter for wildcard rules)
 * Regex rules cannot be expressed: the sender then pushes "accept-all". Without any filter the
 * collector accepts every name (standalone use, old MAWG).
 *
 * Text format (PUT /api/v1/domain-filter), one directive per line, '#' starts a comment:
 *   rev <hex>          opaque revision, echoed back in /stats so the sender can see what is active
 *   accept-all         no filtering (clears the filter)
 *   exact|suffix|has <value>
 * A body with patterns and no "accept-all" means "only these". A body with no patterns at all
 * means "accept nothing". */

#define DF_MAX_PATTERNS 65536
#define DF_MAX_BODY (2 * 1024 * 1024) /* 65536 patterns of ~22 bytes fit */
#define DF_MAX_VALUE 253

/* Install a filter from `text`: validate, persist (<state>.domains), swap, prune rows of `db` that
 * no longer match. Caller holds the collector lock. *changed is set to 1 when the active filter
 * differs from the previous one (the caller then re-reads the log window).
 * Returns 0, -1 for an invalid text, -2 when the filter could not be persisted (nothing changed). */
int domain_filter_replace(const char *text, state_db *db, const char *state_path, int *changed);
/* Load the persisted filter at start (missing file = accept all). */
int domain_filter_load(const char *state_path);
/* 1 when `name` (lower case, no trailing dot) passes the filter; always 1 in accept-all mode. */
int domain_filter_match(const char *name);
/* 0 = accept-all, 1 = list mode. */
int domain_filter_active(void);
size_t domain_filter_count(void);
const char *domain_filter_rev(void);
#endif
