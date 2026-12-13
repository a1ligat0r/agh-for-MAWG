#include "subnets.h"
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

#define SUBNET_MAX 4096
typedef struct {
  uint32_t network, mask;
} subnet;
static subnet items[SUBNET_MAX];
static size_t item_count;

static int save_filter(const char *text, const char *state_path) {
  char path[512], tmp[520];
  if (snprintf(path, sizeof(path), "%s.subnets", state_path) >= (int)sizeof(path) ||
      snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
    return -1;
  FILE *f = fopen(tmp, "w");
  if (!f)
    return -1;
  size_t n = strlen(text ? text : "");
  int failed = fwrite(text ? text : "", 1, n, f) != n || fflush(f) != 0 || fsync(fileno(f)) != 0;
  if (fclose(f) != 0)
    failed = 1;
  if (failed || rename(tmp, path) != 0) {
    unlink(tmp);
    return -1;
  }
  return 0;
}

static int parse_cidr(char *line, subnet *out) {
  char *slash = strrchr(line, '/');
  if (!slash)
    return -1;
  *slash++ = 0;
  if (!*slash)
    return -1;
  char *end = NULL;
  long prefix = strtol(slash, &end, 10);
  if (!end || *end || prefix < 0 || prefix > 32)
    return -1;
  struct in_addr addr;
  if (inet_pton(AF_INET, line, &addr) != 1)
    return -1;
  uint32_t mask = prefix == 0 ? 0u : (uint32_t)(0xffffffffu << (32 - prefix));
  out->mask = mask;
  out->network = ntohl(addr.s_addr) & mask;
  return 0;
}

int subnet_filter_replace(const char *text, state_db *db, const char *state_path) {
  subnet next[SUBNET_MAX];
  size_t count = 0;
  char *copy = strdup(text ? text : "");
  if (!copy)
    return -1;
  char *save = NULL;
  for (char *line = strtok_r(copy, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
    size_t len = strlen(line);
    while (len && (line[len - 1] == '\r' || line[len - 1] == ' ' || line[len - 1] == '\t'))
      line[--len] = 0;
    while (*line == ' ' || *line == '\t')
      line++;
    if (!*line)
      continue;
    subnet item;
    if (count == SUBNET_MAX || parse_cidr(line, &item) != 0) {
      free(copy);
      return -1;
    }
    int duplicate = 0;
    for (size_t i = 0; i < count; i++)
      if (next[i].network == item.network && next[i].mask == item.mask) {
        duplicate = 1;
        break;
      }
    if (!duplicate)
      next[count++] = item;
  }
  free(copy);
  int changed = count != item_count;
  if (!changed) {
    for (size_t i = 0; i < count; i++) {
      int found = 0;
      for (size_t j = 0; j < item_count; j++)
        if (next[i].network == items[j].network && next[i].mask == items[j].mask) {
          found = 1;
          break;
        }
      if (!found) {
        changed = 1;
        break;
      }
    }
  }
  if (changed && save_filter(text, state_path) != 0)
    return -2; /* I/O failure, not a bad list */
  memcpy(items, next, count * sizeof(*items));
  item_count = count;
  int pruned = 0;

  for (size_t i = 0; i < db->count;) {
    struct in_addr addr;
    if (inet_pton(AF_INET, db->rows[i].ip, &addr) == 1) {
      uint32_t ip = ntohl(addr.s_addr);
      int excluded = 0;
      for (size_t j = 0; j < item_count; j++)
        if ((ip & items[j].mask) == items[j].network) {
          excluded = 1;
          break;
        }
      if (excluded) {
        db->rows[i] = db->rows[--db->count];
        db->seq++;
        pruned = 1;
        continue;
      }
    }
    i++;
  }
  return (changed || pruned) ? state_save(db, state_path) : 0;
}

int subnet_filter_match(const char *ip) {
  struct in_addr addr;
  if (!ip || inet_pton(AF_INET, ip, &addr) != 1)
    return 0;
  uint32_t value = ntohl(addr.s_addr);
  for (size_t i = 0; i < item_count; i++)
    if ((value & items[i].mask) == items[i].network)
      return 1;
  return 0;
}

int subnet_filter_load(state_db *db, const char *state_path) {
  char path[512];
  if (snprintf(path, sizeof(path), "%s.subnets", state_path) >= (int)sizeof(path))
    return -1;
  FILE *f = fopen(path, "r");
  if (!f)
    return 0;
  char *buf = malloc(65537);
  if (!buf) {
    fclose(f);
    return -1;
  }
  size_t n = fread(buf, 1, 65536, f);
  int failed = ferror(f) || (n == 65536 && !feof(f));
  fclose(f);
  if (failed) {
    free(buf);
    return -1;
  }
  buf[n] = 0;
  int rc = subnet_filter_replace(buf, db, state_path);
  free(buf);
  return rc;
}

size_t subnet_filter_count(void) {
  return item_count;
}
