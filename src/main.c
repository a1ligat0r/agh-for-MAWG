#define _GNU_SOURCE
#include "json.h"
#include "state.h"
#include "http.h"
#include "subnets.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <signal.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <limits.h>
#ifndef AGH_MAWG_VERSION
#define AGH_MAWG_VERSION "dev"
#endif
#define BODY_MAX (2 * 1024 * 1024)
#define DUMP_MAX (1024 * 1024)
static state_db db;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static char agh_url[512] = "http://127.0.0.1:3000", agh_auth[256] = "",
            state_path[256] = "/var/lib/agh-for-mawg/state.db";
static int interval = 45, ttl = 86400, api_port = 8097, verbose = 0;
static volatile sig_atomic_t running = 1;
static unsigned long long poll_attempts = 0, poll_ok = 0, poll_entries = 0, a_questions = 0,
                          a_answers = 0, accepted_observations = 0;
static int64_t last_poll = 0;
static char poll_error[256] = "ожидается первый опрос";
static void stop(int sig) {
  (void)sig;
  running = 0;
}
static int valid_ipv4(const char *s) {
  struct in_addr a;
  return inet_pton(AF_INET, s, &a) == 1;
}
static int getval(const char *j, const jt_token *t, int n, int obj, const char *k, char *out,
                  size_t cap) {
  int x = jt_object_get(j, t, n, obj, k);
  return x < 0 ? -1 : jt_copy(j, t, x, out, cap);
}
static int64_t parse_time(const char *s) {
  struct tm tm = {0};
  char *end = strptime(s, "%Y-%m-%dT%H:%M:%S", &tm);
  if (!end)
    return (int64_t)time(NULL);
  if (*end == '.') {
    end++;
    while (*end >= '0' && *end <= '9')
      end++;
  }
  long offset = 0;
  if (*end == '+' || *end == '-') {
    int sign = *end == '+' ? 1 : -1;
    int hh = 0, mm = 0;
    if (sscanf(end + 1, "%2d:%2d", &hh, &mm) == 2)
      offset = sign * (hh * 3600 + mm * 60);
  }
  return (int64_t)timegm(&tm) - offset;
}
static int process_querylog(const char *j, char *oldest, size_t oldest_cap) {
  if (oldest && oldest_cap)
    oldest[0] = 0;
  size_t len = strlen(j);
  if (len > (size_t)(INT_MAX - 2) * 2)
    return -1;
  int cap = (int)(len / 2 + 2);
  jt_token *t = calloc((size_t)cap, sizeof(*t));
  if (!t)
    return -1;
  int n = jt_parse(j, t, cap);
  if (n < 1) {
    free(t);
    return -1;
  }
  int old = jt_object_get(j, t, n, 0, "oldest");
  if (old >= 0 && oldest && oldest_cap)
    jt_copy(j, t, old, oldest, oldest_cap);
  int arr = jt_object_get(j, t, n, 0, "data");
  if (arr < 0)
    arr = jt_object_get(j, t, n, 0, "entries");
  if (arr < 0) {
    free(t);
    return -2;
  }
  unsigned long long entries = 0, questions = 0, answers = 0, accepted = 0;
  int i = arr + 1;
  while (i < n && t[i].parent == arr) {
    entries++;
    int q = jt_object_get(j, t, n, i, "question"), name = -1, typ = -1;
    if (q >= 0) {
      name = jt_object_get(j, t, n, q, "name");
      if (name < 0)
        name = jt_object_get(j, t, n, q, "host");
      typ = jt_object_get(j, t, n, q, "type");
    }
    char domain[256] = "", type[32] = "", ts[64] = "";
    if (name >= 0)
      jt_copy(j, t, name, domain, sizeof(domain));
    if (typ >= 0)
      jt_copy(j, t, typ, type, sizeof(type));
    int64_t seen =
        (getval(j, t, n, i, "time", ts, sizeof(ts)) == 0) ? parse_time(ts) : (int64_t)time(NULL);
    pthread_mutex_lock(&lock);
    if (seen > db.cursor)
      db.cursor = seen;
    pthread_mutex_unlock(&lock);
    int ans = jt_object_get(j, t, n, i, "answer");
    if (!strcmp(type, "A")) {
      questions++;
      if (ans >= 0) {
        int a = ans + 1;
        while (a < n && t[a].parent == ans) {
          char at[32] = "", ip[64] = "";
          int ai = jt_object_get(j, t, n, a, "type"), av = jt_object_get(j, t, n, a, "value");
          if (ai >= 0)
            jt_copy(j, t, ai, at, sizeof(at));
          if (av >= 0)
            jt_copy(j, t, av, ip, sizeof(ip));
          if (!strcmp(at, "A"))
            answers++;
          if (!strcmp(at, "A") && valid_ipv4(ip) && domain[0]) {
            pthread_mutex_lock(&lock);
            if (!subnet_filter_match(ip)) {
              state_observe(&db, domain, ip, seen, ttl);
              accepted++;
            }
            pthread_mutex_unlock(&lock);
          }
          a = jt_skip(t, n, a);
        }
      }
    }
    i = jt_skip(t, n, i);
  }
  pthread_mutex_lock(&lock);
  poll_entries += entries;
  a_questions += questions;
  a_answers += answers;
  accepted_observations += accepted;
  pthread_mutex_unlock(&lock);
  free(t);
  return (int)entries;
}
static void expire_rows(void) {
  int64_t cut = (int64_t)time(NULL) - ttl;
  pthread_mutex_lock(&lock);
  for (size_t i = 0; i < db.count;) {
    if (db.rows[i].seen < cut) {
      db.rows[i] = db.rows[--db.count];
      db.seq++;
    } else
      i++;
  }
  state_save(&db, state_path);
  pthread_mutex_unlock(&lock);
}
static void *poller(void *unused) {
  (void)unused;
  char *buf = malloc(BODY_MAX);
  if (!buf)
    return NULL;
  while (running) {
    pthread_mutex_lock(&lock);
    int initial = (db.cursor == 0 && db.count == 0);
    pthread_mutex_unlock(&lock);
    char page_url[1024], oldest[96] = "";
    snprintf(page_url, sizeof(page_url), "%s/control/querylog?limit=1000", agh_url);
    pthread_mutex_lock(&lock);
    poll_attempts++;
    last_poll = (int64_t)time(NULL);
    pthread_mutex_unlock(&lock);
    int parsed = -1;
    if (http_get(page_url, agh_auth, buf, BODY_MAX) == 0) {
      parsed = process_querylog(buf, oldest, sizeof(oldest));
      // Initial backfill must stay on the query-log endpoint.
      for (int page = 1; initial && page < 8 && oldest[0] && running && parsed >= 0; page++) {
        char encoded[128];
        size_t k = 0;
        for (size_t j = 0; oldest[j] && k + 4 < sizeof(encoded); j++) {
          if (oldest[j] == '+') {
            memcpy(encoded + k, "%2B", 3);
            k += 3;
          } else
            encoded[k++] = oldest[j];
        }
        encoded[k] = 0;
        snprintf(page_url, sizeof(page_url), "%s/control/querylog?limit=1000&older_than=%s",
                 agh_url, encoded);
        if (http_get(page_url, agh_auth, buf, BODY_MAX) != 0) {
          parsed = -3;
          break;
        }
        parsed = process_querylog(buf, oldest, sizeof(oldest));
        pthread_mutex_lock(&lock);
        int full = db.count >= STATE_MAX;
        pthread_mutex_unlock(&lock);
        if (full)
          break;
      }
    } else
      parsed = -3;
    pthread_mutex_lock(&lock);
    if (parsed >= 0) {
      poll_ok++;
      poll_error[0] = 0;
    } else if (parsed == -2)
      snprintf(poll_error, sizeof(poll_error), "querylog JSON has no data/entries");
    else if (parsed == -1)
      snprintf(poll_error, sizeof(poll_error), "querylog JSON parse failed");
    else
      snprintf(poll_error, sizeof(poll_error),
               "querylog request failed: network, HTTP or authorization");
    pthread_mutex_unlock(&lock);
    if (parsed < 0 && verbose)
      fprintf(stderr, "AGH poll failed (%d); retained state unchanged\n", parsed);
    expire_rows();
    for (int i = 0; i < interval && running; i++)
      sleep(1);
  }
  free(buf);
  return NULL;
}
static int write_all(int fd, const char *p, size_t n) {
  while (n) {
    ssize_t w = write(fd, p, n);
    if (w < 0)
      return -1;
    p += w;
    n -= (size_t)w;
  }
  return 0;
}
static void reply(int fd, int code, const char *type, const char *body) {
  char h[256];
  const char *status = code == 200   ? "OK"
                       : code == 400 ? "Bad Request"
                       : code == 413 ? "Payload Too Large"
                       : code == 500 ? "Internal Server Error"
                                     : "Not Found";
  int n = snprintf(h, sizeof(h),
                   "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nCache-Control: "
                   "no-store\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                   code, status, type, strlen(body));
  if (n > 0 && (size_t)n < sizeof(h)) {
    (void)write_all(fd, h, (size_t)n);
    (void)write_all(fd, body, strlen(body));
  }
}
static void serve_client(int fd) {
  const size_t cap = 65536 + 4096;
  char *req = malloc(cap);
  if (!req)
    return;
  size_t used = 0, header_end = 0, body_len = 0;
  while (used < cap - 1) {
    ssize_t n = read(fd, req + used, cap - 1 - used);
    if (n <= 0)
      break;
    used += (size_t)n;
    req[used] = 0;
    char *p = strstr(req, "\r\n\r\n");
    if (p) {
      header_end = (size_t)(p + 4 - req);
      break;
    }
  }
  if (!header_end) {
    free(req);
    return;
  }
  char method[8] = "", path[256] = "";
  if (sscanf(req, "%7s %255s", method, path) != 2) {
    reply(fd, 400, "text/plain", "bad request");
    free(req);
    return;
  }
  char *cl = strcasestr(req, "Content-Length:");
  if (cl)
    body_len = (size_t)strtoul(cl + 15, NULL, 10);
  if (body_len > 65536) {
    reply(fd, 413, "text/plain", "body too large");
    free(req);
    return;
  }
  while (used < header_end + body_len && used < cap - 1) {
    ssize_t n = read(fd, req + used, cap - 1 - used);
    if (n <= 0)
      break;
    used += (size_t)n;
  }
  if (used < header_end + body_len) {
    reply(fd, 400, "text/plain", "incomplete body");
    free(req);
    return;
  }
  req[header_end + body_len] = 0;
  if (!strcmp(method, "GET") && !strcmp(path, "/healthz")) {
    reply(fd, 200, "text/plain", "ok");
    free(req);
    return;
  }
  if (!strcmp(method, "GET") && !strcmp(path, "/api/v1/version")) {
    char b[128];
    snprintf(b, sizeof(b), "{\"name\":\"agh-for-mawg\",\"version\":\"%s\"}", AGH_MAWG_VERSION);
    reply(fd, 200, "application/json", b);
    free(req);
    return;
  }
  if (!strcmp(method, "PUT") && !strcmp(path, "/api/v1/exclude-subnets")) {
    pthread_mutex_lock(&lock);
    int rc = subnet_filter_replace(req + header_end, &db, state_path);
    pthread_mutex_unlock(&lock);
    if (rc == 0)
      reply(fd, 200, "application/json", "{\"ok\":true}");
    else
      reply(fd, 400, "text/plain", "invalid IPv4 CIDR list");
    free(req);
    return;
  }
  if (!strcmp(method, "GET") && !strcmp(path, "/api/v1/stats")) {
    char b[1024];
    size_t names = 0, addresses = 0;
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < db.count; i++) {
      int sn = 0, si = 0;
      for (size_t j = 0; j < i; j++) {
        if (!strcmp(db.rows[i].domain, db.rows[j].domain))
          sn = 1;
        if (!strcmp(db.rows[i].ip, db.rows[j].ip))
          si = 1;
      }
      if (!sn)
        names++;
      if (!si)
        addresses++;
    }
    size_t memory = 0;
    for (size_t i = 0; i < db.count; i++)
      memory += sizeof(observation) + strlen(db.rows[i].domain) + 1 + strlen(db.rows[i].ip) + 1;
    snprintf(b, sizeof(b),
             "{\"version\":\"%s\",\"observations\":%llu,\"poll_attempts\":%llu,\"poll_ok\":%llu,"
             "\"poll_entries\":%llu,\"a_questions\":%llu,\"a_answers\":%llu,\"accepted_"
             "observations\":%llu,\"last_poll\":%lld,\"poll_error\":\"%s\",\"table\":{\"names\":%"
             "zu,\"addresses\":%zu,\"memory\":%zu},\"excluded_subnets\":%zu}",
             AGH_MAWG_VERSION, (unsigned long long)db.seq, poll_attempts, poll_ok, poll_entries,
             a_questions, a_answers, accepted_observations, (long long)last_poll, poll_error, names,
             addresses, memory, subnet_filter_count());
    pthread_mutex_unlock(&lock);
    reply(fd, 200, "application/json", b);
    free(req);
    return;
  }
  if (!strcmp(method, "GET") && !strncmp(path, "/api/v1/dump", 12)) {
    char *b = malloc(DUMP_MAX);
    if (!b) {
      reply(fd, 500, "text/plain", "oom");
      free(req);
      return;
    }
    size_t u = 0;
    int failed = 0;
    pthread_mutex_lock(&lock);
    int n0 = snprintf(b, DUMP_MAX, "{\"epoch\":%u,\"seq\":%llu,\"full\":true,\"entries\":[",
                      db.epoch, (unsigned long long)db.seq);
    if (n0 < 0 || (size_t)n0 >= DUMP_MAX)
      failed = 1;
    else
      u = (size_t)n0;
    for (size_t i = 0; !failed && i < db.count; i++) {
      observation *o = &db.rows[i];
      char entry[768];
      int en = snprintf(
          entry, sizeof(entry),
          "%s{\"name\":\"%s\",\"ip\":\"%s\",\"cidr\":\"%s/32\",\"family\":4,\"last_seen\":%lld}",
          i ? "," : "", o->domain, o->ip, o->ip, (long long)o->seen);
      if (en < 0 || (size_t)en >= sizeof(entry) || (size_t)en >= DUMP_MAX - u - 3) {
        failed = 1;
        break;
      }
      memcpy(b + u, entry, (size_t)en);
      u += (size_t)en;
    }
    if (!failed) {
      memcpy(b + u, "]}", 3);
      u += 2;
    }
    pthread_mutex_unlock(&lock);
    if (failed)
      reply(fd, 500, "text/plain", "dump too large");
    else
      reply(fd, 200, "application/json", b);
    free(b);
    free(req);
    return;
  }
  reply(fd, 404, "text/plain", "not found");
  free(req);
}
int main(int argc, char **argv) {
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-u") && i + 1 < argc)
      snprintf(agh_url, sizeof(agh_url), "%s", argv[++i]);
    else if (!strcmp(argv[i], "-a") && i + 1 < argc)
      snprintf(agh_auth, sizeof(agh_auth), "%s", argv[++i]);
    else if (!strcmp(argv[i], "-s") && i + 1 < argc)
      snprintf(state_path, sizeof(state_path), "%s", argv[++i]);
    else if (!strcmp(argv[i], "-p") && i + 1 < argc)
      api_port = atoi(argv[++i]);
    else if (!strcmp(argv[i], "-i") && i + 1 < argc)
      interval = atoi(argv[++i]);
    else if (!strcmp(argv[i], "-t") && i + 1 < argc)
      ttl = atoi(argv[++i]);
    else if (!strcmp(argv[i], "-v"))
      verbose = 1;
    else if (!strcmp(argv[i], "-V")) {
      puts(AGH_MAWG_VERSION);
      return 0;
    } else if (!strcmp(argv[i], "-h")) {
      puts("agh-for-mawg -u http://AGH:3000 -a BASE64_USER_COLON_PASS -s "
           "/var/lib/agh-for-mawg/state.db -p 8097 -i 45 -t 86400");
      return 0;
    }
  }
  char *url_host = strstr(agh_url, "://");
  if (url_host) {
    char *cut = strpbrk(url_host + 3, "/?#");
    if (cut)
      *cut = 0;
  }
  if (interval < 30)
    interval = 30;
  if (interval > 60)
    interval = 60;
  if (ttl < 60)
    ttl = 60;
  char dir[256];
  snprintf(dir, sizeof(dir), "%s", state_path);
  char *slash = strrchr(dir, '/');
  if (slash) {
    *slash = 0;
    mkdir(dir, 0700);
  }
  state_load(&db, state_path);
  if (subnet_filter_load(&db, state_path) != 0 && verbose)
    fprintf(stderr, "subnet filter load failed; waiting for MAWG sync\n");
  signal(SIGINT, stop);
  signal(SIGTERM, stop);
  pthread_t th;
  if (pthread_create(&th, NULL, poller, NULL)) {
    perror("pthread_create");
    return 1;
  }
  int srv = http_serve(api_port);
  if (srv < 0) {
    perror("listen");
    running = 0;
    pthread_join(th, NULL);
    return 1;
  }
  while (running) {
    int fd = accept(srv, NULL, NULL);
    if (fd < 0)
      continue;
    serve_client(fd);
    close(fd);
  }
  close(srv);
  pthread_join(th, NULL);
  pthread_mutex_lock(&lock);
  state_save(&db, state_path);
  pthread_mutex_unlock(&lock);
  return 0;
}
