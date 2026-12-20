#define _GNU_SOURCE
#include "json.h"
#include "state.h"
#include "domains.h"
#include "http.h"
#include "querylog.h"
#include "subnets.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <signal.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <arpa/inet.h>
#ifndef AGH_MAWG_VERSION
#define AGH_MAWG_VERSION "dev"
#endif
#define BODY_MAX (2 * 1024 * 1024)
#define DUMP_MAX (1024 * 1024)
#define MAX_PAGES 8
#define FIRST_PAGE_KNOWN 200
/* Warm-up: read as far back as MAX_PAGES full pages allow, down to the TTL horizon, and ignore the
 * saved cursor. It is the first poll of EVERY process start (cold start, restart, reboot): the
 * state file may be stale, partial or gone, and re-reading the window is cheap and idempotent. It
 * also applies to a poll after a long gap (AdGuard Home unreachable for more than 3 intervals): a
 * gap is not a burst. The -M budget governs only the regular polls in between. */
#define WARMUP_ENTRIES (MAX_PAGES * 1000)
static state_db db;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static char agh_url[512] = "http://127.0.0.1:3000", agh_auth[256] = "",
            state_path[256] = "/var/lib/agh-for-mawg/state.db";
static int interval = 45, ttl = 86400, api_port = 8097, save_interval = 900, verbose = 0;
static int max_entries = 8000; /* log entries read per poll at most (-M) */
static volatile sig_atomic_t running = 1;
static unsigned long long poll_attempts = 0, poll_ok = 0, poll_entries = 0, a_questions = 0,
                          a_answers = 0, accepted_observations = 0, skipped_blocked = 0,
                          skipped_reserved = 0, skipped_stale = 0, bad_entries = 0, skipped_filtered = 0;
/* df_gen counts domain-filter changes, df_gen_done the last one the log window was re-read for:
 * a changed filter makes the next poll a warm-up (the pairs of newly matching names were never
 * stored) and wakes the poller at once */
static unsigned df_gen = 0, df_gen_done = 0;
#define GEN_GET(v) __atomic_load_n(&(v), __ATOMIC_ACQUIRE)
static int64_t last_poll = 0, last_ok = 0;
static size_t stat_names = 0, stat_addresses = 0;
static uint64_t saved_seq = 0;
static int64_t last_save = 0;
static char poll_error[256] = "ожидается первый опрос";

static void stop(int sig) {
  (void)sig;
  running = 0;
}

static void set_poll_error(const char *msg) {
  pthread_mutex_lock(&lock);
  snprintf(poll_error, sizeof(poll_error), "%s", msg);
  pthread_mutex_unlock(&lock);
}

/* Persist the table only when it changed and not more often than save_interval (flash wear);
 * force is used on shutdown. */
static void maybe_save(int force) {
  pthread_mutex_lock(&lock);
  int64_t now = (int64_t)time(NULL);
  if (db.seq != saved_seq &&
      (force || (save_interval > 0 && now - last_save >= save_interval)) &&
      state_save(&db, state_path) == 0) {
    saved_seq = db.seq;
    last_save = now;
  }
  pthread_mutex_unlock(&lock);
}

static int cmp_str(const void *a, const void *b) {
  return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static size_t distinct(const char **v, size_t n) {
  if (!n)
    return 0;
  qsort(v, n, sizeof(*v), cmp_str);
  size_t d = 1;
  for (size_t i = 1; i < n; i++)
    if (strcmp(v[i], v[i - 1]))
      d++;
  return d;
}

/* Refresh the cached names/addresses counters (O(n log n)); call with `lock` held. The counters
 * are cached so that /api/v1/stats stays O(1); they are recomputed after every change of the
 * table (poll expiry, subnet-filter pruning). */
static void table_stats_locked(void) {
  const char **names = malloc(sizeof(*names) * (db.count + 1));
  const char **addrs = malloc(sizeof(*addrs) * (db.count + 1));
  if (names && addrs) {
    for (size_t i = 0; i < db.count; i++) {
      names[i] = db.rows[i].domain;
      addrs[i] = db.rows[i].ip;
    }
    stat_names = distinct(names, db.count);
    stat_addresses = distinct(addrs, db.count);
  }
  free(names);
  free(addrs);
}

/* Expire old rows and refresh the cached counters. */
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
  table_stats_locked();
  pthread_mutex_unlock(&lock);
}

static void url_encode_cursor(const char *in, char *out, size_t cap) {
  size_t k = 0;
  for (size_t j = 0; in[j] && k + 4 < cap; j++) {
    if (in[j] == '+') {
      memcpy(out + k, "%2B", 3);
      k += 3;
    } else
      out[k++] = in[j];
  }
  out[k] = 0;
}

static void describe_http_error(int rc, int status) {
  char m[256];
  switch (rc) {
  case HTTP_E_CONNECT:
    snprintf(m, sizeof(m), "cannot connect to AdGuard Home: check the address and port");
    break;
  case HTTP_E_SCHEME:
    snprintf(m, sizeof(m), "unsupported AdGuard Home URL: only plain http:// is supported");
    break;
  case HTTP_E_IO:
    snprintf(m, sizeof(m), "AdGuard Home did not answer in time or the connection broke");
    break;
  case HTTP_E_TOOBIG:
    snprintf(m, sizeof(m), "querylog response is larger than %d MiB", BODY_MAX / (1024 * 1024));
    break;
  case HTTP_E_BAD:
    snprintf(m, sizeof(m), "the server did not return an HTTP response");
    break;
  case HTTP_E_STATUS:
    if (status == 401 || status == 403)
      snprintf(m, sizeof(m), "AdGuard Home rejected the login/password (HTTP %d)", status);
    else
      snprintf(m, sizeof(m), "AdGuard Home answered HTTP %d", status);
    break;
  default:
    snprintf(m, sizeof(m), "querylog request failed (%d)", rc);
  }
  set_poll_error(m);
}

/* One poll: read the log backwards from the newest page until entries we already know (cursor),
 * the TTL horizon, MAX_PAGES or the max_entries budget (-M). A budget below the real traffic of
 * one interval loses the OLDEST part of a burst for good: the cursor moves to the newest entry.
 * The first poll of the process and a poll after a long gap are warm-ups: they get the full
 * WARMUP_ENTRIES. Returns 0 on success; on failure poll_error is set and the
 * table is left as it was. */
static int poll_once(char *buf) {
  pthread_mutex_lock(&lock);
  int64_t cursor0 = db.cursor;
  poll_attempts++;
  last_poll = (int64_t)time(NULL);
  pthread_mutex_unlock(&lock);
  int64_t now = (int64_t)time(NULL), horizon = now - ttl, newest = cursor0;
  char older[96] = "";
  unsigned gen = GEN_GET(df_gen);
  int warm = !cursor0 || !last_ok || (int64_t)time(NULL) - last_ok > 3 * (int64_t)interval ||
             gen != GEN_GET(df_gen_done);
  int budget = warm ? WARMUP_ENTRIES : max_entries;
  /* where paging stops: at the cursor in regular polls, never in a warm-up (the window is read
   * down to the TTL horizon even if the saved cursor says "nothing new") */
  int64_t stop_at = warm ? 0 : cursor0;
  for (int page = 0; page < MAX_PAGES && budget > 0 && running; page++) {
    char url[1024];
    /* Once we know where we stopped last time, a small first page is enough in the quiet case;
     * a busy interval simply continues with full pages. */
    int limit = (page == 0 && stop_at) ? FIRST_PAGE_KNOWN : 1000;
    if (limit > budget)
      limit = budget;
    if (older[0]) {
      char enc[128];
      url_encode_cursor(older, enc, sizeof(enc));
      snprintf(url, sizeof(url), "%s/control/querylog?limit=%d&older_than=%s", agh_url, limit,
               enc);
    } else
      snprintf(url, sizeof(url), "%s/control/querylog?limit=%d", agh_url, limit);
    int status = 0, rc = http_get(url, agh_auth, buf, BODY_MAX, &status);
    if (rc != HTTP_OK) {
      describe_http_error(rc, status);
      return -1;
    }
    char oldest_raw[96];
    ql_stats st;
    memset(&st, 0, sizeof(st));
    int n = ql_process(buf, &db, &lock, ttl, now, oldest_raw, sizeof(oldest_raw), &st);
    if (n == -2) {
      set_poll_error("the response has no data/entries: this is not an AdGuard Home query log");
      return -1;
    }
    if (n < 0) {
      set_poll_error("querylog JSON parse failed");
      return -1;
    }
    budget -= n > 0 ? n : 0;
    pthread_mutex_lock(&lock);
    poll_entries += st.entries;
    a_questions += st.questions;
    a_answers += st.answers;
    accepted_observations += st.accepted;
    skipped_blocked += st.blocked;
    skipped_reserved += st.reserved;
    skipped_stale += st.stale;
    skipped_filtered += st.filtered;
    bad_entries += st.bad;
    pthread_mutex_unlock(&lock);
    if (st.newest > newest)
      newest = st.newest;
    if (n == 0 || !st.oldest || st.oldest < horizon || (stop_at && st.oldest <= stop_at) ||
        !oldest_raw[0] || !strcmp(oldest_raw, older))
      break;
    snprintf(older, sizeof(older), "%s", oldest_raw);
  }
  pthread_mutex_lock(&lock);
  if (newest > db.cursor)
    db.cursor = newest;
  poll_ok++;
  last_ok = (int64_t)time(NULL);
  __atomic_store_n(&df_gen_done, gen, __ATOMIC_RELEASE);
  poll_error[0] = 0;
  pthread_mutex_unlock(&lock);
  return 0;
}

static void *poller(void *unused) {
  (void)unused;
  char *buf = malloc(BODY_MAX);
  if (!buf)
    return NULL;
  while (running) {
    int rc = poll_once(buf);
    if (rc < 0 && verbose)
      fprintf(stderr, "AGH poll failed: %s; retained state unchanged\n", poll_error);
    expire_rows();
    maybe_save(0);
    for (int i = 0; i < interval && running && GEN_GET(df_gen) == GEN_GET(df_gen_done); i++)
      sleep(1);
  }
  free(buf);
  return NULL;
}
static int write_all(int fd, const char *p, size_t n) {
  while (n) {
    ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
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
/* A reply was sent while the request body is (partly) unread. Closing the socket now would make
 * the kernel answer the unread data with RST, and the client would get a broken pipe instead of
 * our response. So: send FIN, then read and discard what the client still sends (bounded in size;
 * every read has the 2 s receive timeout). */
#define DRAIN_MAX (4 * 1024 * 1024)
static void drain_input(int fd) {
  char buf[4096];
  size_t total = 0;
  ssize_t r;
  shutdown(fd, SHUT_WR);
  while (total < DRAIN_MAX && (r = read(fd, buf, sizeof(buf))) > 0)
    total += (size_t)r;
}

static void serve_client(int fd) {
  struct timeval tv = {.tv_sec = 2, .tv_usec = 0}; /* a silent client must not freeze the API */
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  const size_t cap = DF_MAX_BODY + 4096;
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
  /* look for Content-Length inside the header block only, never in the body */
  char saved = req[header_end - 4];
  req[header_end - 4] = 0;
  char *cl = strcasestr(req, "Content-Length:");
  if (cl)
    body_len = (size_t)strtoul(cl + 15, NULL, 10);
  req[header_end - 4] = saved;
  /* the domain filter may be large (thousands of patterns); everything else is small */
  size_t body_limit = !strcmp(path, "/api/v1/domain-filter") ? (size_t)DF_MAX_BODY : 65536;
  if (body_len > body_limit) {
    reply(fd, 413, "text/plain", "body too large");
    drain_input(fd);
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
    char b[160];
    /* api: contract level for MAWG. 2 = exclude-subnets, diagnostics counters in /stats, exact
     * /dump path. 3 = + domain filter (PUT /api/v1/domain-filter, "domain_filter" in /stats). */
    snprintf(b, sizeof(b), "{\"name\":\"agh-for-mawg\",\"version\":\"%s\",\"api\":3}",
             AGH_MAWG_VERSION);
    reply(fd, 200, "application/json", b);
    free(req);
    return;
  }
  if (!strcmp(method, "PUT") && !strcmp(path, "/api/v1/domain-filter")) {
    int changed = 0;
    pthread_mutex_lock(&lock);
    int rc = domain_filter_replace(req + header_end, &db, state_path, &changed);
    size_t patterns = domain_filter_count();
    if (rc == 0 && changed)
      table_stats_locked(); /* rows that no longer match are pruned */
    pthread_mutex_unlock(&lock);
    if (rc == 0 && changed)
      __atomic_add_fetch(&df_gen, 1, __ATOMIC_ACQ_REL); /* wakes the poller: re-read the window */
    if (rc == 0) {
      char b[96];
      snprintf(b, sizeof(b), "{\"ok\":true,\"changed\":%s,\"patterns\":%zu}", changed ? "true" : "false",
               patterns);
      reply(fd, 200, "application/json", b);
    } else if (rc == -2)
      reply(fd, 500, "text/plain", "cannot persist the domain filter (disk full or read-only?)");
    else
      reply(fd, 400, "text/plain", "invalid domain filter");
    free(req);
    return;
  }
  if (!strcmp(method, "PUT") && !strcmp(path, "/api/v1/exclude-subnets")) {
    pthread_mutex_lock(&lock);
    int rc = subnet_filter_replace(req + header_end, &db, state_path);
    if (rc == 0)
      table_stats_locked(); /* the filter prunes rows: keep /stats in step with the table */
    pthread_mutex_unlock(&lock);
    if (rc == 0)
      reply(fd, 200, "application/json", "{\"ok\":true}");
    else if (rc == -2)
      reply(fd, 500, "text/plain", "cannot persist the subnet filter (disk full or read-only?)");
    else
      reply(fd, 400, "text/plain", "invalid IPv4 CIDR list");
    free(req);
    return;
  }
  if (!strcmp(method, "GET") && !strcmp(path, "/api/v1/stats")) {
    char b[2048];
    pthread_mutex_lock(&lock);
    size_t memory = 0;
    for (size_t i = 0; i < db.count; i++)
      memory += sizeof(observation) + strlen(db.rows[i].domain) + 1 + strlen(db.rows[i].ip) + 1;
    snprintf(b, sizeof(b),
             "{\"version\":\"%s\",\"observations\":%llu,\"poll_attempts\":%llu,\"poll_ok\":%llu,"
             "\"poll_entries\":%llu,\"a_questions\":%llu,\"a_answers\":%llu,"
             "\"accepted_observations\":%llu,\"skipped_blocked\":%llu,"
             "\"skipped_reserved\":%llu,\"skipped_stale\":%llu,\"bad_entries\":%llu,"
             "\"last_poll\":%lld,\"poll_error\":\"%s\",\"table\":{\"names\":%zu,"
             "\"addresses\":%zu,\"memory\":%zu},\"excluded_subnets\":%zu,"
             "\"skipped_filtered\":%llu,\"domain_filter\":{\"mode\":\"%s\",\"patterns\":%zu,"
             "\"rev\":\"%s\"}}",
             AGH_MAWG_VERSION, (unsigned long long)db.seq, poll_attempts, poll_ok, poll_entries,
             a_questions, a_answers, accepted_observations, skipped_blocked, skipped_reserved,
             skipped_stale, bad_entries, (long long)last_poll, poll_error, stat_names,
             stat_addresses, memory, subnet_filter_count(), skipped_filtered,
             domain_filter_active() ? "list" : "all", domain_filter_count(), domain_filter_rev());
    pthread_mutex_unlock(&lock);
    reply(fd, 200, "application/json", b);
    free(req);
    return;
  }
  if (!strcmp(method, "GET") && !strncmp(path, "/api/v1/dump", 12) &&
      (path[12] == 0 || path[12] == '?')) {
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
    else if (!strcmp(argv[i], "-W") && i + 1 < argc)
      save_interval = atoi(argv[++i]);
    else if (!strcmp(argv[i], "-M") && i + 1 < argc)
      max_entries = atoi(argv[++i]);
    else if (!strcmp(argv[i], "-v"))
      verbose = 1;
    else if (!strcmp(argv[i], "-V")) {
      puts(AGH_MAWG_VERSION);
      return 0;
    } else if (!strcmp(argv[i], "-h")) {
      puts("agh-for-mawg -u http://AGH:3000 -s /var/lib/agh-for-mawg/state.db -p 8097 -i 45 "
           "-t 86400 -W 900 -M 8000\n"
           "  credentials: environment variable AGH_MAWG_AUTH=BASE64(user:pass)\n"
           "  (-a BASE64 also works but is visible in the process list)\n"
           "  -i poll interval, 30..600 s; -t pair TTL, s; -W state save interval, s "
           "(0 = only on exit)\n"
           "  -M max log entries read per poll, 200..8000 (a burst bigger than this loses its "
           "oldest part)");
      return 0;
    }
  }
  if (!agh_auth[0]) {
    const char *e = getenv("AGH_MAWG_AUTH");
    if (e)
      snprintf(agh_auth, sizeof(agh_auth), "%s", e);
  }
  if (api_port < 1 || api_port > 65535) {
    fprintf(stderr, "invalid -p port\n");
    return 2;
  }
  char *url_host = strstr(agh_url, "://");
  if (url_host) {
    char *cut = strpbrk(url_host + 3, "/?#");
    if (cut)
      *cut = 0;
  }
  if (interval < 30)
    interval = 30;
  if (interval > 600)
    interval = 600;
  if (ttl < 60)
    ttl = 60;
  if (save_interval < 0)
    save_interval = 0;
  if (max_entries < 200)
    max_entries = 200;
  if (max_entries > 8000)
    max_entries = 8000;
  char dir[256];
  snprintf(dir, sizeof(dir), "%s", state_path);
  char *slash = strrchr(dir, '/');
  if (slash) {
    *slash = 0;
    mkdir(dir, 0700);
  }
  state_load(&db, state_path);
  saved_seq = db.seq;
  last_save = (int64_t)time(NULL);
  if (subnet_filter_load(&db, state_path) != 0 && verbose)
    fprintf(stderr, "subnet filter load failed; waiting for MAWG sync\n");
  if (domain_filter_load(state_path) != 0 && verbose)
    fprintf(stderr, "domain filter file is damaged; accepting every name until MAWG pushes it\n");
  /* No SA_RESTART: a signal must interrupt blocking calls. SIGPIPE from a client that hung up
   * must never kill the daemon. */
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = stop;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);
  signal(SIGPIPE, SIG_IGN);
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
    /* poll() with a timeout: the loop notices `running` even if the signal landed in another
     * thread, and a failing accept() cannot spin the CPU */
    struct pollfd pfd = {.fd = srv, .events = POLLIN};
    int pr = poll(&pfd, 1, 1000);
    if (pr <= 0)
      continue;
    int fd = accept(srv, NULL, NULL);
    if (fd < 0) {
      /* a client that already hung up (ECONNABORTED) is normal; back off only when the process
       * is out of descriptors or memory, so the loop cannot spin */
      if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM)
        usleep(100000);
      continue;
    }
    serve_client(fd);
    close(fd);
  }
  close(srv);
  pthread_join(th, NULL);
  maybe_save(1);
  return 0;
}
