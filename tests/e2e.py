#!/usr/bin/env python3
"""End-to-end test: the real daemon against a mock AdGuard Home.

Covers what unit tests cannot: HTTP transport and error classes, log-timestamp handling,
filters, cursor pagination under a burst, state-file throttling, graceful SIGTERM, SIGPIPE
survival, silent clients, exclusion filter persistence across restarts.

    python3 tests/e2e.py [path/to/agh-for-mawg]       (default: build/agh-for-mawg)
"""
import base64, datetime, http.client, json, os, shutil, signal, socket, struct, subprocess, sys
import tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build/agh-for-mawg")
TMP = tempfile.mkdtemp(prefix="agh-e2e-")
failures, passed = [], 0


def annotate(title, msg):
    """GitHub Actions turns this into an annotation of the run (readable without the raw log)."""
    if os.environ.get("GITHUB_ACTIONS"):
        print("::error title=%s::%s" % (title, msg.replace("%", "%25").replace("\r", "").replace("\n", "%0A")))


def check(cond, msg):
    global passed
    if cond:
        passed += 1
        print("  ok   " + msg)
    else:
        failures.append(msg)
        print("  FAIL " + msg)
        annotate("e2e check failed", msg)


def iso(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "000Z"


class Mock:
    """AGH /control/querylog: newest first, limit, older_than (exclusive), optional Basic auth."""

    def __init__(self, auth=None):
        self.rows, self.auth, self.requests, self.body, self.status = [], auth, [], None, None
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_GET(self):
                u = urlparse(self.path)
                q = parse_qs(u.query)
                outer.requests.append((u.path, {k: v[0] for k, v in q.items()}))
                code, body = 200, b""
                if u.path != "/control/querylog":
                    code = 404
                elif outer.auth and self.headers.get("Authorization") != "Basic " + outer.auth:
                    code = 401
                elif outer.status:
                    code = outer.status
                elif outer.body is not None:
                    body = outer.body.encode()
                else:
                    lim = int(q.get("limit", ["500"])[0])
                    older = q.get("older_than", [None])[0]
                    rows = sorted(outer.rows, key=lambda r: -r["ts"])
                    if older:
                        rows = [r for r in rows if iso(r["ts"]) < older]
                    data = []
                    for r in rows[:lim]:
                        ans = [{"type": "CNAME", "value": "x.example.", "ttl": 60}] if r.get("cname") else []
                        ans += [{"type": "A", "value": ip, "ttl": 300} for ip in r["ips"]]
                        data.append({"answer": ans, "client": "192.168.1.5", "reason": r.get("reason", "NotFilteredNotFound"),
                                     "question": {"class": "IN", "name": r["name"], "type": r.get("type", "A")},
                                     "time": iso(r["ts"]), "status": "NOERROR", "upstream": "u"})
                    body = json.dumps({"data": data, "oldest": data[-1]["time"] if data else ""}).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        s = socket.socket(); s.bind(("127.0.0.1", 0)); self.port = s.getsockname()[1]; s.close()
        self.srv = ThreadingHTTPServer(("127.0.0.1", self.port), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    @property
    def url(self):
        return "http://127.0.0.1:%d" % self.port

    def stop(self):
        self.srv.shutdown()


class Daemon:
    def __init__(self, name, url, *args, auth=None):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); self.port = s.getsockname()[1]; s.close()
        self.state = os.path.join(TMP, name, "state.db")
        env = dict(os.environ)
        if auth:
            env["AGH_MAWG_AUTH"] = auth
        self.p = subprocess.Popen([BIN, "-u", url, "-s", self.state, "-p", str(self.port), *args], env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                if self.get("/healthz")[0] == 200:
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("daemon did not start")

    def req(self, method, path, body=None, timeout=5):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        c.request(method, path, body=body)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, data.decode(errors="replace")

    def get(self, path):
        return self.req("GET", path)

    def json(self, path):
        return json.loads(self.get(path)[1])

    def wait_poll(self, n=1, timeout=8, ok=True):
        key = "poll_ok" if ok else "poll_attempts"
        end = time.time() + timeout
        while time.time() < end:
            if self.json("/api/v1/stats")[key] >= n:
                return True
            time.sleep(0.1)
        return False

    def term(self):
        t0 = time.time()
        self.p.send_signal(signal.SIGTERM)
        try:
            self.p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            self.p.kill()
            return None, 99
        return time.time() - t0, self.p.returncode

    def kill(self):
        if self.p.poll() is None:
            self.p.kill()
            self.p.wait()


def entries(d):
    return d.json("/api/v1/dump")["entries"]


def main():
    now = time.time()
    os.makedirs(os.path.join(TMP, "a"))

    print("[1] filters, log timestamps, TTL")
    m = Mock()
    m.rows = [
        {"name": "Site.Example.ORG.", "ts": now - 90, "ips": ["93.184.216.34"]},
        {"name": "mixed.example.com", "ts": now - 600, "ips": ["151.101.1.1", "151.101.65.1"], "cname": True},
        {"name": "old.example.net", "ts": now - 3 * 86400, "ips": ["198.51.100.1"]},
        {"name": "ads.example.com", "ts": now - 100, "ips": ["0.0.0.0"], "reason": "FilteredBlackList"},
        {"name": "nas.home.arpa", "ts": now - 110, "ips": ["192.168.1.10"], "reason": "Rewrite"},
        {"name": "lo.example.com", "ts": now - 120, "ips": ["127.0.0.1"]},
        {"name": "v6.example.com", "ts": now - 130, "ips": ["2001:db8::1"], "type": "AAAA"},
    ]
    d = Daemon("a", m.url, "-i", "30")
    check(d.wait_poll(), "first poll succeeds")
    e = entries(d)
    names = {(x["name"], x["ip"]) for x in e}
    check(names == {("site.example.org", "93.184.216.34"), ("mixed.example.com", "151.101.1.1"), ("mixed.example.com", "151.101.65.1")},
          "only public A answers of unblocked queries are kept (got %s)" % sorted(names))
    site = next(x for x in e if x["name"] == "site.example.org")
    check(abs(site["last_seen"] - (now - 90)) < 3, "last_seen is the LOG time, not the poll time")
    st = d.json("/api/v1/stats")
    check(st["skipped_blocked"] == 2 and st["skipped_reserved"] == 1 and st["skipped_stale"] == 1, "skip counters: %s" % {k: st[k] for k in st if k.startswith("skipped")})
    v = d.json("/api/v1/version")
    check(v.get("api") == 3 and v["name"] == "agh-for-mawg", "version contract: %s" % v)

    print("[2] transport robustness")
    for i in range(200):
        s = socket.create_connection(("127.0.0.1", d.port), timeout=3)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.send(b"GET /api/v1/dump HTTP/1.1\r\nHost: x\r\n\r\n")
        s.close()
    check(d.p.poll() is None and d.get("/healthz")[0] == 200, "survives 200 aborted clients (SIGPIPE ignored)")
    silent = socket.create_connection(("127.0.0.1", d.port))
    t0 = time.time()
    code = d.req("GET", "/healthz", timeout=10)[0]
    check(code == 200 and time.time() - t0 < 4, "a silent client blocks the API for %.1fs at most" % (time.time() - t0))
    silent.close()
    check(d.get("/api/v1/dumpXYZ")[0] == 404, "path match is exact")

    print("[3] exclusion filter: validation, pruning, persistence")
    code, _ = d.req("PUT", "/api/v1/exclude-subnets", "garbage")
    check(code == 400, "invalid list -> 400")
    code, _ = d.req("PUT", "/api/v1/exclude-subnets", "151.101.0.0/16\n")
    check(code == 200, "valid list -> 200")
    check(all(not x["ip"].startswith("151.101.") for x in entries(d)), "matching rows are pruned immediately")
    check(d.json("/api/v1/stats")["table"]["addresses"] == 1, "/stats counters follow the prune at once: %s" % d.json("/api/v1/stats")["table"])
    # Content-Length must be taken from the headers, never from the body
    code, _ = d.req("PUT", "/api/v1/exclude-subnets", "93.184.216.0/24\n# Content-Length: 99999\n")
    check(code == 400, "body text that looks like a header does not confuse parsing")
    t, rc = d.term()
    check(rc == 0 and t is not None and t < 3, "SIGTERM exits cleanly in %s s" % (None if t is None else round(t, 1)))
    check(os.path.exists(d.state) and os.path.getsize(d.state) > 20, "state is saved on shutdown")
    d2 = Daemon("a", m.url, "-i", "30")
    check(d2.json("/api/v1/stats")["excluded_subnets"] == 1, "exclusion filter survives a restart")
    check(any(x["name"] == "site.example.org" for x in entries(d2)), "table survives a restart")
    d2.term()
    m.stop()

    print("[4] error classes (poll_error)")
    auth = base64.b64encode(b"admin:secret").decode()
    ma = Mock(auth=auth)
    ma.rows = [{"name": "a.example.com", "ts": now - 5, "ips": ["93.184.216.34"]}]
    os.makedirs(os.path.join(TMP, "e1")); os.makedirs(os.path.join(TMP, "e2")); os.makedirs(os.path.join(TMP, "e3"))
    os.makedirs(os.path.join(TMP, "e4")); os.makedirs(os.path.join(TMP, "e5"))
    bad = Daemon("e1", ma.url, auth=base64.b64encode(b"admin:wrong").decode())
    bad.wait_poll(1, ok=False)
    check("login/password" in bad.json("/api/v1/stats")["poll_error"], "401 -> %r" % bad.json("/api/v1/stats")["poll_error"])
    bad.term()
    good = Daemon("e2", ma.url, auth=auth)
    check(good.wait_poll() and good.json("/api/v1/stats")["poll_error"] == "", "correct credentials via AGH_MAWG_AUTH work")
    check(not any(b"secret" in open("/proc/%d/cmdline" % good.p.pid, "rb").read() for _ in [0]), "credentials are not in argv")
    good.term()
    ma.stop()
    mb = Mock(); mb.body = "<html>login</html>"
    nj = Daemon("e3", mb.url); nj.wait_poll(1, ok=False)
    check("not an AdGuard Home query log" in nj.json("/api/v1/stats")["poll_error"], "html page -> %r" % nj.json("/api/v1/stats")["poll_error"])
    nj.term(); mb.stop()
    mc = Mock(); mc.status = 500
    h5 = Daemon("e4", mc.url); h5.wait_poll(1, ok=False)
    check("HTTP 500" in h5.json("/api/v1/stats")["poll_error"], "500 -> %r" % h5.json("/api/v1/stats")["poll_error"])
    h5.term(); mc.stop()
    s = socket.socket(); s.bind(("127.0.0.1", 0)); dead = s.getsockname()[1]; s.close()
    ref = Daemon("e5", "http://127.0.0.1:%d" % dead); ref.wait_poll(1, ok=False)
    check("cannot connect" in ref.json("/api/v1/stats")["poll_error"], "refused -> %r" % ref.json("/api/v1/stats")["poll_error"])
    ref.term()
    os.makedirs(os.path.join(TMP, "e6"))
    https = Daemon("e6", "https://127.0.0.1:1"); https.wait_poll(1, ok=False)
    check("http://" in https.json("/api/v1/stats")["poll_error"], "https -> %r" % https.json("/api/v1/stats")["poll_error"])
    https.term()

    print("[5] cursor pagination under a burst + state-file throttling (about 35 s)")
    m = Mock()
    m.rows = [{"name": "base%d.example.org" % i, "ts": now - 3600 + i * 17, "ips": ["31.%d.%d.7" % (i // 250, i % 250)]} for i in range(200)]
    os.makedirs(os.path.join(TMP, "p"))
    # the same traffic for a daemon with a small per-poll budget (-M 1000): a burst larger than the
    # budget loses its OLDEST part, the newest entries are kept
    m2 = Mock()
    m2.rows = [dict(r) for r in m.rows]
    os.makedirs(os.path.join(TMP, "pm"))
    dm = Daemon("pm", m2.url, "-i", "30", "-M", "1000")
    d = Daemon("p", m.url, "-i", "30", "-W", "30")
    check(dm.wait_poll() and d.wait_poll(), "initial backfill")
    base_calls = len(m.requests)
    check(len(entries(d)) == 200, "200 pairs after the first poll")
    for i in range(1500):  # a burst bigger than one page between two polls
        m.rows.append({"name": "burst%d.example.org" % i, "ts": now - 50 + i * 0.03, "ips": ["32.%d.%d.9" % (i // 250, i % 250)]})
    for i in range(1500):
        m2.rows.append({"name": "burst%d.example.org" % i, "ts": now - 50 + i * 0.03, "ips": ["32.%d.%d.9" % (i // 250, i % 250)]})
    check(d.wait_poll(2, timeout=40) and dm.wait_poll(2, timeout=40), "second poll")
    kept = {x["name"] for x in entries(dm)}
    bursts = sorted(int(n[5:].split(".")[0]) for n in kept if n.startswith("burst"))
    check(len(kept) == 1200 and bursts and bursts[0] == 500 and bursts[-1] == 1499,
          "-M 1000: 200 old + the 1000 NEWEST burst entries (burst%s..burst%s, %d pairs)" % (bursts[:1], bursts[-1:], len(kept)))
    dm.term()
    m2.stop()
    check(len(entries(d)) == 1700, "burst of 1500 entries fully collected: %d pairs" % len(entries(d)))
    second = m.requests[base_calls:]
    check(any("older_than" in q for _, q in second), "the poll paged backwards (older_than used)")
    quiet_start = len(m.requests)
    check(d.wait_poll(3, timeout=40), "third poll")
    third = m.requests[quiet_start:]
    check(len(third) == 1 and int(third[0][1]["limit"]) <= 200, "quiet poll = one small page (%s)" % [q.get("limit") for _, q in third])
    time.sleep(1)
    st = os.stat(d.state) if os.path.exists(d.state) else None
    check(st is not None, "state file was written (changed table, -W 30)")
    t, rc = d.term()
    check(rc == 0, "clean exit")
    with open(d.state) as f:
        check(sum(1 for _ in f) == 1701, "final state holds all 1700 pairs")
    m.stop()


def warmup_and_catchup():
    print("[6] warm-up after a cold start, catch-up after a restart")
    now = time.time()
    m = Mock()
    m.rows = [{"name": "w%d.example.org" % i, "ts": now - 3000 + i * 1.5, "ips": ["41.%d.%d.5" % (i // 250, i % 250)]} for i in range(1500)]
    os.makedirs(os.path.join(TMP, "w"))
    # -M limits periodic polls only: the first poll without a cursor reads the whole warm-up window
    d = Daemon("w", m.url, "-i", "30", "-M", "200")
    check(d.wait_poll() and len(entries(d)) == 1500, "cold start with -M 200 still warms up fully: %d of 1500 pairs" % len(entries(d)))
    first = [q.get("limit") for _, q in m.requests[:2]]
    check(first == ["1000", "1000"], "warm-up pages are full pages: %s" % first)
    t, rc = d.term()
    check(rc == 0, "clean exit")
    # traffic while the daemon is down, then a restart WITH the persisted cursor
    for i in range(300):
        m.rows.append({"name": "gap%d.example.org" % i, "ts": now - 40 + i * 0.1, "ips": ["42.%d.%d.5" % (i // 250, i % 250)]})
    seen_before = len(m.requests)
    d2 = Daemon("w", m.url, "-i", "30", "-M", "200")
    check(d2.wait_poll(), "restart poll")
    names = {x["name"] for x in entries(d2)}
    check(all("gap%d.example.org" % i in names for i in range(300)), "everything that happened while the daemon was down is caught up")
    reqs = m.requests[seen_before:]
    check(reqs and reqs[0][1].get("limit") == "1000" and len(reqs) >= 2,
          "every process start warms up from full pages, even with a saved cursor (%s)" % [q.get("limit") for _, q in reqs])
    # ... and only the first poll: the next regular poll is a small page again
    mark = len(m.requests)
    check(d2.wait_poll(2, timeout=40), "second poll after the restart")
    nxt = m.requests[mark:]
    check(len(nxt) == 1 and nxt[0][1].get("limit") == "200", "regular poll after the warm-up is one small page (%s)" % [q.get("limit") for _, q in nxt])
    d2.term()
    m.stop()


def domain_filter():
    print("[7] domain filter: prune, instant re-read of the log window, persistence")
    now = time.time()
    m = Mock()
    names = ["a.example.com", "b.c.example.com", "www.exact.org", "a.www.exact.org", "music.youtube.com",
             "ads.tracker.io", "cdn.other.net", "badexample.com", "example.com.evil.org"]
    m.rows = [{"name": n, "ts": now - 600 + i, "ips": ["51.%d.%d.7" % (i // 250, i % 250)]} for i, n in enumerate(names)]
    m.rows += [{"name": "noise%d.cdn.example-noise.net" % i, "ts": now - 500 + i * 0.1, "ips": ["52.%d.%d.7" % (i // 250, i % 250)]} for i in range(300)]
    os.makedirs(os.path.join(TMP, "df"))
    d = Daemon("df", m.url, "-i", "30")
    check(d.wait_poll() and len(entries(d)) == 309, "without a filter every name is kept (%d pairs)" % len(entries(d)))
    st = d.json("/api/v1/stats")
    check(st["domain_filter"] == {"mode": "all", "patterns": 0, "rev": ""}, "no filter by default: %s" % st["domain_filter"])
    check(d.json("/api/v1/version")["api"] == 3, "contract level 3")

    body = "rev c0ffee\nsuffix example.com\nexact www.exact.org\nhas youtube\n"
    code, out = d.req("PUT", "/api/v1/domain-filter", body)
    check(code == 200 and json.loads(out) == {"ok": True, "changed": True, "patterns": 3}, "PUT filter -> %s %s" % (code, out))
    kept = sorted(x["name"] for x in entries(d))
    check(kept == ["a.example.com", "b.c.example.com", "music.youtube.com", "www.exact.org"],
          "the table is pruned at once to matching names: %s" % kept)
    st = d.json("/api/v1/stats")
    check(st["domain_filter"] == {"mode": "list", "patterns": 3, "rev": "c0ffee"} and st["table"]["names"] == 4,
          "stats show the active filter and the pruned table: %s %s" % (st["domain_filter"], st["table"]))
    code, out = d.req("PUT", "/api/v1/domain-filter", body)
    check(code == 200 and json.loads(out)["changed"] is False, "the same filter again changes nothing")

    # invalid text and oversize bodies leave the filter alone
    check(d.req("PUT", "/api/v1/domain-filter", "bogus example.com\n")[0] == 400, "invalid directive -> 400")
    check(d.req("PUT", "/api/v1/domain-filter", "suffix a\naccept-all\n")[0] == 400, "accept-all with patterns -> 400")
    check(d.req("PUT", "/api/v1/exclude-subnets", "x" * 70000)[0] == 413, "the subnet endpoint keeps its small limit")
    # a rejected body must still get its answer: closing with unread data used to end in a reset
    # (BrokenPipe on the client) instead of the 413
    for size in (300000, 3000000):
        try:
            code = d.req("PUT", "/api/v1/exclude-subnets", "x" * size)[0]
        except OSError as e:
            code = repr(e)
        check(code == 413, "an oversize body (%d bytes) is answered with 413, not a reset: %s" % (size, code))
    check(d.get("/healthz")[0] == 200, "and the daemon keeps serving")
    check(d.json("/api/v1/stats")["domain_filter"]["patterns"] == 3, "rejected texts do not touch the active filter")

    # a new pattern: the pairs of that name were never stored, the daemon must re-read the window
    # at once (not after the 30 s interval) and backfill them
    before = len(m.requests)
    t0 = time.time()
    code, out = d.req("PUT", "/api/v1/domain-filter", body + "suffix other.net\n")
    check(code == 200, "PUT with a new pattern")
    ok = False
    while time.time() - t0 < 6:
        if any(x["name"] == "cdn.other.net" for x in entries(d)):
            ok = True
            break
        time.sleep(0.2)
    check(ok, "the new name is backfilled from the log window within %.1f s (no wait for the interval)" % (time.time() - t0))
    reqs = m.requests[before:]
    check(reqs and reqs[0][1].get("limit") == "1000", "the re-read is a warm-up from full pages (%s)" % [q.get("limit") for _, q in reqs][:3])
    check(not any(x["name"].startswith("noise") for x in entries(d)), "unrelated names are still filtered out")

    # the filter survives a restart (before MAWG pushes anything)
    t, rc = d.term()
    check(rc == 0, "clean exit")
    d2 = Daemon("df", m.url, "-i", "30")
    check(d2.json("/api/v1/stats")["domain_filter"]["patterns"] == 4, "filter loaded from its file at start")
    check(d2.wait_poll() and not any(x["name"].startswith("noise") for x in entries(d2)), "and applied to the very first warm-up")
    st = d2.json("/api/v1/stats")
    check(st["skipped_filtered"] > 0, "dropped names are counted: skipped_filtered=%d" % st["skipped_filtered"])

    # accept-all brings every name back (the window is re-read)
    code, out = d2.req("PUT", "/api/v1/domain-filter", "rev beef\naccept-all\n")
    check(code == 200 and json.loads(out)["changed"] is True, "accept-all clears the filter")
    ok = False
    t0 = time.time()
    while time.time() - t0 < 6:
        if len(entries(d2)) >= 309:
            ok = True
            break
        time.sleep(0.2)
    check(ok, "every name is back after the window is re-read (%d pairs)" % len(entries(d2)))
    check(d2.json("/api/v1/stats")["domain_filter"]["mode"] == "all", "mode is all again")
    d2.term()
    m.stop()


import traceback

try:
    # every section on its own: one crash must not hide the others
    for section in (main, warmup_and_catchup, domain_filter):
        try:
            section()
        except Exception as e:  # noqa: BLE001 - report and go on
            tb = traceback.format_exc()
            print(tb)
            failures.append("section %s crashed: %r" % (section.__name__, e))
            annotate("e2e section crashed: " + section.__name__, tb[-900:])
finally:
    shutil.rmtree(TMP, ignore_errors=True)
print("\n%d checks passed, %d failed" % (passed, len(failures)))
for f in failures:
    print("  FAILED: " + f)
sys.exit(1 if failures else 0)
