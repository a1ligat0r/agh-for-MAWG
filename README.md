# agh-for-MAWG

C11 companion daemon for AdGuard Home. It polls the AGH query log over the LAN and exposes an SNIQ-compatible read-only API for MAWG. It does not change client DNS settings, AGH upstreams, or router DNS.

> MAWG builds with the built-in AdGuard Home source (mawg branch `feat/agh-inproc`) read the query log themselves, keep the table in RAM and do not need this daemon. It remains useful as a standalone collector and for MAWG builds that still expect the SNIQ-style API.

## Data flow

LAN clients -> AdGuard Home; this daemon reads /control/querylog on a timer and maintains a bounded cache of IPv4 A-answer observations. MAWG polls /api/v1/dump?family=4&since=N&epoch=N and applies its own MagiTrickle domain matchers. SNIQ can remain enabled as a second independent source; MAWG stores AGH-derived subnet rules with the distinct rule name `agh`.

What is kept: A questions with A answers, nothing else (AAAA, CNAME-only, PTR... are ignored). What is not:

- answers AGH itself blocked or rewrote (`reason` Filtered*/Rewrite*: 0.0.0.0, safe search, hosts rewrites);
- non-public addresses: 0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16, 224/4 and above;
- entries older than the TTL (default 24h), and entries without a parsable timestamp.

The last-seen stamp of a pair is **the timestamp of the log entry**, never the poll time, so TTL and age-out follow the real last query. Duplicate pairs refresh last-seen; `seq` moves only for a new pair or a refresh of 5 minutes or more. The cache is capped at 2048 pairs; when full, the **oldest** pair is evicted for a newer one.

## Polling

Every interval (`-i`, 30..600 s, default 45) the daemon reads the log backwards, newest page first, until it reaches entries it has already seen (the cursor), the TTL horizon, or the per-poll budget `-M` (200..8000 entries, default 8000). A traffic burst between two polls is therefore not lost, unless it is bigger than `-M`: then the oldest part of the burst is skipped for good (the cursor moves to the newest entry) and the newest entries are kept. Reading a full page of 1000 entries costs about 11 ms of CPU and 8 MB of peak memory on x86; in quiet traffic a poll reads a single page of 200 entries and stops at the cursor, so a small `-M` only changes the burst case. Lower it (for example 1000) only on a router that is too weak for a burst parse. In the quiet case a small first page (200 entries) is requested. **Warm-up:** the first poll of EVERY process start (cold start, restart, reboot; even with a saved cursor, because the state file may be stale or partial) and a poll after a long gap (AdGuard Home unreachable for more than 3 intervals) read back up to 8 pages of 1000 entries, down to the TTL horizon, and do not stop at the saved cursor. Pairs already in the table are only refreshed. A gap is not a burst, so `-M` does not apply to a warm-up; it limits only the regular polls that follow (a small first page of 200 entries, stopping at the cursor). The table keeps at most 2048 pairs, the newest ones.

Failures are reported with a specific message in `poll_error` (cannot connect, timeout, wrong login/password, HTTP status, response too large, not a query log, https is not supported) and leave the table untouched.

## Domain filter

By default the table holds every A answer of the network, so the wanted pairs compete for the 2048 slots with ads and CDNs. MAWG can tell the collector which names its groups can ever match (`PUT /api/v1/domain-filter`); the table then keeps only those pairs.

The filter is never narrower than MAWG's own matching, so only three primitives exist (one directive per line, `#` starts a comment):

    rev <hex>                 opaque revision, echoed in /stats so the sender sees what is active
    accept-all                no filtering (clears the filter)
    exact  <name>             the name equals <name>
    suffix <name>             the name equals <name> or ends with ".<name>"
    has    <text>             the name contains <text> (prefilter for wildcard rules)

Patterns without `accept-all` mean "only these"; a body with no patterns means "accept nothing"; `accept-all` together with patterns is invalid. Regex rules cannot be expressed: the sender pushes `accept-all` then. Without any filter every name is accepted (standalone use, old MAWG). Values are lower-cased, a trailing dot is dropped, duplicates collapse; up to 65536 patterns, body up to 2 MiB, one name at most 253 bytes. An invalid text is rejected as a whole (400) and leaves the active filter untouched.

Installing a changed filter prunes the table at once (rows that no longer match) and makes the daemon **re-read the log window immediately** (a warm-up, without waiting for the interval): the pairs of a newly added name were never stored, so they are backfilled from the log. The filter is persisted next to the state file (`<state>.domains`) and applied at start, before MAWG pushes anything. `/api/v1/stats` reports `domain_filter` (`mode` all|list, `patterns`, `rev`) and `skipped_filtered`.

## State file

The table is written with temp-file + fsync + rename, only when it changed and not more often than `-W` seconds (default 900; 0 = only on shutdown), plus once on SIGTERM/SIGINT. A query-log reset does not clear it. Keep the file on tmpfs (`/var` on OpenWrt) if flash wear matters.

## Build and install

    make
    make test                 # unit tests + smoke
    make EXTRA=-Werror test   # what CI runs
    make e2e                  # real daemon vs a mock AdGuard Home, about 75 s
    build/agh-for-mawg -h

GitHub Actions builds static binaries for amd64, 386, arm, arm64, mips, mipsle and riscv64 and publishes checksums. The mips/mipsle binaries are built hard-float (glibc cross toolchains); on FPU-less SoCs (MT7620/MT7628) build with a soft-float toolchain instead. OpenWrt procd and Keenetic/Entware init examples are in pack/; both read a shell-style `agh-for-mawg.conf` (see pack/keenetic/agh-for-mawg.conf.example).

The daemon supports plain `http://` AGH endpoints on a trusted LAN. Credentials are base64 of `username:password`, passed in the environment variable `AGH_MAWG_AUTH` (the init scripts do this); `-a` still works but is visible in the process list. The API binds to 127.0.0.1 (`-p`, default 8097); do not expose it to WAN.

## API

- GET /healthz
- GET /api/v1/version - `{"name","version","api"}`; `api` is the contract level MAWG checks (2 = exclude-subnets + diagnostics counters, 3 = + domain filter)
- GET /api/v1/stats - poll counters (`poll_ok`, `poll_error`, `skipped_blocked`, `skipped_reserved`, `skipped_stale`, `bad_entries`...) and table size
- PUT /api/v1/domain-filter (text/plain, see "Domain filter"; 400 invalid, 413 too large, 500 could not persist)
- PUT /api/v1/exclude-subnets (text/plain, one IPv4 CIDR per line; 400 invalid list, 500 could not persist)
- GET /api/v1/dump?family=4&since=N&epoch=N

Dump fields match MAWG's SNIQ dump contract. `full=true` is always returned (`since`/`epoch` are accepted and ignored), so the consumer should treat each dump as a complete snapshot. The subnet exclusion endpoint replaces the persisted CIDR set (`state.db.subnets`) and immediately removes matching rows; the filter is loaded before polling after a restart. Re-sending an unchanged set does not rewrite the file.

The server is single-threaded: a client that stays silent for 2 seconds is dropped, and a client that hangs up mid-response cannot kill the daemon (SIGPIPE is ignored).
