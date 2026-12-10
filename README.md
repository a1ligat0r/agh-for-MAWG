# agh-for-MAWG

C11 companion daemon for AdGuard Home. It polls the AGH query log over the LAN and exposes an SNIQ-compatible read-only API for MAWG. It does not change client DNS settings, AGH upstreams, or router DNS.

## Data flow

LAN clients -> AdGuard Home; this daemon reads /control/querylog on a timer and maintains a bounded persistent cache of IPv4 A-answer observations. MAWG polls /api/v1/dump?family=4&since=N&epoch=N and applies its own MagiTrickle domain matchers. SNIQ can remain enabled as a second independent source; MAWG stores AGH-derived subnet rules with the distinct rule name `agh`, so neither source removes the other's rules.

Only A questions with A answer addresses are retained. AAAA, CNAME-only, PTR and other record types are ignored. Duplicate domain/IP pairs refresh last-seen. The cache is capped at 2048 pairs; when full, an expired oldest entry is evicted. TTL defaults to 24h. State is written using temp-file + fsync + rename; a query-log reset does not clear this file or reset the daemon epoch.

## Build and install

    make
    make test
    build/agh-for-mawg -h

GitHub Actions builds static binaries for amd64, 386, arm, arm64, mips, mipsle and riscv64 and publishes checksums on version tags. OpenWrt procd and Keenetic/Entware init examples are in pack/. Copy the binary to /usr/bin/agh-for-mawg (OpenWrt) or /opt/bin/agh-for-mawg (Entware), install the matching init script with executable permissions (chmod 755), and configure the AGH URL. Start and enable the service; then in MAWG → System → AdGuard Home — DNS log, set http://127.0.0.1:8097 and enable matching. Example AGH URL: http://192.168.1.2:3000/control/querylog?limit=1000.

The daemon currently supports plain HTTP AGH endpoints on a trusted LAN. AGH Basic credentials are supplied as base64 of username:password using -a. Do not expose the daemon API to WAN. The local API binds to 127.0.0.1:8097 by default.

## API

- GET /healthz
- GET /api/v1/version
- GET /api/v1/stats
- GET /api/v1/dump?family=4&since=N&epoch=N

Dump fields match MAWG's SNIQ dump contract. full=true is always returned, so MAWG can rebuild its in-memory view after restart. Persisted state survives daemon and MAWG restarts.

AGH query-log history is finite and can be cleared or rotated. The daemon treats it as an input window, not as its database: once a pair is committed to the local state file it remains available until its own TTL expires. If the AGH log is cleared, polling continues against the current log and retained observations are unaffected. On first start it pages backwards through up to eight query-log pages (using AGH's oldest timestamp cursor) or until the 2048-pair cache is full. Later it polls the newest page every interval and deduplicates locally; set AGH query-log retention/page size large enough for peak traffic.
