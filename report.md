# VPN Subscription Monitoring Report

- **Updated (UTC):** `2026-12-31T14:55:34Z`
- **Probe Node:** `ru-ertelecom-home` (`network_type=home`, `publish_mode=public_repo`)
- **Strict Latency SLA:** `Repeat P50/P95/Max <= 400 ms AND Cold HTTPS HEAD <= 1000 ms AND DL >= 0.5 Mbps`
- **Client-Side Auto:** `sub_auto.json` (Happ 6.5 / Xray <=26.11) & `sub_auto_x26.json` (Xray 26.12+ / INCY) run Xray `burstObservatory` (`interval=10s`, `timeout=4s`) + `leastPing` directly on the user's network across all verified unique-IP servers (`4` nodes).
- **Run Duration:** `206.7s`
- **Auto Leader:** `🇬🇧 United Kingdom | VLESS` (score: `81.4`, confidence: `medium`)
- **Published Integrity:** `VERIFIED` (`manifest.json`, `feeds/checksums.sha256`)
- **Compatibility Status:** syntax `2/2`, Xray `run -test`: `True`, Happ static spec: `{'pass': 1, 'warn': 1, 'fail': 0}`, INCY static spec: `{'pass': 1, 'warn': 1, 'fail': 0}`, device runtime: `unverified_on_device`

## Reconciled Funnel Accounting

| Stage / Metric | Count | Accounting Equation / Notes |
|---|---:|---|
| Raw entries processed | 9089 | `valid_parsed (3391) + rejected_configs (5698)` |
| Rejected configs | 5698 | Breakdown by single primary reason below |
| Valid parsed configs | 3391 | `unique_servers (1930) + duplicates_removed (1461)` |
| Duplicates removed | 1461 | Canonical server_id & endpoint deduplication |
| Unique servers | 1930 | `stage1_screened (1927) + seed_direct (1) + quarantine_skipped (2)` |
| Stage 1 screened / passed | 1927 / 48 | Fast HTTPS HEAD screening |
| Stage 2 deep checked | 9 | `working_sla (6) + over_400ms (0) + failed (3)` |
| Working (strict P50/P95/Max <= 400 ms) | 6 | Availability: `66.67%` |
| Over 400 ms SLA (excluded) | 0 | Excluded from Healthy, rating, and all feeds |
| Stage 2 hard failures / decoys | 3 | `{'timeout': 3}` |
| Published in `main` feed | 2 | No forced slot padding |
| Working Repeat P50 / P95(SLA) / Max(SLA) | 91.2 / 189.8 / 190.2 ms | Mean P50: `117.0 ms` |
| Geolocation verified / remark mismatches fixed | 2/2 / 1 | Real tunnel exit GeoIP |
| Server authorization provenance | `{'community_unverified_owner': 2}` | Private checked/working: `0/0` |
| Fallback preserved / rollback performed | `False` / `False` | Transactional staging + snapshot |

### Parser Rejection Breakdown (1 config = 1 reason)

| Primary Reason | Configs Rejected |
|---|---:|
| `allow_insecure_tls` | 304 |
| `cloudflare_or_trap_blocked` | 3943 |
| `control_or_crlf_chars` | 4 |
| `invalid_reality_params` | 33 |
| `malformed_uri_or_params` | 520 |
| `ss2022_incompatible_in_happ` | 15 |
| `ssrf_or_internal_host` | 1 |
| `unsupported_scheme` | 866 |
| `weak_or_unsupported_ss` | 12 |

## Published Servers (Cold Happ-Equivalent Ping + Repeat Keep-Alive Breakdown)

| Slot | Cold HTTPS HEAD (Happ ping: TCP/TLS/TTFB/Total ms) | Repeat P50/P95/Max (ms) | DL / UL / Jitter | Observed Uptime (n, span) | 24h / 7d / 30d Uptime | Score (Conf) | Auth | State |
|---|---:|---:|---:|---|---|---|---|---|
| 🇬🇧 United Kingdom \| VLESS | **300.5 ms** (52.1 / 173.1 / 126.7) | 72.5 / 80.2 / 80.3 (excellent) | 11.25 / n/a Mbps, 8.62ms | 100.0% (n=2, 5m, disc=0.0%) | n/a (<24h) / n/a (<7d) / n/a (<30d) | 81.4 (medium 54.0%) | `community_unverified_owner` | Healthy |
| 🇺🇸 USA \| Shadowsocks | **573.6 ms** (185.2 / 386.1 / 186.8) | 185.4 / 188.0 / 188.5 (good) | 1.53 / n/a Mbps, 0.3ms | 100.0% (n=3, 1.2h, disc=0.0%) | n/a (<24h) / n/a (<7d) / n/a (<30d) | 53.09 (medium 54.8%) | `community_unverified_owner` | Healthy |

## Feeds Published

| Feed | Servers | URI | Base64 | Xray 26+ JSON | Legacy JSON |
|---|---:|---|---|---|---|
| `main` | 2 | `feeds/main.txt` | `feeds/main_b64.txt` | `feeds/main_x26.json` | `feeds/main_legacy.json` |
| `fast` | 2 | `feeds/fast.txt` | `feeds/fast_b64.txt` | `feeds/fast_x26.json` | `feeds/fast_legacy.json` |
| `stable` | 2 | `feeds/stable.txt` | `feeds/stable_b64.txt` | `feeds/stable_x26.json` | `feeds/stable_legacy.json` |
| `vless` | 1 | `feeds/vless.txt` | `feeds/vless_b64.txt` | `feeds/vless_x26.json` | `feeds/vless_legacy.json` |
| `hysteria2` | 0 | `feeds/hysteria2.txt` | `feeds/hysteria2_b64.txt` | `feeds/hysteria2_x26.json` | `feeds/hysteria2_legacy.json` |
| `lte` | 0 | `feeds/lte.txt` | `feeds/lte_b64.txt` | `feeds/lte_x26.json` | `feeds/lte_legacy.json` |
| `auto` | 4 | `feeds/auto.txt` | `feeds/auto_b64.txt` | `feeds/auto_x26.json` | `feeds/auto_legacy.json` |
