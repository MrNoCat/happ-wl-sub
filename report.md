# VPN Subscription Monitoring Report

- **Updated (UTC):** `2026-12-31T15:21:50Z`
- **Probe Node:** `ru-ertelecom-home` (`network_type=home`, `publish_mode=public_repo`)
- **Strict Latency SLA:** `Repeat P50/P95/Max <= 400 ms AND Cold HTTPS HEAD <= 1000 ms AND DL >= 0.5 Mbps`
- **Client-Side Auto:** `sub_auto.json` (Happ 6.5 / Xray <=26.11) & `sub_auto_x26.json` (Xray 26.12+ / INCY) run Xray `burstObservatory` (`interval=10s`, `timeout=4s`) + `leastPing` directly on the user's network across all verified unique-IP servers (`5` nodes).
- **Run Duration:** `304.2s`
- **Auto Leader:** `🇬🇧 United Kingdom | VLESS` (score: `76.15`, confidence: `medium`)
- **Published Integrity:** `VERIFIED` (`manifest.json`, `feeds/checksums.sha256`)
- **Compatibility Status:** syntax `2/2`, Xray `run -test`: `True`, Happ static spec: `{'pass': 1, 'warn': 1, 'fail': 0}`, INCY static spec: `{'pass': 1, 'warn': 1, 'fail': 0}`, device runtime: `unverified_on_device`

## Reconciled Funnel Accounting

| Stage / Metric | Count | Accounting Equation / Notes |
|---|---:|---|
| Raw entries processed | 17305 | `valid_parsed (6547) + rejected_configs (10758)` |
| Rejected configs | 10758 | Breakdown by single primary reason below |
| Valid parsed configs | 6547 | `unique_servers (3569) + duplicates_removed (2978)` |
| Duplicates removed | 2978 | Canonical server_id & endpoint deduplication |
| Unique servers | 3569 | `stage1_screened (3566) + seed_direct (1) + quarantine_skipped (2)` |
| Stage 1 screened / passed | 3566 / 18 | Fast HTTPS HEAD screening |
| Stage 2 deep checked | 10 | `working_sla (7) + over_400ms (1) + failed (2)` |
| Working (strict P50/P95/Max <= 400 ms) | 7 | Availability: `70.0%` |
| Over 400 ms SLA (excluded) | 1 | Excluded from Healthy, rating, and all feeds |
| Stage 2 hard failures / decoys | 2 | `{'timeout': 2}` |
| Published in `main` feed | 2 | No forced slot padding |
| Working Repeat P50 / P95(SLA) / Max(SLA) | 188.4 / 242.2 / 254.8 ms | Mean P50: `151.4 ms` |
| Geolocation verified / remark mismatches fixed | 2/2 / 0 | Real tunnel exit GeoIP |
| Server authorization provenance | `{'community_unverified_owner': 2}` | Private checked/working: `0/0` |
| Fallback preserved / rollback performed | `False` / `False` | Transactional staging + snapshot |

### Parser Rejection Breakdown (1 config = 1 reason)

| Primary Reason | Configs Rejected |
|---|---:|
| `allow_insecure_tls` | 483 |
| `cloudflare_or_trap_blocked` | 7662 |
| `control_or_crlf_chars` | 19 |
| `invalid_reality_params` | 149 |
| `malformed_uri_or_params` | 1074 |
| `ss2022_incompatible_in_happ` | 33 |
| `ssrf_or_internal_host` | 12 |
| `unsupported_scheme` | 1294 |
| `weak_or_unsupported_ss` | 32 |

## Published Servers (Cold Happ-Equivalent Ping + Repeat Keep-Alive Breakdown)

| Slot | Cold HTTPS HEAD (Happ ping: TCP/TLS/TTFB/Total ms) | Repeat P50/P95/Max (ms) | DL / UL / Jitter | Observed Uptime (n, span) | 24h / 7d / 30d Uptime | Score (Conf) | Auth | State |
|---|---:|---:|---:|---|---|---|---|---|
| 🇬🇧 United Kingdom \| VLESS | **337.4 ms** (60.2 / 231.7 / 105.1) | 104.6 / 111.9 / 113.5 (good) | 9.28 / n/a Mbps, 15.4ms | 100.0% (n=2, 31m, disc=0.0%) | n/a (<24h) / n/a (<7d) / n/a (<30d) | 76.15 (medium 54.3%) | `community_unverified_owner` | Healthy |
| 🇺🇸 USA \| Shadowsocks | **623.1 ms** (213.2 / 419.0 / 203.6) | 208.1 / 212.4 / 212.9 (acceptable) | 1.46 / n/a Mbps, 1.27ms | 100.0% (n=6, 1.8h, disc=0.0%) | n/a (<24h) / n/a (<7d) / n/a (<30d) | 51.6 (medium 55.2%) | `community_unverified_owner` | Healthy |

## Feeds Published

| Feed | Servers | URI | Base64 | Xray 26+ JSON | Legacy JSON |
|---|---:|---|---|---|---|
| `main` | 2 | `feeds/main.txt` | `feeds/main_b64.txt` | `feeds/main_x26.json` | `feeds/main_legacy.json` |
| `fast` | 1 | `feeds/fast.txt` | `feeds/fast_b64.txt` | `feeds/fast_x26.json` | `feeds/fast_legacy.json` |
| `stable` | 2 | `feeds/stable.txt` | `feeds/stable_b64.txt` | `feeds/stable_x26.json` | `feeds/stable_legacy.json` |
| `vless` | 1 | `feeds/vless.txt` | `feeds/vless_b64.txt` | `feeds/vless_x26.json` | `feeds/vless_legacy.json` |
| `hysteria2` | 0 | `feeds/hysteria2.txt` | `feeds/hysteria2_b64.txt` | `feeds/hysteria2_x26.json` | `feeds/hysteria2_legacy.json` |
| `lte` | 0 | `feeds/lte.txt` | `feeds/lte_b64.txt` | `feeds/lte_x26.json` | `feeds/lte_legacy.json` |
| `auto` | 5 | `feeds/auto.txt` | `feeds/auto_b64.txt` | `feeds/auto_x26.json` | `feeds/auto_legacy.json` |
