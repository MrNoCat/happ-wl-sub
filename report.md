# VPN Subscription Monitoring Report

- **Updated (UTC):** `2026-12-31T13:43:51Z`
- **Probe Node:** `ru-ertelecom-home` (`network_type=home`, `publish_mode=public_repo`)
- **Strict Latency SLA:** `P50 <= 400 ms AND P95 <= 400 ms AND Max <= 400 ms`
- **Run Duration:** `312.8s`
- **Auto Leader:** `🇩🇪 Germany | Shadowsocks` (score: `68.83`, confidence: `medium`)
- **Published Integrity:** `VERIFIED` (`manifest.json`, `feeds/checksums.sha256`)
- **Compatibility Status:** syntax `3/3`, Xray `run -test`: `True`, Happ static spec: `{'pass': 2, 'warn': 1, 'fail': 0}`, INCY static spec: `{'pass': 2, 'warn': 1, 'fail': 0}`, device runtime: `unverified_on_device`

## Reconciled Funnel Accounting

| Stage / Metric | Count | Accounting Equation / Notes |
|---|---:|---|
| Raw entries processed | 6045 | `valid_parsed (2735) + rejected_configs (3310)` |
| Rejected configs | 3310 | Breakdown by single primary reason below |
| Valid parsed configs | 2735 | `unique_servers (1880) + duplicates_removed (855)` |
| Duplicates removed | 855 | Canonical server_id & endpoint deduplication |
| Unique servers | 1880 | `stage1_screened (1879) + seed_direct (0) + quarantine_skipped (1)` |
| Stage 1 screened / passed | 1879 / 13 | Fast HTTPS HEAD screening |
| Stage 2 deep checked | 13 | `working_sla (11) + over_400ms (0) + failed (2)` |
| Working (strict P50/P95/Max <= 400 ms) | 11 | Availability: `84.62%` |
| Over 400 ms SLA (excluded) | 0 | Excluded from Healthy, rating, and all feeds |
| Stage 2 hard failures / decoys | 2 | `{'decoy_gstatic_only': 1, 'timeout': 1}` |
| Published in `main` feed | 3 | No forced slot padding |
| Working Repeat P50 / P95(SLA) / Max(SLA) | 115.4 / 352.4 / 382.9 ms | Mean P50: `134.5 ms` |
| Geolocation verified / remark mismatches fixed | 3/3 / 1 | Real tunnel exit GeoIP |
| Server authorization provenance | `{'community_unverified_owner': 3}` | Private checked/working: `0/0` |
| Fallback preserved / rollback performed | `False` / `False` | Transactional staging + snapshot |

### Parser Rejection Breakdown (1 config = 1 reason)

| Primary Reason | Configs Rejected |
|---|---:|
| `allow_insecure_tls` | 323 |
| `cloudflare_or_trap_blocked` | 2434 |
| `control_or_crlf_chars` | 6 |
| `invalid_reality_params` | 36 |
| `malformed_uri_or_params` | 246 |
| `unsupported_scheme` | 254 |
| `weak_or_unsupported_ss` | 11 |

## Published Servers (Separated Cold vs Repeat Breakdown & Honest Observation Span)

| Slot | Repeat P50/P95/Max (ms) | Cold TCP/TLS/TTFB/Total (ms) | DL / UL / Jitter | Observed Uptime (n, span) | 24h / 7d / 30d Uptime | Score (Conf) | Auth | State |
|---|---:|---|---:|---|---|---|---|---|
| 🇳🇱 Netherlands \| VLESS | 120.5 / 147.4 / 149.9 (good) | 65.2 / 1172.1 / 160.6 / 1343.8 | 0.04 / 0.08 Mbps, 26.7ms | 50.0% (n=2, 7m, disc=0.0%) | n/a (<24h) / n/a (<7d) / n/a (<30d) | 51.32 (medium 60.1%) | `community_unverified_owner` | Degraded |
| 🇩🇪 Germany \| Shadowsocks | 74.3 / 76.0 / 76.0 (excellent) | 83.0 / 166.7 / 73.5 / 250.3 | 3.81 / n/a Mbps, 1.42ms | 100.0% (n=1, 0m, disc=0.0%) | n/a (<24h) / n/a (<7d) / n/a (<30d) | 68.83 (medium 54.0%) | `community_unverified_owner` | Healthy |
| 🇺🇸 USA \| Shadowsocks | 193.2 / 194.5 / 194.7 (good) | 201.6 / 402.2 / 193.3 / 606.6 | 1.47 / n/a Mbps, 0.3ms | 100.0% (n=2, 7m, disc=0.0%) | n/a (<24h) / n/a (<7d) / n/a (<30d) | 54.12 (medium 54.1%) | `community_unverified_owner` | Healthy |

## Feeds Published

| Feed | Servers | URI | Base64 | Xray 26+ JSON | Legacy JSON |
|---|---:|---|---|---|---|
| `main` | 3 | `feeds/main.txt` | `feeds/main_b64.txt` | `feeds/main_x26.json` | `feeds/main_legacy.json` |
| `fast` | 3 | `feeds/fast.txt` | `feeds/fast_b64.txt` | `feeds/fast_x26.json` | `feeds/fast_legacy.json` |
| `stable` | 2 | `feeds/stable.txt` | `feeds/stable_b64.txt` | `feeds/stable_x26.json` | `feeds/stable_legacy.json` |
| `vless` | 1 | `feeds/vless.txt` | `feeds/vless_b64.txt` | `feeds/vless_x26.json` | `feeds/vless_legacy.json` |
| `hysteria2` | 0 | `feeds/hysteria2.txt` | `feeds/hysteria2_b64.txt` | `feeds/hysteria2_x26.json` | `feeds/hysteria2_legacy.json` |
| `lte` | 0 | `feeds/lte.txt` | `feeds/lte_b64.txt` | `feeds/lte_x26.json` | `feeds/lte_legacy.json` |
| `auto` | 3 | `feeds/auto.txt` | `feeds/auto_b64.txt` | `feeds/auto_x26.json` | `feeds/auto_legacy.json` |
