# VPN Subscription Monitoring Report

- **Updated (UTC):** `2026-12-30T16:41:54Z`
- **Probe Node:** `ru-ertelecom-home` (`network_type=home`, `publish_mode=public_repo`)
- **Strict Latency SLA:** `P50 <= 400 ms AND P95 <= 400 ms AND Max <= 400 ms`
- **Run Duration:** `278.8s`
- **Auto Leader:** `🇩🇪 Germany | Shadowsocks` (score: `62.26`, confidence: `medium`)
- **Published Integrity:** `VERIFIED` (`manifest.json`, `feeds/checksums.sha256`)
- **Compatibility Status:** syntax `1/1`, Xray `run -test`: `True`, Happ static spec: `{'pass': 0, 'warn': 1, 'fail': 0}`, INCY static spec: `{'pass': 0, 'warn': 1, 'fail': 0}`, device runtime: `unverified_on_device`

## Reconciled Funnel Accounting

| Stage / Metric | Count | Accounting Equation / Notes |
|---|---:|---|
| Raw entries processed | 2967 | `valid_parsed (1509) + rejected_configs (1458)` |
| Rejected configs | 1458 | Breakdown by single primary reason below |
| Valid parsed configs | 1509 | `unique_servers (1124) + duplicates_removed (385)` |
| Duplicates removed | 385 | Canonical server_id & endpoint deduplication |
| Unique servers | 1124 | `stage1_screened (1117) + seed_direct (5) + quarantine_skipped (2)` |
| Stage 1 screened / passed | 1117 / 16 | Fast HTTPS HEAD screening |
| Stage 2 deep checked | 21 | `working_sla (11) + over_400ms (6) + failed (4)` |
| Working (strict P50/P95/Max <= 400 ms) | 11 | Availability: `52.38%` |
| Over 400 ms SLA (excluded) | 6 | Excluded from Healthy, rating, and all feeds |
| Stage 2 hard failures / decoys | 4 | `{'decoy_gstatic_only': 1, 'timeout': 3}` |
| Published in `main` feed | 1 | No forced slot padding |
| Working Repeat P50 / P95(SLA) / Max(SLA) | 97.2 / 319.8 / 333.7 ms | Mean P50: `112.9 ms` |
| Geolocation verified / remark mismatches fixed | 1/1 / 0 | Real tunnel exit GeoIP |
| Server authorization provenance | `{'community_unverified_owner': 1}` | Private checked/working: `0/0` |
| Fallback preserved / rollback performed | `False` / `False` | Transactional staging + snapshot |

### Parser Rejection Breakdown (1 config = 1 reason)

| Primary Reason | Configs Rejected |
|---|---:|
| `allow_insecure_tls` | 16 |
| `cloudflare_or_trap_blocked` | 444 |
| `invalid_reality_params` | 22 |
| `malformed_uri_or_params` | 195 |
| `unsupported_scheme` | 770 |
| `weak_or_unsupported_ss` | 11 |

## Published Servers (Separated Cold vs Repeat Breakdown & Honest Observation Span)

| Slot | Repeat P50/P95/Max (ms) | Cold TCP/TLS/TTFB/Total (ms) | DL / UL / Jitter | Observed Uptime (n, span) | 24h / 7d / 30d Uptime | Score (Conf) | Auth | State |
|---|---:|---|---:|---|---|---|---|---|
| 🇩🇪 Germany \| Shadowsocks | 85.9 / 178.9 / 201.1 (acceptable) | 69.0 / 1633.1 / 166.8 / 1800.7 | 7.54 / n/a Mbps, 64.33ms | 40.0% (n=5, 46m, disc=0.0%) | n/a (<24h) / n/a (<7d) / n/a (<30d) | 62.26 (medium 54.5%) | `community_unverified_owner` | Healthy |

## Feeds Published

| Feed | Servers | URI | Base64 | Xray 26+ JSON | Legacy JSON |
|---|---:|---|---|---|---|
| `main` | 1 | `feeds/main.txt` | `feeds/main_b64.txt` | `feeds/main_x26.json` | `feeds/main_legacy.json` |
| `fast` | 0 | `feeds/fast.txt` | `feeds/fast_b64.txt` | `feeds/fast_x26.json` | `feeds/fast_legacy.json` |
| `stable` | 0 | `feeds/stable.txt` | `feeds/stable_b64.txt` | `feeds/stable_x26.json` | `feeds/stable_legacy.json` |
| `vless` | 0 | `feeds/vless.txt` | `feeds/vless_b64.txt` | `feeds/vless_x26.json` | `feeds/vless_legacy.json` |
| `hysteria2` | 0 | `feeds/hysteria2.txt` | `feeds/hysteria2_b64.txt` | `feeds/hysteria2_x26.json` | `feeds/hysteria2_legacy.json` |
| `lte` | 0 | `feeds/lte.txt` | `feeds/lte_b64.txt` | `feeds/lte_x26.json` | `feeds/lte_legacy.json` |
| `auto` | 1 | `feeds/auto.txt` | `feeds/auto_b64.txt` | `feeds/auto_x26.json` | `feeds/auto_legacy.json` |
