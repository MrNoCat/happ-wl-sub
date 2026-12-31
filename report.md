# VPN Subscription Monitoring Report

- **Updated (UTC):** `2026-12-31T14:12:26Z`
- **Probe Node:** `ru-ertelecom-home` (`network_type=home`, `publish_mode=public_repo`)
- **Strict Latency SLA:** `P50 <= 400 ms AND P95 <= 400 ms AND Max <= 400 ms`
- **Run Duration:** `261.2s`
- **Auto Leader:** `🇺🇸 USA | Shadowsocks` (score: `53.99`, confidence: `medium`)
- **Published Integrity:** `VERIFIED` (`manifest.json`, `feeds/checksums.sha256`)
- **Compatibility Status:** syntax `3/3`, Xray `run -test`: `True`, Happ static spec: `{'pass': 3, 'warn': 0, 'fail': 0}`, INCY static spec: `{'pass': 3, 'warn': 0, 'fail': 0}`, device runtime: `unverified_on_device`

## Reconciled Funnel Accounting

| Stage / Metric | Count | Accounting Equation / Notes |
|---|---:|---|
| Raw entries processed | 6621 | `valid_parsed (2646) + rejected_configs (3975)` |
| Rejected configs | 3975 | Breakdown by single primary reason below |
| Valid parsed configs | 2646 | `unique_servers (1607) + duplicates_removed (1039)` |
| Duplicates removed | 1039 | Canonical server_id & endpoint deduplication |
| Unique servers | 1607 | `stage1_screened (1604) + seed_direct (2) + quarantine_skipped (1)` |
| Stage 1 screened / passed | 1604 / 11 | Fast HTTPS HEAD screening |
| Stage 2 deep checked | 13 | `working_sla (6) + over_400ms (2) + failed (5)` |
| Working (strict P50/P95/Max <= 400 ms) | 6 | Availability: `46.15%` |
| Over 400 ms SLA (excluded) | 2 | Excluded from Healthy, rating, and all feeds |
| Stage 2 hard failures / decoys | 5 | `{'decoy_gstatic_only': 1, 'timeout': 4}` |
| Published in `main` feed | 3 | No forced slot padding |
| Working Repeat P50 / P95(SLA) / Max(SLA) | 123.7 / 193.7 / 194.7 ms | Mean P50: `126.0 ms` |
| Geolocation verified / remark mismatches fixed | 3/3 / 0 | Real tunnel exit GeoIP |
| Server authorization provenance | `{'community_unverified_owner': 3}` | Private checked/working: `0/0` |
| Fallback preserved / rollback performed | `False` / `False` | Transactional staging + snapshot |

### Parser Rejection Breakdown (1 config = 1 reason)

| Primary Reason | Configs Rejected |
|---|---:|
| `allow_insecure_tls` | 273 |
| `cloudflare_or_trap_blocked` | 2861 |
| `control_or_crlf_chars` | 3 |
| `invalid_reality_params` | 23 |
| `malformed_uri_or_params` | 401 |
| `ss2022_incompatible_in_happ` | 11 |
| `ssrf_or_internal_host` | 1 |
| `unsupported_scheme` | 391 |
| `weak_or_unsupported_ss` | 11 |

## Published Servers (Separated Cold vs Repeat Breakdown & Honest Observation Span)

| Slot | Repeat P50/P95/Max (ms) | Cold TCP/TLS/TTFB/Total (ms) | DL / UL / Jitter | Observed Uptime (n, span) | 24h / 7d / 30d Uptime | Score (Conf) | Auth | State |
|---|---:|---|---:|---|---|---|---|---|
| 🇳🇱 Netherlands \| XTLS | 73.8 / 86.2 / 86.8 (excellent) | 68.8 / 318.0 / 313.3 / 642.3 | 0.14 / 0.15 Mbps, 11.45ms | 66.67% (n=3, 35m, disc=0.0%) | n/a (<24h) / n/a (<7d) / n/a (<30d) | 59.23 (medium 60.4%) | `community_unverified_owner` | Healthy |
| 🇺🇸 USA \| Shadowsocks | 193.4 / 194.6 / 194.7 (good) | 187.6 / 405.2 / 194.0 / 609.2 | 1.24 / n/a Mbps, 1.27ms | 100.0% (n=3, 35m, disc=0.0%) | n/a (<24h) / n/a (<7d) / n/a (<30d) | 53.99 (medium 54.4%) | `community_unverified_owner` | Healthy |
| 🇺🇸 USA \| VLESS | 155.0 / 184.1 / 190.8 (good) | 152.7 / 2325.2 / 155.0 / 2480.7 | 0.45 / n/a Mbps, 0.78ms | 100.0% (n=1, 0m, disc=0.0%) | n/a (<24h) / n/a (<7d) / n/a (<30d) | 53.43 (medium 54.0%) | `community_unverified_owner` | Healthy |

## Feeds Published

| Feed | Servers | URI | Base64 | Xray 26+ JSON | Legacy JSON |
|---|---:|---|---|---|---|
| `main` | 3 | `feeds/main.txt` | `feeds/main_b64.txt` | `feeds/main_x26.json` | `feeds/main_legacy.json` |
| `fast` | 3 | `feeds/fast.txt` | `feeds/fast_b64.txt` | `feeds/fast_x26.json` | `feeds/fast_legacy.json` |
| `stable` | 2 | `feeds/stable.txt` | `feeds/stable_b64.txt` | `feeds/stable_x26.json` | `feeds/stable_legacy.json` |
| `vless` | 2 | `feeds/vless.txt` | `feeds/vless_b64.txt` | `feeds/vless_x26.json` | `feeds/vless_legacy.json` |
| `hysteria2` | 0 | `feeds/hysteria2.txt` | `feeds/hysteria2_b64.txt` | `feeds/hysteria2_x26.json` | `feeds/hysteria2_legacy.json` |
| `lte` | 0 | `feeds/lte.txt` | `feeds/lte_b64.txt` | `feeds/lte_x26.json` | `feeds/lte_legacy.json` |
| `auto` | 3 | `feeds/auto.txt` | `feeds/auto_b64.txt` | `feeds/auto_x26.json` | `feeds/auto_legacy.json` |
