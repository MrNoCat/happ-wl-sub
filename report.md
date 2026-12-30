# VPN Subscription Monitoring Report

- **Updated (UTC):** `2026-12-30T16:08:29Z`
- **Probe Node:** `ru-ertelecom-home` (`network_type=home`)
- **Run Duration:** `281.4s`
- **Auto Leader:** `🇩🇪 Germany | Shadowsocks` (score: `79.19`, confidence: `medium`)
- **Published Integrity:** `VERIFIED` (`manifest.json`, `feeds/checksums.sha256`)

## Summary Metrics

| Metric | Value |
|---|---|
| Total fetched servers | 1557 |
| Duplicates removed | 385 |
| Invalid / insecure rejected | 1531 |
| Checked (Stage 2) | 19 |
| Working (<= 400 ms) | 14 |
| Over 400 ms (excluded) | 2 |
| Published in main feed | 5 |
| Mean / Median / P95 / Max repeat latency | 137.1 / 106.1 / 306.7 / 366.0 ms |
| Availability (current run) | 73.68% |
| Geolocation verified / remark mismatches fixed | 5/5 verified, 1 mismatches corrected |
| Private / authorized VPS servers | 0/0 working |
| Fallback preserved | False |

## Published Servers (Separated Cold vs Repeat Breakdown)

| Slot | Repeat P50/P95/Max (ms) | Cold TCP/TLS/TTFB/Total (ms) | DL / UL / Jitter | 24h / 7d / 30d Uptime (Disc%) | Score (Conf) | Geo | State |
|---|---:|---|---:|---:|---:|---|---|
| 🇩🇪 Germany \| VLESS | 87.8 / 88.6 / 88.8 (excellent) | 31.5 / 286.4 / 92.4 / 380.3 | 9.34 / 0.61 Mbps, 12.3ms | 60.0% / 60.0% / 60.0% (0.0%) | 79.93 (high 84.9%) | DE (exit) | Degraded |
| 🇩🇪 Germany \| Shadowsocks | 69.9 / 204.1 / 232.7 (excellent) | 62.8 / 661.7 / 92.6 / 755.5 | 23.99 / n/a Mbps, 47.75ms | 100.0% / 100.0% / 100.0% (0.0%) | 79.19 (medium 69.0%) | DE (exit) | Healthy |
| 🇩🇪 Germany \| Shadowsocks #2 | 85.6 / 147.8 / 158.7 (excellent) | 76.4 / 1806.3 / 86.2 / 1893.4 | 8.09 / n/a Mbps, 114.88ms | 100.0% / 100.0% / 100.0% (0.0%) | 75.7 (medium 72.0%) | DE (exit) | Healthy |
| 🇩🇪 Germany \| Shadowsocks #3 | 117.9 / 491.3 / 569.8 (good) | 74.2 / 226.1 / 92.1 / 319.1 | 7.8 / n/a Mbps, 46.03ms | 100.0% / 100.0% / 100.0% (0.0%) | 75.04 (medium 72.0%) | DE (exit) | Healthy |
| 🇩🇪 Germany \| Shadowsocks #4 | 79.8 / 157.1 / 163.8 (excellent) | 63.1 / 283.4 / 96.8 / 380.9 | 9.24 / n/a Mbps, 112.25ms | 100.0% / 100.0% / 100.0% (0.0%) | 74.15 (medium 69.0%) | DE (exit, fixed) | Healthy |

## Feeds Published

| Feed | Servers | URI | Base64 | Xray 26+ JSON | Legacy JSON |
|---|---:|---|---|---|---|
| `main` | 5 | `feeds/main.txt` | `feeds/main_b64.txt` | `feeds/main_x26.json` | `feeds/main_legacy.json` |
| `fast` | 5 | `feeds/fast.txt` | `feeds/fast_b64.txt` | `feeds/fast_x26.json` | `feeds/fast_legacy.json` |
| `stable` | 0 | `feeds/stable.txt` | `feeds/stable_b64.txt` | `feeds/stable_x26.json` | `feeds/stable_legacy.json` |
| `vless` | 1 | `feeds/vless.txt` | `feeds/vless_b64.txt` | `feeds/vless_x26.json` | `feeds/vless_legacy.json` |
| `hysteria2` | 0 | `feeds/hysteria2.txt` | `feeds/hysteria2_b64.txt` | `feeds/hysteria2_x26.json` | `feeds/hysteria2_legacy.json` |
| `lte` | 0 | `feeds/lte.txt` | `feeds/lte_b64.txt` | `feeds/lte_x26.json` | `feeds/lte_legacy.json` |
| `auto` | 5 | `feeds/auto.txt` | `feeds/auto_b64.txt` | `feeds/auto_x26.json` | `feeds/auto_legacy.json` |
