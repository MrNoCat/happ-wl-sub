# ⚡ VPN Subscription Platform for Happ & Incy (`happ-wl-sub` v2)

Модульная система мониторинга, строгой проверки, взвешенного ранжирования и атомарной публикации VPN-подписок для **Happ** и **Incy**, ориентированная на пользователей из России.

## Готовые ссылки на подписки (GitHub Raw)

> Все ссылки обратной совместимости в корне репозитория полностью сохранены.

### Основные (корневые, обратная совместимость)
- **Happ / Incy URI (универсальная):** `https://raw.githubusercontent.com/MrNoCat/happ-wl-sub/main/sub.txt`
- **Base64:** `https://raw.githubusercontent.com/MrNoCat/happ-wl-sub/main/sub_base64.txt`
- **Xray 26.12+ JSON (с динамическим Auto failover `leastPing`):** `https://raw.githubusercontent.com/MrNoCat/happ-wl-sub/main/sub_auto_x26.json`
- **Xray ≤26.11 Legacy JSON:** `https://raw.githubusercontent.com/MrNoCat/happ-wl-sub/main/sub_auto.json`

### 7 специализированных фидов (`feeds/`)
Для каждого фида доступны 4 формата: `.txt` (URI), `_b64.txt` (Base64), `_x26.json` (Xray 26.12+), `_legacy.json` (Xray ≤26.11):
- **Основная:** `https://raw.githubusercontent.com/MrNoCat/happ-wl-sub/main/feeds/main.txt`
- **Только быстрые (≤ 200 мс):** `https://raw.githubusercontent.com/MrNoCat/happ-wl-sub/main/feeds/fast.txt`
- **Только стабильные (Healthy, 0 обрывов, низкий jitter):** `https://raw.githubusercontent.com/MrNoCat/happ-wl-sub/main/feeds/stable.txt`
- **VLESS:** `https://raw.githubusercontent.com/MrNoCat/happ-wl-sub/main/feeds/vless.txt`
- **Hysteria2:** `https://raw.githubusercontent.com/MrNoCat/happ-wl-sub/main/feeds/hysteria2.txt`
- **LTE (только реально проверенные в LTE-сети):** `https://raw.githubusercontent.com/MrNoCat/happ-wl-sub/main/feeds/lte.txt`
- **Auto — Самый быстрый ⚡:** `https://raw.githubusercontent.com/MrNoCat/happ-wl-sub/main/feeds/auto_x26.json`

### Мониторинг, целостность и документация
- Живой отчёт: [`report.md`](report.md) и телеметрия [`status.json`](status.json)
- SHA-256 целостность опубликованных файлов: [`manifest.json`](manifest.json) и [`feeds/checksums.sha256`](feeds/checksums.sha256)
- Подробная инструкция по развёртыванию (Windows, RU VPS, Docker, LTE-агент): [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md)
