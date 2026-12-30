# Развёртывание и эксплуатация `happ-wl-sub` (`vpn_sub` v2)

Система работает без внешних Python-зависимостей (только стандартная библиотека Python 3.12 + `SQLite` + официальный `Xray-core 26.12.22`).

## Архитектура

```text
sources.txt + config/private_sources.local.json (HTTPS/SSRF/RateLimit/ETag cache)
        │
        ▼
vpn_sub/parsers.py     — 7 протоколов (VLESS Reality/XTLS/WS/XHTTP, Hysteria2, Trojan TLS, SS AEAD/2022)
        │                строгая проверка TLS (allowInsecure=false), дедупликация
        ▼
vpn_sub/prober.py      — адаптивная параллельность (10..45) + Xray с blackhole-блокировкой SSRF
        │                замер TCP/Connect, TLS, HTTP HEAD, keep-alive стабильности, exit country
        ▼
vpn_sub/speedtest.py   — ограниченные тесты Download (128 KB), Upload (32 KB), Jitter, потерь
        ▼
vpn_sub/state_db.py    — SQLite (WAL + FULL + quick_check + бэкап + восстановление после сбоев)
        │                5 состояний (Pending/Healthy/Degraded/Unavailable/Quarantine) + гистерезис
        │                раздельный учёт сетей: home vs lte
        ▼
vpn_sub/scoring.py     — взвешенный Auto-рейтинг (35% latency, 30% stability, 25% speed, 10% history)
        │                защита от дребезга (+5.0 баллов) + структура стран/протоколов
        ▼
vpn_sub/publisher.py   — Happ/Incy compat + `xray run -test` + атомарная публикация 7 фидов (feeds/)
                         + зеркало в корень (sub.txt, sub_base64.txt, sub_auto_x26.json, sub_auto.json)
```

## 1. Локальный запуск на Windows (текущая схема)

1. Автообновление каждые 2 часа уже настроено задачей Планировщика Windows **`HappWlSubAutoUpdate`**, которая тихо запускает `pythonw.exe scripts/auto_update_local.py` (автоопределение физического интерфейса `Ethernet`/`Wi-Fi` и полный обход активного VPN-туннеля для проверок и `git push`).
2. Ручной запуск: двойной клик по `update_local_and_push.bat` или из PowerShell:
   ```powershell
   python -m vpn_sub run --interface Ethernet --max-ms 400
   ```
3. Просмотр логов: `auto_update.log`, `report.md`, `status.json`.

## 2. Подключение собственных VPS / авторизованных подписок

Скопируйте `config/private_sources.example.json` → `config/private_sources.local.json` (файл в `.gitignore` и никогда не попадает в git) или задайте переменную окружения `VPN_SUB_PRIVATE_SOURCES`.

```json
{
  "subscription_urls": ["https://your-panel.example.com/sub/token"],
  "direct_uris": ["vless://...", "hysteria2://..."]
}
```

## 3. Подключение мобильного LTE probe-агента (честная группа LTE)

Домашняя сеть (`--network-type home`) **никогда** не засчитывается как LTE. Чтобы наполнять слоты `🇪🇺 LTE | Резерв #1..#3` и фид `feeds/lte.*`, запускайте пробу с мобильного интернета (смартфон/модем/LTE-агент):

```bash
# На устройстве/ПК с российским мобильным LTE:
export VPN_SUB_AGENT_SECRET="your-shared-hmac-secret"
python -m vpn_sub run --network-type lte --probe-id ru-mts-lte --export-probe lte_report.probe.json

# На основном контроллере:
export VPN_SUB_AGENT_SECRET="your-shared-hmac-secret"
python -m vpn_sub ingest-probe lte_report.probe.json
python -m vpn_sub run
```

## 4. Перенос 24/7 на российский VPS (Docker или systemd)

### Через Docker Compose
```bash
git clone https://github.com/MrNoCat/happ-wl-sub.git
cd happ-wl-sub/deploy
docker compose up -d --build
```
Сервис `updater` крутит цикл проверок по расписанию из `config/settings.json`, а `http` раздаёт все 7 фидов с заголовками Happ/Incy на `http://127.0.0.1:8080` (поставьте перед ним Nginx/Caddy с HTTPS).

### Через systemd
```bash
sudo cp deploy/vpn-sub.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vpn-sub.service
```

## 5. Запуск автоматического аудита и тестов

```bash
python -m unittest discover -s tests -v
```
