# Развёртывание и эксплуатация `happ-wl-sub` (`vpn_sub` v2)

Система работает без внешних Python-зависимостей (только стандартная библиотека Python 3.12 + `SQLite` + официальный `Xray-core 26.12.22`).

## Архитектура

```text
sources.txt (только GPL-3.0) + config/private_sources.local.json (HTTPS/SSRF/SafeRedirectHandler/ETag)
        │
        ▼
vpn_sub/parsers.py      — 7 протоколов (VLESS Reality/XTLS/WS/XHTTP, Hysteria2, Trojan TLS, SS AEAD/2022)
        │                 строгая проверка TLS (allowInsecure=false), защита от CRLF-инъекций, дедупликация
        ▼
vpn_sub/proc_manager.py — Windows Job Object (KILL_ON_JOB_CLOSE) + ManagedXrayProcess (0 зависших xray.exe)
        │
        ▼
vpn_sub/prober.py       — адаптивная параллельность (10..45) + Xray с blackhole-блокировкой SSRF
        │                 раздельный замер Cold (TCP SYN-ACK / TLS / TTFB / Total) и Repeat (5x P50/P95/Max)
        │                 обязательная проверка фактической exit-геолокации (3 HTTPS GeoIP API)
        ▼
vpn_sub/speedtest.py    — ограниченные тесты Download (128 KB), Upload (32 KB), Jitter, потерь
        ▼
vpn_sub/state_db.py     — SQLite (WAL + FULL + quick_check + автомиграция + бэкап + восстановление)
        │                 5 состояний (Pending/Healthy/Degraded/Unavailable/Quarantine) + гистерезис
        │                 история доступности за 24ч / 7д / 30д + частота разрывов + home vs lte
        ▼
vpn_sub/scoring.py      — взвешенный Auto-рейтинг (35% latency, 30% stability, 25% speed, 10% history)
        │                 степень достоверности (high/medium/low), жёсткий cap при нехватке данных
        ▼
vpn_sub/publisher.py    — Happ/Incy compat + `xray run -test` + атомарная публикация 7 фидов (feeds/)
                          + SHA-256 целостность (`manifest.json`, `feeds/checksums.sha256`) + leak-аудит
```

## 1. Локальный запуск на Windows (текущая схема)

1. Автообновление каждые 2 часа уже настроено задачей Планировщика Windows **`HappWlSubAutoUpdate`**, которая тихо запускает `pythonw.exe scripts/auto_update_local.py` (автоопределение физического интерфейса `Ethernet`/`Wi-Fi` и полный обход активного VPN-туннеля для проверок и `git push`).
2. Ручной запуск: двойной клик по `update_local_and_push.bat` или из PowerShell:
   ```powershell
   python -m vpn_sub run --interface Ethernet --max-ms 400
   ```
3. Просмотр логов: `auto_update.log`, `report.md`, `status.json`.

## 2. Подключение собственных VPS / авторизованных подписок (рекомендуется для production)

Скопируйте `config/private_sources.example.json` → `config/private_sources.local.json` (файл в `.gitignore` и никогда не попадает в git) или задайте переменную окружения `VPN_SUB_PRIVATE_SOURCES`.

```json
{
  "subscription_urls": ["https://your-panel.example.com/sub/token"],
  "direct_uris": ["vless://...", "hysteria2://..."]
}
```

> **Изоляция приватных ключей (`publish_mode`):**
> - При `publish_mode = "public_repo"` (по умолчанию для публичного GitHub-репозитория) серверы уровня `private` **никогда** не попадают в публичные `sub.txt` / `feeds/*`; приватная подписка пишется исключительно в локальную gitignored-папку `private_feeds/`.
> - Чтобы полностью отключить сторонние публичные списки из `sources.txt` и проверять **только** собственные/авторизованные серверы, включите `"authorized_sources_only": true` в `config/settings.json` или запустите `python -m vpn_sub run --authorized-only`.
> - Для раздачи приватной подписки с собственного закрытого VPS используйте `--publish-mode private_endpoint`.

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

## 5. Проверка целостности, регрессионный аудит и длительное нагрузочное тестирование

```bash
# Проверка SHA-256 всех 32 опубликованных файлов и аудит утечек приватных секретов/ключей
python -m vpn_sub verify-integrity

# Полный набор unit-, security-, SSRF/IPv6/DNS-rebinding-, crash-kill- и rollback-тестов (50 тестов)
python -m unittest discover -s tests -v

# Длительный нагрузочный soak-тест (120 секунд, мониторинг RSS, Private RAM, py_heap, хэндлов и WAL)
python scripts/load_soak_test.py --duration 120 --interval 10
```
