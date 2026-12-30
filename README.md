# ⚡ Fast Happ Whitelist Subscription (`happ-wl-sub`)

Автоматическая сборка подписки для **Happ** из публичных VLESS-ключей с обходом «белых списков» (антизаглушек), проверенных через реальное ядро **Xray-core** по **HTTPS HEAD ≤ 200 мс** (`https://www.gstatic.com/generate_204`) + **HTTP HEAD** (`http://cp.cloudflare.com/generate_204`).

## Как это работает
1. GitHub Actions (`.github/workflows/update-sub.yml`) каждые **2 часа** запускает `scripts/build_sub.py`.
2. Скрипт скачивает актуальные списки антизаглушек из `sources.txt` и официальное ядро `XTLS/Xray-core`.
3. Все уникальные VLESS-ключи проходят двухэтапную проверку:
   - **Этап 1:** параллельный `HTTPS HEAD` (`204 OK`) через Xray.
   - **Этап 2:** последовательный контрольный замер (3× `HTTPS HEAD` + 2× `HTTP HEAD`) для отбора уникальных серверов (`host:port`) с медианой **≤ 200 мс** (до 5 штук).
4. Обновлённые `sub.txt`, `sub_base64.txt` и `status.json` автоматически коммитятся в репозиторий.

## Ссылка для добавления в Happ
После публикации репозитория на GitHub (`<USERNAME>/<REPO>`) откройте **Happ** → **`+`** → **Добавить по ссылке** и вставьте:

```text
https://raw.githubusercontent.com/<USERNAME>/<REPO>/main/sub.txt
```

Если нужен Base64-формат:
```text
https://raw.githubusercontent.com/<USERNAME>/<REPO>/main/sub_base64.txt
```

## Ручной запуск / настройка порога
- **В GitHub:** вкладка **Actions** → *Update Fast Happ Whitelist Subscription* → **Run workflow** (можно задать `max_ms` и `limit`).
- **Локально на ПК (замер пинга прямо с вашего провайдера):** запустите `update_local_and_push.bat`.

> **Важно про пинг в GitHub Actions:** облачные раннеры GitHub находятся в дата-центрах США/Европы, поэтому измеренный ими пинг отражает скорость туннеля с серверов GitHub (и гарантирует, что узел реально живой и быстрый), но может отличаться от задержки с вашего мобильного оператора в РФ. Если на раннере все узлы окажутся > 200 мс, старый рабочий `sub.txt` сохранится и не затрётся пустым файлом; при необходимости порог можно увеличить при запуске workflow.
