# ⚡ Fast Happ Whitelist Subscription (`happ-wl-sub`)

Автоматическая сборка подписки для **Happ** из публичных VLESS-антизаглушек (обход «белых списков»), проверенных через официальное ядро **Xray-core** реальным **Proxy `HTTPS HEAD` ≤ 400 мс** (`https://www.gstatic.com/generate_204`), до **8 уникальных серверов** + сервер **`Auto - Самый быстрый ⚡`** всегда первым в списке.

## Какую ссылку добавить в Happ

В репозитории автоматически обновляются три варианта подписки — выберите подходящий:

1. **`sub_auto_x26.json`** *(рекомендуется для актуального Happ с Xray 26.12+)* — **настоящий динамический `Auto - Самый быстрый ⚡`** на базе Xray `burstObservatory` + балансировщика `leastPing`: каждые 30 сек сам замеряет пинг по всем 8 антизаглушкам и мгновенно переключает трафик на самую быструю рабочую (плюс ниже в списке доступны все 8 серверов по отдельности):
   ```text
   https://raw.githubusercontent.com/<USERNAME>/<REPO>/main/sub_auto_x26.json
   ```
2. **`sub_auto.json`** *(для Happ со встроенным Xray 25–26.11, если `sub_auto_x26.json` выдаст ошибку формата)* — тот же динамический `Auto - Самый быстрый ⚡` (`leastPing`) + 8 серверов, но в классическом формате `settings.vnext`:
   ```text
   https://raw.githubusercontent.com/<USERNAME>/<REPO>/main/sub_auto.json
   ```
3. **`sub.txt`** *(универсальный VLESS-формат — работает на абсолютно любой версии Happ и применяет ваши правила маршрутизации Happ)* — первой строкой всегда идёт `Auto - Самый быстрый ⚡` (автоматически указывает на №1 по замерам), ниже 8 быстрых узлов, плюс вшиты директивы `#ping-type: proxy-head` и `#subscription-autoconnect-type: lowestdelay`:
   ```text
   https://raw.githubusercontent.com/<USERNAME>/<REPO>/main/sub.txt
   ```

## Автообновление 24/7
GitHub Actions (`.github/workflows/update-sub.yml`) каждые **2 часа** перепроверяет все источники из `sources.txt` и обновляет подписки. Также можно запустить вручную во вкладке **Actions** → *Run workflow* (параметры `max_ms` и `limit`) или локально на ПК файлом `update_local_and_push.bat`.
