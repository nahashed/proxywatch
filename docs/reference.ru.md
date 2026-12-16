[English](reference.md) | Русский | [Быстрый старт](quickstart.ru.md)

# Настройки Proxywatch 1.x и API v1

Описанные настройки, поля JSON состояния и операции HTTP API v1 сохраняют совместимость в пределах 1.x. Клиентам следует проверять `schema_version` в ответах JSON, игнорировать дополнительные поля и учитывать возможность новых типов событий. Язык интерфейса влияет только на сообщения для человека. Таблицы SQLite, конфигурация Xray и текст в терминале относятся к внутренней реализации.

## settings.json

`proxywatch configure --stdin` читает один объект JSON и после проверки заменяет сохранённые настройки. Неизвестные поля вызывают ошибку. С флагом `--merge` вложенные объекты объединяются рекурсивно, массивы заменяются целиком, а `null` очищает поля, которые допускают такое значение. Примените сохранённые изменения командой `pwch reload`. Храните файл так же бережно, как пароль.

При каждом запуске `run` параметр `--settings-from ФАЙЛ` имеет приоритет над `PROXYWATCH_SETTINGS_FROM`. Proxywatch читает один объект JSON из указанного файла, применяет те же правила объединения, проверяет результат и атомарно сохраняет его в `settings.json` с правами `0600`, включая учётные данные. При первом запуске без сохранённых настроек во входном файле должно быть достаточно полей для корректной конфигурации. Если файл отсутствует или некорректен, запуск прерывается, а сохранённые настройки остаются прежними. Остальные команды, включая `reload`, игнорируют переменную окружения.

Ниже показан сохранённый файл с тремя заданными полями `instance_name`, `subscription_url` и `xray_binary`. Остальные поля получили значения по умолчанию. Обычно имя установки совпадает с именем машины, а если оно недоступно, используется `Proxywatch`. Для запуска программа выбирает установленный Xray или команду `xray` из PATH. Укажите рабочий URL подписки или оставьте поле пустым и заполните `manual_links`.

```json
{
  "language": "en", "instance_name": "Example", "instance_description": "",
  "subscription_url": "https://example.invalid/sub", "subscription_format": "auto",
  "subscription_user_agent": null, "fallback_subscription_urls": [], "manual_links": [],
  "subscription_hwid": false, "device_model": null, "resolve_doh": null,
  "honor_profile_update_interval": true, "refresh_route": "auto", "refresh_seconds": 3600,
  "engine_mode": "single", "xray_binary": "xray",
  "listen_address": "127.0.0.1", "proxy_auth": null,
  "http_port": 10809, "socks_port": 10808, "mixed_port": null, "udp": false,
  "node_filter": {"include": [], "exclude": []},
  "balance": {"mode": "off", "max_nodes": 2},
  "fixed_node": null, "excluded_nodes": [], "drain_seconds": 600, "connection_pacing": null,
  "tun": null, "direct_bypass": null, "node_bypass": {},
  "routing": {"default": "proxy", "direct": [], "proxy": [], "block": []},
  "services": [], "geo_dir": null, "geo_update": null,
  "check_url": "https://telegram.org/", "control_url": "https://www.gstatic.com/generate_204",
  "interval_seconds": 30, "reserve_interval_seconds": 900, "failure_threshold": 3,
  "timeout_seconds": 8, "freeze_backoff_seconds": [120, 600],
  "volume_check": null, "diagnostic_urls": [],
  "subscription_alerts": {"expire_days": [7, 3, 1], "traffic_percent": [80, 95]},
  "update_check_hours": null,
  "notification_interval_seconds": 1800, "notification_mode": "summary",
  "telegram": null, "smtp": null, "webhooks": [],
  "api": {"listen": "unix", "token_file": null}, "metrics_listen": null
}
```

- **Совместимость.** Пропущенные поля получают значения по умолчанию. Proxywatch читает устаревший режим `"per-node"` как `"single"` и при следующем сохранении записывает `"single"`. Все узлы обслуживает один процесс Xray.
- **Источники.** Доступны форматы `auto`, `mihomo`, `xray-json` и `links`. При наличии основного URL можно добавить до восьми резервных. Маршрут обновления выбирают из `auto`, `proxy` и `direct`. HWID принимает логическое значение или заданный идентификатор. Для передачи HWID и для URL резолвера `resolve_doh` нужен HTTPS.
- **Порты.** Оставьте хотя бы один порт в диапазоне 1–65535. Номера должны различаться. Значение `null` отключает вход. Для адреса вне loopback задайте `proxy_auth` с полями `username` и `password`. Для UDP нужен SOCKS5 или смешанный вход на loopback. Допустимый диапазон `drain_seconds` составляет 0–86400. Для ограничения частоты соединений задайте положительные `max_new` и `window_ms`.
- **Проверки.** Интервалы для активного и резервных узлов составляют 1–86400 секунд, тайм-аут 1–300 секунд, порог ошибок 1–100. Интервалы обновлений и уведомлений задаются в пределах 1–2592000 секунд. До 16 дополнительных проверок принимают URL или `{url, interval_seconds}`. Для проверки объёма задайте `{url, bytes, interval_seconds}`. По умолчанию это 262144 байта и 900 секунд. В `volume_check` узла и сервиса можно задать положительное целое `min_kbps` в кбит/с. У сервиса формат `{url, bytes, min_kbps}`, объём по умолчанию 262144 байта. Действует интервал сервиса. См. [проверки](checks.ru.md).
- **Фильтры узлов.** `node_filter` в основных настройках или у сервиса с `own_route` принимает `include` и `exclude`. Каждый список содержит до 512 шаблонов длиной от 1 до 150 символов. Регистр не учитывается, `*` заменяет любую последовательность. Пустые списки сохраняют прежний выбор. Ошибка `empty_node_filter` при перезагрузке возвращает HTTP 400 и `service_index` с номером сервиса от 1 или `null` для основного маршрута. См. [фильтрацию и закрепление](routing.ru.md).
- **Маршруты.** Регистр в именах узлов важен. Для каждого из 16 возможных сервисов обязательны `name`, `check_url` и `interval_seconds`. Необязательные поля включают `domains`, `node_filter`, `listen`, `own_route`, `fixed_node`, `allow_direct` и `allow_direct_bypass`. Для отдельного маршрута нужны домены или выделенный порт. Оба прямых выхода по умолчанию запрещены. Подробнее в [руководстве по обходу DPI](zapret.ru.md).
- **Порты сервисов.** При `own_route: true` в `listen` можно указать `http_port`, `socks_port` или оба поля. По умолчанию `listen` равен `null`. В объекте нужен хотя бы один порт от 1 до 65535. Номера должны различаться между всеми входами, включая API, метрики и SOCKS-обход. См. [пример настройки](routing.ru.md).
- **Экспериментальная балансировка.** В `balance.mode` укажите `off` (по умолчанию), `random` или `round_robin`. Поле `balance.max_nodes` ограничивает число самых быстрых исправных узлов. Укажите положительное целое число, по умолчанию 2. Новые соединения основного маршрута могут использовать разные внешние IP-адреса. Примените изменения командой `pwch reload`. См. [маршрутизацию](routing.ru.md).
- **Экспериментальный TUN в Linux.** В `tun` укажите `{name, gateway, routes}`. Выберите свободное имя интерфейса. В `gateway` укажите по одному адресу интерфейса с длиной префикса на каждое семейство IP, в `routes` перечислите непересекающиеся сети тех же семейств в формате CIDR. Для запуска нужен доступ к `/dev/net/tun`, право `CAP_NET_ADMIN` у Proxywatch и Xray, общий выходной интерфейс и отсутствие конфликтов маршрутов. Оставьте включённым хотя бы один порт прокси.
- **Обновления Proxywatch.** `update_check_hours` задаёт интервал прямых проверок GitHub в часах. Укажите положительное целое число. По умолчанию `null` отключает проверки. Настройка применяется при `pwch reload`. Событие `update.available` содержит тег выпуска в `data.version`. См. [установку и обновление](install.ru.md).
- **Геоданные.** По умолчанию `geo_update` равно `null`. Для включения задайте положительное целое число часов в `interval_hours` и один или два разных файла в `sources`. Каждый объект содержит `file` (`geoip.dat` или `geosite.dat`), `url` и `sha256_url`. Используйте HTTPS без учётных данных и фрагментов. HTTP разрешён только на локальном хосте. В ответе с контрольной суммой ожидается шестнадцатеричная строка SHA-256 или запись `sha256sum` для нужного имени файла. Ограничения составляют 256 МиБ на файл и 64 КиБ на ответ с суммой. По умолчанию `route` имеет значение `proxy`. Выбирайте `direct` или `auto`, только если прямое соединение допустимо. Порядок запуска и права доступа описаны в [руководстве по маршрутизации](routing.ru.md).
- **Уведомления.** Режимы доставки включают `summary` и `changes`. Telegram принимает строки `{token, chat_id}`, SMTP требует `{host, port, from, to, username, password}`. Для анонимной отправки оставьте пустыми имя и пароль. До 16 вебхуков принимают `{url, secret, events, route}`. Отсутствие списка событий или пустой список означает все события. Маршрут по умолчанию `direct`, также доступен `proxy`.

### Применение настроек

По команде `proxywatch reload`, запросу `POST /v1/reload` или сигналу `SIGHUP` монитор перечитывает `settings.json`. Он применяет все изменения сразу или сохраняет прежнюю конфигурацию. При отказе правки остаются в файле. Соединения на неизменившихся маршрутах сохраняются.

Во время работы можно менять маршруты, сервисы, закрепления и исключения узлов, источники подписки, адреса и интервалы проверок, `volume_check`, паузы после ошибок, частоту новых подключений, уведомления и вебхуки. Если выход `direct_bypass` уже настроен, у сервиса можно изменить `allow_direct_bypass`.

**Перезапуск потребуется**, если изменилось хотя бы одно из полей `listen_address`, `http_port`, `socks_port`, `mixed_port`, `proxy_auth`, `udp`, `api`, `metrics_listen`, `tun`, `geo_dir`, `geo_update`, `direct_bypass` или `xray_binary`. В [примере для CLI](automation.ru.md) показано, как обработать отказ. Добавление, удаление или изменение выделенного порта и переименование его сервиса требуют перезапуска. В `restart_required.fields` возвращается `services`. Перестановка сервисов без смены привязок поддерживается при `reload`.

## status --json

Команда `status --check` завершается без вывода с кодом 0 при `healthy` или `degraded` и с кодом 1 при любом другом состоянии. Ошибки чтения также возвращают 1. Команда `status --json --check` выводит тот же снимок с этими кодами выхода. Без `--check` успешное чтение возвращает 0 при любом состоянии.

Если монитор больше не удерживает блокировку службы, вместо рабочего состояния вы увидите `stopped`. Остальные поля описывают последний сохранённый снимок.

Команда читает последний сохранённый снимок даже при остановленном мониторе. Код выхода 0 означает успех, 1 означает ошибку настройки или выполнения, 2 означает ошибку синтаксиса команды. Для каталога без настроек программа вернёт следующий объект.

```json
{
  "schema_version": 1, "configured": false, "paused": false,
  "status": "unknown", "updated_at": 0, "active_is_preferred": null,
  "services": [], "active_sessions": [], "failure_stage": [], "node_traffic": [],
  "nodes_total": 0, "nodes_available": 0, "pending_notifications": 0,
  "subscription": null, "subscription_notices": []
}
```

- При включённом обновлении геоданных только CLI добавляет `geo_update`. До окончания первой проверки поля `checked_at` (секунды Unix) и `success` равны `null`. Интервал отсчитывается от завершения проверки, включая неудачную, и сохраняется после перезапуска. После замены файла флаг `restart_required` остаётся равным `true` до запуска нового процесса Xray. Флаг сообщает об ожидающих применения данных и сам не вызывает перезапуск.
- Значения `status` включают `unknown`, `starting`, `healthy`, `degraded`, `outage` и `stopped`. Время указано в секундах Unix. Если неизвестен активный или приоритетный узел, `active_is_preferred` равен `null`.
- В записях сервисов есть `index`, `available`, `direct`, `direct_bypass` и `checked_at`. Для соединений указаны `index` и `count` с учётом завершающихся соединений. Для отказов передаются `index` и `stage` (`null`, `address`, `handshake`, `target` или `volume`). Записи трафика содержат `index`, `upload_bytes` и `download_bytes`, когда доступны оба счётчика.
- Нумерация начинается с 1 в порядке имён в каждом списке. Состав списков может различаться и меняться. Для команд используйте имя узла из работающего API.
- Поле `subscription` равно `null` или содержит `title`, `expire_at`, `used_bytes`, `total_bytes` и `refill_at`. Отдельные значения могут быть равны `null`. В `subscription_notices` находятся сообщения провайдера.

## Локальный HTTP API v1

По умолчанию в каталоге настроек создаётся сокет `api.sock` с правами 0600. Для отключения задайте `api.listen` значение `null`, для TCP укажите `127.0.0.1:PORT`. TCP требует заголовок `Authorization: Bearer TOKEN` и абсолютный путь `api.token_file` к обычному файлу с правами 0600. Отдельный адрес `metrics_listen` вида `127.0.0.1:PORT` обслуживает `GET /metrics` без авторизации. Используйте разные порты.

В каталоге `deploy/monitoring/` есть [правила Prometheus и панель Grafana](alerts.ru.md) для задания `proxywatch`. Для выбора экземпляра используется метка `instance`. Метка `node="0"` у `proxywatch_service_up` означает, что сервису не сопоставлен узел. Проверяйте значение самой метрики, так как прямой маршрут тоже может работать.

### Чтение

- `GET /v1/status` возвращает текущую сводку с именами `active` и `preferred`, которые могут быть равны `null`. API фильтрует потенциально чувствительные данные и может пропускать название подписки.
- `GET /v1/nodes` возвращает `nodes` с полями `index`, `name`, `tag`, `active_sessions`, `retry_at`, `failure_stage`, `available`, `latency_ms`, `upload_bytes` и `download_bytes`. Неизвестные значения могут быть равны `null`. В `skipped` указаны номер записи `index` и причина пропуска `reason` или предупреждение `warning`. Для профилей Mihomo с `skip-cert-verify: true` поле `reason` объясняет причину пропуска и подсказывает адрес с суффиксом `/json` для Remnawave.
- `GET /v1/endpoints` возвращает `endpoints` с полями `protocol` (`http`, `socks5`, `mixed`), `address`, `port`, `auth_required`, `temporary` и `until`.
- `GET /v1/events` передаёт новые события по SSE. Каждая запись данных содержит `id`, `type`, `at`, `instance` и `data`. После переподключения запросите статус заново. Пропущенные события не повторяются.

### Команды и ошибки

Передавайте объект JSON размером до 16 КиБ. Параметры в строке запроса запрещены. Пустое тело равнозначно `{}`. Все команды, кроме `check`, `paths` и `reload`, при успехе возвращают HTTP 202 с `accepted: true`. Результат проверяйте по статусу или событиям.

- `POST /v1/reload` принимает только `{}` или пустое тело. При успехе приходит HTTP 200 с `reloaded: true`. Ошибка в настройках даёт 400 `invalid_settings`. В ответе 409 `restart_required` массив `fields` содержит имена изменённых полей, которые требуют перезапуска. Код 409 `reload_failed` означает, что монитор не смог применить настройки, например из-за недоступности нового источника.
- `POST /v1/refresh`, `POST /v1/pause` и `POST /v1/resume` принимают `{}` для обновления источников, временной фиксации основного узла или возобновления выбора.
- `POST /v1/route` и `POST /v1/services/{name}/route` принимают `{"node":"Example","persist":false,"sessions":"keep"}`. Закодируйте имя сервиса в UTF-8 с процентным кодированием. Значение `auto` снимает закрепление. По умолчанию выбор действует до повторного чтения настроек или перезапуска. Для затронутых соединений выберите `keep` или `close`. Если выбор нужен, а параметр пропущен, API возвращает 409 с `sessions_choice_required`, `active_sessions` и `choices`. Маршрут сохраняется.
- `POST /v1/check` принимает `{"node":"active","url":"https://example.org/"}`. Вместо `active` можно передать `all` или имя разрешённого узла. Ответ HTTP 200 содержит `results` с полями `node`, `available` и `latency_ms`. Задержка может быть равна `null`.
- `POST /v1/paths` принимает `{"url":"https://example.org/","bytes":262144,"repeat":1,"direct":false}`. Обязателен только `url`. Для остальных полей показаны значения по умолчанию. Лимит на попытку от 1 до 67108864 байт, число повторов от 1 до 10. Только `direct: true` добавляет прямые выходы и раскрывает IP сервера. На одну попытку действует `timeout_seconds`, на всю команду отведено 15 минут. В ответе HTTP 200 массив `results` содержит `path` (`node`, `direct`, `fragment`, `socks`, `mark`), `index` из `/v1/nodes` или `null`, `attempt`, `bytes`, `ttfb_ms`, `total_ms`, `kilobytes_per_second` (кБ/с) и `result` (`ok`, `failed`, `timeout`, `backoff`, `unavailable`). Отсутствующие замеры равны `null`. Пример для CLI приведён в [руководстве](zapret.ru.md).

В ответах JSON есть поле `schema_version: 1`. При ошибке в `error` указан машиночитаемый код.

- 400 `invalid_settings`, `invalid_json`, `invalid_request`, `invalid_url`, `unexpected_query`
- 401 `unauthorized`, 404 `not_found`, `unknown_node`, `unknown_service`, 405 `method_not_allowed`
- 408 `request_timeout`, 413 `body_too_large`
- 409 `restart_required`, `reload_failed`, `sessions_choice_required`, `conflicting_pins`, `no_route`, `save_failed`, `node_backoff`, `route_unavailable`, `busy`
- 503 `busy`, `unavailable`, 504 `command_timeout`

[Профиль для заблокированных ресурсов](routing.ru.md) после подтверждения устанавливает `routing.default` в `direct`, очищает `routing.direct` и задаёт `routing.proxy` значение `["geosite:ru-blocked","geoip:ru-blocked"]`.

## MCP

Команда `proxywatch mcp [--access read|control|admin]` поддерживает [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28) через stdio. Передавайте по одному сообщению JSON-RPC в UTF-8 на строку. В `params._meta` укажите версию протокола и возможности клиента. Вызов `server/discover` необязателен. Клиенты MCP 2025-11-25 могут начать с `initialize`. См. [настройку клиента](automation.ru.md#mcp).

Уровень доступа действует при запросе списка `tools/list` и при каждом вызове `tools/call`. Передавайте в `arguments` объект. Для инструментов без параметров подходит `{}`. Результат доступен в `structuredContent` и в виде текста JSON. Для недоступного инструмента сервер вернёт ошибку JSON-RPC `-32602`. При сбое операции в ответе будут `isError: true` и код `error`.

**read** разрешает чтение.

- `status`, `nodes` и `endpoints` возвращают состояние монитора, показатели узлов и адреса локальных прокси. В аргументе `node` используйте псевдоним из поля `name` в ответе `nodes`. Если локальный API скрыл имя, придёт `null`.
- `history` принимает необязательный параметр `limit` от 1 до 500, по умолчанию 20. Сначала идут последние события из локальной базы. Тексты сообщений в ответ не попадают.
- `settings_get` читает сохранённые настройки. В ответ входят доступные для изменения поля, порты прокси, `proxy_auth_required`, псевдоним `fixed_node`, `manual_node_count`, `service_count` и `has_subscription`.

**control** действует по умолчанию и добавляет проверки и управление.

- `check` принимает `{"node":"active","url":"https://example.org/"}`. Выберите `active`, `all` или псевдоним узла. В ответе смотрите `results[].available` и `results[].latency_ms`.
- `paths` принимает `{"url":"https://example.org/","bytes":262144,"repeat":1,"direct":false}`. Обязателен только `url`. Ограничения и поля результата совпадают с `POST /v1/paths`. Прямая проверка раскрывает IP-адрес сервера. Оба инструмента принимают адреса HTTP(S) без встроенных данных для авторизации.
- `select_node` принимает `node` (псевдоним или `auto`), необязательные `persist` (по умолчанию false) и `sessions` (`keep` или `close`). Ответ `sessions_choice_required` с полями `active_sessions` и `choices` означает, что маршрут остался прежним. Повторите вызов с выбранным параметром.
- `refresh`, `pause` и `resume` подтверждают приём команды. Результат проверьте через `status`. Инструмент `reload` подтверждает применение сохранённых настроек.

**admin** также разрешает `settings_merge`, например `{"patch":{"timeout_seconds":5}}`. Проверка и атомарное объединение совпадают с `configure --stdin --merge`. При успешной записи сервер вернёт `{"saved":true,"reloaded":false}`. Для применения отдельно вызовите `reload`.

В объекте `patch` укажите хотя бы одно поле из списка `language`, `interval_seconds`, `reserve_interval_seconds`, `timeout_seconds`, `failure_threshold`, `refresh_seconds`, `honor_profile_update_interval`, `drain_seconds`, `freeze_backoff_seconds`, `notification_interval_seconds`, `notification_mode`, `subscription_alerts`, `connection_pacing` или `update_check_hours`. Если в объекте есть другие поля, сервер отклонит все изменения.

На один процесс действуют ограничения до 1 МиБ на строку, до четырёх одновременных вызовов и до 120 вызовов в минуту. При превышении лимита вызовов сервер вернёт `busy`. При отмене сервер пропускает ответ. Уже переданная монитору команда может завершиться. Без API работающего монитора доступны только история и инструменты настроек.
