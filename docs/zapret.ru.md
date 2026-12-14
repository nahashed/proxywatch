[English](zapret.md) | Русский | [Proxywatch](../README.ru.md)

# Экспериментальные прямые маршруты с Xray и zapret

Режим подходит, если сервис принимает подключения с вашего IP, но сетевой фильтр мешает установить TLS-соединение. **Сервис видит IP-адрес вашего сервера.** Блокировка по IP и региональные ограничения сервиса сохраняются.

Сначала Proxywatch проверяет сервис через разрешённые туннели. Если все проверки не прошли, при `allow_direct: true` он пробует обычный прямой выход, затем при `allow_direct_bypass: true` проверяет выход `direct_bypass`. Сервис с закреплённым узлом работает только через этот узел. При отказе всех узлов основного маршрута пересылка останавливается.

## Как подключить один сервис

Понадобится рабочая подписка или узел. Подставьте свои значения и сохраните пример в `changes.json`. **Включите все сервисы, которые хотите сохранить.** При объединении настроек массив `services` заменяется целиком.

```json
{
  "engine_mode": "single",
  "direct_bypass": {"mode": "fragment"},
  "services": [{
    "name": "Example",
    "check_url": "https://example.org/",
    "domains": ["domain:example.org"],
    "interval_seconds": 300,
    "own_route": true,
    "allow_direct": false,
    "allow_direct_bypass": true
  }]
}
```

Выполните `proxywatch configure --stdin --merge < changes.json` и перезапустите монитор. Теперь в меню «Настройки → Маршрутизация и сервисы» можно разрешить сервису этот выход в качестве последнего резерва. Доступ к частным адресам ограничивают обычные [правила маршрутизации](../README.ru.md#маршрутизация-и-сервисы).

Проверьте `proxywatch status --json` или `GET /v1/status`. У сервиса, который использует этот выход, будут `direct_bypass: true` и `direct: false`. При переключении в истории и уведомлениях видны оба маршрута. Вебхуки сервисов содержат `direct_bypass` и `was_direct_bypass`.

## Как выбрать выход

Перед применением замените объект `direct_bypass` в примере целиком. Для смены режима в существующей конфигурации отредактируйте полный файл настроек и выполните `proxywatch configure --stdin < settings.json`. При объединении сохранятся поля прежнего режима. Для отключения снимите разрешение у каждого сервиса и задайте `direct_bypass` значение `null`.

### Фрагментация TLS в Xray

В режиме `{"mode":"fragment"}` Xray делит TLS ClientHello на части самостоятельно. По умолчанию используются следующие параметры.

```json
{"mode":"fragment","fragment":{"packets":"tlshello","length":"100-200","interval":"10-20"}}
```

В поле `packets` оставьте `tlshello`. Для `length` (от 1 до 16384 байт) и `interval` (от 0 до 1000 мс) укажите в кавычках целое число или диапазон от меньшего к большему.

### Локальный SOCKS5 через tpws

Proxywatch использует отдельно запущенный [tpws из zapret первой версии](https://github.com/bol-van/zapret/blob/master/docs/readme.md). Запустите его на свободном порту локального интерфейса в том же сетевом пространстве имён. В этом примере режим SOCKS работает без root и поддерживает только TCP.

```sh
tpws --socks --bind-addr=127.0.0.1 --port=10888 --filter-tcp=443 --split-pos=2
```

```json
{"mode":"socks","socks":"127.0.0.1:10888"}
```

Укажите числовой адрес loopback и порт, отличный от всех портов Proxywatch. Другие локальные процессы тоже могут подключаться к этому SOCKS-серверу.

### Маркировка пакетов для nfqws2 в Linux

```json
{"mode":"mark","mark":256}
```

Xray ставит метку на пакеты этого выхода. Выберите свободное ненулевое 32-битное беззнаковое число со сброшенным битом `0x40000000`. Proxywatch нужен действующий `CAP_NET_ADMIN` с возможностью передать его дочернему Xray. Для системной службы с непривилегированным пользователем проверьте разрешённый набор прав и укажите `AmbientCapabilities=CAP_NET_ADMIN` в секции `[Service]` [systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#AmbientCapabilities=). Оба процесса получат права на управление сетью.

Выделите отдельные очередь, метку и таблицу. Администратор может запустить [nfqws2 из zapret2](https://github.com/bol-van/zapret2/blob/master/docs/manual.md) в терминале с Lua-файлами из той же версии. Уточните путь установки и подберите стратегию для своей сети.

```sh
sudo /opt/zapret2/nfq2/nfqws2 --qnum=200 \
  --lua-init=@/opt/zapret2/lua/zapret-lib.lua \
  --lua-init=@/opt/zapret2/lua/zapret-antidpi.lua \
  --filter-tcp=443 --payload=tls_client_hello --lua-desync=multisplit:pos=2
```

**До включения выхода** добавьте временное правило в другом терминале. Оно отбирает TCP-пакеты на порт 443 с точной меткой `256` (`0x100`). Пакеты с битом защиты от зацикливания nfqws2 исключены. При остановке обработчика [очередь](https://wiki.nftables.org/wiki-nftables/index.php/Queueing_to_userspace) отбрасывает подходящие пакеты. Без правила сама метка не меняет трафик.

```sh
sudo nft -f - <<'NFT'
create table inet proxywatch_zapret
add chain inet proxywatch_zapret post { type filter hook postrouting priority srcnat + 1; }
add rule inet proxywatch_zapret post meta mark 0x100 tcp dport 443 counter queue num 200
NFT
sudo nft list table inet proxywatch_zapret
```

Проверьте счётчик после запроса с меткой. Для постоянной работы настройте загрузку правила и запуск обработчика до старта Proxywatch при каждой загрузке системы. Для отмены изменений отключите выход, перезапустите Proxywatch, удалите только созданную для примера таблицу командой `sudo nft delete table inet proxywatch_zapret` и остановите выделенный обработчик.

Примеры сверены с документацией zapret. Запуск с настоящими процессами zapret не проверялся. Установка zapret, настройка межсетевого экрана и выбор стратегии остаются за администратором. Проверьте сочетание настроек в своей сети.
