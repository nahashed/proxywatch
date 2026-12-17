[English](README.md) | Русский | [Документация](https://nahashed.github.io/proxywatch/ru/guide/) | [История изменений](CHANGELOG.ru.md)

# Proxywatch

[![Последний релиз](https://img.shields.io/github/v/release/nahashed/proxywatch)](https://github.com/nahashed/proxywatch/releases/latest)
[![Лицензия AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](LICENSE)

Бот или фоновая задача ходит через прокси. Когда узел теряет доступ к Telegram или другому нужному сервису, приходится искать рабочий узел и менять настройки приложения.

С Proxywatch достаточно один раз указать **локальный порт HTTP или SOCKS5**. Программа проверяет доступ к сервису через каждый узел подписки. При сбое новые подключения идут через рабочий резерв на том же порту. Когда приоритетный узел снова доступен, они возвращаются на него. По умолчанию при отказе всех узлов пересылка останавливается. Для [домашней сети](https://nahashed.github.io/proxywatch/ru/guide/home.html) можно разрешить прямой выход после проверки интернета.

<img src="docs/menu.ru.png" width="538" alt="Меню Proxywatch в терминале. Оба тестовых узла доступны, активен Node B">

## Установка и обновление

1. Выполните команду в Linux, macOS или Termux на Android ARM64. Для обновления повторите её. Настройки и история сохранятся.

   ```sh
   curl -fsSLo install.sh https://github.com/nahashed/proxywatch/releases/latest/download/install.sh && bash install.sh
   ```

2. Если мастер не открылся, запустите `proxywatch`. Добавьте подписку Xray JSON или Mihomo YAML либо вставьте ссылки на узлы. Выберите сервис для проверки, сохраните настройки и запустите монитор. Для переключения нужно хотя бы два узла.
3. Укажите в приложении адрес прокси из меню. По умолчанию доступны `http://127.0.0.1:10809` и `socks5h://127.0.0.1:10808`. [Проверьте подключение](https://nahashed.github.io/proxywatch/ru/guide/quickstart.html).

Установщик проверяет SHA-256 и подбирает совместимый Xray.

Для OpenWrt 24.10 и 25.12 доступны сборки x86_64, ARM64 и ARMv7 hard-float. [Инструкции для OpenWrt и Docker Compose](https://nahashed.github.io/proxywatch/ru/guide/install.html). Один и тот же образ доступен по адресам `ghcr.io/nahashed/proxywatch` и [`docker.io/nahashed/proxywatch`](https://hub.docker.com/r/nahashed/proxywatch).

Для [MIPS с Entware](https://nahashed.github.io/proxywatch/ru/guide/entware.html) используйте архив `linux-mipsel` и установщик из руководства.

## Что ещё можно сделать

- [Назначить сервису отдельный маршрут](https://nahashed.github.io/proxywatch/ru/guide/routing.html) или выбрать узел вручную и решить, что делать с открытыми соединениями.
- [Применить сохранённые настройки](https://nahashed.github.io/proxywatch/ru/guide/automation.html) командой `pwch reload`. Соединения на неизменившихся маршрутах сохранятся.
- [Выяснить, на каком этапе теряется связь](https://nahashed.github.io/proxywatch/ru/guide/checks.html), если короткий запрос проходит, а загрузка файла зависает.
- [Получать уведомления](https://nahashed.github.io/proxywatch/ru/guide/alerts.html) в Telegram и по почте, подписывать вебхуки и собирать метрики Prometheus.
- [Управлять Proxywatch из Telegram](https://nahashed.github.io/proxywatch/ru/guide/alerts.html) через одного бота на одну или несколько установок. Проверять причины отказов и менять узлы без терминала.
- [Автоматизировать настройку](https://nahashed.github.io/proxywatch/ru/guide/automation.html) через JSON, команды терминала и локальный API.

[Локальное руководство](docs/quickstart.ru.md) · [Настройки и API v1](docs/reference.ru.md) · [Сборка из исходников](docs/build.ru.md) · [Сообщить о проблеме](https://github.com/nahashed/proxywatch/issues)
