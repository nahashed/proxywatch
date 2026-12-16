[English](install.md) | Русский | [Быстрый старт](quickstart.ru.md)

# Установка и обновление

## Linux, macOS и Termux

Выполните в терминале Linux (x86_64, ARM64 или ARMv7 hard-float), macOS либо в Termux на Android ARM64.

```sh
curl -fsSLo install.sh https://github.com/nahashed/proxywatch/releases/latest/download/install.sh && bash install.sh
```

Установщик определяет систему и архитектуру, проверяет SHA-256 и подбирает совместимый Xray. Повторите команду для обновления. Подписка, порты и история сохранятся.

Установщик использует системный Xray версии 26.7.28 или новее. Если его нет или версия устарела, установщик скачает и проверит отдельную копию Xray 26.11.9 для Proxywatch. Повторный запуск обновит эту копию, даже если сам Proxywatch уже обновлён. Файлы системного Xray сохранятся без изменений. Для самостоятельного управления движком укажите `--without-xray`.

Перед обновлением сохраните копию настроек. Поддерживаются файлы от версий 0.1.x до 1.0.x. Если вернётесь на старую версию, восстановите её файл настроек. Старые версии отклоняют неизвестные поля.

Дальнейшие шаги описаны в [инструкции по первому запуску](quickstart.ru.md). Если порты заняты Xray, перед остановкой службы прочитайте о [передаче портов](ports.ru.md).

## Проверка обновлений

Выполните `pwch update --check`, чтобы узнать, есть ли новая стабильная версия. Команда обращается напрямую к GitHub и ничего не устанавливает. На Linux, macOS и в Termux команда `pwch update` скачивает `install.sh` только при наличии более новой версии. Перед запуском Proxywatch сверяет SHA-256 скрипта с данными релиза в GitHub API. Если контрольная сумма отсутствует или отличается, установка отменяется. Скрипт получает точный тег версии и проверяет архив по `SHA256SUMS`. В контейнере команда выводит инструкции по обновлению образа на хосте.

По умолчанию служба не проверяет обновления. Чтобы разрешить прямое подключение к GitHub при запуске и затем раз в сутки, выполните следующие команды. GitHub увидит исходящий IP-адрес сервера.

```sh
printf '%s\n' '{"update_check_hours":24}' | pwch configure --stdin --merge
pwch reload
```

Служба запоминает время последней попытки и последнюю найденную версию между перезапусками. Меню показывает новую версию, когда служба её обнаружит. Для каждого нового выпуска служба создаёт уведомление и отправляет событие `update.available` в поток событий и настроенные вебхуки. Автоматической установки нет. Чтобы отключить проверки, задайте `null` вместо `24` и повторите `pwch reload`.

## Где установлены команды

- **Linux** использует `/usr/local/bin`. Для установки в этот каталог скрипт при необходимости запрашивает `sudo`. При обновлении он перезапускает активную штатную службу systemd.
- **macOS** использует `~/.local/bin`. Если команда ещё не видна в вашем терминале, откройте меню через `~/.local/bin/proxywatch`.
- **Termux** использует `$PREFIX/bin`. В Script Runner команда `exec "$PREFIX/bin/proxywatch" run` запускает монитор. Прежняя кнопка с путём `$HOME/bin/proxywatch` также работает.

Короткая команда `pwch` устанавливается, если имя свободно. Параметры установки конкретной версии и установки без сети перечислены в `bash install.sh --help`.

## Docker Compose

В [примере Compose](https://github.com/nahashed/proxywatch/blob/main/deploy/compose.yaml) Proxywatch и Xray работают в одном контейнере без прав root. Поддерживаются Linux amd64, arm64 и arm/v7. По умолчанию Compose загружает `ghcr.io/nahashed/proxywatch:latest`. Чтобы получить тот же образ из [Docker Hub](https://hub.docker.com/r/nahashed/proxywatch), укажите `image: docker.io/nahashed/proxywatch:latest`. Чтобы закрепить выпуск, замените `:latest` на номер версии, например `:1.3.0`.

Сохраните [настройки в JSON](automation.ru.md) вне репозитория и выполните команды из его корня.

```sh
docker compose -f deploy/compose.yaml run --rm -T proxywatch configure --stdin < "$HOME/proxywatch.json"
docker compose -f deploy/compose.yaml up -d
docker compose -f deploy/compose.yaml exec proxywatch proxywatch status --json
```

В примере порты доступны только внутри контейнера. Для подключения доверенного сервиса из того же файла Compose добавьте в описание этого сервиса `network_mode: "service:proxywatch"` и укажите адрес прокси `127.0.0.1`. Чтобы запрашивать имя и пароль, задайте `proxy_auth`.

Для обновления выполните `docker compose -f deploy/compose.yaml pull` и повторите `up -d`. Том `state` сохраняет настройки и историю при обновлении. Команда `down -v` удаляет этот том.

## OpenWrt (экспериментально)

В архивах Linux для ARM64 и ARMv7 с аппаратной поддержкой операций с плавающей точкой (hard-float) есть скрипт службы `procd`. Сначала установите Xray-core 26.7.28 или новее. Скопируйте в пустой каталог на роутере подходящий архив `linux-aarch64` или `linux-armv7` и файл `SHA256SUMS` из [того же выпуска](https://github.com/nahashed/proxywatch/releases/latest). Выполните команды в этом каталоге от имени root.

```sh
set -- proxywatch-*-linux-*.tar.gz
[ "$#" -eq 1 ] && [ -s "$1" ] &&
  grep -Fx "$(sha256sum "$1")" SHA256SUMS &&
  tar -xzf "$1" &&
  cp proxywatch-*/proxywatch /usr/bin/proxywatch &&
  cp proxywatch-*/deploy/openwrt/proxywatch /etc/init.d/proxywatch
```

Запустите `proxywatch`, сохраните настройки и откажитесь от запуска в терминале. Служба хранит настройки, кеш подписки и SQLite в `/root/.config/proxywatch`. Если ресурс записи флеш-памяти роутера ограничен, разместите каталог на внешнем накопителе.

```sh
/etc/init.d/proxywatch enable
/etc/init.d/proxywatch start
proxywatch status --json
```

Для остановки используйте `/etc/init.d/proxywatch stop`. Иначе `procd` перезапустит монитор после его завершения. Для обновления остановите службу, повторите шаги с архивом нового выпуска и снова запустите службу. Сохраните каталог данных.
