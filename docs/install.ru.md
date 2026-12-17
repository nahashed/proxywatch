[English](install.md) | Русский | [Быстрый старт](quickstart.ru.md)

# Установка и обновление

Для [MIPS с Entware](entware.ru.md) доступна экспериментальная сборка. Она проверена только в QEMU.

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

В [примере Compose](https://github.com/nahashed/proxywatch/blob/main/deploy/compose.yaml) Proxywatch и Xray работают в одном контейнере без прав root. Поддерживаются Linux amd64, arm64 и arm/v7. По умолчанию Compose загружает `ghcr.io/nahashed/proxywatch:latest`. Чтобы получить тот же образ из [Docker Hub](https://hub.docker.com/r/nahashed/proxywatch), укажите `image: docker.io/nahashed/proxywatch:latest`. Чтобы закрепить выпуск, замените `:latest` на номер версии, например `:1.8.0`.

Сохраните [настройки в JSON](automation.ru.md) вне репозитория и выполните команды из его корня.

```sh
docker compose -f deploy/compose.yaml run --rm -T proxywatch configure --stdin < "$HOME/proxywatch.json"
docker compose -f deploy/compose.yaml up -d
docker compose -f deploy/compose.yaml exec proxywatch proxywatch status --json
```

В примере порты доступны только внутри контейнера. Для подключения доверенного сервиса из того же файла Compose добавьте в описание этого сервиса `network_mode: "service:proxywatch"` и укажите адрес прокси `127.0.0.1`. Чтобы запрашивать имя и пароль, задайте `proxy_auth`.

Для обновления выполните `docker compose -f deploy/compose.yaml pull` и повторите `up -d`. Том `state` сохраняет настройки и историю при обновлении. Команда `down -v` удаляет этот том.

## OpenWrt

Для OpenWrt 24.10 и 25.12 выберите архив Linux. Для x86/64 нужен `linux-x86_64`, для armsr/armv8 выберите `linux-aarch64`, для armsr/armv7 hard-float нужен `linux-armv7`. Поддержка MIPS не заявлена. Если не указано иное, выполняйте команды на роутере от root.

### Память и место на диске

Замеры сделаны в QEMU с одним локальным тестовым узлом, Proxywatch 1.6.0 и Xray 26.11.9. Для каждого процесса указана резидентная память (RSS). Место на диске измерено командой `du` на ext4.

- **128 МиБ, ARMv7, 25.12.6**. Proxywatch занял 8,5 МиБ памяти, Xray занял 27,0 МиБ. На диске программы занимали 14,7 и 29,4 МиБ соответственно.
- **256 МиБ, x86_64, 24.10.8**. Proxywatch занял 9,6 МиБ памяти, Xray занял 31,9 МиБ. На диске программы занимали 15,9 и 33,8 МиБ соответственно.

Сразу после запуска каталог данных занимал 40 КиБ в каждой системе. Оставьте запас на установку, обновления, подписки и рост истории. По этим замерам нельзя определить минимальные требования. Для повторной установки той же версии прошивки через `sysupgrade` выделили 512 МиБ. Для внешней установки использовали отдельный виртуальный диск ext4. Физические роутеры и USB-накопители не проверяли.

### Выбор Xray

Proxywatch требует Xray-core 26.7.28 или новее. Сначала проверьте `xray version`. Если версия подходит, оставьте установленный файл. Proxywatch запустит собственный дочерний процесс.

- **25.12**. Проверьте `apk update && apk list xray-core`. В [репозиториях 25.12.6](https://downloads.openwrt.org/releases/25.12.6/packages/) доступна версия 26.11.9-r2. Для новой установки выполните `apk add xray-core`, затем `/usr/bin/xray version`.
- **24.10**. Проверьте `opkg update && opkg list xray-core`. В [репозиториях 24.10.8](https://downloads.openwrt.org/releases/24.10.8/packages/) доступна версия 25.1.30-r1, которая ниже минимальной.

Если пакет устарел или вы устанавливаете программу на внешний диск, подготовьте отдельную копию [Xray 26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) на компьютере с Linux. В пустом каталоге укажите архитектуру роутера в `arch`.

```sh
arch=aarch64
(
  set -e
  case "$arch" in
    x86_64) file=Xray-linux-64.zip
      sum=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
    aarch64) file=Xray-linux-arm64-v8a.zip
      sum=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
    armv7) file=Xray-linux-arm32-v7a.zip
      sum=19c51e08a6562705fb1cb032a84fd87df21d7e27b194f035be7e754dbe3a97b3 ;;
    *) exit 1 ;;
  esac
  curl -fsSLO "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/$file"
  printf '%s  %s\n' "$sum" "$file" | sha256sum -c -
  unzip "$file" xray
  sha256sum xray > xray.sha256
)
```

### Проверка архива

Скопируйте архив Proxywatch и `SHA256SUMS` из [одного выпуска](https://github.com/nahashed/proxywatch/releases/latest) в пустой каталог на роутере. Для отдельной копии Xray добавьте `xray` и `xray.sha256`. При установке на внешний диск используйте рабочий каталог на уже смонтированном диске. Остальные шаги установки выполняйте в этом каталоге. При любой ошибке остановитесь.

```sh
set -- proxywatch-*-linux-*.tar.gz
[ "$#" -eq 1 ] && [ -s "$1" ] &&
  grep -Fx "$(sha256sum "$1")" SHA256SUMS &&
  tar -xzf "$1" &&
  src=${1%.tar.gz}
```

### Внутреннее хранилище

При первой установке скопируйте Proxywatch в `/usr/bin`. Если вы подготовили отдельную копию Xray, она попадёт в собственный каталог.

```sh
(
  set -e
  [ ! -e /usr/bin/proxywatch ] && [ ! -L /usr/bin/proxywatch ] || exit 1
  if [ -f xray ]; then
    sha256sum -c xray.sha256
    mkdir -p /usr/local/lib/proxywatch
    [ ! -e /usr/local/lib/proxywatch/xray ] && [ ! -L /usr/local/lib/proxywatch/xray ] || exit 1
    cp xray /usr/local/lib/proxywatch/xray
    chmod 755 /usr/local/lib/proxywatch/xray
    /usr/local/lib/proxywatch/xray version
  fi
  cp "$src/proxywatch" /usr/bin/proxywatch
  chmod 755 /usr/bin/proxywatch
)
```

### Установка на внешний диск

Используйте доверенный раздел ext4. Установите `block-mount` и необходимые драйверы USB и ext4. В LuCI откройте «Система → Точки монтирования» и включите автоматическое монтирование по UUID в `/mnt/pw` с разрешением запуска программ. Перезагрузите роутер и проверьте монтирование перед копированием файлов. Для новой установки выполните следующие команды вместо шага для внутреннего хранилища.

```sh
(
  set -e
  grep -q ' /mnt/pw ext4 ' /proc/mounts
  live=/mnt/pw/live
  data=/root/.config/proxywatch
  for path in "$data" /usr/bin/proxywatch; do
    [ ! -e "$path" ] && [ ! -L "$path" ] || exit 1
  done
  sha256sum -c xray.sha256
  umask 077
  mkdir -p /root/.config
  mkdir "$live" "$live/bin" "$live/state"
  cp "$src/proxywatch" xray "$live/bin/"
  chmod 755 "$live/bin/proxywatch" "$live/bin/xray"
  "$live/bin/xray" version
  ln -s "$live/state" "$data"
  ln -s "$live/bin/proxywatch" /usr/bin/proxywatch
  if [ ! -e /usr/bin/xray ] && [ ! -L /usr/bin/xray ]; then
    ln -s "$live/bin/xray" /usr/bin/xray
  fi
)
```

Благодаря ссылкам обе программы, настройки, кэш подписки и SQLite остаются на диске. Под точкой монтирования на внутренней памяти оставьте пустой каталог. Без диска ссылки на Proxywatch и настройки не работают, служба не запустится. Перед запуском или обновлением восстановите монтирование. Перед отключением диска остановите службу.

### Запуск и обновление

Установите службу `procd` и откройте меню.

```sh
cp "$src/deploy/openwrt/proxywatch" /etc/init.d/proxywatch &&
  chmod 755 /etc/init.d/proxywatch &&
  proxywatch
```

Для отдельной копии Xray укажите путь `/usr/local/lib/proxywatch/xray` или `/mnt/pw/live/bin/xray`. Для клиентов локальной сети укажите LAN-адрес роутера и задайте имя пользователя и пароль. Сохраните настройки и откажитесь от запуска в терминале.

```sh
/etc/init.d/proxywatch enable
/etc/init.d/proxywatch start
proxywatch status --json
```

Для обновления остановите службу командой `/etc/init.d/proxywatch stop`, проверьте новый архив по инструкции выше и замените исполняемый файл в `/usr/bin` или `/mnt/pw/live/bin`. Скопируйте новый сценарий запуска и запустите службу. Сохраните каталог данных.

### Обновление прошивки

Остановите службу и сохраните защищённую копию каталога данных вне роутера. Для внутреннего хранилища добавьте настройки в резервную копию прошивки и проверьте список.

```sh
file=/root/.config/proxywatch/settings.json
grep -Fxq "$file" /etc/sysupgrade.conf || echo "$file" >> /etc/sysupgrade.conf
sysupgrade -l | grep -Fx "$file"
```

Используйте только проверенный образ прошивки для своей модели. Оставьте включённым сохранение настроек.

```sh
sysupgrade -T /tmp/firmware.img.gz && sysupgrade /tmp/firmware.img.gz
```

После перезагрузки заново установите недостающие программы и службу. Для внешнего диска восстановите монтирование и недостающие ссылки на существующий каталог `live`. Проверьте настройки, включите автозапуск и запустите службу.
