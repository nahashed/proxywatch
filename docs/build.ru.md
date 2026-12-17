[English](build.md) | Русский | [Быстрый старт](quickstart.ru.md)

# Сборка из исходников

Для сборки на Linux нужны актуальная стабильная версия Rust и инструменты сборки C. Для запуска нужен Xray-core 26.7.28 или новее. Поместите его в один из каталогов `PATH` или укажите путь в мастере.

```sh
git clone https://github.com/nahashed/proxywatch.git
cd proxywatch
cargo build --release --locked
./target/release/proxywatch --version
```

Чтобы попробовать сборку с отдельной конфигурацией, откройте мастер, сохраните настройки и закройте меню. Если стандартные порты уже заняты, выберите свободные. Вторая команда запускает монитор в текущем терминале.

```sh
profile="${XDG_CONFIG_HOME:-$HOME/.config}/proxywatch-dev"
./target/release/proxywatch --directory "$profile" tui
./target/release/proxywatch --directory "$profile" run
```

Для кросс-сборки Android ARM64 установите Android NDK и задайте `ANDROID_NDK_HOME`. В каталоге проекта выполните

```sh
rustup target add aarch64-linux-android
deploy/build-android.sh
```

<details>
<summary>Статическая сборка Linux для релиза</summary>

В архивы Linux для x86_64, ARM64 и ARMv7 входят статически скомпонованные файлы PIE с musl. Для сборки под x86_64 или ARM64 запустите Bash на машине нужной архитектуры с установленными `musl-tools` и `binutils`. На ARM64 команда явно выбирает стартовые файлы для static PIE.

```bash
target="$(uname -m)-unknown-linux-musl"
rustup target add "$target"
deploy/build-linux.sh
```

Для кросс-сборки под ARMv7 hard-float установите Zig 0.16.0 и проверьте, что команда `zig` доступна в `PATH`. Сборка использует компоновщик и стартовые файлы musl из комплекта Rust.

```sh
rustup target add armv7-unknown-linux-musleabihf
deploy/build-armv7.sh
```

Поместите `target/armv7-unknown-linux-musleabihf/release/proxywatch` во входной каталог упаковщика под именем `proxywatch-armv7`. Перед упаковкой выполните `cargo fetch --locked` и `cargo fetch --locked --manifest-path tools/Cargo.toml`. Скрипт `deploy/package.sh` собирает лицензии для всех платформ релиза без доступа к сети.

</details>

## Сборка для MIPS с Entware

Для [облегчённой сборки](entware.ru.md) нужна Zig 0.16.0. Стабильный Rust не поставляет готовую стандартную библиотеку для этой цели. Для её сборки из исходников используйте закреплённую версию nightly с [Cargo build-std](https://doc.rust-lang.org/cargo/reference/unstable.html#build-std).

```sh
rustup toolchain install nightly-2026-12-15 --profile minimal --component rust-src
deploy/build-mipsel.sh
```

Скрипт создаёт статический исполняемый файл MIPS32r2 little-endian с программной обработкой чисел с плавающей точкой. На этой цели static PIE не запускался в QEMU. Для упаковки скопируйте `target/mipsel-unknown-linux-musl/release/proxywatch` в каталог входных файлов под именем `proxywatch-mipsel`.

## Проверки OpenWrt

На Linux установите системные эмуляторы QEMU для x86 и Arm, e2fsprogs, curl и unzip. Запускайте тест от обычного пользователя. Временный каталог должен разрешать запуск программ. Поместите в `dist/` архивы Linux и `SHA256SUMS` из одного выпуска со скриптом procd для нужной архитектуры.

```sh
tests/openwrt-vm/run.sh dist 25.12.6 armv8 256 28732
```

Выберите прошивку 24.10.8 или 25.12.6 и архитектуру `armv8`, `armv7` или `x86_64`. Дополнительно можно задать начальный объём памяти в МиБ и тестовый порт на локальном интерфейсе. Скрипт проверяет образы и архив, создаёт временные диски и проверяет авторизацию из LAN, перезапуск службы и потерю WAN. Затем он загружает систему с 512 МиБ, повторно устанавливает ту же версию прошивки и перезагружает систему с внешним диском. Физический роутер не нужен.

## Проект

Сообщения об ошибках и предложения принимаются в [GitHub Issues](https://github.com/nahashed/proxywatch/issues). Уберите из отчёта ссылки на подписки, токены бота и пароли SMTP.

Проект распространяется по лицензии [GNU Affero General Public License v3.0](https://github.com/nahashed/proxywatch/blob/main/LICENSE).

Тексты лицензий и уведомления сторонних компонентов находятся в каталогах `THIRD-PARTY-LICENSES/` внутри релизных архивов.
