# zapret-rust для Linux

Linux x86_64 поддерживается в версии 1.5. В архиве есть нативный исполняемый файл Rust `zapret-rust` с консольным меню, локальным SOCKS5, сравнением двух TCP-профилей и мостом Telegram Desktop. Сборка использует glibc, OpenSSL 3 и системные корневые сертификаты. Релизный архив проверен на Debian 12. [Архив Linux x86_64](https://github.com/chepi228/zapret-rust/releases/download/v1.5/zapret-rust-v1.5-linux-x86_64.tar.gz)

## Запуск

Сохраните архив и соседний файл `.sha256` в одной папке. Из этой папки выполните:

```sh
sha256sum -c zapret-rust-v1.5-linux-x86_64.tar.gz.sha256
tar -xzf zapret-rust-v1.5-linux-x86_64.tar.gz
cd zapret-rust
./zapret-rust
```

Пункт **1** запускает SOCKS5 на `127.0.0.1:1080` с разрешением имён на стороне прокси. Укажите этот адрес в браузере или другом TCP-приложении. Запуск выполняется в пользовательском терминале. Ctrl+C останавливает текущий экземпляр.

```sh
./zapret-rust start
./zapret-rust --json status
curl --proxy socks5h://127.0.0.1:1080 https://example.com/
```

Команда `./zapret-rust init` создаёт `config.json` в `$XDG_CONFIG_HOME/zapret-rust` или `~/.config/zapret-rust`. В нём можно задать адрес loopback, профиль и список доменов. Глобальный флаг `--config-dir` выбирает отдельный каталог.

При уже работающем локальном SOCKS5 без аутентификации добавьте его адрес в поле `upstream` или укажите `--upstream` при запуске. Этот SOCKS5 получает исходное имя сервера и выполняет разрешение имени. Укажите разные порты для двух прокси.

```sh
./zapret-rust start --upstream 127.0.0.1:10808
./zapret-rust --json test --upstream 127.0.0.1:10808
```

Профиль `direct` передаёт исходный TCP-поток. Профиль `tls-records` делит полное начальное TLS ClientHello на две записи на порту 443 для доменов из настроек. Содержимое рукопожатия и проверка сертификата остаются у клиента и сервера. Неполную запись прокси пересылает в исходном виде. [Спецификация TLS](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.1)

## Проверка HTTPS

Пункт **2** или команда `./zapret-rust test` проверяет начало ответа YouTube и Discord и два контрольных сервера. Проверка пробует профили в обоих порядках, проверяет TLS и показывает HTTP-коды. Для рекомендации `tls-records` он должен сохранить все цели и дважды восстановить хотя бы одну из них. `start --auto` использует подтверждённый профиль на время запуска.

```sh
./zapret-rust --json test --target https://www.youtube.com/
./zapret-rust start --auto
```

Проверка HTTPS измеряет доступность HTTP-ответов. Linux-приложение работает с TCP через SOCKS5. Для системной обработки трафика Linux предусмотрен отдельный установщик upstream.

## Telegram Desktop

```sh
./zapret-rust telegram init
./zapret-rust telegram start
```

В другом терминале выполните `./zapret-rust telegram link` и откройте выведенную ссылку в Telegram Desktop. Она содержит секрет прокси. `./zapret-rust --json telegram check` проверяет ответ Telegram через запущенный локальный мост. Конфигурация сохраняется в личном файле `telegram.json`.

## Сборка и системный установщик

Для сборки из исходников под Linux нужен Rust с компонентом `rust-docs`, компилятор C, `pkg-config` и заголовки OpenSSL. Команда `sh dev/build-linux.sh` создаёт архив с контрольной суммой в `dist/linux`.

В опубликованном релизе 1.4 для Linux доступен установщик оригинального zapret2 v1.0.7 с движком `nfqws2`. Режим `--prepare-only` подготавливает файлы upstream. [Установщик релиза 1.4](https://github.com/chepi228/zapret-rust/releases/download/v1.4/zapret-rust-v1.4-linux-install.sh) · [Руководство upstream](https://github.com/bol-van/zapret2/tree/v1.0.7#english)
