# Пакетный движок zapret-rust для Linux

Preview для Linux x86_64 использует NFQUEUE и запускает пользовательские сценарии через Luna Core. На вход подаются исходящие TCP-пакеты IPv4 и IPv6 из цепочки `output`. Движок умеет пропустить или отклонить пакет, изменить данные с сохранением длины либо разделить HTTP-запрос или TLS ClientHello на TCP-сегменты. Сборке нужны glibc 2.34 или новее, OpenSSL 3 и системные корневые сертификаты. [Архив движка Linux x86_64](https://github.com/chepi228/zapret-rust/releases/download/v1.5/zapret-rust-v1.5-linux-x86_64-engine-preview.2.tar.gz) · [SHA-256](https://github.com/chepi228/zapret-rust/releases/download/v1.5/zapret-rust-v1.5-linux-x86_64-engine-preview.2.tar.gz.sha256)

## Проверка после распаковки

Сохраните архив и соседний файл `.sha256` в одной папке. Команда `engine --dry-run` загружает Lua и проверяет выбранную функцию без прав администратора.

```sh
sha256sum -c zapret-rust-v1.5-linux-x86_64-engine-preview.2.tar.gz.sha256
tar -xzf zapret-rust-v1.5-linux-x86_64-engine-preview.2.tar.gz
cd zapret-rust
./zapret-rust engine --dry-run --lua-init lua/web.lua --lua-desync web:pos=1,midsld
```

Пункт **5** в меню проверяет встроенное правило Lua. Приёмочный скрипт запускает ядро и тестовый сервер в отдельном сетевом пространстве имён. Он проверяет изменение HTTP-заголовка пользовательским Lua и получение HTTP 200 по IPv4 и TLS по IPv4 и IPv6 после разбиения пакетов. Ему нужны `ip`, `nft`, `openssl`, `curl` и `python3`.

```sh
sudo sh /path/to/source/dev/tests/linux-engine-nfqueue.sh ./zapret-rust
```

## Подключение к NFQUEUE

Для привязки очереди нужен `CAP_NET_ADMIN`, для отправки сегментов нужен `CAP_NET_RAW`. Номер `--qnum` должен совпадать с номером очереди, выбранным в nftables. Пример использует очередь 201 и резервирует бит метки `0x20000000`. Выберите свободные номер очереди и бит, если на машине уже есть правила маркировки.

```sh
sudo ./zapret-rust --json engine --qnum 201 --lua-init lua/web.lua --lua-desync web:pos=1,midsld --fwmark 0x20000000
```

Во втором терминале подключите исходящий TCP к очереди. `bypass` пропускает пакеты при отсутствии слушателя. Уточните фильтр по интерфейсу или адресам, чтобы применить обработку к нужным соединениям.

```sh
sudo nft -f - <<'NFT'
add table inet zapret_rust_preview
add chain inet zapret_rust_preview output { type filter hook output priority mangle; policy accept; }
add rule inet zapret_rust_preview output meta mark & 0x20000000 != 0 accept
add rule inet zapret_rust_preview output tcp dport { 80, 443 } queue num 201 bypass
NFT
```

После прогона удалите таблицу `sudo nft delete table inet zapret_rust_preview` и завершите процесс через Ctrl+C. С `--json` итоговые счётчики покажут обработанные Lua пакеты, разбиения, изменения и ошибки.

## Сценарии Lua

Встроены функции `pass`, `drop`, `multisplit` и `multidisorder`. `--lua-init` загружает файл, а `--lua-desync` выбирает глобальную функцию в форме `function rule(ctx, desync)`. В `desync` доступны `outgoing`, `l7payload`, `src`, `dst`, `fwmark`, `arg.pos`, `dis.payload` и `dis.tcp` с полями `th_sport`, `th_dport`, `th_seq`, `th_flags`. Возврат `VERDICT_MODIFY` применяет значение `dis.payload` той же длины. Для разбиения поддерживаются числовые смещения и маркеры `host`, `endhost`, `sld`, `midsld`, `endsld`, `method`, `extlen`, `sniext`.

Preview покрывает исходящий TCP. Перенос Windows-профилей с UDP, `fake`, `circular` и полного API сценариев Lua остаётся отдельной работой.

## SOCKS5

Первый Linux-архив 1.5 содержит SOCKS5, HTTPS-проверку и мост Telegram. Эти команды доступны и в preview. [Архив SOCKS5](https://github.com/chepi228/zapret-rust/releases/download/v1.5/zapret-rust-v1.5-linux-x86_64.tar.gz)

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

Проверка в меню SOCKS5 измеряет доступность HTTP-ответов на маршруте через прокси.

## Telegram Desktop

```sh
./zapret-rust telegram init
./zapret-rust telegram start
```

В другом терминале выполните `./zapret-rust telegram link` и откройте выведенную ссылку в Telegram Desktop. Она содержит секрет прокси. `./zapret-rust --json telegram check` проверяет ответ Telegram через запущенный локальный мост. Конфигурация сохраняется в личном файле `telegram.json`.

## Сборка

Для сборки из исходников под Linux нужен Rust с компонентом `rust-docs`, компилятор C, `pkg-config` и заголовки OpenSSL. Команда `sh dev/build-linux.sh` создаёт архив с контрольной суммой в `dist/linux`. Linux-адаптер находится в `native/zapret-linux/src/engine`, общие операции с пакетами в `native/zapret-wincompat/src/dataplane.rs` используют существующие модули разбора и сборки пакетов.
