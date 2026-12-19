# Тестирование Saya Client

Стратегия тестирования от модульных тестов до ручной матрицы на Windows. Сетевые тесты с реальным Tor по
умолчанию отключены, чтобы `cargo test` был быстрым и детерминированным.

## 1. Команды

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace

# сетевые тесты (Tor Project, Moat, реальное подключение) — только вручную/по расписанию
$env:SAYA_TEST_NETWORK = "1"
cargo test --workspace -- --ignored --test-threads=1
```

Изоляция тестов: каждый тест, работающий с файлами, задаёт `SAYA_HOME` на временный каталог
(`tempfile::TempDir`), не трогая реальный `%LOCALAPPDATA%\Saya` и системный прокси (кроме явно помеченных
ручных/интеграционных проверок).

## 2. Уровни тестирования

### 2.1 Модульные тесты (всегда запускаются)

| Crate | Что проверяется |
|---|---|
| `saya-core` | `sanitize_settings` (типы, диапазоны портов, разрешённые режимы, несовпадение портов, BOM в JSON), `AppPaths` (пути, `SAYA_HOME`), модель правил split tunneling, сериализация событий |
| `saya-tor` | генерация `torrc` (все режимы, upstream-директивы, экранирование путей), нормализация и фильтрация мостов (типы, дубликаты, IPv6-заглушки `2001:db8:`), порядок `_candidate_modes` для `auto`, выбор Snowflake-моста (первый — официальный брокер с `front=www.google.com`, без `rsc.cdn77.org`), парсинг `status/bootstrap-phase`, таймауты bootstrap/stall, лимит/окно автовосстановления (3 за 15 мин), разбор `upstream_proxy` (валидные/невалидные), кэш свежих мостов (TTL, возраст, сброс, атомарная запись) |
| `saya-net` | парсер SOCKS5-ответов, HTTPS поверх SOCKS5 (на локальном мок-сервере), выделение портов (занятые/диапазоны), парсинг ответов Moat (`settings`/`builtin`, дубликаты), разбор ответов проверки IP |
| `saya-tunnel` | fake-IP DNS: A/AAAA/прочие типы, TTL, LRU, коллизии; flow table: создание/закрытие/таймауты; TCP-релей через мок-SOCKS5 (эхо, полузакрытие, ошибки CONNECT); policy engine: `all-except-listed`/`only-listed`, приоритет path > name, неизвестный PID, регистронезависимость; парсер IPv4-пакетов (некорректные длины, фрагменты — отброс); `TunnelEngine`/`run_tunnel`: UDP/53 → fake-IP, дроп non-DNS UDP/ICMP/IPv6/фрагментов, ограничение потоков, сквозной TCP через мок-SOCKS5 (эхо, полузакрытие, RST при ошибке CONNECT), локальный DNS-over-TCP, обмен пакетами с мок-`TunDevice`; split-tunneling: Direct-правило → локальный echo-сервер без обращения к мок-SOCKS, неизвестный владелец → политика по умолчанию (Tor для all-except-listed), only-listed: правило Tor → мок-SOCKS, остальные → Direct, события `RuleMatched`/счётчики |
| `saya-inbounds` | WireGuard: генерация ключей/конфига клиента, разбор/формирование handshake (векторы из библиотеки), отклонение неизвестного peer, лимит пакетов; Shadowsocks: AEAD encrypt/decrypt roundtrip, разбор target (IPv4/domain/IPv6), отказ UDP ASSOCIATE, неверный пароль/тег |
| `saya-platform` | (Windows) снимок/восстановление значений реестра на тестовом ключе/моке; разбор таблиц TCP/UDP → PID на синтетических структурах; реальный поиск PID по TCP/UDP-сокетам текущего процесса через `GetExtendedTcpTable`/`GetExtendedUdpTable`; `QueryFullProcessImageNameW`; guard-логика (`TunGuard`, откат, stale-recovery) без реального изменения сети; поиск `wintun.dll` |
| `saya-daemon` | переходы state machine, отмена операций, порядок запуска/остановки Tor → inbound → guard, восстановление после ошибки, подписка на события; TUN-жизненный цикл с fake `TunnelBackend`: старт на `Connected` до публикации события, остановка на `Disconnecting`/`Idle`, fail-closed при `Connecting`/`Error`, обновление SOCKS-порта без повторного старта, ошибка запуска (лог + нет `Connected`), stale-recovery при создании, reconcile при смене режима; `tun-split`: передача политики и rule-sink в backend, трансляция `RuleMatched`, перезапуск туннеля при изменении правил и отсутствие перезапуска при сохранении тех же настроек |
| `saya-cli` | парсинг аргументов (`--tor-mode`, `--work-mode proxy|tun|tun-split`, `apps list|add|remove|policy`), коды возврата (успех/ошибка/таймаут/отмена), формат вывода `status`/`doctor` без секретов, строка о резервной копии TUN, добавление/обновление/удаление правил, предупреждения Direct/name |
| `saya-tui` | клавиши главного экрана, выбор режима (proxy/tun/tun-split доступны, WireGuard/Shadowsocks помечены), экран «Приложения»: политика, добавление пути, переключение Tor/Direct, удаление, отмена ввода, предупреждения, строка `RuleMatched` в журнале |

### 2.2 Компонентные/интеграционные тесты без внешней сети

- **Мок SOCKS5-сервера**: локальный TCP-сервер, реализующий рукопожатие SOCKS5 и CONNECT к локальному
  эхо-серверу; используется для проверки `saya-net`, TCP-релея TUN и Shadowsocks-входа.
- **Мок ControlPort**: локальный TCP-сервер, отдающий `250` на `AUTHENTICATE` и последовательность
  `status/bootstrap-phase` с `PROGRESS=...` до 100; проверка парсинга, таймаутов, stall и отмены.
- **Golden-файлы**: эталонные `torrc` для каждого режима; эталонные JSON Moat; эталонные bootstrap-ответы.
- **Имитация TUN**: подача сырых IPv4-пакетов в `saya-tunnel` (без Wintun) и проверка исходящих пакетов
  (SYN-ACK, DNS-ответ с fake-IP, RST/дроп для UDP и IPv6).
- **Guard-тесты**: применение/восстановление снимка настроек на уровне абстракции (без реального реестра) +
  проверка, что при ошибке/панике restore вызывается.

### 2.3 Сетевые тесты (за `SAYA_TEST_NETWORK=1`, `#[ignore]`)

- `ensure_bundle`: discovery версии, скачивание с первого доступного зеркала, совпадение SHA-256, распаковка,
  валидность набора файлов, идемпотентность повторного вызова.
- Реальное подключение Tor в режимах `direct`, `obfs4`, `snowflake`, `auto` (каждый с таймаутом; тест
  помечает недоступность сети как skip/ошибку с диагностикой, не «висит»).
- Проверка выходного IP через SOCKS5: `is_tor == Some(true)` (с допуском, что сервис недоступен).
- Moat API через работающий Tor: получение списка obfs4/webtunnel, сохранение кэша.
- Проверка обхода: `curl --socks5-hostname 127.0.0.1:9150 https://check.torproject.org/api/ip`.

Эти тесты не являются обязательными для каждого PR (Tor и зеркала могут быть недоступны/заблокированы).

## 3. Ручная матрица Windows (перед релизом прототипа)

| # | Сценарий | Ожидаемый результат |
|---|---|---|
| 1 | `proxy` + системный прокси выключен | `curl -x socks5h://127.0.0.1:9150 https://check.torproject.org/api/ip` даёт `IsTor: true`; HTTP-прокси `127.0.0.1:9080` работает |
| 2 | `proxy` + системный прокси включён | Браузер открывает сайты через Tor; `*.ru`/локальные адреса идут напрямую; после выхода прокси восстановлен (сравнить реестр до/после) |
| 3 | Аварийное завершение (`taskkill /F`) при включённом системном прокси | Следующий запуск восстанавливает прокси; `state\proxy_backup.json` удалён |
| 4 | `tun`: браузер и обычное приложение без настройки прокси | Трафик через Tor; IP-чек показывает выход Tor |
| 5 | `tun`: проверка утечек DNS/IPv6 | Нет DNS провайдера, нет IPv6-утечек (браузер и `nslookup`/`Resolve-DnsName` ведут себя предсказуемо) |
| 6 | `tun`: убить `tor.exe` | Туннель fail-closed (сайты не открываются, прямой трафик не идёт), идёт автовосстановление; при исчерпании попыток — понятная ошибка |
| 7 | `tun`: `Ctrl+C`/выход из TUI, затем `taskkill /F` | Маршруты/DNS восстановлены; после kill — восстановлены при следующем запуске (запуск TUI/CLI, `saya disconnect` или `saya doctor`) |
| 7a | `tun`: запуск CLI `saya connect --work-mode tun` без прав администратора или без `wintun.dll` | Понятное сообщение об ошибке, состояние `Connected` не публикуется, системный прокси и маршруты не меняются |
| 8 | `tun-split`: политика `all-except-listed` | Приложение из списка Direct видит IP провайдера; остальные — Tor |
| 9 | `tun-split`: политика `only-listed` | Приложение из списка Tor выходит через Tor; остальные — напрямую |
| 10 | `tun-split`: правило по имени файла | Срабатывает, в TUI отображается предупреждение о небезопасном сопоставлении |
| 11 | `wireguard`: официальный WireGuard-клиент | Handshake успешен, интернет через Tor (проверка IP `IsTor: true`), TCP-сайты открываются, UDP не ломает туннель |
| 12 | `wireguard`: LAN-режим выключен/включён | По умолчанию порт недоступен из LAN; при включении — только с корректным ключом |
| 13 | `shadowsocks`: `sing-box`/`v2rayN`/Shadowsocks-клиент | Загрузка сайтов через Tor; UDP-ассоциация корректно отклоняется |
| 14 | Режимы Tor: `snowflake`, `obfs4`, `direct`, `custom`, `auto` | Все доступные в сети режимы подключаются; `auto` перебирает в правильном порядке и сохраняет `last_good_mode` |
| 15 | `custom` с пустым/некорректным списком мостов | Понятная ошибка, подключение не стартует |
| 16 | Закрытие TUI во время загрузки Tor Bundle / bootstrap | Процесс/загрузка отменяются, временные файлы убраны, порты/прокси не «висят» |
| 17 | Проверка логов | В `logs\saya.log` и `logs\tor.log` нет доменов назначения на `info`, нет ключей/паролей/cookie |
| 18 | Повторный запуск TUI/CLI | Не запускается второй экземпляр daemon/Tor; понятное сообщение |

## 4. Ручные проверки после M7/M8

### Linux (x86_64)

Окружение: Ubuntu/Debian или Fedora с GNOME (для системного прокси), `iproute2`, root/`sudo` для TUN.

| # | Сценарий | Ожидаемый результат |
|---|---|---|
| L1 | `cargo test --workspace` на Linux | Все тесты зелёные (включая Unix-сокет, `flock`, `/proc`, GSettings-парсеры) |
| L2 | `saya connect --work-mode proxy` без root (локальный CLI/TUI) | Tor Bundle `tor-expert-bundle-linux-x86_64-16.0.4.tar.gz` скачан и сверен с закреплённым SHA-256; `tor`/`lyrebird` запускаются; SOCKS `127.0.0.1:9150` и HTTP `127.0.0.1:9080` работают; `curl -x socks5h://127.0.0.1:9150 https://check.torproject.org/api/ip` → `"IsTor": true` |
| L3 | `saya connect --work-mode proxy` с `system_proxy: true` (GNOME, `gsettings` доступен) | `gsettings get org.gnome.system.proxy mode` → `'manual'`; браузер GNOME идёт через Tor, `.ru`/локальные адреса — напрямую; после `q`/`Ctrl+C` ключи восстановлены, `state/proxy_backup.json` удалён; `saya restore-proxy` после аварии восстанавливает |
| L4 | Системный прокси при недоступном `gsettings`/не-GNOME | `saya doctor` показывает «gsettings недоступен», подключение `proxy` работает без системного прокси, понятная ошибка/message |
| L5 | `sudo ./target/release/saya connect --work-mode tun` | `ip addr show saya0` → `10.66.0.1/24`, MTU 1400; `ip route` → `0.0.0.0/1` и `128.0.0.0/1 dev saya0`, `ip -6 route` → `::/1`, `8000::/1 dev saya0`; `resolvectl status saya0` (или `/etc/resolv.conf`) → DNS `10.66.0.53`; браузер и `curl` выходят через Tor; IPv6 не утекает |
| L6 | `tun`: остановка `Ctrl+C`/`q`, затем `kill -9 sayad` | После штатной остановки маршруты/DNS восстановлены; после `kill -9` — восстановлены при следующем запуске (`sayad`, `saya disconnect`, `saya doctor`), `state/tun_backup.json` удалён; `saya0` удалён |
| L7 | `tun-split` (политики `all-except-listed`/`only-listed`) | Правила по PID через `/proc/net/tcp` + `/proc/<pid>/fd` работают: Direct-приложение видит IP провайдера, Tor-приложение — выход Tor; в TUI строка `[правило]` |
| L8 | `sudo scripts/start-sayad.sh` + `SAYA_SOCKET_DIR=/run/saya saya-tui --remote`, затем `saya connect --remote --work-mode tun` | Сокет `/run/saya/saya-daemon.sock` принадлежит UID пользователя (`0600`), каталог `/run/saya` — `0711 root:root`; клиент с другим UID отклоняется; root-демон видит данные пользователя (`SAYA_HOME`) и настраивает GSettings; TUI без root показывает статус/логи, TUN поднимается |
| L9 | `scripts/install-linux.sh --systemd` | `systemctl status saya-daemon@$(id -u)` активен; `/etc/saya-daemon/<uid>.env` создан; ярлык `Saya Client` в меню запускает TUI в терминале |
| L10 | `wireguard` и `shadowsocks` на Linux | WireGuard-клиент/Shadowsocks-клиент подключаются к локальным портам, трафик выходит через Tor; UDP-ассоциация отклоняется |
| L11 | Режимы Tor `direct`, `obfs4`, `snowflake`, `auto`, `custom` на Linux | Все доступные режимы подключаются, `lyrebird` наследует `torrc`, `auto` перебирает режимы |
| L12 | Аварийная очистка процессов | `saya disconnect` находит `tor`/`lyrebird` по `/proc` и завершает дерево (SIGTERM → SIGKILL), не трогая чужие процессы |

### Android (M8)

- **Android**: VpnService-подключение, выбор приложений (allowed/disallowed), сворачивание/перезапуск сервиса,
  отсутствие утечек при падении Tor, размер APK и разрешения.

## 5. CI (целевая схема)

- `windows-latest`: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --workspace`, сборка
  `saya-cli`/`saya-tui`.
- `ubuntu-latest`: `fmt`, `clippy`, `test` для платформенно-независимых crate-ов (без Windows-тестов).
- `cargo audit` / `cargo deny check` — отдельный job (или шаг) с допустимыми лицензиями из `SECURITY.md`.
- Сетевые тесты — не в обязательном CI; опционально по расписанию/вручную.
- Проверка отсутствия секретов: grep логов в тестах, запрет `unwrap()` на парсинге внешних данных (clippy
  `unwrap_used`/`expect_used` в парсерах — по договорённости).

## 6. Тестовые данные и фикстуры

- `tests/fixtures/torrc/*` — эталонные конфигурации по режимам.
- `tests/fixtures/moat/*.json` — ответы Moat API (`settings`, `builtin`).
- `tests/fixtures/bootstrap/*.txt` — ответы ControlPort (`PROGRESS`, `TAG`, `SUMMARY`, ошибки).
- `tests/fixtures/bridges/*.txt` — списки мостов для нормализации/фильтрации.
- Генераторы ключей/пакетов WireGuard и Shadowsocks — в тестах `saya-inbounds` (фиксированные seed для
  воспроизводимости, помечены как тестовые и никогда не используются в рантайме).

## 7. Критерии качества

- Все unit- и integration-тесты зелёные; `clippy -D warnings` без предупреждений.
- Ручная матрица Windows пройдена для текущего объёма (M1–M6) и приложена к релизу (галочки/протокол).
- Нет паник на некорректных сетевых пакетах (fuzz/проперти-тесты для DNS- и SS-парсеров).
- После аварийных сценариев (#3, #6, #7) сеть и настройки пользователя восстановлены.
