# План разработки Saya Client

Статус: **M0–M4 реализованы на уровне кода и автотестов; ручная матрица TUN/tun-split на Windows с правами
администратора остаётся обязательной (см. примечания в M3/M4)**.
Репозиторий: `D:\Saya-Client`. Референс поведения (только чтение): `C:\Users\Lecoo\Desktop\volya-free`.

## 1. Видение и цели

Saya Client — Rust-приложение для Windows (затем Linux и Android), которое запускает официальный Tor Expert
Bundle и предоставляет доступ к сети Tor через несколько локальных режимов:

- несколько **режимов работы** на выбор: обычный прокси, полный TUN-туннель, TUN с раздельным туннелированием по
  приложениям, WireGuard-совместимый вход, Shadowsocks-вход;
- **сплит-туннелирование по приложениям**: пользователь задаёт, каким программам идти через Tor, а каким —
  напрямую (или наоборот: через Tor идут только выбранные);
- управление из **TUI и CLI** в прототипе; GUI — после стабилизации ядра;
- сохранение проверенных механизмов Python-прототипа: скачивание и проверка Tor Bundle, мосты и Moat-кэш,
  ControlPort-мониторинг, автовосстановление, системный прокси Windows с резервным копированием.

### Зафиксированные решения

| Вопрос | Решение |
|---|---|
| Что такое «протоколы ВПН» | **Локальные входящие**: клиенты подключаются к Saya, исходящий трафик идёт через Tor. Свои серверы не нужны |
| Платформы | Сначала Windows 10/11 x64 (рабочий прототип), затем Linux, затем Android |
| Режимы MVP | `proxy`, `tun`, `tun-split` (по приложениям), `wireguard`, `shadowsocks` |
| Интерфейс прототипа | TUI (`ratatui`) + CLI; GUI позже |
| Транспорт до Tor | Tor Expert Bundle + прежние режимы мостов (`auto`/`fresh`/`snowflake`/`obfs4`/`direct`/`custom`) |
| Лицензия | MIT (существующий `LICENSE` сохраняется) |
| Python-прототип | Не портируется в репозиторий и не изменяется; используется как спецификация поведения |

### Не цели

- Собственная VPN-инфраструктура, серверы, аккаунты, подписки, реклама, телеметрия.
- Полноценный UDP/ICMP-туннель через Tor (Tor этого не умеет; см. ограничения в `PROTOCOLS.md`).
- Поддержка OpenVPN/VLESS/VMess/Trojan в первом MVP — только как кандидаты на следующие этапы.
- GUI и мобильные платформы до рабочего Windows-прототипа.

## 2. Этапы

Обозначения: `[ ]` — не начато, `[~]` — в работе, `[x]` — готово. Отметки обновляются по мере выполнения.

### M0. Документация и каркас workspace

- [x] Установить окружение: `rustup` (stable, MSVC), VS Build Tools (C++), Windows SDK, Git; проверить
      `rustc --version`, `cargo --version`. Установлено: Rust 1.100.1 `x86_64-pc-windows-msvc`, Git
      (`C:\Program Files\Git\cmd\git.exe`), VS Build Tools 2022 (`VC.Tools.x86.x64` 14.44) + Windows SDK
      10.0.26100.0. Для сборки из PowerShell без Developer Command Prompt запускайте `vcvars64.bat` (или
      `cargo` из Developer PowerShell): в обычном PATH есть несовместимый `link.exe` от coreutils.
- [x] Создать workspace `Cargo.toml` и crate-заготовки из `AGENTS.md` (без бизнес-логики).
- [x] Добавить `.gitignore`, `.gitattributes`, `rustfmt.toml`, `Cargo.lock` (закоммичен после первого
      успешного `cargo test`).
- [x] Проверить лицензию Wintun и зафиксировать решение (см. ниже и `SECURITY.md`).
- [x] Настроить локальные проверки: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test` — проходят
      (на этапе M0 — на заготовках; в M1 добавлены тесты `saya-core`).

**Решение по Wintun (2026-12-19):** используем официальный подписанный `wintun.dll` из архива
`wintun-0.14.1.zip` (wintun.net), SHA-256 архива
`07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`. Исходники Wintun — GPLv2, но **prebuilt
signed DLL** распространяются по отдельной более разрешительной лицензии из ZIP: их можно поставлять вместе с
приложением, использующим только API (`wintun.h`), без изменения/реверса/отдельной перепродажи. Планируется
положить `wintun.dll` (amd64) и `LICENSE-WINTUN.txt` в `assets/wintun/` (этап M3), проверять SHA-256 при сборке
и загружать DLL динамически. Исходники GPLv2 в проект не включаются.

**Критерий приёмки:** `cargo check --workspace` и `cargo test --workspace` проходят на пустых заготовках;
документы лежат в репозитории; решение по Wintun записано.

### M1. Ядро Tor (паритет с «Волей»)

- [x] `saya-core`: `AppPaths` (`%LOCALAPPDATA%\Saya`, `SAYA_HOME`), настройки по умолчанию, валидация
      (`sanitize`), атомарное сохранение `settings.json` (BOM-устойчивое чтение), typed events, константы.
      Реализовано в `crates/saya-core/src/{paths,settings,events,constants,mirrors,bridges,bypass,error}.rs`; 42 unit-теста.
- [x] `saya-tor` — загрузчик:
  - ручной каталог Tor, установленный bundle, выбор последней стабильной версии с зеркал;
  - зеркала из `config.py` (швеция, SourceForge, torproject, eff), прогресс, отмена;
  - проверка SHA-256 (подписанные суммы, fallback), безопасная распаковка tar.gz, атомарная установка в
    `bin/tor-<версия>`, маркер `install.json`;
  - чтение встроенных мостов из `pt_config.json` с запасными списками; фильтрация Snowflake от `rsc.cdn77.org`.
  Реализовано в `crates/saya-tor/src/{bundle,bridges,fresh,downloader}.rs`; 28 unit-тестов.
- [x] `saya-tor` — `torrc`:
  - `SocksPort`, `HTTPTunnelPort`, `ControlPort`, `CookieAuthentication 1`, `DataDirectory`, `GeoIP*`;
  - режимы `direct`, `obfs4`, `snowflake`, `custom`, `fresh`; `ClientTransportPlugin ... exec lyrebird.exe`;
  - разбор `upstream_proxy` (`socks5://`, `socks4a://`, `http://`, `https://`) в директивы Tor;
  - корректная запись путей с пробелами (8.3 short path / кавычки).
  Реализовано в `crates/saya-tor/src/torrc.rs`; 10 unit-тестов (всего в `saya-tor` 83).
- [x] `saya-tor` — supervisor:
  - выделение свободных портов (9150/9080/9151 + сдвиг), повтор при занятом порте;
  - запуск `tor.exe -f torrc` без окна, `state\tor.pid`, лог `logs\tor.log` с ротацией > 2 МБ;
  - очистка только своих зависших `tor.exe`/`lyrebird.exe` при старте и при ошибке data dir;
  - ControlPort: cookie-auth, `GETINFO status/bootstrap-phase`, парсинг `PROGRESS/TAG/SUMMARY`, таймауты
    bootstrap/stall по режимам, проверка реального открытия SOCKS-порта;
  - остановка: `SIGNAL SHUTDOWN` → ожидание → terminate → `taskkill /F /T` → kill.
  Реализовано в `crates/saya-tor/src/{pid,control,bootstrap,supervisor}.rs`.
- [x] Оркестрация режимов Tor:
  - фиксированные режимы и `auto`: `fresh` → `last_good_mode` → `snowflake` → `obfs4` → `direct`;
  - второй круг через локальный прокси (автопоиск типичных портов) или через заданный `upstream_proxy`;
  - кэш свежих мостов `cache\fresh_bridges.json` (TTL 12 ч, фоновое обновление через Moat API при возрасте
    > 15 мин, сброс при неудаче `fresh`).
  Реализовано в `crates/saya-tor/src/manager.rs`.
- [x] `saya-net`: SOCKS5-клиент, HTTPS через SOCKS5, проверка выходного IP (`check.torproject.org/api/ip`,
      `ipwho.is`, `ipinfo.io`, `api.ipify.org`), Moat API клиент, поиск локального прокси.
      Реализовано в `crates/saya-net/src/{ports,socks,http,check,moat,local_proxy}.rs`; 17 unit-тестов.
- [x] Автовосстановление: при неожиданном выходе `tor.exe` в состоянии `connected` — до 3 попыток за 15 минут
      с задержкой 1.5 с; отключаемо для CLI/скриптов.
      Реализовано в `crates/saya-tor/src/manager.rs` (`RecoveryLimiter`, claim-once обработка выхода).
- [x] `saya-platform` (Windows): системный прокси WinINET через реестр (`ProxyEnable`, `ProxyServer`,
      `ProxyOverride`, `AutoConfigURL`), резервная копия `state\proxy_backup.json`, восстановление, stale-restore
      при следующем запуске, список исключений (российские домены + локальные адреса + существующие исключения).
      Реализовано в `crates/saya-platform/src/{process,wininet}.rs`; 11 unit-тестов.
- [x] `saya-cli`: `connect` (режимы Tor, `--no-system-proxy`, таймаут, длительность), `status`, `disconnect`,
      `doctor` (самопроверка), `restore-proxy`, `--version`.
      Реализовано в `apps/saya-cli/src/main.rs` (clap 4 + ctrlc 3); 13 unit-тестов.
- [x] Тесты: torrc, нормализация мостов, порядок `auto`, парсинг Moat, настройки, парсинг bootstrap-ответов,
      backoff автовосстановления, выбор Snowflake-моста; сетевые тесты за флагом `SAYA_TEST_NETWORK=1`.

**Критерий приёмки:** на Windows 10/11 `saya-cli connect --tor-mode direct|obfs4|snowflake|auto` доводит Tor до
100%, проверка IP подтверждает `IsTor=true`, системный прокси включается и восстанавливается при отключении и
после аварийного завершения; unit-тесты зелёные.

### M2. Базовый TUI и режим `proxy`

- [x] Режим `proxy`: использовать `SocksPort` и `HTTPTunnelPort` запущенного Tor напрямую (по умолчанию
      `127.0.0.1:9150` и `127.0.0.1:9080`), без отдельного inbound-сервера; проверить CONNECT по IPv4/домену
      и переключение системного прокси из TUI.
      Реализовано в `saya-daemon` (guard системного прокси + событийная шина), `crates/saya-daemon/src/lib.rs`.
- [x] `saya-tui` (ratatui + crossterm):
  - главный экран: состояние, прогресс bootstrap, режим Tor, попытка, порты, выходной IP/страна, журнал;
  - экран выбора режима: `proxy`, `tun`, `tun-split`, `wireguard`, `shadowsocks` (недоступные до реализации
    помечены);
  - настройки Tor: режим мостов (`auto`/`snowflake`/`obfs4`/`direct`/`custom`), свои мосты, порты, системный
    прокси, вышестоящий прокси;
  - управление: подключиться/отключиться, смена режима, выход с корректной остановкой.
  Реализовано в `apps/saya-tui/src/{app,ui,main}.rs` (ratatui 0.29 + crossterm); 19 unit-тестов.
- [x] Событийная шина `saya-daemon` → TUI (без блокировки UI), горячие клавиши, предупреждения при ошибках.
  Реализовано: `SayaDaemon::subscribe` (fan-out `DaemonEvent`), неблокирующий `try_recv` в цикле TUI.

**Критерий приёмки:** приложение в TUI поднимает Tor и локальные SOCKS5/HTTP-прокси; браузер/`curl`,
направленные на них, выходят в интернет через Tor; TUI отображает прогресс и выходной IP.

### M3. Полный TUN-туннель (`tun`)

- [x] `saya-platform` (Windows): загрузка Wintun, создание адаптера `Saya`, настройка IPv4/DNS, маршруты
      `0.0.0.0/1` + `128.0.0.0/1` через TUN, блокировка IPv6 (маршруты в TUN + отбрасывание или отключение на
      адаптере), снимок исходного состояния `state\tun_backup.json`, guard-восстановление при любом выходе.
      Реализовано: `crates/saya-platform/src/{tun,wintun}.rs` — модель `TunBackup`, трейт `RouteBackend`,
      `apply_tun`/`restore_tun` с откатом, RAII-guard `TunGuard` (Drop + явный `restore`, бэкап сохраняется при
      ошибке восстановления), атомарный `state\tun_backup.json`, `recover_stale_tunnel`, `CommandRouteBackend`
      (`route`/`netsh`), IPv6 blackhole-маршруты `::/1` + `8000::/1` через адаптер (`all_tun_routes`,
      `netsh interface ipv6 add/delete route`); динамическая загрузка `wintun.dll` (`libloading`) с поиском
      кандидатов (`SAYA_WINTUN_DLL`, exe/cwd, `assets/wintun/amd64/`, `%SAYA_HOME%\bin`, System32),
      `locate_wintun_dll`/`locate_wintun_runtime`/`open_wintun_adapter`, детерминированный GUID, `WintunAdapter`
      (`WintunCreateAdapter`/`WintunStartSession`/`WintunReceivePacket`/`WintunSendPacket`, трейт `TunDevice`),
      `configure_adapter` (`netsh`), скрипт `scripts/fetch-wintun.ps1` (SHA-256 `0.14.1`), `assets/wintun/README.md`;
      27 unit-тестов. Адаптер подключён к netstack в `saya-daemon::tunnel::PlatformTunnel`: `WintunAdapter` →
      `configure_adapter` → `TunGuard` → поток `saya-tun` с `run_tunnel_with_port`; при остановке поток
      завершается, адаптер закрывается, маршруты/DNS восстанавливаются.
- [x] `saya-tunnel`: userspace TCP/IP-стек (`smoltcp`), виртуальный интерфейс, MTU и MSS-clamp, flow table,
      таймауты, backpressure, ограничение соединений.
      Реализовано: `crates/saya-tunnel/src/{fakeip,dns,flow,packet,relay,udp}.rs` — fake-IP пул `198.18.0.0/15` с
      LRU/TTL, DNS-кодек (A → fake-IP, AAAA → пустой `NOERROR`, прочие → `NOTIMP`), flow table (лимит,
      таймауты TCP/UDP), сборка/разбор IPv4/UDP с контрольными суммами (RFC 1071), MSS-clamp и парсер IPv4
      (отброс фрагментов/битых длин); `relay` — `CONNECT` в Tor SOCKS5 с `ATYP=DOMAIN` для fake-IP,
      двусторонний relay с полузакрытием и idle-таймаутом; `udp::handle_udp` — перехват UDP/53 на IP-уровне
      (ответ — fake-IP), остальной UDP и ICMP отбрасываются; `runtime.rs` — `TunnelEngine`/`run_tunnel`:
      `smoltcp 0.12` (0BSD) с `medium-ip` и AnyIP (`0.0.0.0/0` через адрес адаптера), MTU 1400/MSS-clamp,
      ограничение потоков через `FlowTable`, idle-таймаут, ограниченные буферы с backpressure; 49 unit-теста,
      включая сквозной TCP через мок-SOCKS5 (эхо + полузакрытие + RST при ошибке CONNECT).
- [x] TCP: приложение → TUN → стек → `CONNECT` в Tor SOCKS5 (с передачей домена для remote DNS); двусторонний
      relay с корректным полузакрытием.
      Реализовано в `crates/saya-tunnel/src/runtime.rs`: на SYN создаётся слушающий `smoltcp`-сокет, после
      handshake короткоживущий поток-коннектор открывает SOCKS5 `CONNECT` (`ATYP=DOMAIN` для fake-IP),
      неблокирующий двусторонний pump с backpressure, корректные FIN в обе стороны и RST при ошибке upstream.
- [x] DNS: встроенный перехватчик UDP/TCP 53 на виртуальном DNS-адресе; fake-IP пул `198.18.0.0/15`; таблица
      fake-IP ↔ домен; ответы A (AAAA — пустой/NXDOMAIN); при `CONNECT` на fake-IP домен передаётся в Tor для
      разрешения на выходном узле (без DNS-утечек).
      Реализовано: UDP/53 — `udp::handle_udp` в `TunnelEngine::feed`; TCP/53 к `10.66.0.53:53` — локальный
      DNS-over-TCP (`process_dns_stream`) в `runtime.rs`, без обращения к сети; A → fake-IP, AAAA → пустой
      `NOERROR`, прочие типы → `NOTIMP`.
- [x] UDP: DNS обрабатывается; остальной UDP отклоняется с понятной ошибкой/ICMP (или тихо отбрасывается —
      зафиксировать поведение); QUIC не поддерживается, браузеры откатываются на TCP.
      Поведение: неподдерживаемый UDP (включая QUIC/443) тихо отбрасывается в `TunnelEngine::feed`, пакеты не
      покидают TUN; зафиксировано в `docs/PROTOCOLS.md` (§2.2).
- [x] ICMP echo: не поддерживается (документировать).
      ICMP отбрасывается в `TunnelEngine::feed`; ограничение задокументировано в `docs/PROTOCOLS.md` (§2.2).
- [x] Восстановление после аварийного завершения: при старте проверять `tun_backup.json` и чистить маршруты/DNS.
      Реализовано: `TunGuard` (`crates/saya-platform/src/tun.rs`), `PlatformTunnel::recover_stale` вызывается в
      `SayaDaemon::with_backends` (старт TUI/CLI) с уведомлением в лог; `saya disconnect` и `saya doctor` также
      восстанавливают `tun_backup.json`; флаг `stale_tunnel_recovered` доступен фронтендам.
      Интеграция режима: `saya-daemon/src/tunnel.rs` (`TunnelBackend`/`TunnelHandle`/`PlatformTunnel`), daemon
      запускает туннель до публикации `Connected`, при ошибке запуска останавливает подключение и не публикует
      `Connected`; при автовосстановлении Tor и состоянии `Error` туннель остаётся fail-closed (маршруты активны,
      пакеты отбрасываются/соединения сбрасываются), при `Disconnecting`/`Idle` — восстанавливается. TUI: режим
      `tun` доступен в выборе режима, показывается предупреждение о правах администратора и `wintun.dll`. CLI:
      `saya connect --work-mode tun` (также `saya status` показывает резервную копию TUN, `saya disconnect`
      восстанавливает её). 17 unit-тестов `saya-daemon` (включая fake TUN backend: старт/стоп/fail-closed/
      stale-recovery/reconcile), 14 тестов CLI, 20 тестов TUI.

**Критерий приёмки:** при включённом `tun` браузер и обычные приложения выходят в интернет через Tor без
ручной настройки прокси; `dnsleaktest`/`browserleaks` не показывают DNS провайдера и IPv6-утечек; остановка TUI
или `Ctrl+C` возвращает маршруты; после kill процесса следующий запуск восстанавливает сеть.

**Примечание о проверке M3 (2026-12-19):** код собран, `cargo fmt --check`, `clippy -D warnings` и все
unit-тесты (включая сквозной TCP через мок-SOCKS5 и имитацию TUN) проходят. Ручная матрица `docs/TESTING.md`
(#4–#7) на реальном Windows с правами администратора, `wintun.dll` и сетью Tor в среде разработки не
выполнялась — её нужно пройти перед отметкой о готовности M3 к релизу.

### M4. Раздельное туннелирование по приложениям (`tun-split`)

- [x] `saya-platform` (Windows): определение PID по потоку — `GetExtendedTcpTable`/`GetExtendedUdpTable` для
      локального адреса:порта; кэш `flow → pid`; сопоставление процесса по полному пути exe (приоритет) и по
      имени (с предупреждением).
      Реализовано: `crates/saya-platform/src/flow_pid.rs` — `find_tcp_owner_pid` (точный 4-tuple, активные
      состояния приоритетнее TIME_WAIT/CLOSED, fallback на локальный адрес:порт и `0.0.0.0`),
      `find_udp_owner_pid`, `process_image_path` (`QueryFullProcessImageNameW`), `lookup_tcp_owner`/
      `lookup_udp_owner` → `FlowOwner { pid, path, name }`, чистые парсеры `parse_tcp_table`/`parse_udp_table`/
      `select_tcp_pid`/`select_udp_pid`, `decode_port`/`decode_addr`; 6 unit-тестов, включая реальный поиск
      собственного процесса по TCP/UDP-сокетам на Windows. Кэш `flow → pid` хранится в `Conn` до закрытия
      потока (в runtime).
- [x] Модель правил: `AppRule { path_or_name, action: Tor | Direct }`; две политики:
  - `all-except-listed` — все приложения через Tor, перечисленные (с `Direct`) идут напрямую;
  - `only-listed` — через Tor идут только перечисленные (с `Tor`/по умолчанию), остальные напрямую.
  - Отдельный режим `tun` эквивалентен «все через Tor, правил нет».
  - Реализовано: `crates/saya-tunnel/src/policy.rs` — `PolicyEngine::decide(Option<&FlowProcess>)`:
    `all-except-listed` → по умолчанию Tor, `only-listed` → Direct; path-правила приоритетнее name-правил,
    регистронезависимо и с нормализацией `\`/`/`; неизвестный PID/процесс без пути получает действие по
    умолчанию (никакой «дыры» в Direct); `RuleMatch`/`PolicyDecision`, предупреждение `has_name_rules`;
    7 unit-тестов. `PolicyEngine` подключён к runtime (`TunnelConfig::split_tunneling`), daemon передаёт
    `settings.split_tunneling` для `WorkMode::TunSplit` и пересобирает туннель при изменении правил/политики
    на лету; режим `tun-split` доступен в TUI и CLI (`--work-mode tun-split`).
- [x] Маршрутизация flow: для `Tor` — как в M3; для `Direct` — демон открывает прямое TCP-соединение и
      ретранслирует поток (DNS для direct-приложений разрешается системным резолвером напрямую); прямые
      соединения не попадают в Tor.
      Реализовано в `saya-tunnel/src/runtime.rs`: решение политики принимается на SYN (владелец потока —
      `FlowOwnerLookup`, по умолчанию `PlatformOwnerLookup` → `GetExtendedTcpTable`), кэшируется в `Conn` до
      закрытия потока; `RuleAction::Direct` запускает коннектор `open_direct_tunnel` (системный резолвер
      `ToSocketAddrs`, адреса из fake-IP диапазона отфильтровываются при наличии реальных, соединение идёт
      `TcpStream::connect_timeout` мимо Tor), `Tor` — `open_host_tunnel` в SOCKS5. При совпадении правила
      вызывается `RuleEventSink` (`process`, `action`), счётчики `connections_tor`/`connections_direct`/
      `rules_matched`. 4 новых сквозных теста: Direct-правило реально идёт на локальный echo-сервер и не
      трогает мок-SOCKS; неизвестный владелец в `all-except-listed` идёт через Tor (не в Direct); правило
      `Tor` в `only-listed` идёт через мок-SOCKS; неотмеченный процесс в `only-listed` идёт напрямую.
      **Важно для ручной проверки:** при активных маршрутах `0.0.0.0/1` + `128.0.0.0/1` прямые соединения
      самого Saya и трафик Tor тоже попадают в TUN, если не привязаны к физическому интерфейсу; вопрос обхода
      маршрутов TUN для собственных соединений (IP_UNICAST_IF/маршруты-исключения) требует проверки и
      доработки на реальном Windows (см. примечание в конце M3/TESTING).
- [x] TUI-экран «Приложения»: политика по умолчанию, список правил, добавление пути к exe (диалог ввода пути),
      удаление, переключение Tor/Direct, подсказка о рисках Direct.
      Реализовано в `apps/saya-tui/src/{app,ui}.rs`: экран `Apps` (клавиша `a` на главном экране), политика
      переключается `p`, правило добавляется по пути (`a` → диалог ввода → Enter; действие по умолчанию —
      противоположное политике), `Space`/`t` переключает Tor/Direct, `d`/`Delete` удаляет; отображаются
      предупреждения о рисках Direct и небезопасности name-правил; `DaemonEvent::RuleMatched` добавляет строку в
      журнал без доменов; при сохранении daemon сразу применяет новые правила. 26 тестов TUI.
- [x] CLI: `saya apps list|add|remove|policy`; события `RuleMatched` (без логирования доменов на info).
      Реализовано в `apps/saya-cli/src/main.rs`: `saya apps list`, `add <путь|имя> [--via tor|direct]
      [--by-name]`, `remove <путь|имя>`, `policy all-except-listed|only-listed`; предупреждения для Direct и
      `--by-name`, примечание о режиме `tun-split`; `add` обновляет существующее правило вместо дубликата;
      19 тестов CLI.
- [x] Тесты сопоставления правил, приоритета path > name, кэша PID, fallback при неизвестном PID (политика по
      умолчанию, не «дыра» в direct).
      Покрыто: `policy.rs` (7 тестов), `flow_pid.rs` (6 тестов, включая реальный поиск PID по сокетам),
      `runtime.rs` split-тесты (4 сквозных теста: Direct идёт на локальный echo в обход мок-SOCKS; неизвестный
      владелец → Tor; only-listed: правило Tor → мок-SOCKS, остальные → Direct; события/счётчики), тесты
      `saya-daemon` (передача политики, `RuleMatched`, перезапуск туннеля при смене правил), CLI/TUI.

**Критерий приёмки:** при политике `all-except-listed` приложение из списка Direct видит внешний IP
провайдера/напрямую, остальные — IP выхода Tor; при `only-listed` — наоборот; перезапуск TUI сохраняет правила
в `settings.json`.

**Примечание о проверке M4 (2026-12-19):** логика политики, PID-атрибуция и маршрутизация Direct/Tor покрыты
автотестами. Ручная матрица `docs/TESTING.md` (#8–#10) на реальном Windows с правами администратора и
`wintun.dll` не выполнялась. Дополнительно требуется решить/проверить обход маршрутов TUN для собственных
соединений Saya (Direct) и трафика Tor (см. примечание в M4 «Маршрутизация flow»): без привязки к физическому
интерфейсу они могут возвращаться в TUN-адаптер.

### M5. VPN-входы: WireGuard и Shadowsocks

- [x] WireGuard-вход (`saya-inbounds::wireguard`):
  - оценка и подключение криптобиблиотеки (например, `boringtun` — проверить лицензию; иначе
    `x25519-dalek` + `chacha20poly1305` + `blake2`);
  - генерация пары ключей сервера, опциональный pre-shared key, peer-таблица (один или несколько клиентов);
  - UDP-слушатель (listener) по умолчанию `127.0.0.1:51820`, handshake/keepalive, decap IPv4-пакетов;
  - внутренний виртуальный адрес клиента (например, `10.66.66.2/32`), DNS внутри туннеля, MTU 1380–1420;
  - IP-пакеты → userspace-стек → Tor SOCKS5 (TCP), DNS через fake-IP/DNS-перехватчик, UDP не-DNS отбрасывается;
  - экспорт клиентского конфига `wg-saya.conf` (Endpoint, PublicKey, AllowedIPs=0.0.0.0/0, DNS, MTU,
    PersistentKeepalive=25);
  - TUI/CLI экран/команда `wireguard`, показ конфига/ключа только по действию пользователя.
  - Прогресс (2026-12-19): `saya-inbounds/src/wireguard.rs` — `boringtun 0.7` (BSD-3-Clause, принят как
    криптобиблиотека WG), UDP-слушатель (loopback по умолчанию; LAN только с ключом клиента), peer-таблица
    (до `MAX_PEERS`, один ключ клиента), handshake/keepalive, decap IPv4 → `saya_tunnel::TunnelEngine`
    (TCP → Tor SOCKS5, DNS fake-IP, прочий UDP/ICMP/IPv6 drop), инкапсуляция ответов; ключи сервера/клиента и
    PSK генерируются в `state/inbounds.json` (`boringtun::x25519`); экспорт `wg-saya.conf`
    (`wireguard_client_config`: Address 10.66.66.2/32, DNS 10.66.66.1, AllowedIPs 0.0.0.0/0,
    PersistentKeepalive=25, MTU из настроек). Daemon: `start_wireguard` на `Connected`, `InboundKind::Wireguard`;
    CLI: `saya connect --work-mode wireguard`, `saya wireguard [--out wg-saya.conf]`. 3 теста `saya-inbounds`
    (экспорт конфига без server private key, отказ LAN без ключа, реальный handshake с boringtun-клиентом по
    UDP). Осталось: TUI-экран конфига WireGuard и сквозной тест TCP через handshake.
- [x] Shadowsocks-вход (`saya-inbounds::shadowsocks`):
  - AEAD `aes-256-gcm` и `chacha20-ietf-poly1305` (при поддержке библиотеки — `2022-blake3-aes-256-gcm`);
  - TCP-слушатель (listener) по умолчанию `127.0.0.1:8388`, пароль/ключ, разбор target (IPv4/domain/IPv6), TCP CONNECT в
    Tor SOCKS5 (домен — на разрешение Tor); UDP ASSOCIATE не поддерживается (корректный отказ);
  - экспорт `ss://` URI и JSON-профиля для Clash/sing-box/v2rayN;
  - TUI/CLI экран/команда `shadowsocks`.
  - Прогресс (2026-12-19): `saya-inbounds/src/{shadowsocks,secrets}.rs` — AEAD `aes-256-gcm` и
    `chacha20-ietf-poly1305` (legacy AEAD: EVP_BytesToKey MD5 → HKDF-SHA1 → чанки), TCP-слушатель
    (loopback по умолчанию; LAN только с непустым паролем), разбор target IPv4/domain/IPv6, `CONNECT` в Tor
    SOCKS5 с сохранением домена, лимит `DEFAULT_MAX_CONNECTIONS = 256`, счётчики, статус-колбэк; UDP ASSOCIATE
    не поддерживается (`UDP_ASSOCIATE_SUPPORTED = false`, UDP-сокет не открывается); секреты в
    `state/inbounds.json` (генерация пароля, best-effort ACL `icacls`, DPAPI — M6); экспорт `ss://` URI и
    JSON-профиля (Clash/sing-box, `udp:false`). Daemon запускает inbound на `Connected` до публикации события и
    останавливает на `Disconnecting`/`Idle`, транслирует `DaemonEvent::InboundStatus`; CLI:
    `saya connect --work-mode shadowsocks`, `saya shadowsocks [--json] [--out FILE]` (секрет только по явной
    команде), TUI: режим доступен в выборе, статусы inbound пишутся в журнал. 7 тестов `saya-inbounds`
    (включая сквозной TCP через мок-SOCKS5 с проверкой домена) + тест daemon. Осталось по пункту: отдельный
    TUI-экран экспорта конфига, событие статуса WireGuard/общий трейт `Inbound` (следующий пункт M5).
- [x] Общее: события статуса inbounds, счётчики подключений (без адресов назначения), лимиты, запрет запуска
      LAN-режима без аутентификации.
      Реализовано: `saya_inbounds::Inbound` (kind/start/stop) для Shadowsocks и WireGuard; `DaemonEvent::InboundStatus`
      для обоих входов; счётчики подключений без адресов/доменов; лимиты (SS 256 TCP-соединений, WG 8 пиров);
      LAN запрещён без пароля (SS) / ключа клиента (WG); TUI пишет статусы inbound в журнал, экспорт конфигов —
      явными CLI-командами `saya shadowsocks` / `saya wireguard`.

**Критерий приёмки:** официальный WireGuard-клиент (или `wg-quick` на тестовой машине/второй ОС) подключается к
Saya и выходит в интернет через Tor (проверка IP/`IsTor`); `sing-box`/`v2rayN`/Shadowsocks-клиент подключается по
Shadowsocks и также выходит через Tor; TCP-сайты открываются, неподдерживаемый UDP не ломает соединение.

### M6. Усиление, упаковка, привилегии

- [x] Разделение на привилегированный `sayad` (Windows service/helper: TUN, маршруты, системный прокси,
      реестр) и непривилегированный TUI/CLI; IPC через named pipe с ACL текущего пользователя и проверкой
      токена/сеанса; single-instance lock.
      Реализовано: `apps/sayad` (IPC-сервер, запуск хелпера с UAC через `scripts/start-sayad.ps1`),
      `saya-platform/src/pipe.rs` (named pipe с DACL `SY/BA/OW`, проверка PID клиента через
      `GetNamedPipeClientProcessId` + `process_alive`), `saya-ipc` (протокол Request/Response/Event +
      StatusPayload/RefreshIp), `saya-daemon::remote::{RemoteClient,DaemonClient}` (потоковый IPC-клиент с
      событиями, кэшем состояния/настроек/портов), TUI `--remote`/`SAYA_REMOTE=1` и CLI `saya connect --remote`
      работают через `sayad`; single-instance lock (sayad/локальные TUI/CLI).
- [x] Хранение секретов: DPAPI для ключей/паролей в `state\`, ограниченный ACL; ротация логов; отладочный
      уровень только по явному флагу с предупреждением.
      Реализовано: DPAPI (`state/inbounds.json` шифруется, ACL через `icacls`), ротация `logs/tor.log` (>2 МБ,
      M1), отладочный вывод CLI только по `-v/--verbose`, секреты не логируются и не возвращаются в IPC.
      Сделано: `saya-platform/src/dpapi.rs` (`protect`/`unprotect`, DPAPI текущего пользователя, тесты
      roundtrip/tamper), `state/inbounds.json` шифруется DPAPI на Windows (`SAYA-DPAPI-V1` + base64) с
      ограничением ACL через `icacls`; `saya-platform/src/single_instance.rs` (named mutex
      `Local\SayaClientSingleInstance`); `saya-ipc` — протокол запросов/ответов/событий с length-prefixed JSON
      кадрами и тестами; `scripts/build-release.ps1` (portable zip), `deny.toml`. Осталось: транспорт named pipe
      в `saya-platform` (сделано: `pipe.rs` — `CreateNamedPipeW` с DACL `SY/BA/OW`, `connect`, тест roundtrip) и
      бинарь `apps/sayad` (IPC-сервер: Accept loop, запросы Connect/Disconnect/Status/UpdateSettings/Shutdown,
      трансляция событий всем клиентам; `cargo build -p sayad`), `cargo audit`/CI. Single-instance lock уже подключён в
      `saya-tui` и `saya connect` (второй экземпляр получает понятное сообщение и завершается).
- [x] Устойчивость: восстановление после kill/питания для прокси и маршрутов, повторные попытки, понятные
      сообщения об ошибках, отмена всех операций.
      Реализовано: guard-объекты и stale-restore системного прокси (`proxy_backup.json`, M1) и TUN
      (`TunGuard`/`tun_backup.json`, M3, восстановление при старте TUI/CLI/`saya disconnect`/`saya doctor`);
      автовосстановление Tor (3 попытки/15 мин), перебор режимов/портов, отмена загрузки/подключения, таймауты;
      fail-closed для TUN при падении Tor; понятные ошибки без секретов; single-instance lock.
- [x] Поставка: портативный zip и/или установщик, автозапуск (опционально), подпись бинарников (если доступна),
      инструкция по SmartScreen, `cargo audit`/`cargo deny`, проверка лицензий зависимостей.
      Реализовано: `scripts/build-release.ps1` (portable zip с `saya.exe`, `saya-tui.exe`, `sayad.exe`,
      `wintun.dll` при наличии), `scripts/install.ps1` (установка в `%LOCALAPPDATA%\Saya\app`), `deny.toml`,
      CI (Windows fmt/clippy/test/release, Linux check, шаг `cargo deny`/`cargo audit` — опционально),
      инструкция SmartScreen в README, лицензии в `docs/THIRD_PARTY.md`. Автозапуск и подпись — опционально и
      не требуются без сертификата.
- [x] Финальное обновление `README.md`, скриншоты/демо TUI (текстом), `docs/`.
      README дополнен разделами про `sayad`/IPC, текстовым демо TUI и SmartScreen; `docs/` актуализированы
      (PLAN, ARCHITECTURE, PROTOCOLS, TESTING, THIRD_PARTY, SECURITY, ANDROID).

**Критерий приёмки:** TUI можно запускать без прав администратора (режим `proxy`), а TUN/системный прокси
включаются через `sayad` с одним UAC-запросом; секреты не видны в логах; упакованная сборка проходит матрицу
`TESTING.md`.

### M7. Адаптация под Linux

- [~] `saya-platform` (Linux): TUN через `/dev/net/tun` (crate `tun` или прямой ioctl), маршруты/правила через
      netlink (`rtnetlink`), DNS через `resolv.conf`/`systemd-resolved` с резервной копией, системный прокси
      (GSettings/переменные окружения — по согласованию), PID-таблицы через `/proc/net/*` + `/proc/<pid>/fd`.
      Сделано: `saya-platform/src/linux.rs` — `LinuxTun` (`TUNSETIFF`, `IFF_TUN|IFF_NO_PI`, `poll`/`read`/`write`),
      `LinuxRouteBackend` (`ip route`, `ip -6 route`, `/etc/resolv.conf`), чистые парсеры/рендер `resolv.conf`,
      `mask_to_prefix` и `/proc/net/tcp|udp` с выбором inode потока; `flow_pid.rs` — Linux-поиск PID по inode
      через `/proc/<pid>/fd`; daemon подключает `PlatformTunnel` на Linux (`LinuxTun` + guard + `run_tunnel_with_options`).
      Весь workspace проходит `cargo clippy --all-targets` и под цель `x86_64-unknown-linux-gnu` (кросс-проверка).
      Также сделано: `configure_link` (`ip addr replace`/`ip link set dev ... mtu ... up`) и ветка
      `configure_adapter` на Linux; `LinuxRouteBackend` ставит маршруты on-link через `dev <iface>` (IPv4 и IPv6),
      `linux_tun_routes("saya0")` добавляет 4 маршрута (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`) с именем
      интерфейса в `gateway`; daemon `PlatformTunnel` на Linux открывает `LinuxTun::open(LINUX_TUN_NAME)`,
      настраивает адрес/MTU (`TUN_IPV4_ADDRESS/24`, `TUN_MTU`) до `TunGuard::apply` с адаптером `saya0`.
      Процессы: `/proc`-обнаружение `tor`/`lyrebird` (`list_tor_processes`), `terminate_process` (SIGTERM) и
      `kill_process_tree` (SIGKILL, потомки через `/proc/<pid>/stat` раньше родителя). DNS: если `resolvectl status`
      успешен (`systemd-resolved`), серверы ставятся per-link (`resolvectl dns saya0 …` + `domain saya0 ~.`,
      сброс — `resolvectl revert`), симлинк `/etc/resolv.conf` не трогается; иначе — прямая запись
      `/etc/resolv.conf`, при этом `TunBackup.original_dns_raw` сохраняет исходный файл целиком (search/options/
      комментарии) и восстанавливает его дословно (`snapshot_dns_raw`/`restore_dns_raw`, обратная совместимость
      JSON). Tor Bundle на Linux: имена бинарников платформенные (`TOR_EXE_FILE`/`LYREBIRD_EXE_FILE` —
      `tor`/`lyrebird` против `tor.exe`/`lyrebird.exe`) в `bundle.rs`/`pid.rs`/`torrc.rs`/`downloader.rs`;
      `saya-core::mirrors` выбирает артефакт `tor-expert-bundle-linux-x86_64-<ver>.tar.gz` и закреплённый
      SHA-256 для Linux x86_64 16.0.4 (`pinned_tor_sha256()`, `artifact_name_for()`). CI Linux-джоба теперь
      запускает тесты `saya-core`, `saya-ipc`, `saya-platform` (включая Unix-сокет/`flock`) и `saya-tor`.
      Системный прокси на Linux: GNOME GSettings (`gsettings`; схемы `org.gnome.system.proxy[.http|.https|.socks]`) —
      `is_supported()` на Linux проверяет доступность схемы, `enable_system_proxy` сохраняет снимок ключей
      (`mode`, `autoconfig-url`, `use-same-proxy`, `ignore-hosts`, host/port HTTP/HTTPS/SOCKS) в
      `state/proxy_backup.json` и включает `mode=manual` с `127.0.0.1:<http>/<socks>`; `ignore-hosts` дополняется
      `gsettings_bypass()` (`*.ru` → `.ru`, `10.*` → `10.0.0.0/8` и т.п.); `restore_system_proxy` возвращает
      исходные ключи (при ошибке запись бэкапа сохраняется, битый бэкап удаляется). Чистые парсеры/рендер
      GVariant (`parse_gsettings_string`, `parse_gsettings_u16`, `parse_gsettings_strv`, `format_gsettings_strv`)
      и `gsettings_manual_snapshot` тестируются на всех платформах; `saya doctor`/UI учитывают Linux
      (`/dev/net/tun`, GSettings). Переменные окружения (`ALL_PROXY` и т.п.) не задаются глобально — только
      документация для ручного использования.
      Осталось: netlink/`rtnetlink` вместо CLI `ip`, ручная проверка на Linux.
- [ ] `saya-daemon` как systemd-сервис (или пользовательский процесс с `CAP_NET_ADMIN`/polkit), IPC через
      Unix-сокет с правами пользователя.
      Начато: транспорт `saya-platform/src/pipe.rs` (`IpcConnection`) — на Unix это Unix-domain сокет в
      `$SAYA_SOCKET_DIR` → `$XDG_RUNTIME_DIR/saya` → `<tmp>/saya-<uid>`, каталог `0700`, сокет `0600`, stale-сокет
      заменяется только если это socket, проверка клиента через `SO_PEERCRED` (тот же euid; для root-демона —
      `SAYA_ALLOW_UID`), `sayad`/`RemoteClient` используют общий транспорт (`\\.\pipe\saya-daemon` на Windows,
      `saya-daemon.sock`/`saya-daemon-events.sock` на Unix); 3 unit-теста Unix-транспорта (roundtrip+credential,
      права, stale/regular file) идут в CI на Ubuntu. Также сделано: `flock`-блокировка
      `single-instance.lock` в каталоге сокетов для `SingleInstanceGuard` на Unix (второй `sayad`/TUI получает
      «другой экземпляр Saya уже запущен»), Linux process helpers (`list_tor_processes`/`terminate_process`/
      `kill_process_tree`).
      Сделано: systemd-шаблон `packaging/systemd/saya-daemon@.service` (root-демон на UID `%i`,
      `SAYA_SOCKET_DIR=/run/saya`, `SAYA_ALLOW_UID=%i`, `EnvironmentFile=/etc/saya-daemon/%i.env` с
      `SAYA_HOME`/`HOME`/`XDG_RUNTIME_DIR`/`DBUS_SESSION_BUS_ADDRESS`), `scripts/start-sayad.sh` (разовый
      `sudo env ...`), `scripts/install-linux.sh` (user-local в `~/.local/share/Saya/app` + symlink/ярлык, либо
      `--systemd` в `/usr/local/lib/saya` + `/usr/local/bin` + `/etc/saya-daemon` + `systemctl enable --now`).
      Для root-демона Unix-сокеты: при `euid=0` и `SAYA_ALLOW_UID` каталог сокетов `0711`, сокеты после bind
      получают chown на разрешённый UID (права остаются `0600`), `SO_PEERCRED` пускает только этот UID; без
      `SAYA_ALLOW_UID` — `0700`. Осталось: ручная проверка на Linux.
- [~] Пакетирование (deb/AppImage или статическая сборка), запуск TUI в Linux-терминале.
      Сделано: `scripts/build-release-linux.sh` — `dist/Saya-Client-linux-x64.tar.gz` (бинари `saya`, `saya-tui`,
      `sayad`, `start-sayad.sh`, systemd unit, `.desktop`) и `.deb` (`saya-client_<version>_amd64.deb`) при
      наличии `dpkg-deb`; `packaging/saya-tui.desktop` (`Terminal=true`) ставится в
      `~/.local/share/applications` или `/usr/share/applications`. Осталось: AppImage/статическая сборка,
      проверка на реальном Linux.
- [ ] Проверка всех режимов M1–M5 на Linux; обновление документации (README — раздел «Linux (M7)»,
      TESTING.md — ручная матрица Linux, SECURITY.md — root-демон и сокеты).

**Критерий приёмки:** на Linux (x86_64) работают `proxy`, `tun`, `tun-split`, `wireguard`, `shadowsocks`;
маршруты и DNS восстанавливаются после остановки и аварийного завершения.

### M8. Адаптация под Android

- [x] Оболочка на Kotlin/Compose с `VpnService`: TUN-дескриптор (`ParcelFileDescriptor.detachFd`) передаётся в
      Rust-ядро; разрешение VPN, foreground service (`specialUse`, уведомление с кнопкой «Отключить»), красно-чёрный
      UI, статус и журнал. Детали — `docs/ANDROID.md`.
- [x] Раздельное туннелирование средствами Android: в режиме «Выбранные» — `VpnService.Builder.addAllowedApplication`
      для отмеченных в UI приложений (Saya не в списке, её сокеты Arti идут мимо TUN); в режиме «Все приложения» —
      `addDisallowedApplication` для самого Saya. Смешивать allowed- и disallowed-списки Android запрещает.
- [x] Интеграция Rust-ядра через JNI (`crates/saya-mobile` → `libsaya_mobile.so`); собраны `arm64-v8a` и `x86_64`
      (UniFFI не использовался — выбран прямой JNI).
- [~] Tor для Android: **отклонение от плана** — вместо собственной сборки `tor` встроен Arti 0.49
      (pure Rust, `rustls`, `pt-client`) с loopback SOCKS5. **Мосты и PT поддержаны**: `tor-ptmgr` запускает
      встроенный `lyrebird` (`obfs4`/`snowflake`/`webtunnel`/`meeklite`) и vanilla-мосты; в UI есть режим
      «Мосты (PT)» и поле строк `Bridge ...`, по умолчанию — Snowflake. Автополучения строк мостов (Moat API)
      нет. Причины и лицензии — `docs/ANDROID.md`, `docs/THIRD_PARTY.md`.
- [x] Bootstrap Arti с прогрессом (`bootstrap_events`: проценты и причина блокировки) и жёстким таймаутом 120 с
      (180 с для мостов/PT);
      ошибки bootstrap/bind/runtime не перезаписываются статусом `idle`, panic фонового потока перехватывается и
      показывается как ошибка. Это устраняет «вечное подключение к Tor» при заблокированном/молчащем Tor-трафике.
- [~] Inbounds `proxy`/`shadowsocks`/`wireguard` на Android: реализован только `proxy` (loopback SOCKS5 через Arti),
      уведомления и журнал; `shadowsocks`/`wireguard` inbounds не портированы; IPv6, UDP кроме DNS и ICMP
      отбрасываются (fail-closed).
- [x] Собран debug APK `dist/android/saya-client-android-debug.apk` (Kotlin/Compose + JNI-ядро).
- [~] Проверка критерия приёмки на реальном устройстве/эмуляторе не выполнялась (в среде сборки нет adb/эмулятора):
      подтверждены только сборка и упаковка APK, ручной runtime-тест VPN/Tor/per-app split — следующий шаг.

**Критерий приёмки:** на тестовом Android-устройстве VPN-подключение через Saya поднимает Tor, трафик выбранных
приложений идёт через Tor (или исключённых — напрямую); приложение переживает сворачивание/перезапуск сервиса.

### После MVP (кандидаты)

- OpenVPN-совместимый вход (TCP-транспорт; сложность высокая — оценить после WireGuard/Shadowsocks).
- VLESS/VMess/Trojan входы для совместимости с v2rayN/Nekoray/Clash/sing-box.
- GUI (egui/eframe или Tauri) поверх `saya-ipc`.
- Дополнительные мосты и улучшение авто-перебора; кэш свежих мостов с разными странами.
- Split tunneling для WireGuard/Shadowsocks по правилам назначения (domain/IP/CIDR), а не по процессу.

## 3. Риски и меры

| Риск | Влияние | Мера |
|---|---|---|
| Лицензия Wintun (GPL-совместимость с MIT не подтверждена) | Нельзя поставлять `wintun.dll` в MIT-репозитории без решения | Проверить лицензию в M0; варианты: загрузка Wintun отдельно с согласием пользователя, коммерческая лицензия, либо альтернативный TUN-слой; зафиксировать в `SECURITY.md` |
| Tor не поддерживает UDP/ICMP | WireGuard/OpenVPN-клиенты ожидают полноценный IP | Документировать; DNS обрабатывать, остальной UDP отклонять; тестировать поведение клиентов |
| Сложность userspace TCP/IP и fake-IP DNS | Баги, утечки, зависания | Использовать проверенные `smoltcp`/`ipstack`; этапные тесты с эмуляцией пакетов; ограничить MVP IPv4 TCP+DNS |
| Per-app routing по PID | Гонки для короткоживущих соединений, неверная атрибуция | Кэш `flow→pid`, повторная проверка, безопасная политика по умолчанию, интеграционные тесты с реальными приложениями |
| Привилегии и безопасность IPC | Локальное повышение прав | Минимальные привилегии, ACL named pipe, токен сеанса, отсутствие сетевого IPC, аудит `unsafe` |
| Блокировки Tor/мостов провайдером | Подключение не удаётся | Сохранить перебор режимов, Moat-кэш, локальный/вышестоящий прокси, понятные подсказки |
| Скорость Tor | Ощущение «медленного VPN» | Честные ожидания в README; оптимизация буферов; не обещать высокую скорость |
| Зависимости и их лицензии | Юридические/сборочные проблемы | `cargo deny`/`cargo audit`, проверка лицензий до добавления, `Cargo.lock` в репозитории |
| Отсутствие Rust/Git в текущем окружении | Блокирует старт M0 | Установить инструменты первым шагом M0 |

## 4. Открытые вопросы (решить по ходу)

1. Wintun: источник поставки и лицензия (M0).
2. Криптобиблиотека WireGuard: `boringtun` или собственная сборка на примитивах (M5).
3. Библиотека Shadowsocks: `shadowsocks`/`shadowsocks-crypto` или собственная AEAD-реализация (M5).
4. Нужен ли OpenVPN-вход и в каком приоритете (после M5).
5. Tor-бинарники для Android и способ интеграции (M8). Решение зафиксировано в `docs/ANDROID.md`: собственная
   сборка официальных `tor`/`lyrebird` под Android ABI + UniFFI-ядро и `VpnService`-оболочка.
6. GUI: egui или Tauri (после M6).
7. Нужно ли шифрование всех настроек через DPAPI или только секретов inbounds (M6).

## 5. Общий критерий готовности Windows-прототипа (M0–M6)

- Все пять режимов (`proxy`, `tun`, `tun-split`, `wireguard`, `shadowsocks`) запускаются из TUI и CLI.
- Split tunneling проверен на реальных приложениях в обеих политиках.
- Утечки DNS/IPv6 отсутствуют в TUN-режиме; аварийное завершение не ломает сеть.
- `cargo fmt`, `cargo clippy -D warnings`, `cargo test` и ручная матрица `docs/TESTING.md` пройдены.
- Документация (`README.md`, `docs/*`) актуальна; секреты не попадают в логи.
