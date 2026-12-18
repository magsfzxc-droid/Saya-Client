# AGENTS.md — Saya Client

Руководство для AI-агентов и разработчиков репозитория **Saya Client** (`D:\Saya-Client`).
Читай этот файл целиком перед любыми изменениями. Документы в `docs/` — источник истины по архитектуре и плану.

## 1. Что за проект

Saya Client — бесплатный клиент на **Rust** для Windows (в перспективе Linux и Android), который сохраняет
основную идею Python-прототипа «Воля»: запуск и управление официальным **Tor Expert Bundle** и проксирование
трафика через сеть Tor. Своих серверов у проекта нет.

Поверх Tor добавляется слой локальных «VPN-режимов» (входящие туннели/прокси, клиенты подключаются к самой
программе) и **раздельное туннелирование по приложениям** (split tunneling):

- `proxy` — локальный SOCKS5 + HTTP CONNECT (по желанию — системный прокси Windows);
- `tun` — полный системный TUN-туннель через Wintun (весь IPv4-трафик приложений → Tor);
- `tun-split` — TUN + правила для приложений: кому идти через Tor, а кому напрямую;
- `wireguard` — WireGuard-совместимый входящий сервер (клиент WireGuard → Saya → Tor);
- `shadowsocks` — Shadowsocks AEAD входящий сервер (клиент Shadowsocks/Clash/sing-box → Saya → Tor).

Транспорт до сети Tor (мосты) остаётся прежним: `auto` (fresh → last_good → snowflake → obfs4 → direct),
`snowflake`, `obfs4`, `direct`, `custom`; свежие мосты запрашиваются у Moat API через уже работающий Tor.

Референс поведения — Python-проект `C:\Users\Lecoo\Desktop\volya-free` (только чтение, **не** часть нового
репозитория и не место для правок). Оттуда переносятся идея и проверенные инварианты, но не код строка-в-строку.

## 2. Целевые платформы

1. **Windows 10/11 x86_64** — первый приоритет, рабочий прототип.
2. **Linux** — после стабильного Windows-прототипа.
3. **Android** — после Linux (VpnService-оболочка, отдельный этап).

Ядро (`saya-core`, `saya-tor`, `saya-net`, `saya-inbounds`, логика маршрутизации) должно быть платформенно-
независимым. Все ОС-зависимые вызовы (WinINET/реестр, Wintun, таблицы процессов, маршруты, DNS) — только в
`saya-platform` за `#[cfg(windows)]` / `#[cfg(unix)]`.

## 3. Карта репозитория (целевая)

```
D:\Saya-Client\
├─ Cargo.toml                  # workspace
├─ Cargo.lock                  # коммитится
├─ AGENTS.md
├─ README.md
├─ LICENSE                     # MIT, (c) 2026 zxCo1L — сохранить
├─ docs\
│  ├─ PLAN.md                  # план, этапы, критерии приёмки
│  ├─ ARCHITECTURE.md          # архитектура, crate-и, потоки данных
│  ├─ PROTOCOLS.md             # режимы, протоколы, split tunneling
│  ├─ SECURITY.md              # модель угроз и правила безопасности
│  └─ TESTING.md               # стратегия и матрица тестов
├─ crates\
│  ├─ saya-core\               # модели, настройки, пути, ошибки, события
│  ├─ saya-tor\                # загрузка/проверка Tor Bundle, torrc, supervisor, ControlPort, мосты
│  ├─ saya-net\                # SOCKS5/HTTP-клиенты, порты, проверка IP, поиск локального прокси
│  ├─ saya-tunnel\             # userspace TCP/IP (smoltcp), TUN, fake-IP DNS, flow table, policy routing
│  ├─ saya-inbounds\           # WireGuard, Shadowsocks (позже OpenVPN и др.); proxy = порты Tor
│  ├─ saya-platform\           # Windows API (прокси, Wintun, маршруты, PID-таблицы), позже Linux/Android
│  ├─ saya-daemon\             # оркестратор, state machine, события, IPC-контракт
│  └─ saya-ipc\                # (этап 6) протокол и транспорт «daemon ↔ frontend»
├─ apps\
│  ├─ saya-cli\                # CLI: connect/status/doctor/export/...
│  └─ saya-tui\                # TUI на ratatui: режимы, split tunneling, настройки, логи
└─ tests\                      # общие интеграционные/сетевые тесты
```

Зависимости направлены строго «внутрь»: `apps/*` → `saya-daemon` / `saya-ipc` → `saya-inbounds` / `saya-tunnel`
→ `saya-tor` / `saya-net` / `saya-platform` → `saya-core`. Прикладные crate-и не запускают `tor.exe` и не лезут
в реестр напрямую.

## 4. Команды (после появления workspace)

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo build --release -p saya-cli -p saya-tui
cargo run -p saya-cli -- --help
cargo run -p saya-cli -- doctor
cargo run -p saya-tui
```

Сетевые тесты (скачивание Tor, реальное подключение) по умолчанию пропускаются и включаются явно:
`$env:SAYA_TEST_NETWORK = "1"; cargo test --workspace -- --ignored` (см. `docs/TESTING.md`).

Окружение для Windows-разработки (поставить до начала M0): `rustup` (stable, target `x86_64-pc-windows-msvc`),
Visual Studio Build Tools с компонентом «Desktop development with C++» и Windows SDK, Git. Проверка:
`rustc --version`, `cargo --version`.

## 5. Обязательные правила

### Tor и целостность
- Скачанный Tor Expert Bundle **никогда** не запускается без проверки SHA-256 (по возможности — подписанных
  `sha256sums-signed-build.txt` с зеркала; при недоступности суммы — режим предупреждения, как в прототипе).
- Распаковка только безопасная (без path traversal и абсолютных путей), установка атомарная через staging.
- `tor.exe` и `lyrebird.exe` запускаются только из доверенного каталога `%SAYA_HOME%\bin\tor-<версия>` или
  явно выбранного пользователем каталога Tor.
- PID запущенного Tor сохраняется в `state\tor.pid`; при старте и перед подключением чистятся только **свои**
  зависшие процессы (по PID-файлу и каталогу `bin`), чужие Tor Browser/экземпляры не трогать.
- ControlPort слушает только `127.0.0.1`, аутентификация — cookie-файл. SOCKS/HTTP-порты Tor — только loopback.
- Секреты и содержимое `control_auth_cookie` не логируются.

### Сеть и default-deny
- Все входящие прокси/туннели по умолчанию слушают только `127.0.0.1`. Режим LAN (`0.0.0.0`) — только по
  явному включению пользователем и только с аутентификацией (пароль Shadowsocks, ключи WireGuard).
- Никаких утечек DNS и IPv6: при TUN-режиме DNS идёт через Tor (fake-IP/DNSPort), IPv6 либо заворачивается и
  блокируется, либо явно отключается с предупреждением. Непроверенный трафик не должен «падать» в direct.
- Для split tunneling «напрямую» разрешён только явным правилам; по умолчанию весь трафик идёт через Tor.
- Системный прокси, маршруты и DNS-настройки изменяются только через guard-объекты с резервной копией и
  восстанавливаются при любом выходе (включая ошибки/панику); при следующем старте выполняется stale-restore.

### Безопасность и приватность
- Не логировать посещённые сайты, домены и IP назначения на уровне `info`; отладочные логи — только по явному
  запросу. Ключи WireGuard/Shadowsocks и пароли никогда не попадают в логи и в тексты ошибок.
- Ключи и секреты хранятся в `%SAYA_HOME%\state\` с ограниченным ACL; для Windows — шифрование через DPAPI
  (или явно задокументированное решение). Клиентские конфиги экспортируются только по действию пользователя.
- Зависимости: только лицензии, совместимые с MIT (MIT/Apache-2.0/BSD/ISC). GPL-компоненты (например,
  Wintun — проверить лицензию перед добавлением) требуют отдельного решения и записи в `docs/PLAN.md`.
- Не добавлять телеметрию, рекламу, аккаунты и собственные серверы.

### Код и архитектура
- Rust edition 2024 (или 2021, если toolchain/зависимости требуют), `unsafe` — только в `saya-platform` с
  комментарием-обоснованием и SAFETY-блоком.
- Асинхронность — `tokio`. Никаких блокирующих вызовов (скачивание, ожидание процесса, файловые операции
  большого объёма) в async-задачах без `spawn_blocking`/отдельного потока.
- Все long-running операции отменяемые (`CancellationToken`), с таймаутами и понятными ошибками через
  `thiserror`/`anyhow` (границы crate — типизированные ошибки).
- События жизненного цикла — типизированный enum (`StateChanged`, `Progress`, `Attempt`, `Ports`, `ExitIp`,
  `Log`, `InboundStatus`, `RuleMatched`, ...), а не строки.
- Никаких «магических» строк в нескольких местах: константы, режимы и ключи настроек — в `saya-core`.
- Форматирование и предупреждения: `cargo fmt` и `cargo clippy -D warnings` обязательны.

## 6. Контракт inbounds

Каждый входящий режим реализует общий трейт (ориентир):

```rust
#[async_trait::async_trait]
pub trait Inbound: Send + Sync {
    fn kind(&self) -> InboundKind;
    async fn start(&self, ctx: InboundContext) -> Result<()>;
    async fn stop(&self) -> Result<()>;
    fn status(&self) -> InboundStatus;
}
```

`InboundContext` даёт доступ к `Egress` (Tor SOCKS5 `127.0.0.1:<socks>` или явный `Direct`), конфигу и
событиям. Новый протокол добавляется отдельным модулем `saya-inbounds::<name>` + запись в `PROTOCOLS.md` +
тесты + экран/команда выбора режима в TUI/CLI. Без обновления документации протокол не считается готовым.

## 7. Документы и их актуальность

| Файл | Когда обновлять |
|---|---|
| `docs/PLAN.md` | Отметки о выполненных этапах, изменение объёма/порядка работ |
| `docs/ARCHITECTURE.md` | Новые crate-модули, изменение потоков данных, IPC, state machine |
| `docs/PROTOCOLS.md` | Любой новый режим/протокол, правила split tunneling, ограничения |
| `docs/SECURITY.md` | Изменения в хранении секретов, привилегиях, сетевой политике |
| `docs/TESTING.md` | Новые виды тестов, обязательные ручные проверки |
| `docs/THIRD_PARTY.md` | Новые сторонние компоненты, изменение лицензий/поставки |
| `README.md` | Пользовательские возможности, установка, запуск, ограничения |

## 8. Definition of Done для задачи

- Код собирается, `fmt` и `clippy -D warnings` чистые, тесты проходят.
- Добавлены/обновлены модульные тесты; для сетевых/ОС-функций — пометка, как проверить вручную.
- Нет утечек секретов и адресов назначения в логи.
- Изменённое поведение отражено в `docs/` (см. таблицу выше).
- Для Windows-функций проверено восстановление состояния после ошибки/отмены/закрытия.
