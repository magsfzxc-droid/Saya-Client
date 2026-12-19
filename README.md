# Saya Client

**Saya Client** — бесплатный клиент для обхода блокировок на базе официального **Tor Expert Bundle**, написанный
на **Rust**. Сохраняет идею проекта «Воля» (своих серверов нет, только сеть Tor и открытый код), но добавляет
локальные VPN-режимы и раздельное туннелирование по приложениям.

> Статус: **рабочий прототип (M0–M4)**: ядро Tor, `proxy`, `tun`, `tun-split` (правила по приложениям, TUI/CLI)
> реализованы на уровне кода и автотестов; дальше — WireGuard/Shadowsocks (M5), упаковка (M6). Ручная матрица
> TUN/tun-split на Windows с правами администратора — см. [`docs/TESTING.md`](docs/TESTING.md) и примечания в
> [`docs/PLAN.md`](docs/PLAN.md). Архитектура — в [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Возможности (целевые)

- **Windows 10/11 x86_64** в первую очередь; после рабочего прототипа — Linux и Android.
- **Ядро Tor** как в «Воле»:
  - автоматическая загрузка официального Tor Expert Bundle с зеркал Tor Project и проверка SHA-256;
  - режимы подключения к Tor: `auto`, `snowflake`, `obfs4`, `direct`, `custom`;
  - свежие мосты obfs4/WebTunnel через Moat API, кэш на 12 часов с фоновым обновлением;
  - вышестоящий прокси и автопоиск локального прокси (Clash, v2ray, sing-box и др.);
  - автовосстановление при падении `tor.exe` (до 3 попыток за 15 минут), очистка своих зависших процессов,
    ротация журнала Tor;
  - системный прокси Windows с резервной копией и восстановлением, российские сайты — напрямую.
- **Режимы работы (выбираются в TUI/CLI)**:
  - `proxy` — локальный SOCKS5 + HTTP-прокси через Tor (и опционально системный прокси Windows);
  - `tun` — полный системный VPN-туннель (Wintun): трафик всех приложений идёт через Tor;
  - `tun-split` — VPN-туннель с **раздельным туннелированием по приложениям**: можно указать, каким программам
    идти через Tor, а каким — напрямую;
  - `wireguard` — WireGuard-совместимый входящий сервер: клиент WireGuard подключается к Saya, трафик уходит
    через Tor;
  - `shadowsocks` — Shadowsocks AEAD входящий сервер: клиенты Shadowsocks/Clash/sing-box подключаются к Saya,
    трафик уходит через Tor.
- **TUI** (терминальный интерфейс) для управления режимами, просмотра статуса, прогресса, выходного IP, логов и
  настройки списков приложений; **CLI** для скриптов и диагностики.
- Без внешних серверов, аккаунтов и рекламы.

## Как это работает

```
Приложения Windows / клиенты WireGuard, Shadowsocks, SOCKS5, HTTP
                    │
                    ▼
   Saya: входящий режим (proxy / TUN / WireGuard / Shadowsocks)
                    │  правила split tunneling (Tor или Direct)
                    ▼
        локальный SOCKS5 Tor (127.0.0.1:9150)
                    │
                    ▼
   tor.exe (+ lyrebird.exe: obfs4 / snowflake / webtunnel) ──► сеть Tor ──► сайт
```

Подробнее о режимах и протоколах — [`docs/PROTOCOLS.md`](docs/PROTOCOLS.md).

## Требования для сборки (Windows)

- Rust stable (через [rustup](https://rustup.rs/), toolchain `x86_64-pc-windows-msvc`).
- Visual Studio Build Tools с workload «Desktop development with C++» и Windows SDK.
- Git.
- Для TUN-режима — права администратора и `wintun.dll` (скачайте официальный подписанный DLL скриптом
  `pwsh -File scripts/fetch-wintun.ps1`; он кладёт файл в `assets\wintun\amd64\wintun.dll`; альтернатива —
  переменная окружения `SAYA_WINTUN_DLL`). Без прав администратора режим `tun` вернёт понятную ошибку, а
  подключение не будет считаться установленным.

## Сборка и запуск

```powershell
cargo build --release -p saya-cli -p saya-tui
cargo run -p saya-cli -- --help
cargo run -p saya-cli -- doctor      # самопроверка окружения, портов, Wintun
cargo run -p saya-tui                # терминальный интерфейс
```

## Команды CLI (реализовано)

```powershell
saya connect                        # подключить Tor в режиме работы из settings.json (по умолчанию proxy)
saya connect --tor-mode auto        # способ подключения Tor
saya connect --work-mode tun        # полный TUN-туннель (нужны права администратора и wintun.dll)
saya connect --work-mode tun-split  # TUN + правила split tunneling по приложениям
saya connect --no-system-proxy      # не менять системный прокси Windows (режим proxy)
saya apps list                                        # политика и правила приложений
saya apps add "C:\Apps\browser.exe" --via direct      # приложение напрямую (в all-except-listed)
saya apps add work.exe --via tor --by-name            # по имени файла (менее безопасно)
saya apps remove "C:\Apps\browser.exe"
saya apps policy only-listed                          # через Tor только перечисленные
saya connect --work-mode shadowsocks                  # Shadowsocks AEAD вход (127.0.0.1:8388, TCP)
saya shadowsocks                                       # ss:// URI текущего Shadowsocks-входа (содержит пароль)
saya shadowsocks --json --out ss-saya.json            # JSON-профиль для Clash/sing-box
saya connect --work-mode wireguard                    # WireGuard-совместимый UDP вход (127.0.0.1:51820)
saya wireguard --out wg-saya.conf                     # клиентский конфиг WireGuard (содержит приватный ключ)
saya status                         # состояние, порты, резервные копии прокси и TUN
saya disconnect                     # остановить зависшие Tor, восстановить системный прокси и маршруты TUN
saya restore-proxy                  # восстановить системный прокси из резервной копии
saya doctor                         # самопроверка окружения, портов, Wintun и восстановление после сбоев
```

Экран «Приложения» в TUI открывается клавишей `a`; правила сохраняются в `settings.json` и применяются в
режиме `tun-split`. Планируемые команды следующих этапов (`saya export wireguard|shadowsocks ...`, `saya mode ...`)
появятся после реализации VPN-входов (M5).

## Запуск без прав администратора (sayad + IPC)

```powershell
cargo build --release -p saya-cli -p saya-tui -p sayad
pwsh -File scripts/start-sayad.ps1          # один запрос UAC, sayad слушает \\.\pipe\saya-daemon
saya-tui --remote                           # или SAYA_REMOTE=1 — TUI без прав администратора
saya connect --remote --work-mode tun       # CLI через sayad (TUN/системный прокси применяет sayad)
saya daemon-status                          # состояние/режим/порты запущенного sayad по IPC
pwsh -File scripts/install.ps1              # установка собранного bundle в %LOCALAPPDATA%\Saya\app
```

Канал `\\.\pipe\saya-daemon` имеет DACL `SY/BA/OW` (SYSTEM, администраторы, владелец), `sayad` проверяет PID
клиента; секреты шифруются DPAPI. Без `sayad` TUI/CLI работают в локальном режиме (режим `proxy` не требует
прав администратора).

TUI оформлен в **красно-чёрной теме**: чёрный фон, красные рамки/акценты, тёмно-красное выделение
активной строки и красная шкала прогресса.

### Демо TUI (текстом)

```
┌ Saya Client 0.1.0 ─────────────────────────────┐
│ Подключено  TUN-туннель запущен                │
└────────────────────────────────────────────────┘
 Режим работы: tun-split     Способ Tor: Авто (auto)
 Порты: SOCKS5 127.0.0.1:9150  HTTP 127.0.0.1:9080  Control 127.0.0.1:9151
 Выходной IP: 185.220.101.1 — Германия Berlin (Tor: да)
 Журнал: [правило] C:\Apps\browser.exe → direct
 c-подкл d-откл r-IP m-режим a-приложения s-настройки p-прокси q-выход
```

## SmartScreen

Сборки без подписи кода могут вызвать предупреждение Microsoft Defender SmartScreen: выберите
«Подробнее» → «Выполнить в любом случае». Официальная подпись появится при наличии сертификата.

## Где хранятся данные

`%LOCALAPPDATA%\Saya` (переопределяется переменной окружения `SAYA_HOME`):

| Путь | Назначение |
|---|---|
| `bin\tor-<версия>` | распакованный Tor Expert Bundle |
| `settings.json` | настройки (режимы, порты, правила, Tor) |
| `state\torrc`, `state\tor-data` | конфигурация и данные Tor |
| `state\tor.pid` | PID запущенного Tor (для очистки зависших процессов) |
| `state\proxy_backup.json` | резервная копия настроек системного прокси |
| `state\inbounds.json` | ключи/пароли входящих VPN-режимов (защищённое хранение) |
| `state\tun_backup.json` | снимок маршрутов/DNS для аварийного восстановления |
| `cache\fresh_bridges.json` | кэш свежих мостов obfs4/WebTunnel |
| `logs\tor.log`, `logs\saya.log` | служебные журналы без адресов назначения |

## Ограничения (честно)

- Это **не классический VPN с собственным выходным сервером**: весь трафик выходит в интернет через сеть Tor,
  поэтому скорость ограничена Tor (обычно единицы Мбит/с), а некоторые сайты банков, маркетплейсов и стримингов
  не пускают пользователей Tor.
- Tor работает только с **TCP**. В TUN-режиме и через VPN-входы поддерживаются TCP-соединения и DNS; остальной
  UDP (игры, VoIP, QUIC) не туннелируется и отклоняется. ICMP/ping не поддерживается.
- Split tunneling «напрямую» означает, что трафик выбранного приложения выходит в интернет **без Tor** — это
  осознанное решение пользователя. Windows Firewall при этом видит исходящие соединения демона Saya.
- Владелец выходного узла Tor теоретически может видеть незашифрованный трафик — как в любом Tor-клиенте.
  Используйте HTTPS.
- Входящие режимы по умолчанию доступны только с этого компьютера (`127.0.0.1`). Открытие в локальную сеть —
  только явным переключателем и только с аутентификацией.
- Saya Client не является официальным продуктом Tor Project. Tor® — зарегистрированная торговая марка
  Tor Project, Inc.

## Документация

- [`AGENTS.md`](AGENTS.md) — правила работы для AI-агентов и разработчиков.
- [`docs/PLAN.md`](docs/PLAN.md) — этапы, объём работ, критерии приёмки.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — архитектура и потоки данных.
- [`docs/PROTOCOLS.md`](docs/PROTOCOLS.md) — режимы, протоколы и split tunneling.
- [`docs/SECURITY.md`](docs/SECURITY.md) — модель угроз и правила безопасности.
- [`docs/TESTING.md`](docs/TESTING.md) — тестирование и ручная матрица проверок.
- [`docs/THIRD_PARTY.md`](docs/THIRD_PARTY.md) — сторонние компоненты и лицензии (Tor, Wintun, crates).

## Лицензия

MIT (см. `LICENSE`, © 2026 zxCo1L). Tor Expert Bundle распространяется Tor Project по его собственным лицензиям.
