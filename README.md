# Saya Client

**Saya Client** — бесплатный клиент для обхода блокировок на базе официального **Tor Expert Bundle**, написанный
на **Rust**. Сохраняет идею проекта «Воля» (своих серверов нет, только сеть Tor и открытый код), но добавляет
локальные VPN-режимы и раздельное туннелирование по приложениям.

> Статус: **проектирование / ранний прототип**. Актуальный план — в [`docs/PLAN.md`](docs/PLAN.md),
> архитектура — в [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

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
- Для TUN-режима — права администратора и `wintun.dll` (способ поставки и лицензия определяются на этапе M0/M3).

## Сборка и запуск (после появления workspace)

```powershell
cargo build --release -p saya-cli -p saya-tui
cargo run -p saya-cli -- --help
cargo run -p saya-cli -- doctor      # самопроверка окружения, портов, прав
cargo run -p saya-tui                # терминальный интерфейс
```

## Команды CLI (целевой интерфейс)

```powershell
saya connect --tor-mode auto        # подключить Tor (без VPN-режима)
saya mode proxy                     # локальный SOCKS5/HTTP
saya mode tun                       # полный TUN-туннель (нужны права администратора)
saya mode tun-split                 # TUN + правила по приложениям
saya apps list
saya apps add "C:\Program Files\App\app.exe" --via tor|direct
saya apps policy all-except-listed  # всем через Tor, кроме перечисленных
saya apps policy only-listed        # только перечисленным через Tor
saya mode wireguard                 # WireGuard-вход; конфиг клиента экспортируется
saya mode shadowsocks
saya export wireguard --out wg-saya.conf
saya export shadowsocks --out ss-saya.json
saya status
saya disconnect
saya restore-proxy
saya doctor
```

Точные названия команд будут зафиксированы при реализации CLI (M1–M5).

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
