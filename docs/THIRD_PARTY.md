# Сторонние компоненты и лицензии

Saya Client распространяется по MIT. Ниже — компоненты, которые поставляются вместе с приложением или
загружаются им, и условия их использования. Перед релизом список проверяется через `cargo deny`/`cargo audit`.

## Tor Expert Bundle

- Правообладатель: The Tor Project, Inc.
- Лицензии: BSD-3-Clause и другие лицензии Tor Project (см. файлы в архиве).
- Поставка: **не включается в репозиторий**; скачивается при первом подключении с зеркал Tor Project,
  проверяется по SHA-256 и распаковывается в `%SAYA_HOME%\bin\tor-<версия>`.
- Saya Client не является официальным продуктом Tor Project. Tor® — зарегистрированная торговая марка
  Tor Project, Inc.

## Wintun (Windows TUN-драйвер)

- Правообладатель: WireGuard LLC.
- Исходный код: GPLv2 (в проект **не включается**).
- Prebuilt signed `wintun.dll`: отдельная разрешительная лицензия из архива `wintun-0.14.1.zip` с wintun.net.
  Разрешено распространение DLL вместе с приложением, использующим только API; запрещены модификация,
  декомпиляция, реверс, отдельная перепродажа/передача и использование имён WireGuard/Wintun для продвижения
  без разрешения.
- Планируемая поставка (этап M3): `assets/wintun/amd64/wintun.dll` + `LICENSE-WINTUN.txt`, проверка SHA-256
  архива `wintun-0.14.1.zip`:
  `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`.
- Загрузка только динамическая (`LoadLibraryEx`/`GetProcAddress`) через API из `wintun.h`.
- Wintun™ — торговая марка Jason A. Donenfeld.

## Rust-зависимости

Политика: MIT, Apache-2.0, BSD-2/3-Clause, ISC, Zlib, MPL-2.0 (с сохранением исходников MPL-файлов). GPL/LGPL —
только после отдельного решения, зафиксированного в `docs/PLAN.md` и `docs/SECURITY.md`.

Кандидаты (лицензии проверяются перед добавлением в `Cargo.toml`):

| Компонент | Назначение | Ожидаемая лицензия |
|---|---|---|
| `tokio` | async runtime | MIT |
| `serde`/`serde_json` | настройки и IPC | MIT/Apache-2.0 |
| `reqwest`/`ureq`, `rustls` | загрузка Tor Bundle | MIT/Apache-2.0/ISC |
| `tar`, `flate2`, `sha2` | распаковка и проверка архива | MIT/Apache-2.0 |
| `smoltcp` | userspace TCP/IP | 0BSD |
| `boringtun` (кандидат) | WireGuard | BSD-3-Clause |
| `shadowsocks`/`shadowsocks-crypto` (кандидат) | Shadowsocks AEAD | MIT |
| `hickory-proto` | DNS-парсер | MIT/Apache-2.0 |
| `windows` | Win32 API (WinINET, Wintun, таблицы процессов) | MIT/Apache-2.0 |
| `windows-sys` | Win32 API (используется в проекте) | MIT/Apache-2.0 |
| `libloading` | динамическая загрузка `wintun.dll` | ISC |
| `ratatui`, `crossterm`, `clap` | TUI/CLI | MIT |
| `tracing` | логи | MIT |

Точный список фиксируется в `Cargo.lock` и проверяется в CI (`cargo deny check licenses`).
