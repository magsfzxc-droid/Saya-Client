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

Политика: MIT, Apache-2.0, BSD-2/3-Clause, ISC, Zlib, MPL-2.0 (с сохранением исходников MPL-файлов),
Unicode-3.0 (crate `unicode-ident`) и CDLA-Permissive-2.0 (корневой сертификат в `webpki-roots`; данные, не код).
GPL/LGPL — только после отдельного решения, зафиксированного в `docs/PLAN.md` и `docs/SECURITY.md`.

Используемые и планируемые компоненты (лицензии проверяются перед добавлением в `Cargo.toml`):

| Компонент | Назначение | Лицензия | Статус |
|---|---|---|---|
| `tokio` | async runtime | MIT | кандидат |
| `serde`/`serde_json` | настройки и IPC | MIT/Apache-2.0 | используется |
| `rustls`/`webpki-roots` | TLS для загрузки Tor Bundle и проверки IP | MIT/Apache-2.0/ISC/CDLA-Permissive-2.0 | используется |
| `tar`, `flate2`, `sha2`, `hex` | распаковка и проверка архива Tor Bundle | MIT/Apache-2.0 | используется |
| `smoltcp` 0.12 (`std`, `medium-ip`, `proto-ipv4`, `socket-tcp`) | userspace TCP/IP для TUN | 0BSD | используется (M3) |
| `boringtun` 0.7 | WireGuard Noise_IKpsk2 (M5) | BSD-3-Clause | используется |
| `shadowsocks`/`shadowsocks-crypto` (кандидат) | Shadowsocks AEAD | MIT | кандидат M5 |
| `windows-sys` 0.61 | Win32 API (WinINET, Wintun, процессы, реестр) | MIT/Apache-2.0 | используется |
| `libloading` | динамическая загрузка `wintun.dll` | ISC | используется |
| `aes-gcm`, `chacha20poly1305`, `md-5`, `hkdf`, `sha1`, `rand`, `base64` | Shadowsocks AEAD (M5) | MIT/Apache-2.0 | используется |
| `thiserror` | типизированные ошибки | MIT/Apache-2.0 | используется |
| `clap`, `ctrlc` | CLI | MIT/Apache-2.0 | используется |
| `ratatui`, `crossterm` | TUI | MIT | используется |
| `tempfile` | временные каталоги в тестах | MIT/Apache-2.0 | dev-dependency |

DNS-кодек для fake-IP реализован в `saya-tunnel::dns` без `hickory-proto`; `tokio`/`tracing` пока не добавлены —
текущий код использует std-потоки и типизированные события daemon.

Точный список фиксируется в `Cargo.lock` и проверяется в CI (`cargo deny check` и `cargo audit`); правила
исключений — в `deny.toml` и `.cargo/audit.toml`. Единственное исключение — RUSTSEC-2026-0620
(`curve25519-dalek` 4.1.3 через `x25519-dalek` 2.0.1 в `boringtun`): уязвим только nightly-бэкенд AVX-512, а
`x25519-dalek` выполняет x-only умножение и не затронут; релизы собираются стабильным rustc с serial-бэкендом.
Исключение снять после обновления `boringtun` до `x25519-dalek` 3 / `curve25519-dalek` >= 5.1.
