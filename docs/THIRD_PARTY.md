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

## Arti (Tor на Android, M8)

- Правообладатель: The Tor Project, Inc. и участники проекта Arti.
- Лицензии: MIT и Apache-2.0 (крейты `arti-client` 0.49, `tor-*`, `tor-rtcompat` и транзитивные зависимости);
  `ring`/`rustls`/`webpki` — ISC/MIT/Apache-2.0/BSD-style (см. `Cargo.lock`).
- Поставка: статически слинкован в `libsaya_mobile.so` внутри Android APK
  (`dist/android/saya-client-android-debug.apk`); исходники — crates.io / Tor Project GitLab.
- В APK также входит PT-плагин `lyrebird` (см. ниже), запускаемый Arti через `pt-client`. Saya Client не является
  официальным продуктом Tor Project.

## lyrebird (PT-плагин для Android, M8)

- Правообладатель: The Tor Project, Inc., Yawning Angel и участники проекта lyrebird.
- Лицензии: BSD-3-Clause (основной код) и GNU GPL-3.0 (отдельные файлы, включая `x25519ell2` и транспорт
  snowflake); тексты — `third_party/lyrebird/LICENSE` и `LICENSE-GPL3.txt`.
- Поставка: собран из исходников `lyrebird` 0.8.1 (GitLab Tor Project, `pluggable-transports/lyrebird`) под
  Android `arm64-v8a`/`x86_64` (Go + Android NDK r27c) и упакован как `lib/<abi>/liblyrebird.so` в
  `dist/android/saya-client-android-debug.apk`; исходники и рецепт сборки доступны по указанному URL.
- Назначение: managed pluggable transport (`obfs4`, `snowflake`, `webtunnel`, `meeklite` и др.) для обхода
  блокировок Tor; запускается как отдельный процесс из `nativeLibraryDir` приложения.

## Android-компоненты (M8)

- Kotlin/Compose приложение: `androidx.activity`, `androidx.compose` (BOM 2024.10.01), `androidx.core`,
  `androidx.lifecycle` — Apache-2.0; Kotlin — Apache-2.0; Android Gradle Plugin — Apache-2.0; Gradle — Apache-2.0.
- JNI-мост: крейт `jni` 0.21 — MIT/Apache-2.0; `libc` — MIT/Apache-2.0.
- Сборка APK использует Android SDK/NDK (Apache-2.0 / BSD-style) и JDK (GPLv2 с Classpath Exception);
  в репозиторий не коммитятся.

## Rust-зависимости

Политика: MIT, Apache-2.0, BSD-2/3-Clause, ISC, Zlib, MPL-2.0 (с сохранением исходников MPL-файлов),
Unicode-3.0 (crate `unicode-ident`), CC0-1.0 (публичное достояние; crate `notify` в зависимостях Arti) и
CDLA-Permissive-2.0 (корневой сертификат в `webpki-roots`; данные, не код).
GPL/LGPL для Rust-зависимостей — только после отдельного решения, зафиксированного в `docs/PLAN.md` и
`docs/SECURITY.md`. Исключение: внешний PT-бинарник `lyrebird` (BSD-3-Clause/GPL-3.0) поставляется отдельным
исполняемым файлом и не линкуется с MIT-кодом Saya; см. раздел «lyrebird» выше.

Используемые и планируемые компоненты (лицензии проверяются перед добавлением в `Cargo.toml`):

| Компонент | Назначение | Лицензия | Статус |
|---|---|---|---|
| `tokio` | async runtime (SOCKS5/Arti на Android, загрузки) | MIT | используется |
| `arti-client` 0.49 (`tokio`, `rustls`, `compression`) | встроенный Tor-клиент Android-ядра | MIT/Apache-2.0 | используется (M8) |
| `jni` 0.21, `libc` 0.2 | JNI-мост и TUN-fd (`poll`/`read`/`write`) | MIT/Apache-2.0 | используется (M8) |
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
