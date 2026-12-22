# Android (M8): архитектура, сборка и ограничения

Статус: **M8 реализован в исходниках и собирается в подписанный debug APK** (`dist/android/saya-client-android-debug.apk`).
Проверка на реальном устройстве/эмуляторе в среде сборки не выполнялась (нет adb/эмулятора); см. раздел
«Ограничения и что не проверено».

## Решение по Tor для Android (отклонение от первоначального плана)

Изначально для M8 планировалась собственная кросс-сборка официальных `tor` + `lyrebird` под Android ABI.
В ходе реализации от этого пришлось отказаться:

- кросс-сборка `tor` (C/OpenSSL/libevent/zlib) под Android в среде сборки без готовых Android-тулчейнов
  Tor Project слишком трудоёмка и хрупка, а готовых официальных Android-бинарников Tor Expert Bundle не
  существует (Orbot использует свои сборки);
- вместо внешнего процесса Tor в приложение встроен **Arti 0.49** (`arti-client`, pure Rust, `rustls`,
  `compression`, `pt-client`; `default-features = false`, без `native-tls`/OpenSSL) — официальный Rust-клиент
  Tor Project. Это даёт самодостаточный `cdylib` (`libsaya_mobile.so`).

Следствия:

- **Поддерживается прямой Tor** (directory guards → middle → exit) с bootstrap из приложения.
- **Поддерживаются мосты и pluggable transports**: Arti `pt-client`/`tor-ptmgr` запускает встроенный
  `lyrebird` (`liblyrebird.so` для `arm64-v8a`/`x86_64`, собран из исходников Go + Android NDK) через
  `TransportConfig`; доступны `obfs4`, `snowflake`, `webtunnel`, `meeklite` и vanilla-мосты (`Bridge IP:port`).
  В UI есть режимы «Прямой Tor» / «Мосты (PT)» и поле строк `Bridge ...`; по умолчанию подставлена
  Snowflake-строка, для `obfs4`/`webtunnel` пользователь вставляет свежие строки с `bridges.torproject.org`.
  Автоматического получения строк мостов через Moat API пока нет.
- Лицензии: Arti и его зависимости — MIT/Apache-2.0; `lyrebird` — BSD-3-Clause/GPL-3 (см. `docs/THIRD_PARTY.md`).

## Компоненты

### Kotlin/Compose приложение (`android/`)

- `MainActivity.kt` — Compose UI в красно-чёрной палитре TUI (`#040406` фон, `#0E080A` панели,
  `#E21A26`/`#FF464E` акценты): статусная карточка, кнопка «Подключить/Отключить», выбор режима
  «Все приложения» / «Выбранные» со списком установленных приложений и чекбоксами, журнал ядра.
  Статус и логи опрашиваются раз в ~0,8 с через JNI `nativeStatus()`.
- `SayaVpnService.kt` — `VpnService` + foreground service (`specialUse`, уведомление с кнопкой
  «Отключить», обязательное разрешение VPN через `VpnService.prepare`):
  - TUN: адреса `10.66.0.1/24` и `fd00:66::1/64`, маршруты `0.0.0.0/0` и `::/0`, DNS `10.66.0.53`,
    MTU 1400;
  - выбор списка приложений: в режиме «Все приложения» вызывается
    `addDisallowedApplication(packageName)` — собственные сокеты Saya (Arti) исключаются из VPN, чтобы
    трафик Tor не зацикливался в TUN; в режиме «Выбранные» вызывается только `addAllowedApplication(pkg)`
    для отмеченных пакетов — per-app split tunneling средствами Android (остальные приложения идут
    напрямую, минуя Tor). Android запрещает смешивать allowed- и disallowed-списки в одном `Builder`
    (`UnsupportedOperationException`), поэтому Saya не добавляется в allowed-список и её сокеты Arti
    обходят VPN автоматически. Если ни один выбранный пакет не установлен, запуск завершается ошибкой;
  - `setBlocking(true)` для TUN-fd; `ParcelFileDescriptor.detachFd()` передаёт дескриптор в Rust;
    при ошибке bootstrap/движка сервис снимает VPN, сохраняет текст ошибки и останавливается;
  - при `onRevoke`/`onDestroy`/остановке вызывается `nativeStop()`, который немедленно закрывает TUN-fd
    (VPN-интерфейс и маршруты восстанавливаются сразу, даже если Arti ещё в bootstrap).
- `MobileCore.kt` — `System.loadLibrary("saya_mobile")`, JNI-объявления (`nativeStart`, `nativeStop`,
  `nativeStatus`, `nativeSocksPort`) и разбор JSON-статуса.

### Rust-ядро (`crates/saya-mobile`)

- JNI-точки входа пакета `com.saya.client.MobileCore`:
  `Java_com_saya_client_MobileCore_nativeStart(fd, stateDir, cacheDir, socksPort, bridgeLines, ptPath) -> jint`
  (0 — запуск принят, отрицательное — ошибка аргументов/потока; `bridgeLines` — многострочный список мостов,
  `ptPath` — путь к `liblyrebird.so` в `nativeLibraryDir`), `nativeStop()`,
  `nativeStatus() -> jstring` (JSON: `state`, `message`, `socks_port`, `bootstrapped`, `logs`),
  `nativeSocksPort() -> jint`.
- `AndroidTun` реализует `saya_platform::TunDevice` поверх TUN-fd: `poll(POLLIN)` + `read`/`write`.
  Дескриптор хранится в общем `TunFdState` (под `Mutex`): `nativeStop()` закрывает его сразу, а
  `TunGuard` в `run_core` гарантирует закрытие на всех путях выхода (ошибки runtime/конфигурации/bootstrap/
  bind/создания TUN-потока), без двойного закрытия при отказе `nativeStart`.
- Запуск: Tokio runtime → `TorClientConfigBuilder::from_directories(state, cache)`; при непустом
  `bridgeLines` строки парсятся в `BridgeConfigBuilder`, для PT-транспортов (`obfs4`, `snowflake`, `webtunnel`,
  `meeklite`) добавляется `TransportConfig` с путём `ptPath` и `run_on_startup(true)` → `.build()` →
  `TorClient::builder().bootstrap_behavior(Manual).create_unbootstrapped_async()` →
  `TorClient::bootstrap()`. Прогресс берётся из `bootstrap_events()` и показывается в UI/уведомлении
  (`Tor: N%`, при блокировке — причина: нет сети/фильтрация/недоступен Tor/неверные часы).
  Жёсткий таймаут bootstrap — 120 с для прямого Tor и 180 с для мостов: по истечении статус переходит в
  `error`, а не висит вечно в «подключении». Ошибки bootstrap/bind/runtime не перезаписываются статусом `idle`, поэтому UI и
  foreground-поллер видят их и корректно останавливают сервис. После успешного bootstrap —
  loopback SOCKS5-сервер на `127.0.0.1:9150` (если порт занят — эфемерный порт, фактический виден в
  статусе) → поток `saya_tunnel::run_tunnel_with_options` с `AndroidTun`.
- SOCKS5-сервер: `VER=5`, метод `0x00` (без auth, только loopback), команда `CONNECT`
  (`ATYP` IPv4/domain/IPv6); домены и адреса соединяются через `TorClient::connect`, затем
  `tokio::io::copy_bidirectional`.
- `saya-tunnel` поверх TUN: UDP/53 перехватывается fake-IP DNS (`198.18.0.0/15`), TCP завершается
  userspace-стеком `smoltcp` и проксируется через SOCKS5/Tor; остальные UDP, ICMP и **весь IPv6
  отбрасываются (fail-closed)**.
- Inbound `proxy`: локальный SOCKS5 `127.0.0.1:<socks_port>` (по умолчанию 9150) доступен другим
  приложениям устройства как SOCKS5-прокси через Tor.

Сборка нативной библиотеки: `scripts/build-android.ps1` (Windows) сам выставляет линкер и `CC`/`AR` для
NDK r27c и вызывает `cargo build --release --target <triple> -p saya-mobile`, затем копирует в `jniLibs`
`liblyrebird.so` из `third_party/lyrebird/android/<abi>/` (или из `SAYA_LYREBIRD_DIR`). `scripts/build-android.sh`
(Linux/macOS) использует `cargo ndk` (`cargo install cargo-ndk --locked`). Имена библиотек — `libsaya_mobile.so`
и `liblyrebird.so`; обе упаковываются в APK как native libs и извлекаются Android в `nativeLibraryDir`
(`useLegacyPackaging = true`), откуда Arti запускает PT-процесс.

## Сборка APK

Требования:

- JDK 17+ (`JAVA_HOME`), проверено на JDK 21;
- Android SDK: `platforms/android-35`, `build-tools/35.0.0` (`ANDROID_HOME`);
- Android NDK r27c (`ANDROID_NDK_HOME` или `NDK_HOME`);
- Rust 1.92+ (требование Arti 0.49; проверено на 1.100.1) и targets для активного toolchain:
  `rustup target add aarch64-linux-android x86_64-linux-android`
  (если используется не дефолтный toolchain, добавить `--toolchain <имя>`);
- Gradle 8.9 (`GRADLE_HOME` или `gradle.bat` в `PATH`); AGP 8.7.3, Kotlin 2.0.21, Compose BOM 2024.10.01,
  compileSdk/targetSdk 35, minSdk 26;
- `cargo-ndk` нужен только для `scripts/build-android.sh` (Linux/macOS); Windows-скрипт использует
  clang-обёртки NDK напрямую (`aarch64-linux-android27-clang.cmd`, `x86_64-linux-android27-clang.cmd`).

Команды:

```powershell
# Windows PowerShell 5.1 / PowerShell 7
$env:JAVA_HOME = "C:\path\to\jdk-21"
$env:ANDROID_HOME = "C:\path\to\android-sdk"
$env:ANDROID_NDK_HOME = "C:\path\to\android-ndk-r27c"
$env:GRADLE_HOME = "C:\path\to\gradle-8.9"
# При необходимости: $env:RUSTUP_TOOLCHAIN = "stable-x86_64-pc-windows-gnu"
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-android.ps1
```

```bash
# Linux/macOS (CI)
export JAVA_HOME=... ANDROID_HOME=... ANDROID_NDK_HOME=... GRADLE_HOME=...
bash scripts/build-android.sh
```

Готовый APK: `dist/android/saya-client-android-debug.apk` (debug-подпись, устанавливается через
`adb install -r dist/android/saya-client-android-debug.apk`). Release-сборка требует собственного
keystore и в репозиторий не входит. `android/local.properties` — локальный файл, в git не хранится.

В среде сборки M8 использовались зеркало Tencent для Android SDK/NDK (`mirrors.cloud.tencent.com/AndroidSDK/`),
JDK 21 (Temurin) и Gradle 8.9; локальные пути тулчейна в репозиторий не коммитятся.

## Проверка

- `scripts/build-android.ps1` — сборка `libsaya_mobile.so` под `arm64-v8a` и `x86_64`, затем
  `gradle --no-daemon :app:assembleDebug` и копирование APK в `dist/android/`.
- `llvm-readelf`/`llvm-nm` — проверка ELF-класса/архитектуры, зависимостей (`libdl`, `libm`, `libc`) и
  экспортированных JNI-символов `Java_com_saya_client_MobileCore_*`.
- `aapt2 dump badging` и `apksigner verify --verbose` — проверка манифеста, ABI и debug-подписи APK.
- `cargo check`/`cargo build --release --target ... -p saya-mobile` — статическая проверка и сборка Rust-кода.

## Ограничения и что не проверено

- **Нет runtime-теста на устройстве/эмуляторе**: VPN-разрешение, bootstrap Arti, передача трафика через
  TUN/SOCKS5, per-app split и уведомление проверены только сборкой, а не запуском.
- **Мосты/PT**: поддержаны vanilla-мосты и `obfs4`/`snowflake`/`webtunnel`/`meeklite` через встроенный
  `lyrebird`; автоматического получения свежих строк мостов (Moat API) нет — Snowflake-строка в UI может
  устареть, `obfs4`/`webtunnel` строки нужно вставлять вручную. Размер APK вырос из-за двух копий Go-бинарника
  `lyrebird` (arm64-v8a/x86_64). Работа PT-процесса на реальном Android-устройстве не проверялась.
- **Inbounds**: на Android реализован только `proxy` (loopback SOCKS5 через Arti). `shadowsocks` и
  `wireguard` inbounds в Android-приложение не портированы (TUN-часть занята VPN-сервисом; ядро
  `saya-tunnel`/`saya-inbounds` для них на Android не обвязано).
- **IPv6**: маршрут `::/0` забирается VPN, но движок отбрасывает IPv6-пакеты (нет утечки IPv6 мимо Tor,
  но и IPv6-доступа нет). UDP кроме DNS и ICMP также отбрасываются (fail-closed).
- **DNS**: системный DNS указывает на `10.66.0.53`; fake-IP DNS отвечает только на A/UDP-запросы,
  AAAA-ответы пустые.
- Split tunneling на Android — на уровне VpnService (маршрутизируются только выбранные приложения);
  собственный per-process split движка (`FlowOwnerLookup`) на Android не используется (для Android
  реализована fallback-заглушка в `saya-platform`).
- Остановка `nativeStop()` не блокирует UI: TUN-fd закрывается немедленно (VPN-интерфейс снимается
  сразу), а фоновый поток старого запуска отменяет bootstrap в течение ~250 мс (опрос `shutdown`) и
  завершается; его обновления статуса игнорируются благодаря generation-счётчику. Повторный запуск
  безопасен: старый TUN-fd уже закрыт, а новый запуск получает свой generation и новый SOCKS5-порт
  (при занятом 9150 — эфемерный).
- `FOREGROUND_SERVICE_SPECIAL_USE` требует декларации `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` (добавлена);
  для публикации в Google Play потребуется обоснование типа FGS и, вероятно, release-подпись/политики.
- Логи ядра хранятся в памяти (последние 64 строки) и в статусе JNI; на диск не пишутся.
