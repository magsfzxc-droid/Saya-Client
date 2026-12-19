# Android (M8): архитектура и решения

Статус: **заготовка этапа M8** (код оболочки ещё не начат).

## Решение по Tor для Android

Для M8 фиксируется вариант **собственной сборки официальных `tor` + `lyrebird` под Android ABI**
(`arm64-v8a`, при необходимости `x86_64`) из исходников Tor Project с воспроизводимой сборкой и проверкой
лицензий (BSD-3-Clause и др.). Причины: контроль версии/обновлений, отсутствие зависимости от внешнего
приложения Orbot, единый механизм мостов (obfs4/snowflake/webtunnel). Оценка Arti как альтернативы
откладывается до появления стабильной поддержки мостов и Android-сборки. Бинарники в репозиторий не
коммитятся — скачиваются/собираются скриптом и проверяются по SHA-256 (как Tor Expert Bundle в M1).

## Архитектура

- Kotlin/Compose приложение + `VpnService` (foreground service, уведомление, разрешение пользователя).
- TUN-дескриптор `VpnService.Builder.establish()` передаётся в Rust-ядро (`saya-core`/`saya-tunnel`/
  `saya-tor`/`saya-inbounds`) через UniFFI/JNI; ядро возвращает `cdylib` (`arm64-v8a`).
- Маршрутизация приложений — средствами Android: `addAllowedApplication` / `addDisallowedApplication`
  (эквивалент `tun-split`; правила хранятся в настройках приложения).
- Внутри ядра: Tor SOCKS5 (`127.0.0.1:9150`) + `saya_tunnel::TunnelEngine` для TCP/DNS fake-IP; UDP кроме DNS
  отбрасывается; входящие `wireguard`/`shadowsocks` слушают loopback.
- Секреты — `EncryptedSharedPreferences`/Android Keystore на стороне Kotlin, в ядро передаются через IPC
  вызова UniFFI; в логи не попадают.

## Этапы реализации

1. Cargo-крейт `saya-mobile` (UniFFI-экспорт `start(config, tun_fd)`, `stop()`, `status()`, `events()`), сборка
   `cdylib` для `aarch64-linux-android` (NDK).
2. Gradle-проект `android/` с VpnService, экранами статуса/режимов/правил и экспортом конфигов.
3. Скрипт сборки Tor/lyrebird под Android + проверка SHA-256/лицензий.
4. Тесты на эмуляторе/устройстве: поднятие Tor, трафик выбранных приложений через Tor или напрямую,
   сворачивание/перезапуск сервиса, отсутствие утечек при падении Tor.

## Ограничения

- UDP/ICMP не туннелируются (Tor TCP-only), QUIC откатывается на TCP.
- На Android один активный `VpnService`; одновременно с другими VPN-клиентами Saya работать не будет.
- Размер APK вырастет за счёт `tor`/`lyrebird`/`ring`; нужна оценка размера и лицензий в `THIRD_PARTY.md`.
