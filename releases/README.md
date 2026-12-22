# Готовые сборки Saya Client

Эта папка содержит готовые файлы для скачивания (обновляются скриптом
`scripts/publish-releases.ps1` из `dist/`).

## Файлы

- `Saya-Client-windows-x64.zip` — портативная сборка для Windows 10/11 x64:
  `saya.exe`, `saya-tui.exe`, `sayad.exe`, `wintun.dll` и README. Распакуйте архив
  в отдельную папку и запускайте `saya-tui.exe` (TUI) или `saya.exe` (CLI).
  Для TUN-режима нужны права администратора; Tor Expert Bundle скачивается при
  первом подключении.
- `saya-client-android-debug.apk` — Android 8.0+ (API 26+), `arm64-v8a` и `x86_64`.
  Debug-подпись; установка вручную (разрешить установку из неизвестных источников).
  Внутри Arti 0.49 + `lyrebird` (obfs4/snowflake/webtunnel/vanilla-мосты), в UI
  есть переключатель «Прямой Tor» / «Мосты (PT)».
- `SHA256SUMS.txt` — контрольные суммы SHA-256 файлов выше.

## Проверка целостности

```powershell
Get-FileHash .\Saya-Client-windows-x64.zip -Algorithm SHA256
Get-FileHash .\saya-client-android-debug.apk -Algorithm SHA256
```

Сверьте вывод с `SHA256SUMS.txt`.

## Ограничения

- Android APK не проверялся на реальном устройстве/эмуляторе в среде сборки.
- Windows-сборка: один TCP-поток Tor не ускоряется изоляцией цепочек; выигрыш
  только на параллельных соединениях. Для TUN/tun-split нужен запуск от
  администратора.
- Android-подпись отладочная; для публикации в Google Play нужна release-подпись.
