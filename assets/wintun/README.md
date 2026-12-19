# Wintun (Windows TUN-драйвер)

Этот каталог — место для официального подписанного `wintun.dll`. Сам DLL в
репозиторий **не включается** (бинарный подписанный файл) и загружается скриптом:

```powershell
pwsh -File scripts/fetch-wintun.ps1
```

Скрипт скачивает `wintun-0.14.1.zip` с wintun.net, проверяет SHA-256 архива

```
07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
```

и кладёт результат в:

```
assets/wintun/amd64/wintun.dll          # x86_64
assets/wintun/LICENSE-WINTUN.txt        # лицензия prebuilt-DLL из архива
```

Поиск DLL во время работы (`saya_platform::wintun::locate_wintun_runtime`):

1. переменная окружения `SAYA_WINTUN_DLL` (если файл существует);
2. `<каталог exe>\wintun.dll`, `<каталог exe>\assets\wintun\amd64\wintun.dll`,
   `<каталог exe>\assets\wintun\wintun.dll`, `<каталог exe>\wintun\wintun.dll`;
3. `<текущий каталог>\assets\wintun\amd64\wintun.dll` (запуск из корня репозитория);
4. `%SAYA_HOME%\bin\wintun.dll`;
5. `%SystemRoot%\System32\wintun.dll`.

DLL загружается только динамически через `LoadLibrary`/`GetProcAddress`
(crate `libloading`) — статическая линковка не используется. Условия
распространения см. в `docs/THIRD_PARTY.md`; исходники Wintun (GPLv2) в проект
не включаются.
