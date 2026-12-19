# Архитектура Saya Client

Документ описывает целевую архитектуру Rust-приложения. Детали протоколов и правил маршрутизации —
в [`PROTOCOLS.md`](PROTOCOLS.md), безопасность — в [`SECURITY.md`](SECURITY.md), этапы — в [`PLAN.md`](PLAN.md).

## 1. Общая схема

```
┌────────────────────────────── Frontends ──────────────────────────────┐
│  saya-tui (ratatui)                 saya-cli (clap/команды)           │
└───────────────────────────────┬───────────────────────────────────────┘
                    in-process API / IPC (M6: named pipe, JSON)
┌───────────────────────────────▼───────────────────────────────────────┐
│                         saya-daemon (оркестратор)                     │
│  state machine · события · настройки · управление inbound-ами         │
└───────┬───────────────────┬───────────────────┬───────────────────────┘
        │                   │                   │
┌───────▼───────┐   ┌───────▼────────┐   ┌──────▼─────────────────────┐
│ saya-inbounds │   │  saya-tunnel   │   │        saya-tor            │
│ WG, SS, ...   │   │ TUN, smoltcp,  │   │ bundle, torrc, supervisor, │
│ (OpenVPN...)  │   │ fake-IP DNS,   │   │ ControlPort, мосты, Moat   │
│               │   │ policy routing │   │                            │
└───────┬───────┘   └───────┬────────┘   └──────┬─────────────────────┘
        │                   │                   │
        └─────────┬─────────┴─────────┬─────────┘
                  │                   │
          ┌───────▼───────┐   ┌───────▼────────┐
          │   saya-net    │   │  saya-platform │
          │ SOCKS5/HTTP,  │   │ WinINET, Wintun│
          │ IP-check,     │   │ маршруты, DNS, │
          │ Moat, порты   │   │ PID-таблицы    │
          └───────────────┘   └────────────────┘
                  │
          ┌───────▼───────┐
          │  saya-core    │  модели, конфиг, пути, ошибки, события, константы
          └───────────────┘
```

Внешние процессы: `tor.exe` и `lyrebird.exe` из Tor Expert Bundle (управляет только `saya-tor`).

## 2. Crate-и и зоны ответственности

| Crate | Ответственность | Не делает |
|---|---|---|
| `saya-core` | `AppPaths`, `Settings`, `TorMode`, `InboundKind`, `SplitPolicy`, `AppRule`, события, ошибки, константы (порты, таймауты, зеркала, fallback-мосты, bypass-списки) | I/O, сеть, ОС-вызовы |
| `saya-tor` | Поиск/скачивание/проверка/распаковка Tor Bundle, `torrc`, запуск и остановка `tor.exe`, PID-файл, очистка зависших процессов, ControlPort-клиент, bootstrap-мониторинг, перебор режимов, Moat-кэш, автовосстановление | Пользовательский ввод, входящие прокси |
| `saya-net` | Аллокация портов, SOCKS5-клиент (CONNECT по IPv4/domain/IPv6), HTTPS поверх SOCKS5, HTTP-прокси-клиент, проверка выходного IP, поиск локального прокси, Moat API | Жизненный цикл Tor |
| `saya-tunnel` | Wintun-адаптер (через `saya-platform`), userspace-стек (smoltcp), TCP-релей в SOCKS5, fake-IP DNS, таблица потоков, policy routing, таймеры/лимиты | Изменение реестра, прямые WinAPI вне платформы |
| `saya-inbounds` | Реализации входящих VPN-режимов: WireGuard, Shadowsocks (позже OpenVPN и др.); конфиги/экспорт, жизненный цикл `Inbound` | Запуск Tor, системные маршруты; режим `proxy` использует порты Tor напрямую |
| `saya-platform` | Все ОС-вызовы: WinINET-прокси, Wintun, маршруты/DNS, таблицы TCP/UDP → PID, single-instance, права; позже Linux/Android-адаптеры | Бизнес-логика |
| `saya-daemon` | Оркестрация: `SayaDaemon`, state machine, запуск/остановка Tor и inbounds, подписка на события, сохранение настроек, IPC-контракт | ОС-вызовы напрямую |
| `saya-ipc` | (M6) Типы запросов/ответов, сервер named pipe (Windows) / Unix-сокета, ACL/аутентификация | UI |
| `saya-cli` | Команды `connect/status/disconnect/mode/apps/export/doctor/restore-proxy` | Прямой доступ к `saya-tor` в обход daemon API |
| `saya-tui` | Экраны ratatui: главный, выбор режима, split tunneling, настройки, логи, экспорт конфигов | Бизнес-логика |

Зависимости направлены только «внутрь» (см. `AGENTS.md`). `saya-platform` может зависеть от `saya-core`;
остальные платформенно-независимы.

## 3. Модель процессов и привилегий

### Прототип (M1–M5)

Один процесс `saya-tui` / `saya-cli` содержит `saya-daemon` in-process. Для режимов `proxy` права
администратора не нужны. Для `tun` / `tun-split` требуется запуск с правами администратора (Wintun, маршруты,
системный прокси).

### Целевая (M6+)

- **`sayad`** — привилегированный фоновый компонент (Windows service или helper, запускаемый через UAC):
  Wintun, маршруты, DNS, системный прокси, запись в реестр. Слушает named pipe `\\.\pipe\saya-daemon` с ACL
  только для текущего пользователя (и SYSTEM/Administrators).
- **`saya-tui` / `saya-cli`** — непривилегированные frontends, общаются с `sayad` через `saya-ipc`:
  команды (`Connect`, `Disconnect`, `SetMode`, `SetTorMode`, `AddAppRule`, ...) и подписка на события.
- **Single instance:** глобальный mutex/лок-файл; повторный запуск frontend подключается к существующему
  `sayad`, повторный запуск daemon завершается с понятной ошибкой.

## 4. Состояния и события

`DaemonState`: `Idle` → `Preparing` → `Connecting` → `Connected` → `Disconnecting` → `Idle`; из любого рабочего
состояния возможен переход в `Error` (с подсказками).

`DaemonEvent` (типизированный enum, доставляется подписчикам):

| Событие | Поля |
|---|---|
| `StateChanged` | `state`, `message`, `hints` |
| `Progress` | `percent`, `detail` |
| `Attempt` | `tor_mode`, `index`, `total`, `via_local_proxy` |
| `Ports` | `socks`, `http`, `control` (порты Tor), `inbound` (порты inbounds) |
| `ExitIp` | `ip`, `is_tor`, `country`, `country_name`, `city`, `org`, `error` |
| `Log` | `level`, `target`, `text` (без адресов назначения на `info`) |
| `InboundStatus` | `kind`, `running`, `listen`, `connections` |
| `RuleMatched` | `process`, `action` (`Tor`/`Direct`) — только на `debug`/агрегаты |

## 5. Жизненный цикл Tor (`saya-tor`)

### 5.1 Подготовка

1. `stop_tor()` (остатки прошлого запуска) и `cleanup_stale_processes()` — только процессы, чей PID записан в
   `state\tor.pid`, либо чей exe находится в `%SAYA_HOME%\bin` и является `tor.exe`/`lyrebird.exe`.
2. `allocate_ports(prefs)` — проверка свободности TCP-портов на `127.0.0.1`, сдвиг вверх при занятости.
3. `ensure_bundle(cancel)`:
   - `resolve_install(manual_dir)`: ручной каталог → `bin\tor-*` (маркер `install.json`);
   - иначе загрузка: определение версии (листинг зеркал, fallback `PINNED_TOR_VERSION`), скачивание
     `tor-expert-bundle-windows-x86_64-<ver>.tar.gz` по очереди зеркал, SHA-256 из
     `sha256sums-signed-build.txt` (если доступна), безопасная распаковка во временный каталог, проверка
     набора файлов (`tor/tor.exe`, `tor/pluggable_transports/lyrebird.exe`, `data/geoip`, `data/geoip6`),
     атомарный `os.replace` в `bin\tor-<ver>`.
4. Построение списка кандидатов: фиксированный режим → `[mode]`; `auto` → `[fresh?, last_good?, snowflake,
   obfs4, direct]`.

### 5.2 Попытка подключения

Для каждого кандидата (до двух локальных попыток на кандидата):

1. `build_torrc(mode, ports, upstream)` → атомарная запись `state\torrc`.
2. `Popen(tor.exe -f torrc)`, `cwd = bundle.root`, без окна; сохранить PID; запустить потоки чтения stdout
   (`logs\tor.log`, ротация > 2 МБ) и наблюдатель завершения процесса.
3. Подключиться к `ControlPort`, прочитать `state\tor-data\control_auth_cookie`,
   отправить `AUTHENTICATE <hex>`; опрашивать `GETINFO status/bootstrap-phase` каждые ~350 мс.
4. Парсить `PROGRESS`, `TAG`, `SUMMARY`; таймауты: bootstrap (direct 35с, obfs4 60с, fresh 65с, snowflake 110с,
   custom 75с) и stall (18/30/30/60/40с). При `PROGRESS=100` проверить, что SOCKS-порт реально принимает
   соединения (до 4 с), и только тогда считать попытку успешной.
5. При ошибках:
   - `same data directory` → очистка зависших своих процессов, повтор;
   - ошибка bind порта → переаллокация портов, повтор;
   - иначе — следующий кандидат.

После провала всех кандидатов в `auto`: если вышестоящий прокси не задан, искать локальный прокси на типичных
портах (7890, 7891, 7897, 10808, 10809, 1080, 2080, 8889, 10801, 20171, 8080, 3128) и повторить круг через него.
Найденный прокси запоминается в памяти до перезапуска.

### 5.3 После успеха

- `StateChanged(Connected)`, сохранение `last_good_mode`; запуск IP-проверки через SOCKS5.
- Фоновое обновление свежих мостов: если возраст `cache\fresh_bridges.json` ≥ 15 мин (или кэша нет), POST в
  Moat API через `HTTPTunnelPort` работающего Tor (`bridges.torproject.org/moat/...`, страна `ru`, транспорты
  `obfs4`, `webtunnel`, `snowflake`), фильтр только `obfs4`/`webtunnel` (без IPv6-заглушек `2001:db8:`),
  сохранение с меткой времени. TTL кэша — 12 ч.
- Если режим `connected` и `tor.exe` неожиданно завершился: до 3 переподключений за 15 минут с задержкой 1.5 с
  (в CLI автовосстановление выключено).

### 5.4 Остановка

1. `SIGNAL SHUTDOWN` по аутентифицированному ControlPort-сокету; ожидание до 6 с.
2. `terminate()`, затем при необходимости `taskkill /F /T /PID` + `kill()`.
3. Очистить PID-файл.
4. Остановить inbounds и TUN-guard (восстановить маршруты/DNS/системный прокси).

## 6. Режимы работы и потоки данных

### 6.1 `proxy`

```
приложение → SOCKS5/HTTP прокси самого Tor (127.0.0.1:9150 / 127.0.0.1:9080) → сеть Tor → интернет
```

Отдельный inbound-сервер для режима `proxy` не нужен: используются `SocksPort` и `HTTPTunnelPort` процесса
`tor.exe` напрямую (как в Python-прототипе). Порт берётся из `Ports`-события (по умолчанию 9150/9080).

Опционально `saya-platform::SystemProxy` включает системный прокси Windows (HTTP + SOCKS, `ProxyOverride` с
российскими доменами и локальными адресами; `AutoConfigURL` временно удаляется). Исходные значения один раз
сохраняются в `state\proxy_backup.json` и восстанавливаются при отключении/ошибке/закрытии/следующем старте.

### 6.2 `tun`

```
приложение → Wintun "Saya" (10.66.0.1/24, DNS 10.66.0.53, маршруты 0/1 + 128/1)
           → userspace-стек (smoltcp, IPv4)
           → TCP: CONNECT в Tor SOCKS5 (домен из fake-IP) → интернет
           → UDP/53: fake-IP DNS → 198.18.x.x; остальной UDP: drop
           → IPv6: в TUN и drop (или блокировка на адаптере)
```

Компоненты `saya-tunnel`:

- **TunDevice** (трейт `saya-platform`): чтение/запись IP-пакетов, настройка адреса/MTU/DNS, снимок и
  восстановление маршрутов/DNS.
- **Netstack** (`saya-tunnel/src/runtime.rs`, `TunnelEngine`/`run_tunnel`): `smoltcp 0.12` (`medium-ip`,
  AnyIP, маршрут по умолчанию через `10.66.0.1`, MTU 1400); TCP-сокет создаётся на каждый SYN (слушает порт
  назначения до подачи пакета в стек), поэтому принимаются соединения на любой адрес/порт. UDP/53, ICMP,
  IPv6 и прочие протоколы обрабатываются/отбрасываются на IP-уровне до стека.
- **FlowTable**: ключ `(proto, src_ip, src_port, dst_ip, dst_port)` → `Flow { pid?, policy, state, fake_ip?,
  tx/rx буферы, таймеры }`.
- **DnsInterceptor**: минимальный DNS-кодек `dns.rs` (A/AAAA/прочие типы), для A выдаёт адрес из пула
  `198.18.0.0/15` и запоминает `fake_ip ↔ hostname` (LRU с TTL); AAAA → пустой ответ (IPv6 не используется);
  прочие типы — `NOTIMP`/пустой ответ. UDP/53 перехватывается на IP-уровне (`udp::handle_udp`), TCP/53 к
  `10.66.0.53:53` обслуживается локально `process_dns_stream` (length-prefixed RFC 1035). Никакие DNS-запросы
  не уходят в системный резолвер для Tor-потоков. (`hickory-proto` не понадобился.)
- **TcpRelay**: после handshake с гостем короткоживущий поток-коннектор открывает SOCKS5 `CONNECT` с
  `ATYP=DOMAIN` (если адрес — fake-IP) или `ATYP=IP`; неблокирующий pump между smoltcp-сокетом и SOCKS-сокетом
  идёт с ограниченными буферами (`pending_limit`, backpressure через окно TCP), корректным полузакрытием (FIN)
  и таймаутом простоя; при ошибке `CONNECT` гость получает RST (fail closed).
- **PolicyEngine** (`saya-tunnel/src/policy.rs`): правила `settings.split_tunneling` компилируются в
  case-insensitive matcher; path-правила приоритетнее name-правил; неизвестный владелец получает действие по
  умолчанию политики. В runtime решение принимается на SYN, владелец ищется через `FlowOwnerLookup`
  (`saya-platform/src/flow_pid.rs`: `GetExtendedTcpTable`/`GetExtendedUdpTable` +
  `QueryFullProcessImageNameW`) и кэшируется в `Conn` до закрытия потока.
- **DirectEgress**: для правил `Direct` коннектор `open_direct_tunnel` резолвит fake-IP домен системным
  резолвером (адреса из `198.18.0.0/15` отфильтровываются) и открывает `TcpStream::connect_timeout` напрямую,
  минуя Tor; поток ретранслируется тем же неблокирующим pump. Событие `RuleMatched` уходит в daemon через
  `RuleEventSink` (без адресов назначения/доменов).
- **MSS/MTU**: MTU TUN 1400–1420 (подобрать под Tor/мосты), clamp MSS для TCP.

Маршруты и DNS применяются после успешного bootstrap Tor и запуска inbounds; при любом выходе guard
восстанавливает снимок. `state\tun_backup.json` позволяет восстановить сеть при следующем старте после
аварийного завершения.

Реализация в daemon (`crates/saya-daemon/src/tunnel.rs`):

- `TunnelBackend`/`TunnelHandle` — абстракция для тестируемости; `PlatformTunnel` (Windows) открывает
  `WintunAdapter` через `locate_wintun_runtime`, настраивает IPv4/MTU (`configure_adapter`), применяет
  `TunGuard::apply` с маршрутами `all_tun_routes` и DNS `10.66.0.53`, затем запускает поток `saya-tun` с
  `saya_tunnel::run_tunnel_with_port` (SOCKS-порт читается из `AtomicU16` и обновляется после
  автовосстановления Tor). Остановка: `shutdown` → join потока (адаптер закрывается в `Drop`) → `TunGuard::restore`.
- `SayaDaemon` создаёт события TorManager через отдельный поток `saya-daemon-events`, чтобы запуск/остановка
  туннеля не блокировали эмиттер Tor. В режиме `tun-split` позже сюда добавляется `PolicyEngine`/PID-таблица.
- Жизненный цикл: `Connected` → туннель запускается **до** публикации события фронтендам (при ошибке запуска
  публикуется `Log(Error)`, подключение останавливается, `Connected` не отправляется). `Preparing`/`Connecting`/
  `Error` при активном туннеле — fail-closed (маршруты остаются, пакеты отбрасываются). `Disconnecting`/`Idle`,
  `SayaDaemon::disconnect`/`shutdown` и смена режима в настройках — остановка туннеля и восстановление сети.
- При старте `recover_stale` проверяет `state\tun_backup.json`; `saya disconnect`/`saya doctor` также вызывают
  `recover_stale_tunnel`.

### 6.3 `tun-split`

То же, что `tun`, плюс `PolicyEngine`:

- `SplitPolicy::AllExceptListed` — по умолчанию `Tor`; правило `Direct` переводит приложение в прямое соединение;
- `SplitPolicy::OnlyListed` — по умолчанию `Direct`; правило `Tor` направляет в Tor;
- правило = полный путь exe (приоритет) или имя файла (case-insensitive); правила хранятся в
  `settings.json` (раздел `split_tunneling`).

Определение PID: на Windows `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` по локальному адресу/порту
клиента; для UDP — `GetExtendedUdpTable`. Для каждого нового потока ищется владелец; если не найден — политика
по умолчанию (безопасный вариант для `OnlyListed` — Direct, для `AllExceptListed` — Tor; задокументировано в
`PROTOCOLS.md`). Кэш `flow → pid` живёт до закрытия потока (поле `Conn` в `saya-tunnel/src/runtime.rs`).

Реализация:

- `saya-daemon` запускает `PlatformTunnel` с `TunnelConfig::split_tunneling = Some(settings.split_tunneling)`
  для `WorkMode::TunSplit` и передаёт `RuleEventSink` (слабый указатель на `DaemonShared`), который
  транслирует `RuleMatchEvent` в `DaemonEvent::RuleMatched { process, action }` — без доменов и IP назначения.
- Изменение правил/политики при активном туннеле пересоздаёт туннель (`update_settings` → stop + start), чтобы
  новая политика применилась сразу; сохранение тех же настроек туннель не перезапускает.
- TUI: экран «Приложения» (`a` на главном экране): политика (`p`), список правил с выделением, добавление
  полного пути (`a` — диалог ввода), переключение Tor/Direct (`Space`/`t`), удаление (`d`/`Delete`),
  предупреждения о Direct и name-правилах. CLI: `saya apps list|add|remove|policy`.

### 6.4 `wireguard`

```
клиент WireGuard → UDP 127.0.0.1:51820 (Saya WG inbound)
                 → Noise_IKpsk2 handshake, расшифровка IP-пакетов
                 → userspace-стек (аналогично tun, виртуальный адрес клиента 10.66.66.2/32, DNS 10.66.66.1)
                 → TCP через Tor SOCKS5; UDP/53 через fake-IP DNS; остальной UDP drop
```

- Ключи: серверная пара X25519, у клиента — публичный ключ сервера и свой приватный; опционально PSK.
- MTU 1380–1420; `PersistentKeepalive = 25` в экспортируемом конфиге.
- По умолчанию слушает loopback; LAN-режим (`0.0.0.0`) — явное включение пользователем, обязательна
  аутентификация по публичным ключам, рекомендуется ограничение по IP/MAC файрволом.
- Клиентский конфиг экспортируется в `wg-saya.conf`; приватный ключ клиента можно сгенерировать на месте.

### 6.5 `shadowsocks`

```
клиент Shadowsocks/Clash/sing-box → TCP 127.0.0.1:8388 (AEAD inbound)
                                   → расшифровка, адрес назначения (IPv4/domain/IPv6)
                                   → SOCKS5 CONNECT в Tor (домен — на разрешение Tor)
                                   → зашифрованный ответ клиенту
```

- Шифры MVP: `aes-256-gcm`, `chacha20-ietf-poly1305` (по возможности `2022-blake3-*`).
- UDP ASSOCIATE не поддерживается — корректный отказ (Tor не может UDP).
- Экспорт: `ss://` URI и JSON-профиль.

## 7. Хранилище и настройки

`AppPaths` (как в `paths.py`, с новым именем):

```
%SAYA_HOME% (по умолчанию %LOCALAPPDATA%\Saya)
├─ bin\tor-<версия>\
├─ state\
│  ├─ torrc
│  ├─ tor-data\
│  ├─ tor.pid
│  ├─ proxy_backup.json
│  ├─ tun_backup.json
│  ├─ inbounds.json          # ключи/пароли (DPAPI/ACL)
│  └─ browser-profiles\      # при необходимости запуска браузера (позже)
├─ cache\fresh_bridges.json
├─ logs\tor.log, saya.log
└─ settings.json
```

`settings.json` (черновые поля; имена финализируются в M1):

```json
{
  "tor_mode": "auto",
  "custom_bridges": "",
  "system_proxy": true,
  "auto_connect": false,
  "socks_port": 9150,
  "http_port": 9080,
  "control_port": 9151,
  "last_good_mode": "",
  "tor_dir": "",
  "upstream_proxy": "",
  "work_mode": "proxy",
  "inbound": {
    "wireguard": { "listen": "127.0.0.1:51820", "mtu": 1400 },
    "shadowsocks": { "listen": "127.0.0.1:8388", "method": "chacha20-ietf-poly1305" }
  },
  "split_tunneling": {
    "policy": "all-except-listed",
    "rules": [
      { "app": "C:\\Program Files\\App\\app.exe", "action": "direct", "match": "path" }
    ]
  }
}
```

Примечание: порты Tor (9150/9080/9151) и порты inbounds (WireGuard 51820, Shadowsocks 8388) не должны
конфликтовать между собой — при выборе inbound-порта учитывать занятые порты Tor и сдвигать при необходимости.
Режим `proxy` использует порты Tor напрямую (`socks_port`/`http_port`).

## 8. Обработка ошибок и восстановление

- **Guard-объекты**: `SystemProxyGuard`, `TunGuard` — фиксируют исходное состояние при применении и
  восстанавливают в `Drop` + явном `restore()`. Дополнительно снимок на диске (`*_backup.json`) для аварийного
  восстановления при следующем старте.
- **Отмена**: `CancellationToken` для загрузки, bootstrap, перебора режимов; все ожидания с таймаутами.
- **Паника**: верхнеуровневый обработчик в daemon/frontend пытается восстановить сеть/прокси и записать ошибку в
  лог без секретов.
- **Зависшие процессы**: `state\tor.pid` + проверка каталога `bin`; при ошибке `same data directory` —
  повторная очистка только своих процессов.
- **Занятые порты**: переаллокация и повтор попытки (до 2 локальных попыток).

## 9. Зависимости (кандидаты, проверить лицензии перед добавлением)

| Назначение | Кандидаты |
|---|---|
| Async/runtime | `tokio`, `futures`, `async-trait`, `tokio-util` (CancellationToken) |
| Ошибки/логи | `thiserror`, `anyhow`, `tracing`, `tracing-subscriber` |
| Сериализация/конфиг | `serde`, `serde_json`, `toml` (при необходимости) |
| Скачивание/архивы | `reqwest` (rustls) или `ureq`; `tar`, `flate2`, `sha2`, `hex` |
| Криптография inbounds | `boringtun` (WG) или `x25519-dalek` + `chacha20poly1305` + `blake2`; `shadowsocks-crypto`/`shadowsocks` |
| TUN/netstack | `smoltcp`, `ipstack`/`netstack-smoltcp`, `wintun`/`windows` (Win32 API), `tun` (Linux) |
| DNS | `hickory-proto` |
| Windows API | `windows` (Win32), `winreg` (реестр) |
| TUI/CLI | `ratatui`, `crossterm`, `clap` |
| Тесты | `tempfile`, `tokio-test`, `proptest`/`insta` (по необходимости) |
| Безопасность ключей | `windows` DPAPI (`CryptProtectData`) |

Правило: каждая новая зависимость обосновывается в PR/задаче, проверяется лицензия (MIT/Apache-2.0/BSD/ISC) и
`cargo deny`/`cargo audit`.
