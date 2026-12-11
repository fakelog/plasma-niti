# Текущее устройство (подтверждено исходным кодом)

Статус: **Текущее** — каждый пункт этого документа подтверждён файлами
действующего репозитория `plasma-niti`. Это не описание цели и не обещание
будущего. Целевое устройство — в [TARGET.md](TARGET.md); временные конструкции
перехода — в [TRANSITION.md](TRANSITION.md).

**Статус M1.** Реализация M1 (Rust workspace, `niti-daemon`, `niti-system-agent`,
SQLite-состояние, версионированные события, polkit по операции) и её локальные
проверки **завершены**, независимое ревью M1 **закрыто** — финальный approve без
открытых findings. M1 принят по локальным проверкам: **188 passed / 0 failed**.
GitHub Actions и `makepkg` не запускались. Ворота выхода и снятие переходных
звеньев остаются в [`../roadmap/MILESTONES.md`](../roadmap/MILESTONES.md) §2.

Слой M0 (Plasmoid + два KCM + `backend.py` + одноразовый `niti-helper`,
`NITI_SECRET_B64`, poll из QTimer) остаётся действующим: UI по-прежнему идёт
через него. Слой M1 добавляется как второй, уже не переходный путь (без
снятия переходных звеньев: снятие — ворота этапов, не это изменение).

## 1. Что это сегодня

`plasma-niti` — лёгкая drop-in замена `plasma-nm` для KDE Plasma 6: сетевое,
VPN- и сертификатовое управление поверх `systemd-networkd`/`iwd`/`wpa_supplicant`
с сохранением полной совместимости с `NetworkManager`, если он присутствует.
Распространяется под GPL-3.0-or-later; форк `plasma-nm-networkd` (lumexren).

Подтверждено: `README.md`, `package/metadata.json`, `kcm/kcm_networkmanagement.desktop`,
`kcm_certificates/kcm_certificates.desktop`, `polkit/org.kde.niti.helper.policy`,
`helper/`, `package/contents/scripts/backend.py`.

## 2. Границы текущего процесса (диаграмма)

```mermaid
flowchart TD
  subgraph U["Пользовательский уровень (непривилегированный)"]
    A["Plasmoid org.kde.plasma.networkmanagement<br/>package/contents/ui/*.qml"]
    B["System Settings KCM<br/>kcm/kcm.cpp · kcm_networkmanagement.so"]
    C["Certificates & Trust KCM<br/>kcm_certificates/kcm_certificates.cpp"]
  end
  subgraph P["Один процесс на запрос (pkexec, без демона)"]
    D["backend.py<br/>package/contents/scripts/backend.py"]
    E["niti-helper (Rust)<br/>helper/src/*.rs → /usr/lib/niti/niti-helper"]
  end
  subgraph S["Системный уровень"]
    F["systemd-networkd / NetworkManager<br/>networkctl · nmcli · resolvectl · ip"]
    G["iwd / wpa_supplicant<br/>iwctl · wpa_cli · iw"]
    H["strongSwan (swanctl/vici)<br/>/etc/swanctl/{x509,private}"]
    I["p11-kit trust / etc/ca-certificates"]
  end

  A -->|"QML: CompactRepresentation/FullRepresentation, статус, скан, Wi-Fi, VPN"| D
  B -->|"KQuickConfigModule: backendData, vpn*, wifi*, certs Q_PROPERTIES"| D
  C -->|"KQuickConfigModule: personal/ca/trust Q_PROPERTIES"| D
  D -->|"pkexec /usr/lib/niti/niti-helper <group> · stdin JSON · stdout JSON"| E
  D -->|"сеть: nmcli/networkctl/resolvectl/ip/iwctl/wpa_cli"| F
  D -->|"Wi-Fi: iwctl/wpa_cli, чтение /sys/class/net"| G
  E -->|"swanctl --initiate/--terminate/--load-conns/--list-sas"| H
  E -->|"p11-kit / update-ca-trust extract"| I
```

Никакого долгоживущего процесса Niti в слое M0 нет: `backend.py` и
`niti-helper` запускаются по запросу и завершаются после одного ответа.
Постоянного D-Bus сервиса, демона состояния или event-канала в M0 нет —
они появляются в слое M1 (§2.1).

## 2.1. Слой M1: демон, агент, версионированный D-Bus API, события, SQLite (подтверждено кодом)

Статус: **Текущее (M1)** — реализация и локальные проверки завершены,
независимое ревью M1 закрыто: финальный approve без открытых findings; M1 принят
по локальным проверкам. Отдельная разметка `[stable]` в API-документах не
применяется.
Источники: корневой `Cargo.toml` (workspace: `helper`, `crates/niti-core`,
`crates/niti-daemon`, `crates/niti-system-agent`), `crates/niti-daemon/src/*`,
`crates/niti-system-agent/src/*`, `crates/niti-core/src/{state,api,types,error,client}.rs`,
`dbus/`, `systemd/`, `polkit/org.niti.v1.policy`, `PKGBUILD`, тесты
`crates/*/tests/*` (см. [`../development/TESTING.md`](../development/TESTING.md)).

### 2.1.1. Rust workspace

- Корневой `Cargo.toml` объявляет workspace (resolver 2, edition 2021,
  rust-version 1.89, GPL-3.0-or-later) с четырьмя членами: `helper`
  (библиотека `niti_helper` + бинар `niti-helper`), `crates/niti-core`
  (типы, API демона, клиент агента, ошибки, **SQLite-состояние** через
  `rusqlite` bundled), `crates/niti-daemon` (непривилегированный демон),
  `crates/niti-system-agent` (привилегированный агент). `Cargo.lock`
  версионируется в корне; сборка/тесты уровня workspace:
  `cargo build --release --locked --workspace` (шаг `build()` `PKGBUILD`),
  `cargo test --workspace --locked` — 188 passed / 0 failed локально (без
  live-теста polkit; `../development/TESTING.md` §1.2). Прогон в GitHub
  Actions (`.github/workflows/test.yml`: jobs `helper` и `workspace`) и
  `makepkg` **не выполнялись**.

### 2.1.2. niti-daemon: непривилегированный, `org.niti.v1` на `/org/niti/v1`

- `crates/niti-daemon/src/lib.rs`: `WELL_KNOWN_NAME = "org.niti.v1"`,
  `OBJECT_PATH = "/org/niti/v1"`; системная шина (`Builder::system()`),
  имя запрашивается демоном; `systemd`-юнит `niti-daemon.service`
  (`systemd/niti-daemon.service`): `Type=dbus`, `BusName=org.niti.v1`,
  `User=niti`, `Group=niti`, `StateDirectory=niti/state`,
  `Environment=NITI_STATE_DIR=/var/lib/niti/state`, `Restart=on-failure`,
  `NoNewPrivileges=yes`. D-Bus-конфиг `dbus/org.niti.v1.conf`: имя владеет
  `unix-user:niti`, всем локальным клиентам разрешён вызов
  (`<allow send_destination="org.niti.v1"/>`); авторизация каждой
  чувствительной операции — в демоне через polkit, не на шине.
- Интерфейсы на `/org/niti/v1` (объект один, ADR 0008): `org.niti.v1.Connection`
  (`GetVersion` — `{api: "org.niti.v1", milestone: "M1",
  provider_contract: "org.niti.provider.v1"}`; `ListLinks`/`GetLink` —
  состояние из State Manager; `GetCapabilities` — `declared` vs
  `implemented` (ADR 0003: объявлено `vpn-profile` + connect/disconnect/save/
  delete/list/get и lifecycle-состояния, реализовано только то, что есть в
  State Manager); `ConnectLink`/`DisconnectLink`/`CancelOperation`/
  `GetConnectionState`), `org.niti.v1.Profile` (`ListProfiles`/`GetProfile`/
  `SaveProfile`/`DeleteProfile`/`ConnectProfile`/`DisconnectProfile`),
  `org.niti.v1.Credential` (`ListCredentials` работает через агента
  `cert-read list` — метаданные без секретов; `ImportCredential`/
  `DeleteCredential`/`SetTrust` объявлены, но возвращают
  `org.niti.error.NotInstalled` — M3 не реализован), `org.niti.v1.Secret`
  (`AuthorizeSecret` — polkit-действие есть, реализация `NotInstalled`,
  M4), `org.niti.v1.Policy` (`GetPolicy`/`SetPolicy` — `NotInstalled`, M7),
  `org.niti.v1.Diagnostics` (`GetEntries` — `NotInstalled`, M10).
- Секреты на границе агента: `niti-system-agent` отклоняет payload с
  секретными полями (`eap_secret` и т.п.) **до** обработчика
  (`service.rs: secret_field`); демон не передаёт секрет агенту —
  агент исполняет только структурированные команды без секретов.

### 2.1.3. События (версионированные, факт изменения)

- `crates/niti-daemon/src/events.rs` `EventPublisher` + журнал
  `CommittedEvent` в SQLite (`niti-core/src/state.rs`): монотонный `id`,
  `event_type` (`ConnectionStateChanged`/`ProfileChanged`/
  `CredentialChanged`/`PolicyChanged`/`CapabilitiesChanged`), `payload`
  (идентификаторы, без секретов), `operation_id`, `created_at`; демон
  drains `drain_events(since_id)` и публикует ровно один сигнал на переход
  на интерфейсе `org.niti.v1.Connection` (`ConnectionStateChanged`/
  `ProfileChanged`/`CredentialChanged`/`PolicyChanged`/
  `CapabilitiesChanged`); `CapabilitiesChanged` пока без тела (TODO до
  реестра провайдеров). Событие — факт изменения; авторитетное состояние —
  запрос к State Manager (ADR 0002). Версия события — версия интерфейса
  `org.niti.v1` (имя/мажор, ADR 0002 §2); добавление поля совместимо только
  в `a{sv}`-хвосте. Диаграмма состояний и переходов — в
  [`EVENTS.md`](../api/EVENTS.md) §8 и [`PUBLIC_API.md`](../api/PUBLIC_API.md) §10
  (демон реализует её в объёме M1: `Validating → PreparingCredentials →
  StartingProvider → Connecting → ApplyingNetworkPolicy → Connected`,
  cancel/error/rollback из промежуточных состояний).

### 2.1.4. polkit по операции (12 действий `org.niti.v1.*`)

- `polkit/org.niti.v1.policy`: **12 действий**, по одному на чувствительную
  операцию API (не по группе argv1): `connection.connect`,
  `connection.disconnect`, `connection.cancel`, `profile.save`,
  `profile.delete`, `profile.connect`, `profile.disconnect`,
  `credential.import`, `credential.delete`, `credential.trust`,
  `secret.authorize`, `policy.set`. Все write-действия —
  `allow_active=auth_admin_keep`; методы чтения (`ListLinks`, `GetLink`,
  `GetCapabilities`, `GetConnectionState`, `ListProfiles`, `GetProfile`,
  `GetPolicy`, `GetEntries`) polkit **не** авторизуются.
  `<annotate key="org.freedesktop.policykit.owner">unix-user:niti</annotate>`
  позволяет демону (пользователь `niti`) спрашивать polkit о вызывающих.
  В `crates/niti-daemon/src/authorization.rs` `Authorizer` —
  `zbus_polkit::AuthorityProxy::check_authorization` с действием метода
  (`org.niti.v1.profile.save` и т.д.); `MockAuthorization` для тестов.
  Live-проверка: `crates/niti-daemon/tests/polkit_live.rs`
  (1 тест; требует `bwrap`/`dbus-daemon`/`busctl`/`polkitd`,
  вне чистого снапшота пропускается) регистрирует ровно 12 действий
  `org.niti.v1.*` и fail-closed для неизвестного действия. Переходная
  политика `polkit/org.kde.niti.helper.policy` (6 действий по argv1-группе)
  остаётся действующей для M0-пути (`backend.py` → `pkexec niti-helper`);
  две политики сосуществуют (снятие звена 6 — ворота M1/M5,
  [`TRANSITION.md`](TRANSITION.md) §2/§9).

### 2.1.5. niti-system-agent: привилегированный, на основе helper

- `crates/niti-system-agent/src/{main,service}.rs` + `lib.rs`: D-Bus-сервис
  `org.niti.SystemAgent1` на `/org/niti/SystemAgent`, имя `org.niti.SystemAgent`
  (системная шина; `NITI_SESSION_BUS=0`; `dbus/org.niti.SystemAgent.conf`,
  `dbus/org.niti.SystemAgent.service`; `systemd/niti-system-agent.service`:
  `Type=dbus`, `BusName=org.niti.SystemAgent`). Отдельный бинарник
  `/usr/lib/niti/niti-system-agent` (PKGBUILD шаг сборки/установки) —
  привилегированная половина границы M1 (ADR 0004), основа — действующий
  `niti-helper`: агент переиспользует обработчики helper как библиотеку
  (`helper/Cargo.toml` `[lib] name="niti_helper"`, `helper/src/lib.rs`;
  `niti-system-agent/Cargo.toml` зависит от `niti_helper`).
- Авторизация агента — не polkit, а факт шины: разрешён только вызов от
  UID демона (`daemon_uid`, из конфигурации; `is_authorized` сравнивает
  `sender_uid` с `daemon_uid`, всё прочее `denied` без деталей). Группы:
  `vpn`, `vpn-read`, `cert-read`, `trust-read` (M1); запись `cert`/`trust`
  (M3) отклоняется **даже для UID демона** (`credential_and_trust_writes_are_refused_even_for_the_daemon`).
  Read-группы остаются read-only по правилу самого helper (`vpn-read delete`
  → `invalid_request`). Секретные поля отвергаются до обработчика.
- Тот же набор свойств helper (пути не от клиента, id-regex, секреты не в
  stdout/stderr/argv, `0600`+`O_EXCL`+rename) остаётся действующим через
  `helper/PROTOCOL.md` — это внутренний контракт переходной реализации и
  база агента, не стабильный публичный API Niti (ADR 0002, 0006).

### 2.1.6. Профили: CRUD, connect/disconnect, lifecycle, cancel, восстановление

- `crates/niti-daemon/src/profile.rs`, `connection.rs`,
  `crates/niti-core/src/api.rs` + `state.rs`:
  - `ListProfiles`/`GetProfile` (без секретов), `SaveProfile`/`DeleteProfile`
    с компенсацией (сначала агент `vpn save/delete`, затем коммит в состояние;
    при ошибке состояния — откат агента: повторный `vpn save` с предыдущим
    профилем или `vpn delete`), валидация профиля до вызова агента
    (`Profile::validate`: id `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`,
    обязательные `name`/`gateway`/`server_id`/`auth`, `cert_id`/`ca_id` как
    `CredentialId`, `remote_ts`/`dns` как Vec, `dpd_delay`, `always_on`);
  - `ConnectProfile`/`ConnectLink`: prevalidation (профиль/линк существуют),
    `start_connect` → `Validating` (событие записывается State Manager),
    затем `run_connection_lifecycle`: `PreparingCredentials →
    StartingProvider` (здесь агент `vpn connect`) `→ Connecting →
    ApplyingNetworkPolicy → Connected`; ошибка/отказ на шаге — агент
    `vpn disconnect` + `disconnect(reason=Failed)` (rollback), ровно одно
    событие на переход;
  - `CancelOperation(operation_id)`: реестр операций
    (`cancellation_registry`), `cancel_operation` в ядре, агент `vpn
    disconnect` при принятой отмене; из промежуточных состояний, один
    `ConnectionStateChanged(state=Disconnected, reason=cancelled)`;
    повторная отмена идемпотентна, неизвестный/завершённый токен —
    `{accepted:false}` без события (реализовано в объёме M1 для
    profile/connection-операций, `connect_regression.rs` 5 тестов);
  - `DisconnectProfile`/`DisconnectLink`: prevalidation конфликта с живым
    connect (Conflict без вызова агента), идемпотентный no-op на
    `Disconnected` (non-blocking disconnect no-op fix ревью M1 — в работе),
    компенсация: при сбое state-disconnect после успешного агента —
    повторный `vpn connect` только если был `Connected`;
  - восстановление после перезапуска (B3): `StateManager::new` →
    `reconcile_running_operations` (SQLite-журнал), демон при старте
    `recover_running_operations` → агент `vpn disconnect` для каждого
    восстановленного профиля (cleanup после падения), затем
    `EventPublisher::initialize` с `latest_event_id`.

### 2.1.7. SQLite-состояние (ADR 0007, M1)

- `crates/niti-core/src/state.rs`: `StateManager` — единственный источник
  правды; БД `/var/lib/niti/state/state.sqlite3` (WAL, foreign keys),
  каталог из `NITI_STATE_DIR` (default; `StateDirectory=niti/state` в юните);
  таблица `schema_migrations`, `SCHEMA_VERSION = 1`; профили (ссылки
  `cert_id`/`ca_id`, не пути к ключам и не секреты), линки/состояния
  соединений (`ConnectionState`: `Validating`/`PreparingCredentials`/
  `StartingProvider`/`Connecting`/`ApplyingNetworkPolicy`/`Connected`/
  `Disconnected`), журнал событий `CommittedEvent`, реестр операций для
  cancel/recovery. Миграций с откатом (M10) нет — схема создаётся текущей.

## 3. Клиенты

### 3.1. Plasmoid (трей-апплет)

- Идентификатор Plasma: **`org.kde.plasma.networkmanagement`** — это
  **идентификатор совместимости** (drop-in замена `plasma-nm`), а не
  доказательство публичного Niti API. Подтверждено `package/metadata.json`
  (`"Id": "org.kde.plasma.networkmanagement"`) и `README.md`.
- QML: `package/contents/ui/main.qml`, `CompactRepresentation.qml`,
  `FullRepresentation.qml`, `ConnectionItem.qml`, `Toolbar.qml`.
- Вызывает `backend.py` через `Qt.resolvedUrl("../scripts/backend.py")`
  (`main.qml:180`); секрет передаётся только через переменную окружения
  `NITI_SECRET_B64` (`main.qml:290`, base64 от UTF-8 секрета).

### 3.2. Network & VPN KCM (C++ Qt6/KF6)

- `kcm/kcm.h` / `kcm/kcm.cpp`, класс `KCMNetworkmanagement : public KQuickConfigModule`.
- Q_PROPERTY: `backendData`, `wifiNetworks`, `isScanning`, `bannerMessage`,
  `vpnSummary`, `vpnService`, `vpnProfiles`, `vpnSas`, `vpnDiagnostics`,
  `personalCerts`, `caCerts`, `vpnError`, `vpnBusy`, `certificatesLoaded` и др.
- Инвокации: `refreshStatus`, `scanWifi`, `connectWifi`, `disconnectWifi`,
  `executeLinkAction`, `flushDns`, `refreshVpn`, `refreshCertificates`,
  `saveVpnProfile`, `deleteVpnProfile`, `connectVpn`, `disconnectVpn`,
  `loadVpnDiagnostics`, `clearVpnError`.
- Ищет скрипт по трём путям: XDG `plasma/plasmoids/org.kde.plasma.networkmanagement/contents/scripts/backend.py`,
  dev-путь `~/Projects/plasma-niti/package/contents/scripts/backend.py`
  (только для разработки), системный `/usr/share/plasma/plasmoids/.../backend.py`.
- Секрет попадает в `backend.py` **только через окружение** QProcess
  (`kcm.cpp:111` комментарий: «argv is world readable»); тело запроса — через
  stdin, `backend.py` блокирует чтение до закрытия stdin.
- KCM зарегистрирован как `kcm_networkmanagement` (`X-KDE-AliasFor=systemsettings`).

### 3.3. Certificates & Trust KCM (C++ Qt6/KF6)

- `kcm_certificates/kcm_certificates.h` / `.cpp`, класс `KCMCertificates`.
- Q_PROPERTY: `personalCertificates`, `caCertificates`, `trustAnchors`, `busy`,
  `statusMessage`, `statusIsError`.
- Вызывает тот же `backend.py` (`certs_list`, `cert_import`, `cert_delete`,
  `trust_list`, `trust_add`, `trust_remove`); импортированный сертификат **не**
  становится доверенным — доверие отдельная операция (подтверждено
  `kcm_certificates.cpp:220-221`, `backend.py` `cert_import`).

## 4. Backend: `package/contents/scripts/backend.py`

Один скрипт, `#!/usr/bin/env python3`, **одна команда на процесс** (argv[1]),
ответ — JSON в stdout. Никакого демона: `main()` завершается после ответа.

Подтверждённые команды (ветви `main()`):

| Команда | Поведение |
|:--|:--|
| `status` / `get_status` (или без argv) | `nm_get_status()` или `netd_get_status()` по `detect_backend()`; добавляет `vpn_summary()` |
| `wifi_scan [iface]` | `nm_wifi_scan` / `netd_wifi_scan` |
| `wifi_connect ssid` | секрет из `NITI_SECRET_B64`/`niti_secrets`, не из argv; `nmcli ... passwd-file` или `iwctl station connect` (stdin, не `-P`) |
| `wifi_disconnect [iface]` | `nmcli device disconnect` / `iwctl station disconnect` |
| `wifi_radio on\|off` | только NetworkManager (`nmcli radio wifi`); для networkd — отказ |
| `link_action <up\|down\|reconfigure\|renew> <link>` | `nmcli device` / `networkctl up\|down\|reconfigure\|renew` + `ip link` |
| `service_action <start\|stop\|restart\|reload\|enable\|disable>` | `systemctl systemd-networkd` / `networkctl reload` |
| `vpn_status` | `run_helper("vpn-read","status")` → service/profiles/sas |
| `vpn_save` (stdin JSON) | секрет из `NITI_SECRET_B64` → `eap_secret` в payload helper |
| `vpn_delete\|vpn_connect\|vpn_disconnect\|vpn_diagnostics <id>` | валидация id через `paths.check_id`, затем helper группа `vpn` |
| `certs_list` | helper группа `cert-read` action `list` |
| `cert_import` (stdin: filename/content_b64/kind) | `NITI_SECRET_B64` → `password` helper; PKCS#12/PEM; DER-ветка существует, но типичный DER ошибочно классифицируется как PKCS#12 |
| `cert_delete <sha256:...>` | regex `^sha256:[0-9a-fA-F]{64}$`, helper группа `cert` |
| `trust_list` / `trust_add` / `trust_remove` | helper группы `trust-read`/`trust` |
| `open_settings [kcm_id]` | `systemsettings kcm_networkmanagement` или `kcmshell6` |
| `flush_dns` | `resolvectl flush-caches` / `systemd-resolve --flush-caches` |

Сетевой драйвер выбирается `detect_backend()`: `systemctl is-active
NetworkManager` → `systemctl is-active systemd-networkd` → наличие `nmcli` →
fallback `systemd-networkd`. Выбор выполняется заново для каждого вызова: per-call selection only, no
ownership state. Код не хранит владение интерфейсом и не запрещает
NetworkManager и systemd-networkd одновременно изменять один интерфейс;
исключительное владение интерфейсом — целевое требование ADR 0008
(per-interface ownership state, не текущий per-call выбор). Это M0-путь,
по-прежнему единственный путь UI (Plasmoid/KCM); после M1 он **не** является
единственным путём запроса в репозитории: `niti-daemon` обслуживает
профильные/connection-методы `org.niti.v1` в объёме M1 (§2.1), а клиенты
Plasma на D-Bus — это M2 (звено 4 `TRANSITION.md` снимается частично M1,
полностью M6).

Правила секретов в `backend.py` (подтверждено кодом):
- `NITI_SECRET_B64` удаляется из окружения дочернего `pkexec`-процесса
  (`run_helper`: `env = {k:v for ... if k != "NITI_SECRET_B64"}`).
- Пароль Wi-Fi не попадает в argv: `nmcli connection up ... passwd-file <temp>`
  с `0600` temp-файлом (`_nm_wifi_connect_with_secret`); `iwctl ... connect`
  читает passphrase из stdin (`input_data`), не `-P`.
- `redact()` заменяет известные секреты на `***` в сообщениях об ошибках.

Состояние между вызовами минимально и в памяти процесса: `_helper_state["skip"]`
кэширует «helper не установлен», чтобы не порождать `pkexec` на каждый poll.

## 5. Привилегированный helper: `helper/` (Rust)

Один процесс на запрос, вызывается **только** из `backend.py` через
`pkexec /usr/lib/niti/niti-helper <group>`. Тело — stdin JSON, ответ — stdout
JSON. Никакого демона, никакого D-Bus, никакого собственного polkit-совета:
единственная политика —
`/usr/share/polkit-1/actions/org.kde.niti.helper.policy` (аннотации
`org.freedesktop.policykit.exec.path` и `exec.argv1`).

Полный контракт (группы `vpn`, `vpn-read`, `cert`, `cert-read`, `trust`,
`trust-read`; действия; форматы `Profile`/`Cert`/`Sa`/`Service`; коды ошибок;
правила секретов — «ни один секрет не пишется в stdout/stderr/журнал/argv»,
«пути не принимаются от клиента», id-regex `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`,
`0600`+`O_CREAT|O_EXCL`+`rename`) — **источник `helper/PROTOCOL.md`**. Этот
документ ссылается на него и не дублирует схемы.

Подтверждено кодом `helper/src/main.rs` (M0-контракт; библиотека `niti_helper`
переиспользуется агентом M1, см. §2.1.5):

- `main()` читает `argv[1]` как группу, stdin — как JSON-тело, печатает ответ,
  выходит. Группы: `vpn`, `vpn-read`, `cert`, `cert-read`, `trust`, `trust-read`;
  любая другая группа — `InvalidRequest`.
- `dispatch` → `vpn::handle` / `vpn::handle_read` / `cert::handle` /
  `cert::handle_read` / `trust::handle` / `trust::handle_read`.
- `niti-helper` — Cargo-бинар `niti-helper` (`helper/Cargo.toml`, edition 2021,
  зависимости: serde, serde_json, x509-parser 0.18.1, sha2, base64).

Подтверждено `helper/src/vpn.rs`:

- Профили — файлы `niti-<id>.conf` в каталоге `paths::CONF_D` (профили из
  конфигов strongSwan); нечитабельный/непарсящийся файл остаётся в списке с
  `id`, `name`, `file` и `has_secrets`, но без настроек профиля.
- `save`: пишет `niti-<id>.conf` (0644), `eap_secret` — в
  `niti-<id>.secrets.conf` (0600), затем `swanctl --load-conns` (и
  `--load-creds --noprompt` при наличии секрета).
- `connect`/`disconnect`: `swanctl --initiate|--terminate --ike niti-<id>`.
- `diagnostics`: `journalctl -u strongswan.service -n <lines> -o json`.
- `list`/`status` доступны и в режиме чтения (`vpn-read`); запись — только `vpn`.

Граница привилегий в M0-пути: pkexec-гранулярность по **группе** (`argv1`).
Группы чтения `vpn-read`, `cert-read`, `trust-read` имеют `allow_active=yes`
(доступны активной сессии без пароля); записывающие группы `vpn`, `cert`,
`trust` требуют `auth_admin_keep`. Полный список — в
[`helper/PROTOCOL.md`](../../helper/PROTOCOL.md) и
[модели авторизации](../security/AUTHORIZATION.md). Это текущая, а не целевая
модель авторизации **переходного M0-пути**. Текущая (M1) граница для D-Bus API
демона — polkit **по операции**, 12 действий `org.niti.v1.*` (§2.1.4);
привилегированный уровень M1 — отдельный `niti-system-agent`, авторизуемый
UID демона, а не pkexec-группой (§2.1.5). `helper/PROTOCOL.md` остаётся
внутренним контрактом переходной реализации и базой агента, не стабильным
публичным API Niti (ADR 0002, 0006).

## 6. Polkit (текущий)

Действующие политики — две (сосуществование форм, [`TRANSITION.md`](TRANSITION.md) §2/§9):

- **M1 (текущая граница D-Bus API)**: `polkit/org.niti.v1.policy` — 12 действий
  `org.niti.v1.{connection.{connect,disconnect,cancel},profile.{save,delete,connect,disconnect},credential.{import,delete,trust},secret.authorize,policy.set}`,
  по одному на чувствительную операцию демона (не по группе); write —
  `auth_admin_keep`, чтения не авторизуются; `owner`-аннотация `unix-user:niti`.
  Демон — непривилегированный пользователь `niti` (systemd-юнит), проверка —
  `zbus_polkit` в `crates/niti-daemon/src/authorization.rs`. Live-проверка:
  `crates/niti-daemon/tests/polkit_live.rs` (12 действий, fail-closed).
- **M0 (переходная граница helper-пути)**: одна политика `polkit/org.kde.niti.helper.policy` →
  `/usr/share/polkit-1/actions/org.kde.niti.helper.policy` (6 действий по argv1-группе).
- `10-plasma-niti.rules` даёт группам `wheel`/`sudo` беспарольный доступ ко
  всем действиям с префиксами `org.freedesktop.network1.`,
  `org.freedesktop.resolve1.`, `org.freedesktop.iwd.` и
  `org.freedesktop.NetworkManager.`, а также к `manage-units` для пяти
  юнитов: `systemd-networkd.service`, `systemd-resolved.service`,
  `iwd.service`, `NetworkManager.service`, `strongswan.service`. Это шире
  link-state/DHCP/DNS; точная модель — в
  [AUTHORIZATION.md](../security/AUTHORIZATION.md).
- VPN/cert/trust операции идут через `pkexec`: чтение групп `*-read` —
  `allow_active=yes` (без пароля в активной сессии), запись групп `vpn`/`cert`/`trust` —
  `auth_admin_keep`.

## 7. Чего в текущем устройстве НЕТ (важно для разделения статусов)

Эти пункты подтверждены **отсутствием** соответствующих файлов/кода и
фиксируются здесь, чтобы целевые документы не ссылались на них как на готовые.
Первая группа — **снята реализацией M1** (существование подтверждено кодом в
§2.1; M1 принят по локальным проверкам — независимое ревью закрыто (финальный approve без открытых findings), отдельная разметка `[stable]` не применяется.
Вторая группа — **остаётся отсутствующей** (M2+/M3+/M10).

### 7.1. Было «нет», стало «есть в объёме M1» (текущее; принятое по локальным проверкам)

- **Демон Niti есть**: долгоживущий Rust-демон `niti-daemon`
  (`crates/niti-daemon`), системная шина, `org.niti.v1` на `/org/niti/v1`,
  `Type=dbus`, `User=niti`. D-Bus API `org.niti.v1.*` опубликован в объёме M1
  (Connection/Profile методы + события + версионирование) — это реализация
  (ревью M1 закрыто; M1 принят по локальным проверкам; «не приёмка» ниже относится к документации, не к этапу).
- **События есть**: `EventPublisher` сливает журнал `CommittedEvent`
  (SQLite) в сигналы `org.niti.v1.Connection` (§2.1.3); полнота реестра
  провайдеров (CapabilitiesChanged тело) — нет.
- **SQLite-состояние есть**: `StateManager` в `niti-core`
  (`/var/lib/niti/state/state.sqlite3`, `schema_migrations` v1, WAL) —
  профили/линки/состояния/журнал/реестр операций. Миграций с версионированным
  откатом (M10) нет.
- **Привилегированный агент есть**: отдельный бинарник `niti-system-agent`
  (`org.niti.SystemAgent1`/`/org/niti/SystemAgent`, авторизация UID демона,
  группы `vpn`/`vpn-read`/`cert-read`/`trust-read`); на основе helper
  (библиотека `niti_helper`).
- **Workspace есть**: корневой `Cargo.toml` + `crates/{niti-core,niti-daemon,niti-system-agent}` +
  `helper` (lib+bin); `cargo test --workspace --locked` — 188 passed / 0 failed
  (включая live-polkit sandbox теста; `../development/TESTING.md` §1.2).
- **systemd/dbus/polkit файлы пакета есть**: `systemd/niti-daemon.service`,
  `systemd/niti-system-agent.service`, `systemd/niti.conf` (sysusers),
  `dbus/org.niti.v1.conf`, `dbus/org.niti.SystemAgent.conf`,
  `dbus/org.niti.v1.service`, `dbus/org.niti.SystemAgent.service`,
  `polkit/org.niti.v1.policy` (12 действий) + переходная
  `polkit/org.kde.niti.helper.policy`; `PKGBUILD` собирает workspace и ставит
  `/usr/lib/niti/{niti-daemon,niti-system-agent}`. Прогон `makepkg` и
  GitHub Actions не выполнялись — «пакет собирается»/«CI проходит» не
  утверждается (`../development/PACKAGING.md` §3).
- **Публичный Niti API больше не «вообще нет»**: `docs/api/**` описывает
  контракт, реализованный демоном в объёме M1; `org.kde.plasma.networkmanagement`
  остаётся идентификатором совместимости Plasmoid (не доказательство API).

### 7.2. Остаётся отсутствующим (целевое: M2+/M3+/M4/M5/M6/M7/M9/M10)

- **Нет M2 (Reactive Plasma)**: Plasmoid и оба KCM по-прежнему вызывают
  `backend.py` через QProcess и poll `m_pollTimer`; D-Bus-клиентов UI нет.
  События демона подписчикам публикуются (§2.1.3), но ни один UI не подписан.
- **Нет Provider Registry / Lifecycle Manager / Policy Engine / Diagnostics
  как компонентов**: `GetCapabilities` объявляет vs реализует из State Manager
  (тело `CapabilitiesChanged` — TODO), `Policy.*`/`Diagnostics.GetEntries`
  возвращают `NotInstalled`; реестр провайдеров, автозапуск движков,
  декларативная политика, постраничная диагностика — целевые (M5/M7/M10).
- **Нет Secret Framework**: есть `NITI_SECRET_B64` (M0 env-канал) и
  `niti_secrets` (Secret Service; на KDE обычно `ksecretd`) для Wi-Fi PSK в
  `package/contents/scripts/niti/secrets.py`; `Secret.AuthorizeSecret`
  объявлен и авторизуется polkit-действием, но возвращает `NotInstalled`
  (M4). Системного контура секретов (systemd credentials/TPM) нет.
- **Нет полного системного Credential Framework**: `ListCredentials` читает метаданные через
  агента `cert-read`; импорт/доверие (`ImportCredential`/`DeleteCredential`/
  `SetTrust`) — `NotInstalled` (M3); нет System/User/Trust/Hardware Stores,
  Certificate Discovery/Enrollment/Renewal/Revocation как сервиса. Отдельный
  [первый срез Sfera](../api/SFERA.md) в `sfera/` содержит клиент и брокер для
  личного импорта PKCS#12 и подписи, не подключённые к системному API Niti или KCM.
- **Нет Routing/DNS Framework** как отдельных компонентов: DNS — только
  `resolvectl flush-caches` и чтение `resolvectl status --json=short` в M0-пути.
- **Нет Versioned Provider API / контрактов провайдеров**: `GetVersion`
  возвращает `provider_contract: "org.niti.provider.v1"` как объявленное имя;
  провайдеры не зарегистрированы, движки не по контракту (M5/M9).
- **Нет целевой раскладки данных**: `/etc/niti/`, `/var/lib/niti/{profiles,
  credentials,migrations}`, `/run/niti/providers`, `/usr/share/niti/` —
  не создаются кодом; есть только `/var/lib/niti/state/state.sqlite3`
  (StateDirectory юнита) и `/usr/lib/niti/{niti-daemon,niti-system-agent}`
  из пакета (`PKGBUILD`).
- **Нет `tests/{unit,integration,compatibility,e2e}/`** как каталога целевой
  карты: тесты M1 живут в `crates/*/tests/*` и `helper/src/*` `#[cfg(test)]`
  (§2.1.1); QEMU-стендов, сетевых namespace'ов, e2e через публичный D-Bus API
  нет (M10/M2, `../development/TESTING.md` §2).
- **Rust runtime-демон в M0-пути отсутствует** — верно только для M0-слоя:
  Rust в одноразовом `niti-helper` (M0) плюс долгоживущий `niti-daemon` (M1).

## 8. Диаграмма: один запрос от начала до конца (типичный VPN connect)

```mermaid
sequenceDiagram
  autonumber
  actor U as Пользователь (Plasma UI)
  participant Q as QML/KCM (KQuickConfigModule)
  participant B as backend.py (один процесс)
  participant H as niti-helper (pkexec, один процесс)
  participant S as strongSwan (swanctl/vici)

  U->>Q: connectVpn("corp-vpn")
  Q->>B: QProcess exec backend.py vpn_connect corp-vpn (секрет в env NITI_SECRET_B64)
  B->>B: valid_profile_id (paths.check_id, regex)
  B->>H: pkexec /usr/lib/niti/niti-helper vpn · stdin {"action":"connect","payload":{"id":"corp-vpn"}}
  Note over H: polkit: auth_admin_keep (argv1=vpn, запись)
  H->>S: swanctl --initiate --ike niti-corp-vpn
  S-->>H: результат инициации
  H-->>B: stdout {"ok":true,"data":{"id":"corp-vpn","initiated":true}}
  B-->>Q: stdout JSON
  Q-->>U: обновление vpnSas / vpnSummary (poll по QTimer)
```

Тот же паттерн для `cert_import` (секрет из `NITI_SECRET_B64` → `password`
payload), `trust_add` (без секрета), `wifi_connect` (секрет через passwd-file
или stdin `iwctl`, helper не участвует).

Диаграмма — M0-путь (UI → `backend.py` → `pkexec niti-helper`), он остаётся
действующим для Plasmoid/KCM. M1-путь (D-Bus: клиент → `org.niti.v1` на
`/org/niti/v1` → polkit по операции → `StateManager` (SQLite) →
`niti-system-agent` `vpn connect/disconnect` → strongSwan) реализован в демоне
в объёме M1 (§2.1), но ни один Plasma-клиент на него не перешёл (M2);
звено 4 `TRANSITION.md` снимается частично (M1), полностью — M6.

## 9. Источники (файлы, подтверждающие этот документ)

- `README.md` — назначение, drop-in, dual backend, polkit-правила.
- `package/metadata.json` — Plasma id `org.kde.plasma.networkmanagement`.
- `package/contents/ui/*.qml`, `kcm/kcm.h|cpp`, `kcm_certificates/*.h|cpp` —
  M0-клиенты и их Q_PROPERTY/инвокации.
- `package/contents/scripts/backend.py` (1524 строки) — M0-команды, драйверы,
  мост к helper, правила секретов; остаётся единственным UI-путём (не
  единственным путём запроса после M1).
- `package/contents/scripts/niti/{paths,secrets}.py` — id-валидация, Secret
  Service для Wi-Fi PSK (M0, переходный контур звена 9).
- `helper/{Cargo.toml,src/*.rs}` — одноразовый helper (M0) **и библиотека
  `niti_helper`** (база `niti-system-agent`, M1; `[lib] name="niti_helper"`,
  `helper/src/lib.rs`).
- `helper/PROTOCOL.md` — нормативный протокол helper (ссылка, не копия);
  внутренний контракт переходной реализации и агента (ADR 0002, 0006).
- `crates/niti-core/src/{lib,api,state,types,error,client}.rs` — State Manager
  (SQLite `state.sqlite3`, `schema_migrations` v1), `DaemonApi` (профили,
  lifecycle, cancel, recovery), `AgentClient`/`SystemAgentClient`,
  `ApiError::NotInstalled`, `CommittedEvent`.
- `crates/niti-daemon/src/{lib,api,connection,profile,events,authorization,other,agent}.rs` —
  `org.niti.v1` на `/org/niti/v1`, 12 polkit-действий `org.niti.v1.*`,
  `EventPublisher`, lifecycle `Validating → … → Connected`, cancel,
  disconnect no-op, компенсация.
- `crates/niti-system-agent/src/{main,lib,service}.rs` — `org.niti.SystemAgent1`
  на `/org/niti/SystemAgent`, авторизация UID демона, группы
  `vpn`/`vpn-read`/`cert-read`/`trust-read`, отказ секретных полей до
  обработчика; тесты (в т.ч. отказ `cert`/`trust` записи и секретных полей).
- `crates/niti-daemon/tests/{integration_tests,dbus_integration_tests,connect_regression,polkit_live}.rs`,
  `crates/niti-system-agent/tests/bus.rs` — локальный прогон M1 (см.
  `../development/TESTING.md` §1.2): 188 passed / 0 failed (включая live-polkit sandbox),
  `polkit_live` — 12 действий `org.niti.v1.policy`, fail-closed.
- `Cargo.toml` (корневой workspace), `Cargo.lock`, `crates/*/Cargo.toml`,
  `dbus/`, `systemd/`, `polkit/org.niti.v1.policy`, `PKGBUILD`,
  `.github/workflows/test.yml` (jobs `helper` и `workspace`; не выполнялся).
