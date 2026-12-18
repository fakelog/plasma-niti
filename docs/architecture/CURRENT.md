# Текущее устройство (подтверждено исходным кодом)

Статус: **текущее** устройство `plasma-niti`. [Условия замены](#transition)
отмечены отдельно: это требования, а не утверждения о готовности.
Целевая архитектура — в [TARGET.md](TARGET.md), история приёмки — в
[Linear](../README.md#linear).

**Клиенты Plasma.** Апплет и Network & VPN KCM используют
общий клиент M1 (§3): при запуске и после возврата владельца имени —
`GetVersion`/`GetCapabilities`, затем `ListProfiles`, `ListLinks`,
`ListCredentials(personal|ca)`. Временный маршрут остаётся у операций §4.
Изолированные сценарии
[проверок](../development/TESTING.md#28-plasma-совместимость) проходят с
заглушками и инъецированными ответами. Они не доказывают, что аренда DHCP
относится к текущей ассоциации. См. [приёмку M2](https://linear.app/medusium/issue/MED-2).

## 1. Что это сегодня

`plasma-niti` заменяет `plasma-nm` в KDE Plasma 6 и объединяет управление
сетью, VPN и сертификатами. Сетевые адаптеры описаны в §4.
Лицензия GPL-3.0-or-later. Проект основан на plasma-nm-networkd (lumexren).

Подтверждено: `README.md`, `package/metadata.json`, `kcm/kcm_networkmanagement.desktop`,
`polkit/org.kde.niti.helper.policy`, `helper/`,
`package/contents/scripts/backend.py`. Старый Certificates & Trust KCM
(`kcm_certificates/`) в пакет больше не входит (MED-12); исходник сохранён
для справки. Его прежний pkexec-путь (группы `cert`/`cert-read`/`trust`/
`trust-read` helper и обработчики `backend.py`) снят; метаданные сертификатов
и якорей читает авторизованный агент демона.

## 2. Границы текущего процесса (диаграмма)

```mermaid
flowchart TD
  A["Plasmoid"] --> Q["org.niti.qml"]
  B["Network & VPN KCM"] --> Q
  Q -->|"Запросы и операции профилей"| N["org.niti.v1"]
  N -->|"События"| Q
  N --> G["niti-system-agent"]
  Q -->|"Переходные операции"| D["backend.py"]
  T["Sfera TrustPanel (SetTrust)"] --> N
  D -->|"Сетевые операции"| F["NetworkManager или networkd с iwd / wpa_supplicant"]
  D -->|"pkexec и JSON через stdin"| E["niti-helper"]
```

Никакого долгоживущего процесса Niti в слое M0 нет: `backend.py` и
`niti-helper` запускаются по запросу и завершаются после одного ответа.
Постоянного D-Bus сервиса, демона состояния или event-канала в M0 нет —
они появляются в слое M1 (§2.1). Переходный pkexec-путь helper сохранился
только для VPN (`vpn`/`vpn-read`); группы `cert`/`cert-read`/`trust`/`trust-read`
и обработчики `backend.py` сняты (MED-12). Старый Certificates & Trust KCM в
пакет не входит (исходник для справки); запись доверия в Arch-сборке
`--features trust-arch` выполняет разовый писатель `pkexec niti-helper
trust-dispatch` (JSON `trust_dispatch`, polkit `org.kde.niti.trust`
`auth_admin`), Sfera TrustPanel вызывает `SetTrust` демона.

## 2.1. Слой M1: демон, агент, версионированный D-Bus API, события, SQLite (подтверждено кодом)

Отдельная разметка `[stable]` в API-документах не применяется.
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
  live-теста polkit; исторический результат). Ревизия и границы проверки
  GitHub Actions указаны в [описании тестирования](../development/TESTING.md).
  Проверка `makepkg` в этот прогон не входит.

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
  State Manager) и отдельный [снимок `providers`](../api/PUBLIC_API.md#5-discovery-возможностей);
  `ConnectLink`/`DisconnectLink`/`CancelOperation`/
  `GetConnectionState`), `org.niti.v1.Profile` (`ListProfiles`/`GetProfile`/
  `SaveProfile`/`DeleteProfile`/`ConnectProfile`/`DisconnectProfile`),
  `org.niti.v1.Credential` (`ListCredentials` работает через агента
  `cert-read list` — метаданные без секретов, маршрут чтения сохранён;
  `ImportCredential`/`DeleteCredential` возвращают
  `org.niti.error.NotInstalled` — эти операции записи не подключены.
  `SetTrust` авторизуется `org.niti.v1.credential.trust`; в Arch-сборке
  `--features trust-arch` он передаёт разовый запрос единственному писателю
  `pkexec /usr/lib/niti/niti-helper trust-dispatch` (argv1 `trust-dispatch`,
  JSON `trust_dispatch`, `org.kde.niti.trust` `auth_admin`; ADR 0013); без
  feature исполнителя нет и метод остаётся `NotInstalled`), `org.niti.v1.Secret`
  (`AuthorizeSecret` — polkit-действие есть, реализация `NotInstalled`,
  M4), `org.niti.v1.Policy` (`GetPolicy`/`SetPolicy` — `NotInstalled`, M7),
  `org.niti.v1.Diagnostics` (`GetEntries` — `NotInstalled`; минимум для VPN — M5).
- Секреты на границе агента: `niti-system-agent` отклоняет payload с
  секретными полями (`eap_secret` и т.п.) **до** обработчика
  (`service.rs: secret_field`); демон не передаёт секрет агенту —
  агент исполняет только структурированные команды без секретов.

### 2.1.3. События (версионированные, факт изменения)

- `crates/niti-daemon/src/events.rs` `EventPublisher` + журнал
  `CommittedEvent` в SQLite (`niti-core/src/state.rs`): монотонный `id`,
  `event_type` (`ConnectionStateChanged`/`ProfileChanged`/
  `CredentialChanged`/`PolicyChanged`), `payload`
  (идентификаторы, без секретов), `operation_id`, `created_at`; демон
  drains `drain_events(since_id)` и публикует ровно один сигнал на переход
  на интерфейсе `org.niti.v1.Connection` (`ConnectionStateChanged`/
  `ProfileChanged`/`CredentialChanged`/`PolicyChanged`). Для `CapabilitiesChanged`
  источник — очередь внутреннего реестра в памяти, состояние запрашивается
  через `GetCapabilities`. Событие — факт изменения (ADR 0002).
  Версия события — версия интерфейса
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
  `allow_active=auth_admin_keep`, кроме `credential.trust` —
  `auth_admin` (подтверждение администратора не сохраняется между
  вызовами); методы чтения (`ListLinks`, `GetLink`,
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
  `org.niti.v1.*` и fail-closed для неизвестного действия.
  Для каждого из этих действий демон пишет в stderr одну JSON-строку
  с итогом вызова или отказом в авторизации. Чтения без polkit не создают
  записей. `crates/niti-daemon/src/audit.rs` не записывает токен операции и
  тело запроса. Имя отправителя и UID определяются на шине и не заменяют
  идентификатор сеанса. Ошибка записи не меняет ответ клиенту. Хранение
  и ротация не гарантированы. Проверки на приватной шине описаны в
  [TESTING.md §2.5](../development/TESTING.md#25-polkit-авторизация).
  Переходная политика `polkit/org.kde.niti.helper.policy` (3 действия по
  argv1-группе: `org.kde.niti.vpn` `auth_admin_keep`,
  `org.kde.niti.vpn.read` `allow_active yes`, `org.kde.niti.trust` у
  `trust-dispatch` `auth_admin`) остаётся действующей для оставшегося M0-пути
  (`backend.py` → `pkexec niti-helper` для VPN); снятые
  `org.kde.niti.{cert,cert.read,trust.read}` и группа `trust` удалены. Две
  политики сосуществуют до [замены соответствующих операций](#transition).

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
    `Disconnected` без вызова агента,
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

<a id="machine-wifi-contour"></a>

### 2.2. Машинный Wi-Fi-контур (MED-126): предлагаемая производственная топология

Статус: **библиотека реализована; разделение ролей принято в
[ADR 0014](../adr/0014-machine-wifi-executor.md), интеграция исполнителя не принята**.
[ADR 0015](../adr/0015-standalone-machine-wifi.md) ограничивает контур
самостоятельными профилями. Одноразовые UID не приняты: безопасность их
повторного использования после сбоя не подтверждена.
`Broker::register_wifi` регистрирует обработчики `org.niti.MachineWifi1`
(`Prepare`/`Cancel`) и `org.niti.MachineSecret1.Apply` в библиотеке
`niti-secrets`. Их проверили на приватной шине с заглушками, не с установленными
службами. Точка входа `crates/niti-secrets/src/machine_main.rs` (`[[bin]] niti-machine-secret`), `systemd/niti-secret.service`, `systemd/niti-secret.conf` (sysusers), `dbus/org.niti.MachineSecret1.conf` (deny-by-default) и `dbus/org.niti.MachineSecret1.service` (activation-stub) входят в кандидат — рецепт и состав в [PACKAGING.md §1.2](../development/PACKAGING.md#12-артефакты-которые-ставит-package); статическая проверка staged-дерева и загруженной deny-by-default политики (приватный `dbus-daemon`, фикстурный масштаб) — [TESTING.md §2.10](../development/TESTING.md#med126-acceptance). Production runtime не проверен: демон не запускается, handoff NM — фиксированная заглушка в точке входа, отказывающая в передаче значения; чтение credentials внутри `Apply` заглушкой не блокируется. Fail-closed: брокер отказывается запускаться без supervisor-supplied `CREDENTIALS_DIRECTORY` (openat2 `RESOLVE_NO_SYMLINKS`, дескриптор в `Store::new`), `Bindings::load` fail-closed на невалидной таблице и пустой на отсутствии `/etc/niti`/`machine-wifi.conf`; идентичность — UID демона из БД учётных записей (`User::from_name("niti")`), брокер как `niti-secret`.
Передача секрета реальному
NetworkManager (Phase 2) не реализована.

Брокер машинного контура (предлагаемый):

- бинарник `/usr/lib/niti/niti-machine-secret` (раскладка `[[bin]] niti-machine-secret` в `crates/niti-secrets/Cargo.toml`, исход `crates/niti-secrets/src/machine_main.rs`, без `required-features` — бинар фичи `secret-service` не требует, но workspace-сборка пакета включает `niti-secrets/secret-service` (`PKGBUILD:57`); `_package_niti` ставит бинарь 0755 — входит в кандидат, а не только в библиотечный снимок);
- systemd: `systemd/niti-secret.service` — `Type=dbus`,
  `BusName=org.niti.MachineSecret1`, `User=niti-secret`,
  `StateDirectory=niti-secret/credentials` (каталог принадлежит брокеру,
  `0700`; дескриптор каталога передаёт супервизор — `machine::Store::new`
  принимает `File` каталога, а не путь из запроса),
  `NoNewPrivileges=yes`; `sysusers.d/niti-secret.conf` — учётная запись
  `niti-secret` (по образцу `niti.conf`/`niti-trust`);
- D-Bus (системная шина, deny-by-default): `dbus/org.niti.MachineSecret1.conf`
  разрешает брокеру владение `org.niti.MachineSecret1`, а вызовы
  `Prepare`/`Cancel` (`/org/niti/MachineWifi1`, `org.niti.MachineWifi1`) и
  `Apply` (`/org/niti/MachineSecret1`) — только от `unix-user:niti`,
  владеющего `org.niti.v1`; всё прочее — отказ, без `allow_any`. Приватная
  шина приёмки (TESTING.md §2.10) — проверка, а не поставляемый транспорт;
- объекты и интерфейсы — [api/CURRENT.md §5.1](../api/CURRENT.md#med126-machine-wifi):
  `/org/niti/MachineWifi1` (`Prepare`/`Cancel`),
  `/org/niti/MachineSecret1` (`Apply`); получатель фиксирован
  (`wifi-psk`, NetworkManager внутри `Apply`);
- неизменяемая таблица привязок `/etc/niti/machine-wifi.conf` — единственный
  артефакт привязок (формат и детерминированная обработка дубликатов/ошибок:
  [api/CURRENT.md §5.1.6](../api/CURRENT.md#med126-machine-wifi)); каталог
  `/etc/niti/machine-secrets/bindings/` и `*.binding`-записи не вводятся;
  пакет не поставляет ни записей привязок, ни credentials
  ([PACKAGING.md §1.2](../development/PACKAGING.md#packaging-artifacts));
- никакого общего policy DSL: единственная конфигурация контура — таблица
  привязок; авторизация и политика операций остаются у демона, брокер
  сверяет отправителя/UID/владение и разрешение привязки
  ([PROVIDER_CONTRACTS.md §2.1](PROVIDER_CONTRACTS.md#machine-wifi-is-not-a-provider-contract)).

Приёмка только на приватной шине с заглушками (TESTING.md §2.10);
результаты на заглушках не объявляют совместимость с реальными службами.
Файлы пакета не подтверждают установку, запуск или работу контура (§7.2).

## 3. Клиенты

### 3.1. Plasmoid (трей-апплет)

- Идентификатор Plasma: **`org.kde.plasma.networkmanagement`** — это
  **идентификатор совместимости** (drop-in замена `plasma-nm`), а не
  доказательство публичного Niti API. Подтверждено `package/metadata.json`
  (`"Id": "org.kde.plasma.networkmanagement"`) и `README.md`.
- В `package/contents/ui/main.qml` тип `NitiClient` из `org.niti.qml`
  загружает данные при запуске. При раскрытии апплета он обновляет
  переходные данные и при включённом радио запрашивает сканирование.
  Пока панель раскрыта, `setMeterVisible(true)` включает два таймера:
  счётчики байтов (`m_meter`, 1500 мс) и переходный `vpn_status`
  (`m_legacyRefresh`, 30 000 мс). Данные M1 по таймеру не читаются.

### 3.2. Network & VPN KCM и общий клиент M2

`kcm/kcm.cpp` загружает страницу `kcm/ui/main.qml`. Оба интерфейса используют
`package/plugin/niticlient.cpp` и `kcm/nitidbus.cpp`. Подписка на сигналы
`org.niti.v1.Connection` устанавливается до первого запроса; при запуске и после
возврата владельца имени выполняются `GetVersion`/`GetCapabilities`, затем
`ListProfiles`, `ListLinks`, `ListCredentials(personal|ca)`. `CapabilitiesChanged`
публикуется при изменении записи реестра (§2.1.3). При изменении профилей,
состояний или метаданных сертификатов клиент заново запрашивает
соответствующие списки. После смены владельца имени сбрасывает снимки,
игнорирует запоздалые ответы и при появлении сервиса перечитывает данные.
Периодического опроса данных M1 нет.

Для профилей из каталога демона авторитетны данные M1, включая состояние
`vpn-profile`. Служба strongSwan, диагностика и профили вне каталога
по-прежнему используют переходный маршрут. Ошибка D-Bus не вызывает
повторную запись через helper. Подробности в [текущих интерфейсах](../api/CURRENT.md).

При удалении профиля клиент исключает из кеша и его линк. Если профиль
с тем же ID появится до ответа `ListLinks`, он не унаследует старое состояние.

### 3.3. Certificates & Trust KCM и Sfera TrustPanel

- Старый Certificates & Trust KCM (`kcm_certificates/kcm_certificates.h`/`.cpp`,
  класс `KCMCertificates`) в пакет не входит (MED-12); исходник сохранён для
  справки. Его прежние вызовы `backend.py` (`certs_list`, `cert_import`,
  `cert_delete`, `trust_list`, `trust_add`, `trust_remove`) сняты вместе с
  обработчиками `backend.py`.
- Sfera TrustPanel (`sfera/client.cpp`) вызывает `org.niti.v1.Credential.SetTrust`
  демона (аргументы `id`, `trusted`, токен операции; действие polkit
  `org.niti.v1.credential.trust`). В Arch-сборке `--features trust-arch`
  исполнитель — разовый `pkexec niti-helper trust-dispatch`; без feature метод
  возвращает `NotInstalled`. Список кандидатов не подтверждает эффективное
  доверие приложений и не включает `SetTrust`.

## 4. Backend: `package/contents/scripts/backend.py`

Один запрос выполняется одним процессом. [Команды и формат данных](../api/CURRENT.md)
включают отдельный `network_status` без VPN. В Qt-клиенте сигналы свойств и
изменений объектов провайдеров объединяются перед повторным чтением состояния
сети. В Python-адаптере сигналы нужны только для ожидания завершения скана:
`ScanWatch` в `niti/network.py` подписывается на `PropertiesChanged` станции iwd
и на `NameOwnerChanged` её владельца, а главный цикл GLib из `python-gobject`
ограничен дедлайном. Данные M1 по таймеру не читаются; Python запускается
периодически только для переходного `vpn_status` (30 с), пока панель апплета
или страница KCM видимы.

В `niti/network.py` проверка владельца выполняется отдельно для каждого
интерфейса по `Device.Managed` NetworkManager и `Link.AdministrativeState`
networkd. Перед записью адаптер сверяет решение и уникальные имена владельцев
D-Bus по новому снимку. При конфликте или неясном владельце запись блокируется.
Это не атомарная передача владения: адаптер его не меняет.
Для пары iwd и networkd требуется подтверждение
`NetworkConfigurationEnabled=false` от `Daemon.GetInfo`. При отсутствии
этого свойства управление через эту пару блокируется.

iwd сканирует и ассоциирует станцию, networkd настраивает IP. Снимок
`network_status` показывает `Connected` при действующей ассоциации и готовом
линке (`AdministrativeState`, `OperationalState`, `AddressState`). После
отключения оставшийся адрес не удерживает этот статус. Команда `wifi_connect`
дополнительно ждёт `IPv4AddressState=routable` и сверяет владельцев, путь
линка и выбранную сеть до и после чтения `DHCPv4Client.State`. Это не доказывает
принадлежность аренды ассоциации, поэтому [команда не сообщает об успехе](../api/CURRENT.md#11-команды-текущий-набор).
Пути NetworkManager и wpa_supplicant сохраняют переходные обвязки.
Поведение проверено на заглушках; реальная совместимость с провайдерами
не проверялась. Условия удаления обвязок приведены
в [условиях перехода](#transition) и ADR 0008.

## 5. Привилегированный helper: `helper/` (Rust)

Один процесс на запрос, вызывается **только** из `backend.py` через
`pkexec /usr/lib/niti/niti-helper <group>`. Тело — stdin JSON, ответ — stdout
JSON. Никакого демона, никакого D-Bus, никакого собственного polkit-совета:
единственная политика —
`/usr/share/polkit-1/actions/org.kde.niti.helper.policy` (аннотации
`org.freedesktop.policykit.exec.path` и `exec.argv1`).

Полный контракт (оставшиеся переходные группы `vpn`, `vpn-read`; разовый
писатель доверия `trust-dispatch` только в Arch-сборке `--features
trust-arch`; действия; форматы `Profile`/`Cert`/`Sa`/`Service`; коды ошибок;
правила секретов — «ни один секрет не пишется в stdout/stderr/журнал/argv»,
«пути не принимаются от клиента», id-regex `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`,
`0600`+`O_CREAT|O_EXCL`+`rename`) — **источник `helper/PROTOCOL.md`**. Этот
документ ссылается на него и не дублирует схемы.

Подтверждено кодом `helper/src/main.rs` (M0-контракт; библиотека `niti_helper`
переиспользуется агентом M1, см. §2.1.5):

- `main()` читает `argv[1]` как группу, stdin — как JSON-тело, печатает ответ,
  выходит. Переходные группы: `vpn`, `vpn-read` (обычная сборка); снятые
  `cert`/`cert-read`/`trust`/`trust-read` дают `InvalidRequest`. В Arch-сборке
  `--features trust-arch` первый аргумент `trust-dispatch` принимает только
  JSON-действие `trust_dispatch` (polkit `org.kde.niti.trust` `auth_admin`);
  без feature группы `trust`/писателя доверия нет.
- `dispatch` → `vpn::handle` / `vpn::handle_read`; любая другая группа —
  `InvalidRequest`. Запись доверия вне `trust-arch` не маршрутизируется.
- `niti-helper` — Cargo-бинар `niti-helper` (`helper/Cargo.toml`, edition 2021,
  зависимости: serde, serde_json, x509-parser 0.18.1, sha2, base64).

Подтверждено `helper/src/vpn.rs`:

- Профили — файлы `niti-<id>.conf` в каталоге `paths::CONF_D` (профили из
  конфигов strongSwan); нечитабельный/непарсящийся файл остаётся в списке с
  `id`, `name` и `file`, но без настроек профиля. `has_secrets` остаётся
  полем совместимости и всегда `false` — секретные файлы не читаются.
- `save`: отклоняет секретные поля (даже пустые) до записи,
  пишет только `niti-<id>.conf` (0644), затем
  `swanctl --load-conns` без `--load-creds`; файлы секретов не пишутся,
  не читаются и не удаляются. Внешний strongSwan может независимо читать
  устаревшие файлы. Окончание `.secrets` в ID запрещено для защиты этих файлов.
- До [перехода M4](../development/PACKAGING.md#secret-cutover) при наличии
  `niti-*.secrets.conf` в `conf.d` операции `save`, `delete` и `connect`
  возвращают `conflict` для всех профилей. Отключение доступно.
- `connect`/`disconnect`: `swanctl --initiate|--terminate --ike niti-<id>`.
- `diagnostics`: `journalctl -u strongswan.service -n <lines> -o json`.
- `list`/`status` доступны и в режиме чтения (`vpn-read`); запись — только `vpn`.

Граница привилегий в M0-пути: pkexec-гранулярность по **группе** (`argv1`).
Оставшаяся группа чтения `vpn-read` имеет `allow_active=yes` (доступна активной
сессии без пароля); записывающая группа `vpn` требует `auth_admin_keep`.
Изменение системного доверия — не переходная группа `trust`, а разовый
писатель `trust-dispatch` только в Arch-сборке `--features trust-arch`
(`org.kde.niti.trust` `auth_admin`); без feature писателя доверия в helper нет.
Полный список — в [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md) и
[модели авторизации](../security/AUTHORIZATION.md). Это текущая, а не целевая
модель авторизации **оставшегося переходного M0-пути**. Текущая (M1) граница
для D-Bus API демона — polkit **по операции**, 12 действий `org.niti.v1.*`
(§2.1.4); привилегированный уровень M1 — отдельный `niti-system-agent`,
авторизуемый UID демона, а не pkexec-группой (§2.1.5). `helper/PROTOCOL.md`
остаётся внутренним контрактом переходной реализации и базой агента, не
стабильным публичным API Niti (ADR 0002, 0006). Переходные `cert`/`trust`
обработчики `backend.py` и Certificates & Trust KCM из пакета удалены
(MED-12); исходник KCM сохранён для справки.

## 6. Polkit (текущий)

Действуют две политики (см. [условия перехода](#transition)):

- **M1 (текущая граница D-Bus API)**: `polkit/org.niti.v1.policy` — 12 действий
  `org.niti.v1.{connection.{connect,disconnect,cancel},profile.{save,delete,connect,disconnect},credential.{import,delete,trust},secret.authorize,policy.set}`,
  по одному на чувствительную операцию демона (не по группе);
  `credential.trust` — `auth_admin` (подтверждение администратора не
  сохраняется между вызовами), остальные write — `auth_admin_keep`, чтения
  не авторизуются; `owner`-аннотация `unix-user:niti`.
  Демон — непривилегированный пользователь `niti` (systemd-юнит), проверка —
  `zbus_polkit` в `crates/niti-daemon/src/authorization.rs`. Live-проверка:
  `crates/niti-daemon/tests/polkit_live.rs` (12 действий, fail-closed).
- **M0 (переходная граница helper-пути)**: одна политика `polkit/org.kde.niti.helper.policy` →
  `/usr/share/polkit-1/actions/org.kde.niti.helper.policy` (3 действия по argv1-группе):
  `org.kde.niti.vpn` `auth_admin_keep`, `org.kde.niti.vpn.read` `allow_active yes`,
  `org.kde.niti.trust` у `trust-dispatch` `auth_admin`. Переходные
  `org.kde.niti.{cert,cert.read,trust.read}` и группа `trust` сняты (MED-12).
- `10-plasma-niti.rules` даёт группам `wheel`/`sudo` беспарольный доступ
  к [конкретным сетевым действиям](../security/AUTHORIZATION.md#14-идентичность-вызывающего).
  Для `manage-units` должны совпасть и юнит `systemd-networkd.service`,
  и операция. Правило не заменяет проверку владельца интерфейса.
- VPN-операции идут через `pkexec`: чтение группы `vpn-read` —
  `allow_active=yes` (без пароля в активной сессии), записывающая группа
  `vpn` требует `auth_admin_keep`; снятые `org.kde.niti.{cert,cert.read,trust.read}`
  и группа `trust` удалены (MED-12), у разового `trust-dispatch` Arch-сборки
  своё `org.kde.niti.trust` `auth_admin`.

## 7. Чего в текущем устройстве НЕТ (важно для разделения статусов)

### 7.1. Граница реализации M1

Реализация демона, агента, событий и SQLite описана в §2.1. Наличие
интерфейса в [API](../api/README.md) не гарантирует доступность операции.
Файлы systemd, D-Bus и polkit в [рецепте пакета](../development/PACKAGING.md)
не подтверждают установку, запуск или прохождение CI.

### 7.2. Остаётся отсутствующим (целевое: M2+/M3+/M4/M5/M6/M7/M9/M10)

- **Нет полного переноса в демон**. Физические интерфейсы остаются за
  адаптером §4.
  У клиента M2 нет канала для сохранения пароля VPN.
- **Нет внешней регистрации и запуска движков**: [внутренний реестр](PROVIDER_CONTRACTS.md#7-версионирование-и-реестр)
  в поставке пуст. `Policy.*` и
  `Diagnostics.GetEntries` возвращают `NotInstalled`; декларативная политика
  и постраничная диагностика — целевые.
- **Нет Secret Framework**: `backend.py` отклоняет присутствие `NITI_SECRET_B64`
  для сохранений Wi-Fi и VPN — до записи, пустое значение тоже; пароль Wi-Fi
  приходит через stdin (`wifi_connect --stdin`) или Secret Service
  (`niti_secrets`); env-канал для сохранений не используется. Поставляемый
  Secret API остаётся `NotInstalled`: `Secret.AuthorizeSecret` в штатном
  демоне после polkit возвращает `NotInstalled`. Для
  [MED-34](https://linear.app/medusium/issue/MED-34) реализованы диспетчеризация
  по допуску живой операции и библиотека приёма канала `crates/niti-secrets`.
  С подключённой политикой `ConnectProfile` и `ConnectLink` ждут решения
  брокера в `PreparingCredentials`. Отмена отзывает допуск, ошибка канала
  завершает операцию с типизированной причиной до запуска провайдера.
  В поставке политика не подключена: профили `cert` и `eap-tls` не запрашивают
  пароль EAP. Демон использует общую проверку сессии из `niti-secrets`
  для `SetTrust`, но не принимает секреты сам. Пользовательский канал
  [MED-127](https://linear.app/medusium/issue/MED-127) проверен на
  [приватной шине](../development/TESTING.md#26-проверки-на-утечку-секретов);
  он должен выполняться в процессе пользователя в той же активной локальной
  сессии, что и клиент. Системный демон от UID `niti` не может принимать
  канал за пользователя. Рецепт Arch с опцией `niti-secrets/secret-service`
  поставляет отдельный `niti-user-session` с автозапуском KDE. Его
  [внутренний интерфейс](../api/CURRENT.md#61-управление-сеансовой-операцией-wi-fi)
  связывает канал с NetworkManager и `libsecret`, но демон пока не выдаёт
  допуски. Реальный запуск в сеансе KDE не проверен.
  Системного хранилища секретов (systemd credentials/TPM) пока нет.
- **Нет полного системного Credential Framework**: `ListCredentials` читает метаданные через
  агента `cert-read`, а `ListTrustAnchors` — метки системных якорей через
  `trust-read` (маршруты чтения метаданных сохранены, авторизация — UID демона);
  импорт/удаление (`ImportCredential`/`DeleteCredential`) — `NotInstalled` (M3);
  `SetTrust` авторизуется `org.niti.v1.credential.trust` и в Arch-сборке
  `--features trust-arch` передаёт разовый запрос единственному писателю
  `pkexec niti-helper trust-dispatch` (без feature — `NotInstalled`, писателя
  доверия нет). System/User/Trust/Hardware Stores,
  Certificate Discovery/Enrollment/Renewal/Revocation как сервиса нет. Отдельный
  [Sfera](../api/SFERA.md) в `sfera/` содержит пользовательский
  брокер для личных сертификатов и подписи; старый Certificates & Trust KCM из
  пакета удалён (исходник для справки). Sfera TrustPanel вызывает
  `org.niti.v1.Credential.SetTrust`. До выхода беты [ручной повторный импорт](../api/SFERA.md) прежних личных
  записей не блокирует обновление ([MED-64](https://linear.app/medusium/issue/MED-64)).
- **Хранилище открытых машинных сертификатов Sfera:** `sfera/machine_catalog.cpp`
  хранит индекс в SQLite, а DER — отдельными файлами в приватных каталогах
  ([ADR 0011](../adr/0011-sfera-credential-metadata.md)).
  [Машинный D-Bus API](../api/SFERA_MACHINE_CERTIFICATES.md) реализован
  отдельным бинарником `sfera-machine-certificates`. Рецепт пакета
  включает системную D-Bus-активацию и приватные каталоги `sfera-machine`;
  реальная активация не проверялась. Отдельная вкладка KCM запрашивает страницы
  явно, импортирует один открытый сертификат и удаляет выбранный ID
  после подтверждения.
  Для M4 та же служба регистрирует отдельный объект
  [MachineKeys1](../api/SFERA_MACHINE_CERTIFICATES.md#machine-keys-v1).
  Клиент `crates/niti-daemon/src/sfera.rs` использует соединение владельца
  `org.niti.v1` и проверяет подпись через libcrypto. У поставляемой службы
  нет провайдера с постоянными привязками. Совместная проверка использует
  одноразовые ключи фикстуры. Вызова из VPN-движка нет.
  **Переходное** ([MED-84](https://linear.app/medusium/issue/MED-84)):
  отдельная цель сборки подключает `sfera/catalog` (Rust staticlib, системная
  SQLite) через `sfera/machine_catalog_rust.cpp`. Разбор X.509 и вычисление ID
  остаются в `sfera/certificate.cpp`, авторизация и аудит — в сервисе Qt.
  В бинарник сервиса входит один вариант каталога, без переключения при ошибке.
  Оба варианта используют эксклюзивный `flock` на `catalog.sqlite3` до конца
  операции, включая очистку. По умолчанию и при установке используется C++.
- **Чтение управляемого доверия:** `Credential.ListManagedTrustCandidates`
  читает метаданные переходных источников CA и управляемых якорей через
  отдельный непривилегированный `org.niti.TrustStore1` по
  [ADR 0009](../adr/0009-system-trust-store-provider.md) (M3). Для
  [MED-7](https://linear.app/medusium/issue/MED-7) поставляемая служба
  также читает квитанции из [журнала Arch](../development/PACKAGING.md)
  через `GetTrustOutcome`, не создавая журнал. Без `trust-arch` `IsReady`
  возвращает `false`. В сборке Arch с `trust-arch` готовность и чтение
  независимого источника CA требуют корректного журнала без незавершённых
  изменений под блокировкой писателя. В этой сборке демон регистрирует
  `TrustDispatch1` для разового исполнителя с UID 0, при старте сверяет
  незакрытый резерв с квитанцией и передаёт запуск через сеанс Niti.
  Первичная инициализация журнала доверия (`niti-helper --initialize-trust`)
  остаётся явной: вне pkexec и JSON-протокола, не при обновлении, старте служб
  или восстановлении. Единственный писатель доверия в этой сборке —
  `pkexec /usr/lib/niti/niti-helper trust-dispatch` (argv1 `trust-dispatch`,
  JSON `trust_dispatch`, `org.kde.niti.trust` `auth_admin`); без feature
  писателя доверия нет. Рецепт Arch включает этот маршрут,
  `Sfera TrustPanel` вызывает `SetTrust` демона. Развёртывание не проверено.
  Снимок кандидатов не подтверждает эффективное доверие приложений и не
  включает `SetTrust`.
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
- **Машинный Wi-Fi-контур MED-126 — библиотека реализована и проверена, поставка нет.** В библиотеке
  `niti-secrets` (`crates/niti-secrets/src/machine.rs`, `machine/bindings.rs`,
  `machine/service.rs`, `machine/wifi.rs`) реализованы парсер/загрузчик привязок
  `Bindings` для `/etc/niti/machine-wifi.conf`, `Broker::register_wifi`, объект
  `/org/niti/MachineWifi1` (интерфейс `org.niti.MachineWifi1`, `Prepare`/`Cancel`) и
  существующий `/org/niti/MachineSecret1` (`Apply`), фиксированный получатель
  `wifi-psk`/NetworkManager. `crates/niti-secrets/tests/machine_bindings.rs`
  проверяет парсер и файловые фикстуры, `machine_wifi.rs` — обработчики на
  разрешающей приватной шине ([TESTING.md §2.10](../development/TESTING.md#med126-acceptance)).
  Бинарь `niti-machine-secret` (`[[bin]]` без `required-features`; workspace-сборка пакета включает `niti-secrets/secret-service`, `PKGBUILD:57`), юнит `niti-secret.service`, учётная запись `niti-secret`,
  политика `dbus/org.niti.MachineSecret1.conf` (deny-by-default) и `dbus/org.niti.MachineSecret1.service` (activation-stub)
  входят в кандидат; `tests/test_machine_package.py` статически проверяет staged-дерево (только моды 0755/0644/0755)
  и deny-by-default политику ([PACKAGING.md §1.2](../development/PACKAGING.md#12-артефакты-которые-ставит-package), [TESTING.md §2.10](../development/TESTING.md#med126-acceptance)).
  Пакет не поставляет таблицу привязок и credentials. Производственный runtime не проверен: демон не
  запускается, handoff NM — фиксированная заглушка в точке входа (отказ передачи значения); чтение credentials
  внутри `Apply` не блокируется (fail-closed = непередача NM/в журнал); отказ запуска без supervisor-supplied
  `CREDENTIALS_DIRECTORY` (openat2 `RESOLVE_NO_SYMLINKS`, дескриптор в `Store::new`), `Bindings::load` fail-closed
  на невалидной таблице и пустой на отсутствии `/etc/niti`/`machine-wifi.conf`, без install/NM/systemd-исполнения.
- **Пакет не поставляет секреты и привязки машинного контура** —
  утверждённое свойство ([api/CURRENT.md §5.1.6](../api/CURRENT.md#med126-machine-wifi),
  [security/KEY_MANAGEMENT.md §2.6/§2.7](../security/KEY_MANAGEMENT.md#26-machine-broker)),
  а не пробел: `/etc/niti/machine-wifi.conf` создаёт администратор, каталог
  credentials принадлежит брокеру и заполняется вне пакета
  (`systemd credentials`, не файлы пакета); каталог `/etc/niti/machine-secrets/bindings/`
  и `*.binding`-записи не вводятся (единственная форма привязок — формат
  api/CURRENT.md §5.1.6). Проверка состава — будущая изолированная проверка
  [PACKAGING.md §9](../development/PACKAGING.md#9-проверки-пакетирования-по-этапам-будущие-изолированные).

<a id="transition"></a>

### Условия замены переходных маршрутов

**Переходное.** Номера звеньев сохранены для ссылок в ADR и контрактах.
Каждую замену проверяют изолированно до отключения старого пути. UI, backend,
границу привилегий и хранилища не заменяют одновременно. Отказ в авторизации
не повторяют через прежний маршрут.

| № | Маршрут | Условие переключения |
|:--|:--|:--|
| 1 | Апплет Plasma | Подписки и метаданные совместимости подтверждены на фикстурах. |
| 2 | Network & VPN KCM | На D-Bus переводят только доступные операции. После смены владельца имени клиент перечитывает состояние, игнорируя устаревшие ответы. |
| 3 | Certificates & Trust KCM | Каталоги принадлежат Sfera, запись доверия — авторизованному Trust Store Niti. Импорт не включает доверие. Старые писатели отключаются до включения нового. |
| 4 | `backend.py` | Независимо заменяют сертификатные, VPN и сетевые операции. При конфликте владельцев интерфейса запись запрещена. |
| 5 | `NITI_SECRET_B64`, `*.secrets.conf` | Приём отключён. Для [MED-46](https://linear.app/medusium/issue/MED-46) требуется подтвердить подключение и откат без прежних файлов после переноса или повторного ввода. Не удалять неперенесённые данные. |
| 6 | `pkexec niti-helper` | Оставшаяся переходная группа — `vpn`/`vpn-read` (VPN). Переходные `cert`/`cert-read`/`trust`/`trust-read` и их polkit-действия сняты (MED-12); запись доверия в Arch-сборке `--features trust-arch` — разовый `pkexec niti-helper trust-dispatch` (ADR 0013) после авторизации `org.niti.v1.credential.trust`; без feature писателя доверия нет. |
| 7 | Внутренний [протокол helper](../../helper/PROTOCOL.md) | Версионированные контракты провайдеров не возвращают снятые полномочия. Протокол helper не является публичным API. |
| 8 | Файловые профили и `swanctl` | Сначала проверить управление через VICI, перенос профилей и фильтрованную диагностику конкретной операции, затем отключить старые VPN-маршруты. |
| 9 | Пользовательское хранилище Wi-Fi | Разделить пользовательский и системный контуры. PSK и EAP обслуживает Secret API, операции с ключами — брокер без извлечения ключа. |
| 10 | Опрос | Перейти на события и перечитывание данных у владельца. Таймер `vpn_status` снимается вместе с VPN-маршрутом; счётчики трафика не относятся к этому переходу. |
| 11 | `org.kde.plasma.networkmanagement` | Сохранить Plasma ID при смене backend и проверить возврат к upstream на временном дереве. ID не подменяет версионированный API. |
| 12 | Машинный каталог Sfera | До переключения [проверить в ВМ](../development/TESTING.md#14-первый-срез-sfera) обе реализации, совместимость SQLite v1 и DER в обоих направлениях и контракт сервиса. При замене и откате остановить прежнего писателя до запуска другого. |

**Откат и совместимость.** При передаче интерфейса прежний провайдер прекращает
запись до разрешения новой. При сбое восстановить владельца и конфигурацию
без события успеха. iwd отвечает за ассоциацию, networkd — за IP. Остаточный
адрес и прежняя аренда не подтверждают DHCP для текущей ассоциации (ADR 0008).

До перехода сохранить доступность удаления управляемых якорей, определить
перенос или согласованную замену ранее импортированных сертификатов. При
сбое Trust Store заблокировать запись до подтверждения восстановления;
старый писатель возвращать только после отключения нового и восстановления
согласованного состояния (ADR 0009–0011).

Сначала перенести секреты, затем профили и ссылки `cert_id`. До записи выявить
конфликты ID, проверить повторный перенос и сбой на копиях. Не перезаписывать
профили молча. При откате восстановить согласованный каталог без возврата
секретов в файлы, второго писателя или переписывания истории операций.
Откат схемы SQLite проверять отдельно. Несовместимые изменения API требуют
новой мажорной версии с сосуществованием, снятие версии — отдельного ADR.

## 8. Подключение профиля вне каталога демона

```mermaid
sequenceDiagram
  autonumber
  actor U as Пользователь (Plasma UI)
  participant Q as QML/KCM (KQuickConfigModule)
  participant B as backend.py (один процесс)
  participant H as niti-helper (pkexec, один процесс)
  participant S as strongSwan (swanctl/vici)

  U->>Q: connectVpn("corp-vpn")
  Q->>B: QProcess backend.py vpn_connect corp-vpn
  B->>B: valid_profile_id (paths.check_id, regex)
  B->>H: pkexec /usr/lib/niti/niti-helper vpn · stdin {"action":"connect","payload":{"id":"corp-vpn"}}
  Note over H: polkit: auth_admin_keep (argv1=vpn, запись)
  H->>S: swanctl --initiate --ike niti-corp-vpn
  S-->>H: результат инициации
  H-->>B: stdout {"ok":true,"data":{"id":"corp-vpn","initiated":true}}
  B-->>Q: stdout JSON
  Q-->>U: обновление VPN после ответа
```

Для профилей из каталога M1 оба сетевых клиента вызывают
`org.niti.v1.Profile.ConnectProfile`. Демон авторизует операцию и
публикует события состояния (§2.1). Результат запроса и состояние
соединения отображаются раздельно.

## 9. Источники (файлы, подтверждающие этот документ)

- `README.md` — назначение, drop-in, dual backend, polkit-правила.
- `package/metadata.json` — Plasma id `org.kde.plasma.networkmanagement`.
- `package/contents/ui/*.qml`, `kcm/ui/*.qml`, `package/plugin/niticlient.cpp`,
  `kcm/nitidbus.cpp` — клиенты M2 и адаптер D-Bus.
- `package/contents/scripts/backend.py`, `niti/network.py` — оставшиеся
  переходные операции (только VPN; обработчики `cert`/`trust` сняты, MED-12);
  `backend.py` отклоняет присутствие `NITI_SECRET_B64` для сохранений
  Wi-Fi/VPN; пароль Wi-Fi — stdin или Secret Service.
- `package/contents/scripts/niti/{paths,secrets}.py` — id-валидация, Secret
  Service для Wi-Fi PSK; env-канал для сохранений не используется
  (звено 9 закрыто для Wi-Fi/VPN-сохранений).
- `kcm_certificates/` — исходник старого Certificates & Trust KCM сохранён
  для справки; в пакет не входит (MED-12).
- `sfera/client.cpp` (TrustPanel) — вызов `org.niti.v1.Credential.SetTrust`.
- `helper/{Cargo.toml,src/*.rs}` — одноразовый helper (M0) **и библиотека
  `niti_helper`** (база `niti-system-agent`, M1; `[lib] name="niti_helper"`,
  `helper/src/lib.rs`). Диспетчер бинарника: `vpn`/`vpn-read` (M0); группа
  `trust-dispatch` (JSON `trust_dispatch`) только при `--features trust-arch`
  (разовый писатель доверия, `org.kde.niti.trust` `auth_admin`); переходные
  группы `cert`/`cert-read`/`trust`/`trust-read` сняты (MED-12). Чтения
  метаданных `cert::handle_read`/`trust::handle_read` остались в библиотеке
  для авторизованного агентского маршрута демона.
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
  на `/org/niti/SystemAgent`, авторизация UID демона, группы маршрутизации
  `vpn`/`vpn-read`/`cert-read`/`trust-read`; записи `cert`/`trust` отклоняются
  даже для UID демона. `cert-read`/`trust-read` остаются авторизованными
  чтениями метаданных через библиотеку `niti_helper` (MED-12 не снимает их).
  Отказ секретных полей до обработчика; тесты.
- `crates/niti-daemon/tests/{integration_tests,dbus_integration_tests,connect_regression,polkit_live}.rs`,
  `crates/niti-system-agent/tests/bus.rs` — тесты M1. `polkit_live` помечен
  `#[ignore]` и не входит в разрешённые проверки с заглушками.
- `Cargo.toml` (корневой workspace), `Cargo.lock`, `crates/*/Cargo.toml`,
  `dbus/`, `systemd/`, `polkit/org.niti.v1.policy`, `PKGBUILD`,
  `.github/workflows/test.yml` (задания `helper`, `workspace` и `sfera`).
- Машинный контур (контракт MED-126; библиотека реализована и проверена на приватной шине, не установленная служба): `crates/niti-secrets/src/machine.rs`
  (`Purpose::{WifiPsk,WifiEap,VpnEap}`, `Store` systemd-credentials, `Grant`/отзыв),
  `crates/niti-secrets/src/machine/service.rs` (`org.niti.MachineSecret1` на
  `/org/niti/MachineSecret1`, `apply`, привязка к отправителю/UID/владению
  `org.niti.v1`), `crates/niti-secrets/src/machine/wifi.rs` (`org.niti.MachineWifi1`
  на `/org/niti/MachineWifi1`, `Prepare`/`Cancel`, `Broker::register_wifi`,
  фиксированный получатель `wifi-psk`/NetworkManager),
  `crates/niti-secrets/src/machine/bindings.rs` (парсер/загрузчик `Bindings` для
  `/etc/niti/machine-wifi.conf`); тесты парсера и файловых фикстур —
  `crates/niti-secrets/tests/machine_bindings.rs`, приватной шины —
  `crates/niti-secrets/tests/machine_wifi.rs`
  ([TESTING.md §2.10](../development/TESTING.md#med126-acceptance)).
  Статус производственной топологии — [§2.2](#machine-wifi-contour).
