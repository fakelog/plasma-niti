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
`kcm_certificates/kcm_certificates.desktop`, `polkit/org.kde.niti.helper.policy`,
`helper/`, `package/contents/scripts/backend.py`.

## 2. Границы текущего процесса (диаграмма)

```mermaid
flowchart TD
  A["Plasmoid"] --> Q["org.niti.qml"]
  B["Network & VPN KCM"] --> Q
  Q -->|"Запросы и операции профилей"| N["org.niti.v1"]
  N -->|"События"| Q
  N --> G["niti-system-agent"]
  Q -->|"Переходные операции"| D["backend.py"]
  C["Certificates & Trust KCM"] --> D
  D -->|"Сетевые операции"| F["NetworkManager или networkd с iwd / wpa_supplicant"]
  D -->|"pkexec и JSON через stdin"| E["niti-helper"]
```

Никакого долгоживущего процесса Niti в слое M0 нет: `backend.py` и
`niti-helper` запускаются по запросу и завершаются после одного ответа.
Постоянного D-Bus сервиса, демона состояния или event-канала в M0 нет —
они появляются в слое M1 (§2.1).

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
  `cert-read list` — метаданные без секретов; `ImportCredential`/
  `DeleteCredential`/`SetTrust` объявлены, но возвращают
  `org.niti.error.NotInstalled` — эти операции записи не подключены), `org.niti.v1.Secret`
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
  Переходная политика `polkit/org.kde.niti.helper.policy` (6 действий по argv1-группе)
  остаётся действующей для M0-пути (`backend.py` → `pkexec niti-helper`);
  две политики сосуществуют до [замены соответствующих операций](#transition).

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

### 3.3. Certificates & Trust KCM (C++ Qt6/KF6)

- `kcm_certificates/kcm_certificates.h` / `.cpp`, класс `KCMCertificates`.
- Q_PROPERTY: `personalCertificates`, `caCertificates`, `trustAnchors`, `busy`,
  `statusMessage`, `statusIsError`.
- Вызывает тот же `backend.py` (`certs_list`, `cert_import`, `cert_delete`,
  `trust_list`, `trust_add`, `trust_remove`); импортированный сертификат **не**
  становится доверенным — доверие отдельная операция (подтверждено
  `kcm_certificates.cpp:220-221`, `backend.py` `cert_import`).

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
(доступны активной сессии без пароля); записывающие группы `vpn` и `cert`
требуют `auth_admin_keep`, группа `trust` — `auth_admin` (подтверждение
администратора не сохраняется между вызовами). Полный список — в
[`helper/PROTOCOL.md`](../../helper/PROTOCOL.md) и
[модели авторизации](../security/AUTHORIZATION.md). Это текущая, а не целевая
модель авторизации **переходного M0-пути**. Текущая (M1) граница для D-Bus API
демона — polkit **по операции**, 12 действий `org.niti.v1.*` (§2.1.4);
привилегированный уровень M1 — отдельный `niti-system-agent`, авторизуемый
UID демона, а не pkexec-группой (§2.1.5). `helper/PROTOCOL.md` остаётся
внутренним контрактом переходной реализации и базой агента, не стабильным
публичным API Niti (ADR 0002, 0006).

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
  `/usr/share/polkit-1/actions/org.kde.niti.helper.policy` (6 действий по argv1-группе).
- `10-plasma-niti.rules` даёт группам `wheel`/`sudo` беспарольный доступ
  к [конкретным сетевым действиям](../security/AUTHORIZATION.md#14-идентичность-вызывающего).
  Для `manage-units` должны совпасть и юнит `systemd-networkd.service`,
  и операция. Правило не заменяет проверку владельца интерфейса.
- VPN/cert/trust операции идут через `pkexec`: чтение групп `*-read` —
  `allow_active=yes` (без пароля в активной сессии), запись групп `vpn`/`cert` —
  `auth_admin_keep`, группы `trust` — `auth_admin` (подтверждение администратора
  не сохраняется между вызовами).

## 7. Чего в текущем устройстве НЕТ (важно для разделения статусов)

### 7.1. Граница реализации M1

Реализация демона, агента, событий и SQLite описана в §2.1. Наличие
интерфейса в [API](../api/README.md) не гарантирует доступность операции.
Файлы systemd, D-Bus и polkit в [рецепте пакета](../development/PACKAGING.md)
не подтверждают установку, запуск или прохождение CI.

### 7.2. Остаётся отсутствующим (целевое: M2+/M3+/M4/M5/M6/M7/M9/M10)

- **Нет полного переноса в демон**. Физические интерфейсы остаются за
  адаптером §4. Certificates & Trust KCM по-прежнему использует M0.
  У клиента M2 нет канала для сохранения пароля VPN.
- **Нет внешней регистрации и запуска движков**: [внутренний реестр](PROVIDER_CONTRACTS.md#7-версионирование-и-реестр)
  в поставке пуст. `Policy.*` и
  `Diagnostics.GetEntries` возвращают `NotInstalled`; декларативная политика
  и постраничная диагностика — целевые.
- **Нет Secret Framework**: есть `NITI_SECRET_B64` (M0 env-канал) и
  `niti_secrets` (Secret Service; на KDE обычно `ksecretd`) для Wi-Fi PSK в
  `package/contents/scripts/niti/secrets.py`; `Secret.AuthorizeSecret`
  объявлен и авторизуется polkit-действием, но возвращает `NotInstalled`
  (M4). Системного контура секретов (systemd credentials/TPM) нет.
- **Нет полного системного Credential Framework**: `ListCredentials` читает метаданные через
  агента `cert-read`, а `ListTrustAnchors` — метки системных якорей через
  `trust-read`; импорт/изменение доверия (`ImportCredential`/`DeleteCredential`/
  `SetTrust`) — `NotInstalled` (M3); нет System/User/Trust/Hardware Stores,
  Certificate Discovery/Enrollment/Renewal/Revocation как сервиса. Отдельный
  [Sfera](../api/SFERA.md) в `sfera/` содержит отдельный KCM и пользовательский
  брокер для личных сертификатов и подписи. Вкладка системного доверия KCM
  читает метки через системный API Niti, не обращаясь к брокеру Sfera.
  До выхода беты [ручной повторный импорт](../api/SFERA.md) прежних личных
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
  через `GetTrustOutcome`, не создавая журнал. В штатной сборке `IsReady`
  возвращает `false`. В отдельной сборке `trust-arch` готовность и чтение
  независимого источника CA требуют корректного журнала без незавершённых
  изменений под блокировкой писателя. В этой сборке демон регистрирует
  `TrustDispatch1` для разового исполнителя с UID 0, при старте сверяет
  незакрытый резерв с квитанцией и передаёт запуск через сеанс Niti.
  Штатный пакет этот маршрут не включает. Снимок кандидатов не
  подтверждает эффективное доверие приложений и не включает `SetTrust`.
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
| 5 | `NITI_SECRET_B64`, `*.secrets.conf` | Закрыть оба канала, включая прямой вызов старого backend, после переноса секретов или согласованного повторного ввода. Не терять рабочие профили. |
| 6 | `pkexec niti-helper` | После проверки замен снять старые группы и разрешения, включая чтение. Для доверия заменить прямую запись на разовое исполнение операции демона по [ADR 0013](../adr/0013-one-shot-trust-writer.md). |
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
- `package/contents/scripts/backend.py`, `niti/network.py`, `kcm_certificates/` —
  оставшиеся переходные операции.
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
  `crates/niti-system-agent/tests/bus.rs` — тесты M1. `polkit_live` помечен
  `#[ignore]` и не входит в разрешённые проверки с заглушками.
- `Cargo.toml` (корневой workspace), `Cargo.lock`, `crates/*/Cargo.toml`,
  `dbus/`, `systemd/`, `polkit/org.niti.v1.policy`, `PKGBUILD`,
  `.github/workflows/test.yml` (задания `helper`, `workspace` и `sfera`).
