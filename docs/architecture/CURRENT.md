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
  Q -->|"VPN и настройки"| D["backend.py"]
  Q -->|"Сетевые операции"| R["niti-network"]
  T["Sfera TrustPanel (SetTrust)"] --> N
  R -->|"API владельца"| F["NetworkManager или networkd с iwd / wpa_supplicant"]
  R -->|"Ethernet.Reconfigure и пользовательский PSK NetworkManager"| N
  N -->|"Наблюдение Ethernet по D-Bus, без записи"| F
  G -->|"Повторная проверка и применение конфигурации Ethernet владельцем"| F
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

- При запуске демон регистрирует
  [встроенные провайдеры Ethernet](PROVIDER_CONTRACTS.md#ethernet-observation)
  и подписывается на сигналы до первого чтения `/etc/niti/providers.d/network.json`.
  Для настроенных интерфейсов он сверяет данные NetworkManager и
  systemd-networkd по D-Bus. Готовность наблюдателя в `GetCapabilities`
  не означает, что служба запущена, владеет интерфейсом или доступна запись.
  Подтверждённые владельцы перечислены отдельно в
  [`ethernet_ownership`](../api/PUBLIC_API.md#ethernet-ownership).
  `crates/niti-daemon/src/network.rs` принимает
  [`Ethernet.Reconfigure`](../api/PUBLIC_API.md#ethernet-reconfigure).
  Оба провайдера объявляют `reconfigure` и `transfer` для `ether`. После авторизации
  демон резервирует интерфейс и [проверяет владельца](PROVIDER_CONTRACTS.md#ethernet-transfer)
  перед обращением к агенту. [`Ethernet.TransferOwnership`](../api/PUBLIC_API.md#ethernet-transfer)
  требует отдельного решения polkit. [ADR 0023](https://linear.app/medusium/document/adr-0023-tranzakcionnaya-peredacha-podgotovlennogo-ethernet-3b3d09cd912e)
  ограничивает передачу специально подготовленными интерфейсами. В рабочем
  дереве решение о фиксации принимает демон, обратимые действия выполняет
  `niti-system-agent`. Приёмка [MED-162](https://linear.app/medusium/issue/MED-162)
  не подтверждена.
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
  (`AuthorizeSecret` — polkit-действие есть; в рабочем дереве MED-130
  диспетчеризует зарегистрированные допуски (Wi-Fi-контур через
  пользовательский сессионный брокер): без таблицы допусков — `NotInstalled`,
  при таблице без допуска для операции — `InvalidArg`; не-Wi-Fi контуры — M4),
  `org.niti.v1.Policy` (`GetPolicy`/`SetPolicy` для области `ethernet:<interface>`
  реализованы демоном — `crates/niti-daemon/src/policy.rs`; `parse_scope` принимает только
  `ethernet:<допустимое имя интерфейса>`, любая другая область — `InvalidArg` в обоих методах,
  не `NotInstalled`; `GetPolicy` не зависит от контура владения и всегда читает сохранённое
  желаемое — `NotFound` при отсутствии; `NotInstalled` только у `SetPolicy` без контура владения
  (legacy harness); авторизация `org.niti.v1.policy.set` до валидации; нормативный контракт
  [MED-25](https://linear.app/medusium/issue/MED-25) — [`../api/PUBLIC_API.md#med-25`](../api/PUBLIC_API.md#med-25); ядро в `niti-core` — §2.1.4),
  `org.niti.v1.Diagnostics` (`GetEntries` — поставляется; polkit
  `org.niti.v1.diagnostics.read` для исходного отправителя и точной операции),
  `org.niti.v1.Ethernet` (`Reconfigure` — повторное применение конфигурации
  подтверждённым владельцем).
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
  `ProfileChanged`/`CredentialChanged`/`PolicyChanged`). `CapabilitiesChanged`
  и [`OwnershipChanged`](../api/EVENTS.md#ethernet-ownership) поступают
  из отдельных очередей реестра в памяти. При подтверждённой потере
  готовности реестр отличает её от обычного обновления для публикации
  [ProviderHealthLost](../api/EVENTS.md#provider-health-lost).
  Вызов `lost` пока проверяется на фикстурах. Монитор служб не определяет
  готовность встроенного адаптера. Оба снимка читаются через
  `GetCapabilities`. Событие — факт изменения (ADR 0002).
  Версия события — версия интерфейса
  `org.niti.v1` (имя/мажор, ADR 0002 §2); добавление поля совместимо только
  в `a{sv}`-хвосте. Диаграмма состояний и переходов — в
  [`EVENTS.md`](../api/EVENTS.md) §8 и [`PUBLIC_API.md`](../api/PUBLIC_API.md) §10
  (демон реализует её в объёме M1: `Validating → PreparingCredentials →
  StartingProvider → Connecting → ApplyingNetworkPolicy → Connected`,
  cancel/error/rollback из промежуточных состояний).

### 2.1.4. polkit по операции (15 действий `org.niti.v1.*`)

- [MED-25](https://linear.app/medusium/issue/MED-25): политика Ethernet — желаемый провайдер
  хранится отдельно от наблюдаемого владения, квитанции транзакционные, `PolicyChanged`
  только при фактически изменившемся сохранённом желаемом (нормативный контракт —
  [`../api/PUBLIC_API.md#med-25`](../api/PUBLIC_API.md#med-25); шаги ниже подтверждены кодом,
  не живая проверка). Миграция 6 в `crates/niti-core/src/state.rs`:
  `ethernet_policies` (`interface TEXT PRIMARY KEY`, `backend TEXT NOT NULL CHECK (backend IN
  ('networkmanager', 'networkd'))`, `updated_at`) — сохраняемый желаемый провайдер отдельно
  от наблюдаемых таблиц версии 4 (`network_interface_ownership`) и от квитанций передачи
  версии 5 (`network_transfer_decisions`). `crates/niti-core/src/state/policy.rs`
  `set_ethernet_policy` — одна транзакция `Immediate`: pruned operation → `Conflict`;
  точный повтор завершённой операции `policy` для той же области/полезной нагрузки —
  идемпотентный `commit` без события (`Ok(false)`); другая существующая операция → `Conflict`;
  желаемое из доверенного `network.json` должно совпасть с целью (источник — администратор),
  иначе `Conflict`; `require_idle_interface` и отсутствие запущенной link-операции, иначе
  `Conflict`; upsert `ethernet_policies` только при отличающемся backend; строка операции
  (`policy`, `interface`, интерфейс, payload, `completed`) пишется всегда; `PolicyChanged`
  (`scope` `ethernet:<interface>`, `operation_id`) записывается в той же транзакции только
  при `changed`; `commit`, затем побудка ожидающего. `compare_proposal`: цель — сохранённый
  `ethernet_policy` (при `NotFound` — резервное `config.desired` подготовленной конфигурации),
  наблюдаемый владелец — снимок State Manager; равенство → предложения нет; равный
  сохранённый желаемый чистит предложение. `crates/niti-core/src/ethernet/policy.rs`:
  `PolicyRuntime` (предложения, по одному `watch_scope`-задаче на интерфейс, слушатели),
  `ensure_policy_watcher`/`start_policies` (при старте демона `start_policies` поднимает
  задачи из сохранённых политик), `set_policy` (после фиксации — watcher + refresh + wake),
  `transfer_candidate` — read-only сверка без потребления: сохранённое намерение (source/target)
  и свежий живой владелец должны совпасть (`Conflict` иначе); привилегий не даёт — `apply`
  (`OwnershipChange`) требует отдельного решения авторизации на вызов и свежий `transfer_checked`
  с повторной проверкой и откатом, демон автоматическую передачу не запускает.
  Уведомление `OwnershipPolicy::configuration_changed` передаёт вызывающий
  код. Демон не отслеживает правки `network.json` автоматически. После
  успешной загрузки конфигурации цикл восстановления в `niti-daemon` не
  вызывает `reload_config` повторно. Таймер в этом цикле нужен для повторной
  попытки восстановления, а не для периодической сверки политики.
  Демон: `crates/niti-daemon/src/policy.rs` — `parse_scope` (`ethernet:<interface>`,
  иначе `InvalidArg`), `parse_policy` (строгий JSON-объект ровно с одним `provider` ∈
  {`networkmanager`,`networkd`}); `GetPolicy` не зависит от контура владения — всегда читает
  сохранённое желаемое (`NotFound` при отсутствии), канонический ответ `{"provider": ...}`;
  `SetPolicy` проверяет `org.niti.v1.policy.set` до валидации (повтор тоже) и требует контур
  владения — без него (legacy harness) `NotInstalled`. После `set_policy` — `publisher.publish_new()`.
  Обработка `PolicyChanged` в `events.rs` (журнал → сигнал); порождение только на пути
  изменённого сохранённого желаемого, не при отказе/`InvalidArg`/`Conflict`/no-op повторе.
- `polkit/org.niti.v1.policy`: **15 действий** (12 действий M1,
  `diagnostics.read`, `connection.reconfigure` и `connection.transfer-ownership`),
  по одному на чувствительную операцию API (не по группе
  argv1): `connection.connect`, `connection.disconnect`, `connection.cancel`,
  `profile.save`, `profile.delete`, `profile.connect`, `profile.disconnect`,
  `credential.import`, `credential.delete`, `credential.trust`,
  `secret.authorize`, `policy.set`, `diagnostics.read`, `connection.reconfigure`,
  `connection.transfer-ownership`.
  Все write-действия — `allow_active=auth_admin_keep`, кроме `credential.trust`,
  `connection.reconfigure`, `connection.transfer-ownership` и
  `diagnostics.read` — `auth_admin` (подтверждение администратора не
  сохраняется между вызовами); методы чтения (`ListLinks`, `GetLink`,
  `GetCapabilities`, `GetConnectionState`, `ListProfiles`, `GetProfile`,
  `GetPolicy`) polkit **не** авторизуются; `GetEntries` авторизуется
  действием `org.niti.v1.diagnostics.read` (исходный отправитель и точная
  операция).
  `<annotate key="org.freedesktop.policykit.owner">unix-user:niti</annotate>`
  позволяет демону (пользователь `niti`) спрашивать polkit о вызывающих.
  В `crates/niti-daemon/src/authorization.rs` `Authorizer` —
  `zbus_polkit::AuthorityProxy::check_authorization` с действием метода
  (`org.niti.v1.profile.save` и т.д.); `MockAuthorization` для тестов.
  Live-проверка: `crates/niti-daemon/tests/polkit_live.rs`
  (1 тест; требует `bwrap`/`dbus-daemon`/`busctl`/`polkitd`,
  вне чистого снапшота пропускается) регистрирует ровно 15 действий
  `org.niti.v1.*` и
  fail-closed для неизвестного действия.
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
- [MED-22](https://linear.app/medusium/issue/MED-22): отдельный метод
  `SystemAgent1.ReconfigureEthernet` не расширяет `Execute`. Агент проверяет
  UID демона, назначение и данные обеих служб и направляет один запрос
  подтверждённому владельцу. Адрес и метод не задаются публичным клиентом.
- Тот же набор свойств helper (пути не от клиента, id-regex, секреты не в
  stdout/stderr/argv, `0600`+`O_EXCL`+rename) остаётся действующим через
  `helper/PROTOCOL.md` — это внутренний контракт переходной реализации и
  база агента, не стабильный публичный API Niti (ADR 0002, 0006).
- В рабочем дереве [MED-37](https://linear.app/medusium/issue/MED-37) добавляет
  [Profile.ObserveVpn](../api/PUBLIC_API.md#vpn-observation). После авторизации
  демон передаёт ссылку и проверенный UID через `SystemAgent1.ObserveVpn`,
  не через `Execute`. Адаптер [VICI](PROVIDER_CONTRACTS.md#31-управление-готовой-конфигурацией-vpn)
  в `crates/niti-system-agent/src/vici.rs` только читает. Без отдельного
  [административного допуска](../security/AUTHORIZATION.md#12-действующая-polkit-политика-api)
  операция недоступна. Реестр, запуск движков и существующий lifecycle
  профилей не меняются. [ADR 0022](https://linear.app/medusium/document/adr-0022-upravlenie-vydelennym-strongswan-posle-10-177afef84342)
  переносит управление выделенным strongSwan на период после выпуска 1.0.

### 2.1.6. Профили: CRUD, connect/disconnect, lifecycle, cancel, восстановление

- `crates/niti-daemon/src/profile.rs`, `connection.rs`,
  `crates/niti-core/src/api.rs` + `state.rs`:
  - `ListProfiles`/`GetProfile` (без секретов), `SaveProfile`/`DeleteProfile`
    проверяют повтор операции и конфликт с незавершённым подключением
    до вызова агента. Точный повтор не отправляется заново. Пока подключение
    профиля не завершено, включая `cleanup_pending` после перезапуска,
    новая запись или удаление отклоняется с `Conflict` независимо от имени
    линка. Для разрешённого изменения действует компенсация
    (сначала агент `vpn save/delete`, затем коммит в состояние;
    при ошибке состояния — откат агента: повторный `vpn save` с предыдущим
    профилем или `vpn delete`). До `vpn save` демон читает прежний профиль
    для отката. Только `NotFound` означает создание нового профиля, при
    другой ошибке чтения агент не вызывается. Валидация профиля до вызова агента
    (`Profile::validate`: id `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`,
    обязательные `name`/`gateway`/`server_id`/`auth`, `cert_id`/`ca_id` как
    `CredentialId`, `remote_ts`/`dns` как Vec, `dpd_delay`, `always_on`);
  - `ConnectProfile`/`ConnectLink`: после проверки профиля и линка
    `start_vpn_connect_checked` для новой операции сверяет весь профиль
    с прочитанным демоном снимком в транзакции резервирования. При изменении
    профиля возвращается `Conflict` без операции и резерва. Повтор принятой
    команды проверяется по прежним правилам идентичности операции.
    При успешном старте State Manager записывает событие `Validating`,
    затем `run_connection_lifecycle`: `PreparingCredentials →
    StartingProvider` (перед вызовом `vpn connect` ядро фиксирует в SQLite
    возможность отправки) `→ Connecting → ApplyingNetworkPolicy → Connected`.
    Ошибка до отправки или подтверждённый отказ helper до запуска
    (`NotFound`, `NotInstalled`, `Conflict`) завершает операцию без очистки.
    Если результат запуска неизвестен, ядро сохраняет `cleanup_pending`
    и блокирует повторный запуск профиля. Отключать туннель по имени нельзя.
    Если нескольким профилям назначен один VPN-контур, `StateManager`
    резервирует его в той же транзакции, что и операцию. Резервирование
    снимается при доказанном отсутствии запуска. После возможной отправки
    ни перезапуск, ни завершение операции, ни очистка истории сами по себе
    не освобождают контур. Проверка отката по [ADR 0020](https://linear.app/medusium/document/adr-0020-nezavisimaya-proverka-otkata-vydelennogo-vpn-kontura-e2a2247936fe)
    пока не реализована. Привязки задаёт только изолированная фикстура:
    штатный демон не выводит их из профилей или данных наблюдения VICI;
  - `CancelOperation(operation_id)`: реестр операций
    (`cancellation_registry`) согласует отправку с `cancel_operation`
    в ядре; до фиксации возможной отправки — одно событие
    `ConnectionStateChanged(state=Disconnected, reason=cancelled)` без
    обращения к агенту, после возможной отправки — запись намерения отмены
    и `cleanup_pending`, `{accepted:true}` без ложного терминального
    события или `vpn disconnect`; повторная отмена живой VPN-операции
    идемпотентна, неизвестный/завершённый токен — `{accepted:false}` без
    события (реализовано в объёме M1 для profile/connection-операций,
    `connect_regression.rs`);
  - `DisconnectProfile`/`DisconnectLink`: prevalidation конфликта с живым
    connect (Conflict без вызова агента), идемпотентный no-op на
    `Disconnected` без вызова агента,
    компенсация: при сбое state-disconnect после успешного агента —
    повторный `vpn connect` только если был `Connected`;
  - восстановление после перезапуска (B3): `StateManager::new` →
    `reconcile_running_operations` (SQLite-журнал) сохраняет блокировку
    после возможной отправки, включая старые записи в `StartingProvider`
    без признака отправки. При подтверждённом отсутствии отправки фиксируется
    `lost`. Демон не вызывает `vpn disconnect` по одному имени.
    Затем `EventPublisher::initialize` с
    `latest_event_id`.

### 2.1.7. SQLite-состояние (ADR 0007, M1)

- `crates/niti-core/src/state.rs`: `StateManager` — единственный источник
  правды; БД `/var/lib/niti/state/state.sqlite3` (WAL, foreign keys),
  каталог из `NITI_STATE_DIR` (default; `StateDirectory=niti/state` в юните);
  таблица `schema_migrations`, `SCHEMA_VERSION = 8`. В версии 3 добавлена
  таблица `vpn_domain_claims`; в версии 4 — `network_interface_ownership`
  (настроенный и проверенный провайдер, backend, экземпляр провайдера,
  владелец имени D-Bus, идентификатор линка, состояние, причина и поколение)
  и `network_execution_claims` (одно резервирование на интерфейс, привязанное
  к экземпляру провайдера и поколению наблюдения); в версии 5 (ADR 0023) —
  `network_transfer_decisions`: долговечное одиночное решение о передаче
  Ethernet (`serial` не переиспользуется из-за AUTOINCREMENT/`sqlite_sequence`,
  `singleton` держит не более одного незавершённого решения глобально,
  `claim_id`, `interface`, `committed` 0/1 с метками времени); в версии 6 —
  `ethernet_policies` (`interface TEXT PRIMARY KEY`, `backend TEXT NOT NULL CHECK
  (backend IN ('networkmanager', 'networkd'))`, `updated_at`): сохраняемый желаемый
  провайдер Ethernet отдельно от наблюдаемого владения версии 4. Решение версии 5
  фиксируется одной транзакцией `Immediate` (повторная проверка по `serial` сверяет
  `claim_id` и `committed` — `Conflict`); запись желаемого версии 6 и событие
  `PolicyChanged` фиксируются в той же транзакции, только когда backend изменился.
  Версия 7 добавляет `vpn_domain_intents`. При принятой отмене подключения
  с резервом контура одна транзакция сохраняет запрос отключения, источник,
  поколение, идентификатор операции и фазу на момент отмены. Повтор отмены
  той же операции не повышает поколение. Если провайдер подтвердил, что
  отменённое подключение не начиналось, освобождение резерва переводит
  запись этой отмены из `cleanup_pending` в `cancelled`, сохраняя запрет
  и поколение. Запись не зависит от срока хранения
  операции и резерва. Версия 8 сохраняет прежние записи и добавляет источник
  `external_stop`. На фикстуре подтверждение внешней остановки поступает извне.
  State Manager сверяет его с текущим резервом и завершённой операцией
  подключения в состоянии `Connected`. Повтор не повышает поколение.
  Запись запрета не меняет состояние соединения и не освобождает резерв.
  На фикстуре статус наблюдения хранится отдельно для каждого контура.
  После открытия БД или потери подписки он равен `Unknown`. После потери
  подписки новая сверка возможна только после её восстановления.
  Подтверждённая внешняя остановка переводит статус в `Inactive`.
  Запоздалый ответ прежней сверки не возвращает `Active`.
  При повторной аутентификации на фикстуре Always On и Device Tunnel
  сетевой допуск должен относиться к тому же контуру и текущему запуску.
  Каждая замена SA подтверждается относительно последней принятой SA
  той же активации, конфигурации и экземпляра движка. При неоднозначной
  замене модель снимает подтверждение владения и не предлагает остановку.
  Отзыв сетевого допуска касается только подтверждённой активной SA,
  к которой он привязан. Запоздалый ответ не сбрасывает более новое
  подтверждение. Данные о преемственности SA
  предоставляет фикстура, а не рабочий движок.
  На фикстуре запрет и данные о непрерывности наблюдения исходной активации
  записываются одной транзакцией. При сбое записи статус становится `Unknown`,
  резерв сохраняется. Новая подписка не восстанавливает утраченное доказательство.
  На фикстуре только результат `Verified` текущей попытки `VerifyAfterStop`
  снимает резерв остановленной активации. Запрет автоподключения и его
  поколение сохраняются. Данные об исходном запуске, завершении процессов,
  закрытии сокетов, XFRM, сети, DNS и непрерывности защиты задаёт фикстура.
  Это не проверка системным агентом по [контракту отката](PROVIDER_CONTRACTS.md#vpn-rollback).
  Обнаружение остановки в рабочем демоне не реализовано.
  Модель User Tunnel на фикстуре различает сеансы по UID и экземпляру
  сеанса. Она сверяет резерв интерфейса со снимком активаций. При активном
  туннеле без резерва или второй активной операции на том же интерфейсе
  модель отклоняет допуск и не предлагает остановку. При выходе из сеанса
  остановка предлагается только для его подтверждённой активной операции.
  Эта проверка не резервирует интерфейс и не отправляет команды. События
  сеанса и сведения о владельце задаёт фикстура.
  Для Device Tunnel фикстура выдаёт отдельное машинное разрешение на
  конкретный профиль, контур, редакцию привязки и интерфейс. Оно действует
  только в выдавшем его экземпляре State Manager. При резервировании
  разрешение и условия Always On проверяются в одной транзакции.
  Отзыв исключает новые резервы по этому разрешению и повторную выдачу
  его идентификатора в том же экземпляре. Сам отзыв не освобождает резерв.
  Перед первой отметкой отправки фикстура повторно проверяет разрешение,
  связанное с операцией. Если его отозвали, State Manager завершает операцию
  с ошибкой и освобождает только её резерв в одной транзакции, не устанавливая
  запрет автоподключения. После отметки `possibly_dispatched` отзыв не снимает
  резерв. Он не останавливает туннель и не отзывает право на ключ.
  Пользовательский сеанс для этого не нужен. Доступность сети до входа
  задаётся на фикстуре. Резерв не подтверждает запуск туннеля при загрузке.
  В модели Always On предварительная проверка отклоняет
  запуск без привязки, при действующем резерве или сохранённом запрете для
  того же контура, в том числе через другой профиль. Привязки доступны
  только на фикстурах. При открытии фикстура запоминает редакцию каждой
  привязки и при чтении её идентификатора сверяет редакцию с БД.
  Неизменная привязка сохраняет идентификатор. После смены контура или
  удаления и пересоздания привязки старый экземпляр не видит новую редакцию.
  На фикстуре условное возобновление снимает запрет для всего контура.
  После подтверждения оно повторно проверяет право и условия приёма.
  Снятие запрета, новое поколение и квитанция сохраняются одной транзакцией.
  Авторизованный повтор возвращает квитанцию даже после очистки истории
  и новой отмены, не снимая новый запрет. Команда запуска не отправляется.
  Авторизацию и подтверждение моделируют заглушки. Рабочий демон не
  предоставляет [метод возобновления](../api/PUBLIC_API.md#vpn-coordination).
  Предварительная проверка не резервирует контур.
  При резервировании для Always On State Manager повторяет проверку и
  сравнивает сохранённый профиль со снимком предложения в той же транзакции,
  в которой создаёт операцию и резерв. Внешние условия берутся из переданного
  снимка. Резерв не разрешает отправку команды и не подтверждает завершение
  очистки.
  Состояние
  также включает профили (ссылки
  `cert_id`/`ca_id`, не пути к ключам и не секреты), линки/состояния
  соединений (`ConnectionState`: `Validating`/`PreparingCredentials`/
  `StartingProvider`/`Connecting`/`ApplyingNetworkPolicy`/`Connected`/
  `Disconnected`), журнал событий `CommittedEvent`, реестр операций для
  cancel/recovery. Миграций с откатом (M10) нет — схема создаётся текущей.

<a id="machine-wifi-contour"></a>

### 2.2. Системный брокер и граница Wi-Fi в 1.0

`niti-daemon` использует `UnavailableMachine` и допускает Wi-Fi PSK только
для активного локального сеанса. По [ADR 0017](https://linear.app/medusium/document/adr-0017-mashinnyj-wi-fi-psk-cherez-sistemnyj-broker-posle-10-cb8a5bbf29fa)
сетевого потребителя машинного PSK в Niti 1.0 нет. Профили, которыми
администратор управляет через NetworkManager, остаются без изменений.

`niti-machine-secret` работает от `niti-secret`, определяет UID демона по
учётной записи `niti` и требует закрытый `CREDENTIALS_DIRECTORY` от супервизора.
В `crates/niti-secrets/src/machine_main.rs` вызов `Broker::register` публикует
только `MachineSecret1.Apply`: нет `MachineWifi1`, загрузки привязок и выдачи
слота Wi-Fi. Прямой `Apply` без допуска отклоняется до чтения.

В [библиотечных проверках](../development/TESTING.md#med126-acceptance)
`Broker::register_wifi` связывает операцию с заранее назначенным тестовым
получателем. `UnsupportedProfile` относится к проверке топологии в библиотеке.
Проверка [состава пакета](../development/PACKAGING.md#packaging-artifacts)
не подтверждает запуск установленной службы.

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
`ListProfiles`, `ListLinks`, `ListCredentials(personal|ca)`. При получении
[`CapabilitiesChanged`](../api/EVENTS.md) клиент сбрасывает прежний набор
действий и повторно запрашивает `GetCapabilities` у текущего владельца.
Ответы на запросы до сброса не восстанавливают доступность действий.
Для управляемых профилей кнопки и отправка `connect`, `disconnect`, `save`
и `delete` используют одну проверку `implemented.profiles`, состояния
и незавершённых запросов. Поддержка метода ядром не означает готовность
VPN-движка. При изменении профилей,
состояний или метаданных сертификатов клиент заново запрашивает
соответствующие списки. После смены владельца имени сбрасывает снимки,
игнорирует запоздалые ответы и при появлении сервиса перечитывает данные.
Периодического опроса данных M1 нет.

Если демон сообщил о [поддержке наблюдения](../api/PUBLIC_API.md#vpn-observation),
в KCM можно вручную ввести выданную администратором ссылку и запросить
разовый снимок VPN. KCM не подставляет выбранный профиль и не использует
снимок как состояние подключения. Смена ссылки или владельца сервиса
сбрасывает результат. Без отдельного допуска запрос отклоняется.

В KCM команда «Import XML…» открывает Windows VPNProfile как новый
черновик для ручного IKEv2 с машинным сертификатом и раздельной
маршрутизацией. Импорт не сохраняет профиль и не запускает VPN.
Даже при `AlwaysOn` и `DeviceTunnel` в XML пользователь подключается
вручную после входа. Перед сохранением нужно проверить идентификатор
сервера, выбрать клиентский сертификат и УЦ и указать подсети, если
их нет в XML. DNS-серверы в профиле остаются метаданными. Домен DNS,
суффикс, регистрация DNS и обнаружение доверенной сети показываются
для сведения, но не применяются.

В форме VPN список клиентских сертификатов (`personal`) соответствует
каталогу strongSwan `x509`, а список УЦ (`ca`) — `x509ca`. Машинный
сертификат выбирают из первого списка. Это не выбор из каталога Sfera.
При формировании конфигурации helper использует для обоих сертификатов
имена `niti-<отпечаток SHA-256 без префикса>.pem`. Наличие записи в списке
не подтверждает совпадение имени файла или доступ движка к закрытому ключу.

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

## 4. Сетевой адаптер и переходный VPN

В [MED-23](https://linear.app/medusium/issue/MED-23) `NitiClient::adapterCommand`
выбирает `/usr/lib/niti/niti-network` для [сетевых команд](../api/CURRENT.md).
Это непривилегированный процесс на один запрос, а не служба. `network_status`
не опрашивает VPN. Клиент объединяет сигналы провайдеров перед повторным чтением;
таймер `vpn_status` (30 с) работает только при видимой панели или странице KCM.

`Snapshot` в `crates/niti-daemon/src/bin/niti-network/snapshot.rs` определяет
владельца отдельно для каждого интерфейса. Привязка `link_action` берётся из
статуса. Перед изменением адаптер повторяет проверку. При конфликте NM и
networkd, неподтверждённом владельце или смене привязки запись запрещена.
При наличии iwd требуется подтверждение, что его собственная IP-конфигурация
выключена. Ассоциация iwd и состояние IP у networkd не доказывают происхождение
аренды DHCP: даже при готовом IPv4 возможен `dhcp_unconfirmed`.

Адаптер обращается к API владельцев, а для `Ethernet.Reconfigure` и пользовательского
PSK NetworkManager вызывает [демон Niti](../api/PUBLIC_API.md). Сохранённый пароль
читает авторизованный сеансовый брокер. У адаптера нет собственного polkit-действия.
`backend.py` передаёт сетевые команды тому же бинарнику, объединяет статус с VPN
и обслуживает `vpn_*` и `open_settings`. Автоматического отката на Python нет.
Передача владения (MED-21) не снимает переходный VPN-маршрут (MED-59).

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
для D-Bus API демона — polkit **по операции**, 15 действий `org.niti.v1.*`
(§2.1.4); привилегированный уровень M1 — отдельный `niti-system-agent`,
авторизуемый UID демона, а не pkexec-группой (§2.1.5). `helper/PROTOCOL.md`
остаётся внутренним контрактом переходной реализации и базой агента, не
стабильным публичным API Niti (ADR 0002, 0006). Переходные `cert`/`trust`
обработчики `backend.py` и Certificates & Trust KCM из пакета удалены
(MED-12); исходник KCM сохранён для справки.

## 6. Polkit (текущий)

Действуют две политики (см. [условия перехода](#transition)):

- **Текущая граница D-Bus API**: `polkit/org.niti.v1.policy` — 15 действий
  (§2.1.4), по одному на чувствительную операцию демона (не по группе);
  `credential.trust`, `connection.reconfigure`, `connection.transfer-ownership` и
  `diagnostics.read` — `auth_admin` (подтверждение
  администратора не сохраняется между вызовами), остальные write —
  `auth_admin_keep`; прочие чтения (`ListLinks`/`GetLink`/`GetCapabilities`/`GetConnectionState`/`ListProfiles`/`GetProfile`/`GetPolicy`) polkit не авторизует; `GetEntries`
  авторизуется `org.niti.v1.diagnostics.read` (исходный отправитель и точная
  операция); `ObserveVpn` отдельно требует поставляемое администратором
  `org.niti.v1.profile.observe` (не в 15); `owner`-аннотация `unix-user:niti`.
  Демон — непривилегированный пользователь `niti` (systemd-юнит), проверка —
  `zbus_polkit` в `crates/niti-daemon/src/authorization.rs`. Live-проверка:
  `crates/niti-daemon/tests/polkit_live.rs` (15 действий, fail-closed).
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

- **Нет полного переноса в демон**. Восемь сетевых команд идут переходным
  маршрутом `niti-network` (непривилегированный бинарник вне демона, не контракт
  провайдера); операции, оставшиеся за адаптером §4 (`vpn_*`/`open_settings` на
  Python, нативные API владельца), не переносятся в демон этим маршрутом.
  У клиента M2 нет канала для сохранения пароля VPN.
- **Нет внешней регистрации и запуска движков**: в [реестре](PROVIDER_CONTRACTS.md#7-версионирование-и-реестр)
  штатного демона есть только встроенные провайдеры Ethernet.
  `Policy.GetPolicy`/`SetPolicy` реализованы для области `ethernet:<interface>`
  (`crates/niti-daemon/src/policy.rs`: `parse_scope`/`parse_policy`, `org.niti.v1.policy.set`
  до валидации; любая область кроме `ethernet:<допустимое имя>` — `InvalidArg` в обоих методах,
  не `NotInstalled`; `GetPolicy` всегда читает сохранённое желаемое — контур владения не нужен,
  отсутствие — `NotFound`); `NotInstalled` — только `SetPolicy` без контура владения (legacy
  harness); сохраняемое желаемое — миграция 6 `ethernet_policies`, отдельно от наблюдаемого
  владения; компонент полного Policy Engine и привилегия (автоматическая передача) отсутствуют.
  `Diagnostics.GetEntries` поставляется и авторизуется
  `org.niti.v1.diagnostics.read`.
- **Границы Secret Framework**: `niti-network` для `wifi_connect` и `backend.py`
  для `vpn_save` отклоняют `NITI_SECRET_B64`, включая пустое значение. Ввод PSK
  из UI передаётся через stdin, запрос сохранённого PSK — через авторизованный FD.
  В штатном демоне таблица допусков подключена: после polkit вымышленный
  `operation_id` даёт `InvalidArg`. `NotInstalled` относится к регистрации
  интерфейса без таблицы. Для
  [MED-34](https://linear.app/medusium/issue/MED-34) реализованы диспетчеризация
  по допуску живой операции и библиотека приёма канала `crates/niti-secrets`.
  С подключённой политикой `ConnectProfile` и `ConnectLink` ждут решения
  брокера в `PreparingCredentials`. Отмена отзывает допуск, ошибка канала
  завершает операцию с типизированной причиной до запуска провайдера.
  В поставке VPN-профили `cert` и `eap-tls` не запрашивают
  пароль EAP. Демон использует общую проверку сессии из `niti-secrets`
  для `SetTrust`, но не принимает секреты сам. Пользовательский канал
  [MED-127](https://linear.app/medusium/issue/MED-127) проверен на
  [приватной шине](../development/TESTING.md#26-проверки-на-утечку-секретов);
  он должен выполняться в процессе пользователя в той же активной локальной
  сессии, что и клиент. Системный демон от UID `niti` не может принимать
  канал за пользователя. Рецепт Arch с опцией `niti-secrets/secret-service`
  поставляет отдельный `niti-user-session` с автозапуском KDE. Его
  [внутренний интерфейс](../api/CURRENT.md#61-управление-сеансовой-операцией-wi-fi)
  связывает канал с NetworkManager и `libsecret`; в рабочем дереве штатная
  Wi-Fi-операция `ConnectWifi` регистрирует допуск пользовательского контура
  до публикации живой операции, поэтому для неё `Secret.AuthorizeSecret`
  открывает канал, а не возвращает `NotInstalled`/`InvalidArg`. Реальный
  запуск в сеансе KDE не проверен.
  Чтение systemd credentials проверено в библиотеке. Сетевого потребителя
  машинного PSK в поставке нет (§2.2).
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
  ([ADR 0011](https://linear.app/medusium/document/adr-0011-vladelec-metadannyh-sertifikatov-i-klyuchej-sfera-ab502a678cf2)).
  [Машинный D-Bus API](../api/SFERA_MACHINE_CERTIFICATES.md) реализован
  отдельным бинарником `sfera-machine-certificates`. Рецепт пакета
  включает системную D-Bus-активацию и приватные каталоги `sfera-machine`;
  реальная активация не проверялась. Отдельная вкладка KCM запрашивает страницы
  явно, импортирует один открытый сертификат и удаляет выбранный ID
  после подтверждения.
  Для M4 та же служба регистрирует отдельный объект
  [MachineKeys1](../api/SFERA_MACHINE_CERTIFICATES.md#machine-keys-v1).
  Клиент `crates/niti-daemon/src/sfera.rs` использует соединение владельца
  `org.niti.v1` и проверяет подпись через libcrypto. В точке входа
  `sfera/machine_main.cpp` подключён провайдер PKCS#11 с
  [административными привязками](../api/SFERA_MACHINE_CERTIFICATES.md#профиль-постоянной-привязки-pkcs11-v1).
  Проверка с ключами фикстуры не подтверждает совместимость с токеном.
  Штатный доступ VPN-движка к внешнему ключу по
  [ADR 0016](https://linear.app/medusium/document/adr-0016-sfera-i-shtatnyj-dostup-vpn-dvizhka-k-vneshnemu-klyuchu-4cc3bde13254) с индивидуальной
  авторизацией перенесён за пределы 1.0 по [ADR 0018](https://linear.app/medusium/document/adr-0018-upravlenie-vpn-otdelno-ot-polnomochij-na-klyuch-1bc1b43fb532).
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
  [ADR 0009](https://linear.app/medusium/document/adr-0009-provajder-sistemnogo-hranilisha-doveriya-eb16c0c1e2d0) (M3). Для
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
- **Машинный Wi-Fi PSK через Niti без сеанса** отложен до завершения
  [MED-126](https://linear.app/medusium/issue/MED-126) после 1.0.
  Изоляция библиотеки и отказ в поставке — [§2.2](#machine-wifi-contour).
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
| 4 | `backend.py` / `niti-network` | Сетевые операции перенесены на Rust (§4). Снятие совместимого CLI требует явной передачи владения (MED-21); VPN сохраняется до MED-59. |
| 5 | `NITI_SECRET_B64`, `*.secrets.conf` | Приём отключён. Для [MED-46](https://linear.app/medusium/issue/MED-46) требуется подтвердить подключение и откат без прежних файлов после переноса или повторного ввода. Не удалять неперенесённые данные. |
| 6 | `pkexec niti-helper` | Оставшаяся переходная группа — `vpn`/`vpn-read` (VPN). Переходные `cert`/`cert-read`/`trust`/`trust-read` и их polkit-действия сняты (MED-12); запись доверия в Arch-сборке `--features trust-arch` — разовый `pkexec niti-helper trust-dispatch` (ADR 0013) после авторизации `org.niti.v1.credential.trust`; без feature писателя доверия нет. |
| 7 | Внутренний [протокол helper](../../helper/PROTOCOL.md) | Версионированные контракты провайдеров не возвращают снятые полномочия. Протокол helper не является публичным API. |
| 8 | Файловые профили и `swanctl` | До снятия старых VPN-маршрутов доказать паритет поддерживаемых сценариев: [управление через VICI](https://linear.app/medusium/document/adr-0018-upravlenie-vpn-otdelno-ot-polnomochij-na-klyuch-1bc1b43fb532), перенос профилей без смены прав на ключ, откат и диагностика конкретной операции. Управление выделенным strongSwan — после 1.0 ([ADR 0022](https://linear.app/medusium/document/adr-0022-upravlenie-vydelennym-strongswan-posle-10-177afef84342)); срез M5 переходный VPN-маршрут не снимает. |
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
- `crates/niti-daemon/src/bin/niti-network/` — непривилегированный сетевой адаптер.
- `package/contents/scripts/backend.py` — переходные операции VPN, настройки и совместимость CLI.
- `package/contents/scripts/niti/tray.py` — переходный трей (M0), остаётся до
  звена 8 перехода.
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
- `crates/niti-core/src/{lib,api,state,state/policy,state/network,ethernet/policy,providers,types,error,client}.rs` — State Manager
  (SQLite `state.sqlite3`, `schema_migrations` v6 (`ethernet_policies` миграции 6 — сохраняемый желаемый провайдер Ethernet отдельно от наблюдаемого владения; `network_transfer_decisions` миграции 5 — ADR 0023)), `DaemonApi` (профили,
  lifecycle, cancel, recovery), `AgentClient`/`SystemAgentClient`,
  `ApiError::NotInstalled`, `CommittedEvent`.
- `crates/niti-daemon/src/{lib,api,connection,network,profile,events,authorization,other,agent}.rs` —
  `org.niti.v1` на `/org/niti/v1`, 15 polkit-действий `org.niti.v1.*`,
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
