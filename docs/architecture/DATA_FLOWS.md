# Потоки данных

Статус: **Целевое** (потоки целевой платформы) с явно помеченными **Переходным**
слоем (текущий одноразовый путь `backend.py` → `pkexec niti-helper`, действующий
для UI) и **Текущим M1** (поток D-Bus API демона: клиент → `org.niti.v1` на
`/org/niti/v1` → polkit по операции → `StateManager` (SQLite) → `niti-system-agent`
`vpn`/`vpn-read` → strongSwan; реализован в объёме M1, `CURRENT.md` §2.1; ревью M1
закрыто (финальный approve)). Диаграммы валидны для Mermaid (flowchart/sequence; без `---` внутри
узлов, без неэкранированных `|`/`(` внутри текстовых узлов — метки в кавычках).

Источники формы потоков:
- целевые границы — [`TARGET.md`](TARGET.md) (§1, §5–8), [`COMPONENTS.md`](COMPONENTS.md),
  [`PROVIDER_CONTRACTS.md`](PROVIDER_CONTRACTS.md);
- переходный фактический путь — [`CURRENT.md`](CURRENT.md) §4–5, §8 и
  [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md) (не копируется, ссылка);
- текущий M1-путь — [`CURRENT.md`](CURRENT.md) §2.1 (демон/агент/события/SQLite),
- правила доверия, которым потоки обязаны соответствовать —
  [`TRUST_BOUNDARIES.md`](TRUST_BOUNDARIES.md),
  [`../security/AUTHORIZATION.md`](../security/AUTHORIZATION.md) (не копируются).

## 1. Целевой поток: операция от клиента до системы (общий случай)

```mermaid
flowchart TD
  C["Клиент (Plasmoid / KCM / CLI / SDK / third-party)"]
  API["Niti Public API<br/>версионированный D-Bus · события · polkit (ADR 0002)"]
  AUTH{"polkit: авторизация<br/>каждой чувствительной операции"}
  D["Niti Core Daemon (Rust, Tokio, zbus)"]
  SM["State Manager<br/>единое состояние (SQLite, ADR 0007)"]
  PM["Profile Manager<br/>профиль → ссылка на credential id"]
  PE["Policy Engine<br/>желаемое vs фактическое"]
  PR["Provider Registry / Lifecycle Manager<br/>capabilities, автозапуск, изоляция"]
  CB["Credential Broker<br/>контролируемое использование ключей, без извлечения"]
  PF["Провайдер (Network / VPN / Credential / Secret / Routing / DNS)"]
  SYS["Linux System Layer<br/>ядро, XFRM, TUN/TAP, Netlink, systemd, systemd-resolved, Polkit"]

  C -->|"запрос (D-Bus, версия контракта)"| API
  API --> AUTH
  AUTH -->|"разрешено (по операции, не по группе)"| D
  D --> SM
  D --> PM
  D --> PE
  D --> PR
  D -->|"потребовался ключ/секрет"| CB
  CB -->|"криптографический интерфейс, не путь к ключу"| PF
  D -->|"контракт провайдера (ADR 0003)"| PF
  PF -->|"нативный API (VICI / Netlink / PKCS#11 / systemd / ...)"| SYS
  SYS -->|"фактическое состояние/события"| PF
  PF -->|"событие контракта (не poll)"| D
  D -->|"Event Dispatcher (реактивно)"| API
  API -->|"событие (подписка)"| C
```

Правила потока (целевые; реализовано только то, что помечено «M1 — текущее»):

1. **Никакого запуска процессов из UI.** Клиент не вызывает `backend.py`,
   `pkexec`, `nmcli`, `swanctl` — только D-Bus API (ADR 0001, 0002). M1 не
   закрывает это правило: UI (Plasmoid/KCM) всё ещё запускает `backend.py`
   (M0-путь). D-Bus путь существует (M1) и используется тестами, не UI.
2. **Авторизация по операции**, не по группе argv1 (целевой принцип, ADR 0004).
   **M1 — текущее**: демон авторизует `org.niti.v1.*` действие на каждый метод
   (`zbus_polkit` в `crates/niti-daemon/src/authorization.rs`); 12 действий в
   `polkit/org.niti.v1.policy`, чтения без polkit. Групповая гранулярность
   pkexec остаётся переходной для M0 helper-пути (TRANSITION.md звено 6).
3. **Секрет не проходит через daemon**: Credential Broker выдаёт
   криптографическую операцию над ключом, не сам ключ (ADR 0005). Секрет контура
   (User/System) остаётся в Secret-провайдере. M1: агент принимает только
   команды без секретных полей (отклон до обработчика), события не несут
   секретов; полный брокер — целевой (M3/M4).
4. **События вместо polling**: Event Dispatcher реактивно доставляет изменения
   состояния подписчикам; нет периодического опроса `backend.py` из QTimer
   (текущий poll — переходный, [CURRENT.md](CURRENT.md) §7.2). M1 — текущее в
   объёме журнала `CommittedEvent` + `EventPublisher` (§2.1.3 CURRENT.md);
   подписки клиентов/replay/reconciliation — целевые (M2).

## 2. Целевой поток: VPN-соединение (lifecycle по контракту)

```mermaid
flowchart TD
  Start(("Начало: Disconnected"))
  V["Validating<br/>профиль и политики (Policy Engine)"]
  PC["Preparing credentials<br/>разрешённые ключи и секреты (Credential Broker)"]
  SP["Starting provider<br/>автозапуск движка (Lifecycle Manager)"]
  CN["Connecting"]
  AP["Applying network policy<br/>маршруты, DNS, проверка (Routing/DNS Framework)"]
  End(("Connected"))

  Start --> V
  V --> PC
  PC --> SP
  SP --> CN
  CN --> AP
  AP --> End

  V -->|"cancel"| X(("Отменено"))
  PC -->|"cancel"| X
  SP -->|"cancel"| X
  CN -->|"cancel"| X
  AP -->|"cancel"| X
  V -->|"error"| E(("Ошибка"))
  PC -->|"error"| E
  SP -->|"error"| E
  CN -->|"error"| E
  AP -->|"error"| E
  E -->|"rollback изменений"| Start
```

Из промежуточных состояний (Validating, Preparing credentials, Starting
provider, Connecting, Applying network policy) возможны cancel, error и
rollback. Провайдер сообщает capabilities; Niti формирует UI (TARGET.md §5.1).
Это целевой конечный автомат; в текущем устройстве реализована только часть
(`vpn connect/disconnect` через `swanctl --initiate/--terminate`, без общего
автомата и rollback) — переходный слой ([TRANSITION.md](TRANSITION.md)).

## 3. Целевой поток: импорт сертификата (Credential Framework)

```mermaid
sequenceDiagram
  autonumber
  actor U as Пользователь (KCM / CLI / SDK)
  participant API as Public D-Bus API
  participant D as Niti Core Daemon
  participant CF as Credential Framework (provider)
  participant CB as Credential Broker
  participant ST as Store (System/User/Trust/Hardware)
  participant EV as Event Dispatcher

  U->>API: import (PKCS#12/PFX, PEM/DER/CER, цепочка)
  API->>D: validate + авторизация операции (polkit)
  D->>CF: import через провайдер (p11-kit/SoftHSM2/TPM/NSS/OpenSC/File)
  CF->>CB: закрытый ключ — через криптографический интерфейс
  CB->>ST: ключ остаётся в хранилище (не извлекается)
  ST-->>CF: ссылка/идентификатор объекта
  CF-->>D: метаданные сертификата (id, subject, EKU, Key Usage)
  D->>ST: запись метаданных (/var/lib/niti/credentials/metadata, ADR 0007)
  D->>EV: событие «credential changed»
  EV-->>U: реактивное обновление (без poll)
  Note over U,ST: Импорт не делает сертификат доверенным.<br/>Доверие — отдельная операция Trust Store.
```

Соответствие текущему: сегодня это `cert_import` → `pkexec niti-helper cert`
(одноразовый процесс, пишет в `/etc/swanctl`, секрет через `NITI_SECRET_B64` →
`password` payload, `helper/PROTOCOL.md`). Целевой поток — демон + провайдер +
store, без pkexec-пути и без секрета в окружении дочернего процесса
([TRANSITION.md](TRANSITION.md)).

## 4. Целевой поток: доверие (Trust Store) — отдельная операция

```mermaid
flowchart TD
  I["Импортированный сертификат (id sha256:...)"]
  T{"Операция: trust add / remove"}
  TS["Trust Store<br/>политики доверия CA (доверенные/недоверенные)"]
  P11["p11-kit trust / etc/ca-certificates/trust-source/anchors"]
  EV["Event Dispatcher: событие trust changed"]

  I --> T
  T -->|"add (авторизовано polkit)"| TS
  TS -->|"копия anchor + update-ca-trust extract"| P11
  P11 --> EV
  T -->|"remove (авторизовано polkit)"| TS
```

Правило зафиксировано и в текущем helper (`helper/PROTOCOL.md`, группа `trust`):
импорт никогда не делает сертификат доверенным; доверие — отдельная группа/операция.
Это единственное место, где целевая форма (провайдер + store) совпадает по
смыслу с текущим поведением, но механизм другой (pkexec-процесс → демон).

## 5. Переходный поток (фактический для UI — НЕ целевой)

Статус: **Переходное** — действующий путь данных UI сегодня (Plasmoid/KCM →
`backend.py` → `pkexec niti-helper`). С M1 существует **второй текущий путь** —
D-Bus API демона (профили/connect/disconnect/cancel, события, SQLite) — но UI
его не потребляет (M2); звенья ниже не сняты, условия замены в
[TRANSITION.md](TRANSITION.md).

```mermaid
sequenceDiagram
  autonumber
  actor U as Пользователь (Plasma UI)
  participant Q as QML/KCM (KQuickConfigModule)
  participant B as backend.py (один процесс на запрос)
  participant H as niti-helper (pkexec, один процесс)
  participant S as systemd-networkd / NetworkManager / strongSwan / p11-kit

  U->>Q: действие (connectVpn / cert_import / wifi_connect / flushDns)
  Q->>B: QProcess exec backend.py (argv-команда, секрет в env NITI_SECRET_B64)
  B->>B: detect_backend() — выбор одного драйвера на вызов
  B->>S: сеть — nmcli/networkctl/resolvectl/ip/iwctl/wpa_cli (без pkexec)
  B->>H: pkexec /usr/lib/niti/niti-helper <group> stdin JSON
  Note over B: NITI_SECRET_B64 удаляется из env дочернего процесса
  Note over H: polkit: read allow_active=yes / write auth_admin_keep (per argv1 group)
  H->>S: "swanctl --initiate/--terminate/--load-conns/--list-sas<br/>p11-kit / update-ca-trust extract"
  S-->>H: результат
  H-->>B: stdout JSON (секреты никогда в stdout/stderr/argv)
  B-->>Q: stdout JSON
  Q-->>U: обновление Q_PROPERTY (poll по QTimer m_pollTimer)
```

Звенья и их переходные свойства (каждое — с условием замены в (TRANSITION.md):

| # | Звено | Переходное свойство | Условие замены |
|:--|:--|:--|:--|
| 0 | `org.niti.v1` на `/org/niti/v1` (демон, события, SQLite, агент) | **текущее M1** (не переходное): второй путь данных, не UI-путь; работает в объёме профилей/connect/disconnect/cancel + журнал событий; `NotInstalled` для M3+/secret/policy/diagnostics | не снимается документацией; ворота M1 ревью + M2 (UI на D-Bus) снимают «UI не использует» |
| 1 | QML/KCM → `backend.py` через QProcess | запуск процесса из UI, argv-команда | D-Bus API + события (ADR 0002), UI не запускает процессы (ADR 0001); M1 даёт путь, M2 снимает звено |
| 2 | `NITI_SECRET_B64` (env) | секрет в окружении процесса-секрета; одноразовый канал | Secret Framework: контур User/System, без секрета в env/argv (ADR 0005) |
| 3 | `detect_backend()` в `backend.py` | выбор драйвера на каждый вызов, нет реестра | Provider Registry + Lifecycle Manager (TARGET.md §1); в M1 у демона нет реестра — `GetCapabilities` различает declared/implemented из State Manager |
| 4 | `pkexec niti-helper <group>` | один процесс на запрос, гранулярность по argv1 | niti-system-agent + polkit по операции (ADR 0004); M1 частично: демон авторизует по операции, pkexec-путь остаётся для helper-контура до M5 |
| 5 | helper группы vpn/cert/trust | фиксированный набор, без версии контракта | версионированные контракты провайдеров (ADR 0003); M1: агент допускает только `vpn`/`vpn-read`/`cert-read`/`trust-read`, запись `cert`/`trust` отклоняется даже для UID демона |
| 6 | poll `backend.py` из QTimer (`m_pollTimer`) | реактивность через периодический опрос | Event Publisher (M1 существует: журнал→сигналы), подписки UI — M2 |
| 7 | секреты Wi-Fi в `niti_secrets` (KWallet/Secret Service) | только пользовательский контур | + System Secrets (systemd credentials/TPM) (TARGET.md §4) |
| 8 | `org.kde.plasma.networkmanagement` | идентификатор совместимости plasma-nm | публичный Niti API в `docs/api/PUBLIC_API.md`, не совместимость; M1: API существует в объёме M1, Plasmoid остаётся на M0-пути |

## 6. Сетевой поток: выбор backend (переходный) → владелец интерфейса (целевой)

```mermaid
flowchart TD
  subgraph NOW["Переходное (CURRENT.md §4): один выбор на вызов"]
    DB["detect_backend() в backend.py"] -->|"systemctl is-active NetworkManager"| NM["nmcli драйвер (nm_get_status)"]
    DB -->|"systemctl is-active systemd-networkd"| ND["networkctl драйвер (netd_get_status)"]
    DB -->|"fallback: наличие nmcli"| NM
    DB -->|"fallback"| ND
  end
  subgraph TARGET["Целевое (TARGET.md §6, ADR 0008): исключительное владение интерфейсом"]
    REG["Provider Registry: capabilities + владелец интерфейса"]
    PRF["Network-провайдер (версия контракта)"]
    IF{"Другой провайдер уже владеет интерфейсом?"}
    PRF --> IF
    IF -->|"да"| CONFLICT["конфликт: отказ/переназначение через Policy Engine"]
    IF -->|"нет"| OWN["провайдер становится владельцем интерфейса"]
    OWN -->|"нативный API"| SYS2["Linux System Layer"]
  end
```

Правило (целевое): NetworkManager и systemd-networkd **не** изменяют
конфигурацию одного интерфейса одновременно (TARGET.md §6, ADR 0008). В
переходном устройстве это один выбранный драйвер на вызов (per-call selection only, no ownership state) — условие замены в [TRANSITION.md](TRANSITION.md).

## 7. Поток секретов: два изолированных контура (целевое)

```mermaid
flowchart TD
  subgraph US["User Secrets (сессия пользователя)"]
    U1["oo7 / KWallet / GNOME Keyring"]
    U2["Niti Secret API (пользовательский контур)"]
  end
  subgraph SS["System Secrets (независимо от входа)"]
    S1["systemd credentials"]
    S2["TPM 2.0"]
    S3["защищённое системное хранилище"]
  end
  API["Secret API: изоляция контуров"] --> US
  API --> SS
  US -.->|"нет доступа"| SS
  SS -.->|"нет доступа"| US
  KEY["Закрытый ключ: криптографический интерфейс, не извлечение"] --> US
  KEY --> SS
```

Контуры изолированы; в текущем устройстве есть только пользовательский контур
через `niti_secrets` (KWallet/Secret Service) для Wi-Fi PSK и одноразовый
`NITI_SECRET_B64` (CURRENT.md §4, §7). M1 добавляет объявление `Secret.AuthorizeSecret`
с polkit-действием `org.niti.v1.secret.authorize` (чтения без секрета через
агента; сама авторизация секрета возвращает `NotInstalled` — M4 не реализован).
Системного контура (systemd credentials/TPM) нет — целевой (TARGET.md §4, ADR 0005).

## 8. Чего нет в потоках (защита от «planned as implemented»)

Разделение статусов (ревью M1 закрыто (финальный approve, open findings нет); `[stable]` не ставится).

**Текущее в объёме M1** (факт кода — `CURRENT.md` §2.1):
- D-Bus-поток раздела 1 реализован в объёме M1 для профильных/connection-операций:
  клиент (тесты) → `org.niti.v1` на `/org/niti/v1` → polkit по операции
  (`org.niti.v1.*`, 12 действий) → `StateManager` (SQLite: профиль, состояние
  линка, журнал `CommittedEvent`) → `niti-system-agent` (`vpn` connect/disconnect).
  События (EventPublisher) публикуются подписчикам — подписчиков-клиентов UI нет (M2).
- SQLite-состояние: `/var/lib/niti/state/state.sqlite3` (WAL, `schema_migrations`
  v1), journal drains → сигналы `org.niti.v1.Connection` (§2.1.3 CURRENT.md).

**Остаётся целевым** (не реализовано):
- D-Bus-потоки разделов 1–4 в полном целевом виде: Credential Framework
  (импорт/доверие через провайдер + store), Secret `AuthorizeSecret` канал
  (`Secret.AuthorizeSecret` → `NotInstalled`), Policy Engine, Diagnostics
  (постранично), провайдеры по контракту (Lifecycle Manager, реестр, движки),
  Event Dispatcher с подписками/replay/reconciliation (M2-контракт UI).
- Переходный поток раздела 5 — действующий путь UI; его звенья не описываются
  как целевые и имеют условия замены в [TRANSITION.md](TRANSITION.md) (звено 0:
  daemon-путь — текущее M1, не переходное; снятие «UI не использует» — M2).
- `helper/PROTOCOL.md` остаётся источником контракта переходного звена 4/агента
  M1; здесь не копируется, только для подписей последовательности.
- Диаграммы показывают границы доверия (polkit по операции, изоляция контуров,
  UID авторизация агента), но нормативные требования авторизации — в
  `docs/security`, не здесь (правило согласованности docs/README).
