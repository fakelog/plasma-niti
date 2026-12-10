# Потоки данных

Статус: **Целевое** (потоки целевой платформы) с явно помеченным **Переходным**
слоем (текущий одноразовый путь `backend.py` → `pkexec niti-helper`). Диаграммы
валидны для Mermaid (flowchart/sequence; без `---` внутри узлов, без
неэкранированных `|`/`(` внутри текстовых узлов — метки в кавычках).

Источники формы потоков:
- целевые границы — [`TARGET.md`](TARGET.md) (§1, §5–8), [`COMPONENTS.md`](COMPONENTS.md),
  [`PROVIDER_CONTRACTS.md`](PROVIDER_CONTRACTS.md);
- переходный фактический путь — [`CURRENT.md`](CURRENT.md) §4–5, §8 и
  [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md) (не копируется, ссылка);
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

Правила потока (целевые, не реализованы):

1. **Никакого запуска процессов из UI.** Клиент не вызывает `backend.py`,
   `pkexec`, `nmcli`, `swanctl` — только D-Bus API (ADR 0001, 0002).
2. **Авторизация по операции**, не по группе argv1 (целевой принцип, ADR 0004;
   текущая групповая гранулярность — переходная, (TRANSITION.md).
3. **Секрет не проходит через daemon**: Credential Broker выдаёт
   криптографическую операцию над ключом, не сам ключ (ADR 0005). Секрет контура
   (User/System) остаётся в Secret-провайдере.
4. **События вместо polling**: Event Dispatcher реактивно доставляет изменения
   состояния подписчикам; нет периодического опроса `backend.py` из QTimer
   (текущий poll — переходный, [CURRENT.md](CURRENT.md) §7).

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

## 5. Переходный поток (фактический, подтверждён кодом — НЕ целевой)

Статус: **Переходное** — единственный действующий путь данных сегодня. Условия
замены каждого звена — в [TRANSITION.md](TRANSITION.md).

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
| 1 | QML/KCM → `backend.py` через QProcess | запуск процесса из UI, argv-команда | D-Bus API + события (ADR 0002), UI не запускает процессы (ADR 0001) |
| 2 | `NITI_SECRET_B64` (env) | секрет в окружении процесса-секрета; одноразовый канал | Secret Framework: контур User/System, без секрета в env/argv (ADR 0005) |
| 3 | `detect_backend()` в `backend.py` | выбор драйвера на каждый вызов, нет реестра | Provider Registry + Lifecycle Manager (TARGET.md §1) |
| 4 | `pkexec niti-helper <group>` | один процесс на запрос, гранулярность по argv1 | niti-system-agent + polkit по операции (ADR 0004) |
| 5 | helper группы vpn/cert/trust | фиксированный набор, без версии контракта | версионированные контракты провайдеров (ADR 0003) |
| 6 | poll `backend.py` из QTimer (`m_pollTimer`) | реактивность через периодический опрос | Event Dispatcher (TARGET.md §1, §7) |
| 7 | секреты Wi-Fi в `niti_secrets` (KWallet/Secret Service) | только пользовательский контур | + System Secrets (systemd credentials/TPM) (TARGET.md §4) |
| 8 | `org.kde.plasma.networkmanagement` | идентификатор совместимости plasma-nm | публичный Niti API в `docs/api/PUBLIC_API.md`, не совместимость |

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
`NITI_SECRET_B64` (CURRENT.md §4, §7). Системного контура (systemd
credentials/TPM) нет — целевой (TARGET.md §4, ADR 0005).

## 8. Чего нет в потоках (защита от «planned as implemented»)

- Ни один D-Bus-поток раздела 1–4 **не реализован**: нет демона, нет D-Bus API,
  нет Event Dispatcher, нет Credential Broker. Всё это целевое.
- Переходный поток раздела 5 — единственный фактический; его звенья не
  описываются как целевые и имеют условия замены в [TRANSITION.md](TRANSITION.md).
- `helper/PROTOCOL.md` остаётся источником контракта переходного звена 4; здесь
  он не копируется, только используется для подписей последовательности.
- Диаграммы показывают границы доверия (polkit по операции, изоляция контуров),
  но нормативные требования авторизации — в `docs/security`, не здесь
  (правило согласованности docs/README).
