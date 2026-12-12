# Компоненты целевой платформы

Статус: **Целевое** — раскрывает карту компонентов из
[`TARGET.md`](TARGET.md) (раздел 1) и границы репозитория (раздел 10). Полная
карта остаётся целевой; в объёме M1 реализованы только компоненты, помеченные
«текущий (M1)» и подтверждённые кодом в [`CURRENT.md`](CURRENT.md) §2.1
(реализация и локальные проверки завершены, независимое ревью M1 закрыто: финальный approve, open findings нет —
принятое (M1, локальные проверки; ревью закрыто — финальный approve), `[stable]` здесь не ставится). Владельцы данных и интерфейсы каждого
компонента фиксируются здесь; версионированные контракты провайдеров — в
[PROVIDER_CONTRACTS.md](PROVIDER_CONTRACTS.md).

Границы ответственности заданы принятыми ADR:
[0001](../adr/0001-independent-framework-and-clients.md) (framework независим от
клиентов), [0002](../adr/0002-dbus-versioned-api-and-events.md) (D-Bus API и
события), [0004](../adr/0004-privilege-separation.md) (разделение привилегий),
[0008](../adr/0008-exclusive-interface-ownership.md) (исключительное владение
интерфейсом).

## 1. Карта компонентов (диаграмма)

```mermaid
flowchart TD
  subgraph U["Пользовательский уровень (клиенты — ADR 0001)"]
    A["Plasma Applet<br/>(быстрое управление)"]
    B["Network & VPN KCM"]
    C["Certificates & Trust KCM"]
    D["Niti CLI / SDK / сторонние клиенты"]
  end
  subgraph API["Niti Public API (версионированный, ADR 0002/0003)"]
    P["D-Bus API · versioned contracts · events · polkit"]
  end
  subgraph CORE["Niti Core Daemon (Rust, Tokio, zbus)"]
    S["State Manager<br/>единое состояние системы"]
    CM["Connection Manager<br/>жизненный цикл соединений"]
    PM["Profile Manager<br/>конфигурации и профили"]
    PE["Policy Engine<br/>желаемое vs фактическое состояние"]
    PR["Provider Registry<br/>регистрация и capabilities"]
    LM["Lifecycle Manager<br/>управление движками"]
    ED["Event Dispatcher<br/>реактивные события, без polling"]
    DX["Diagnostics"]
  end
  subgraph PF["Функциональные подсистемы (провайдеры, ADR 0003)"]
    NF["Network Framework<br/>Ethernet/Wi-Fi/Mobile/Bridge/Bonding/VPN/Proxy/DNS"]
    VF["VPN Framework<br/>IKEv2, WireGuard, OpenVPN, ..."]
    CF["Credential Framework<br/>Stores: system/user/trust/hardware"]
    SF["Secret Framework<br/>User Secrets / System Secrets, изолированы"]
    RF["Routing Framework<br/>маршруты, XFRM, rules"]
    DF["DNS Framework<br/>Split DNS, Resolver"]
    VP["Versioned Provider API<br/>capabilities, lifecycle, configuration, isolation"]
  end
  subgraph SYS["Linux System Layer (не Niti, переиспользуется)"]
    K["Kernel: XFRM, TUN/TAP, Netlink, namespaces, Keyring"]
    HW["Wi-Fi · Ethernet · WWAN · TPM · Smart Card · Security Token"]
    SV["systemd / systemd-resolved / Polkit / Netlink"]
  end

  U -->|"D-Bus (версия, события, polkit)"| P
  P -->|"граница привилегий: polkit на каждую операцию"| CORE
  CORE -->|"контракты провайдеров (ADR 0003) + Credential Broker"| PF
  PF -->|"нативные API, не CLI"| SYS
```

## 2. Клиенты (не обязательная часть архитектуры)

| Компонент | Роль | Владелец данных | Интерфейс |
|:--|:--|:--|:--|
| Plasma Applet | быстрое управление сетью/VPN | нет (только отображение и действия) | D-Bus API + events |
| Network & VPN KCM | настройки сети и VPN | профили/политики (Profile/Policy Manager) | D-Bus API + events |
| Certificates & Trust KCM | сертификаты и доверие | Credential Framework (stores) | D-Bus API + events |
| Niti CLI / SDK / сторонние клиенты | автоматизация, интеграции | нет (операции через API) | D-Bus API + events |

Правило (ADR 0001): клиенты не содержат логики управления; UI не знает, какой
движок обслуживает запрос (провайдеры раскрывают capabilities, Niti формирует
UI на их основе — [TARGET.md](TARGET.md) §5). Сетевые клиенты используют
общий модуль `org.niti.qml`, API M1 и переходные операции из
[CURRENT.md](CURRENT.md) §3–4.

## 3. Niti Public API

- Версионированный D-Bus API, versioned contracts, events, polkit
  (ADR 0002, 0003). Публичные контракты/события/ошибки определяются в
  `docs/api` (другой раздел); здесь — только факт границы.
- **Граница привилегий**: polkit-авторизация каждой чувствительной операции;
  непривилегированные приложения (Plasma, KCM, CLI, third-party) не имеют
  прямого доступа к системному уровню. M1 (текущее; принятое по локальным проверкам): граница
  реализована на D-Bus API — 12 действий `org.niti.v1.*` по операции, чтения
  без polkit, `niti-daemon` непривилегирован (`User=niti`), привилегии —
  `niti-system-agent` с UID-авторизацией (подробно `CURRENT.md` §2.1.4/§2.1.5;
  переходная pkexec-граница M0 остаётся действующей для UI-пути).

## 4. Niti Core Daemon (Rust, Tokio, zbus)

| Модуль | Ответственность | Владелец данных | Примечание |
|:--|:--|:--|:--|
| State Manager | единое состояние Niti | состояние Niti (SQLite, ADR 0007) | единственный источник правды о состоянии Niti; **текущий (M1)** в объёме профилей/линков/состояний/журнала событий/реестра операций (`crates/niti-core/src/state.rs`, `/var/lib/niti/state/state.sqlite3`, `schema_migrations` v1; полный контур `/var/lib/niti/{profiles,migrations}` — целевой M3/M10). Метаданные сертификатов и ключей, обслуживаемых Sfera, ему не принадлежат — только ссылки `cert_id`/`ca_id` ([ADR 0011](../adr/0011-sfera-credential-metadata.md)) |
| Connection Manager | жизненный цикл соединений | соединения, текущие состояния | **текущий (M1)** в объёме профильных ссылок: `Validating → … → Connected`, cancel, disconnect no-op, компенсация (`CURRENT.md` §2.1.6); целевой автомат — для всех провайдеров (TARGET.md §5.1) |
| Profile Manager | конфигурации и профили | `/var/lib/niti/profiles`, ссылки на credential id | **текущий (M1)**: CRUD + connect/disconnect, валидация, компенсация; профиль хранит ссылку на сертификат, не путь к ключу |
| Policy Engine | политики и автоматизация (M7) | `/etc/niti/policies.d` | декларативный: желаемое vs фактическое; **целевой** (`Policy.*` → `NotInstalled`) |
| Provider Registry | регистрация провайдеров, capabilities | `/usr/share/niti/provider-manifests` + runtime | реестр, не сами движки; **целевой** (M5/M9; `GetCapabilities` различает declared/implemented из State Manager) |
| Lifecycle Manager | управление движками (автозапуск, остановка) | `/run/niti/providers` | процессуальная изоляция сторонних провайдеров; **целевой** (M5) |
| Event Dispatcher | реактивные события | подписки клиентов | вместо постоянного polling; **текущий (M1)** в объёме журнала `CommittedEvent` + `EventPublisher` (сигналы `org.niti.v1.Connection`); полные подписки/публикация `CapabilitiesChanged` — целевые |
| Diagnostics | диагностика, журналы | `/var/lib/niti/state`, journald | аудит операций с сертификатами; **целевой**: минимальный `Diagnostics.GetEntries` с фильтрацией по разрешённой операции нужен в M5 до снятия legacy-маршрута VPN-диагностики, полный сервис — M10; сейчас `NotInstalled` |

Daemon **не** является одним root-процессом (ADR 0004): координация, состояние,
политики — непривилегированно (M1: `niti-daemon`, `User=niti`); привилегированные
сетевые операции — `niti-system-agent` (M1, авторизация UID демона, группы
`vpn`/`vpn-read`/`cert-read`/`trust-read`; Credential Broker — целевой, M3/M5).

## 5. Функциональные подсистемы (провайдеры)

Контракты — в [PROVIDER_CONTRACTS.md](PROVIDER_CONTRACTS.md). Здесь — границы
ответственности и владельцы данных.

### 5.1. Network Framework
Ethernet (DHCP, Static IP, VLAN, 802.1X), Wi-Fi (WPA2/WPA3/Enterprise/EAP-TLS),
Mobile (LTE/5G/SIM), Bridge, Bonding, Virtual (TUN/TAP/veth), Bluetooth PAN,
VPN, Proxy (HTTP/HTTPS/SOCKS/PAC), DNS (DoT/DoH через совместимые resolvers,
Split DNS).
- **Владелец интерфейса**: ровно один управляющий провайдер на интерфейс
  (ADR 0008); NetworkManager и systemd-networkd не изменяют один интерфейс
  одновременно.
- Владелец данных: профили соединений (Profile Manager), состояние (State
  Manager).

### 5.2. VPN Framework
Единый контракт движка; lifecycle: Disconnected → Validating → Preparing
credentials → Starting provider → Connecting → Applying network policy →
Connected; cancel/error/rollback из промежуточных состояний. Провайдеры:
strongSwan/VICI, WireGuard/Netlink, BoringTun, OpenVPN Management API,
OpenConnect/libopenconnect, tailscaled/LocalAPI, будущий native-ikev2 (Rust),
сторонний через Niti Provider SDK.
- Владелец данных: VPN-профили (Profile Manager), ссылки на credential id
  (Credential Framework), секреты (Secret Framework, никогда не в профиле).

### 5.3. Credential Framework
Stores: System (машинные), User (личные), Trust (политики доверия CA:
доверенные и недоверенные), Hardware (аппаратные ключи). Services: Discovery,
Import, Validation; Trust Management; Key Management; Enrollment & Renewal;
Revocation Checking; Access Control; Credential Provider API.
- Провайдеры: p11-kit, SoftHSM2, TPM, NSS, OpenSC, File (PEM/PKCS#12).
- Consumers: VPN, Wi-Fi, Ethernet, Apps/SDK.
- **Ссылочная модель**: профиль ссылается на идентификатор сертификата, не на
  путь к закрытому ключу (ADR 0005).
- **Владелец данных** — Sfera (`ru.medusa.sfera`), не Niti
  ([ADR 0010](../adr/0010-sfera-credential-service.md)): машинный каталог
  (индекс метаданных и отдельный открытый DER) живёт в выделенных подкаталогах
  сервиса Sfera под `/var/lib/niti/credentials/{metadata,certificates}`, личный
  — в Secret Service под управлением брокера Sfera. Прямого читателя этих
  подкаталогов у Niti нет; Niti хранит только ссылки `cert_id`/`ca_id` и не
  является авторитетным каталогом
  ([ADR 0011](../adr/0011-sfera-credential-metadata.md)). Политики доверия и
  запись системных якорей — отдельная граница
  [ADR 0009](../adr/0009-system-trust-store-provider.md); Sfera управляет ими
  через авторизующий API Niti.

### 5.4. Secret Framework
Не собственная криптографическая замена KWallet (целевой принцип). Два
**изолированных** контура:
- **User Secrets** — пользовательская сессия: oo7, KWallet, GNOME Keyring.
- **System Secrets** — независимо от входа: systemd credentials, TPM 2.0,
  защищённое системное хранилище.
Закрытые ключи — через криптографический интерфейс, не извлекая из защищённого
хранилища. Секреты не в argv, окружении и журналах (целевой принцип, раскрывается
в `docs/security`).

### 5.5. Routing Framework
Маршруты, XFRM, rules. Владелец данных: State Manager (фактическое состояние),
Policy Engine (желаемое).

### 5.6. DNS Framework
Split DNS, Resolver (DoT/DoH через совместимые resolvers). Владелец данных:
State Manager, systemd-resolved как системный провайдер.

### 5.7. Versioned Provider API
Capabilities, lifecycle, configuration, isolation — форма контракта
(PROVIDER_CONTRACTS.md), раскрывает ADR 0003. Не отдельный движок.

## 6. Linux System Layer (переиспользуется, не переписывается)

Ядро (XFRM, TUN/TAP, Netlink, network namespaces, Keyring), Wi-Fi/Ethernet/WWAN/
TPM/Smart Card/Security Token; systemd, systemd-resolved, Polkit, Netlink как
системные провайдеры. Принцип цели — переиспользование зрелой инфраструктуры
вместо переписывания.

## 7. Структура репозитория: текущее (M1) vs целевая карта (границы владения)

Фиксируется в [TARGET.md](TARGET.md) §10 и ADR 0007. Правило: на первых этапах **не**
создаётся отдельный crate на каждую подсистему; разделение — по мере реальной
функциональности.

Текущее (M1, подтверждено кодом, принятое по локальным проверкам): корневой `Cargo.toml` workspace с
`crates/niti-core` (SQLite-состояние, типы, API, клиент агента), `crates/niti-daemon`
(`org.niti.v1` на `/org/niti/v1`, 12 polkit-действий по операции, `EventPublisher`),
`crates/niti-system-agent` (`org.niti.SystemAgent1`, UID-авторизация, группы
`vpn`/`vpn-read`/`cert-read`/`trust-read`) и `helper` (lib `niti_helper` + bin).
Пакет ставит `systemd/` (юниты `niti-daemon.service`, `niti-system-agent.service`,
sysusers `niti.conf`), `dbus/` (conf + system-services), `polkit/org.niti.v1.policy`.
Переходными остаются `backend.py` и одноразовый вызов `niti-helper`
для операций по [плану перехода](TRANSITION.md).

```mermaid
flowchart LR
  subgraph R["Границы репозитория: карта цели (пунктир) + существующее M1 (сплошное)"]
    CR["crates/<br/>niti-core (SQLite, текущий M1), niti-daemon (текущий M1),<br/>niti-system-agent (текущий M1); цель: +niti-api, niti-client, niti-cli,<br/>niti-network, niti-vpn, niti-credentials, niti-secrets,<br/>niti-routing, niti-dns, niti-policy, niti-diagnostics,<br/>niti-provider, niti-storage"]
    PV["providers/<br/>network, vpn, credentials, secrets (цель)"]
    CL["clients/plasma/<br/>applet, kcm-network, kcm-vpn, kcm-certificates (цель, M2);<br/>текущие Plasmoid/KCM — переходный M0-путь"]
    SD["systemd/ · dbus/ · polkit/org.niti.v1.policy (текущие M1)<br/>sdk/ · packaging/ (цель)"]
    TS["crates/*/tests/* (текущее M1) + tests/<br/>unit, integration, compatibility, e2e (цель)"]
    DX["docs/<br/>architecture (этот раздел), adr, security, api"]
  end
  CL -->|"D-Bus-клиенты (целевые, M2), не запускатели процессов"| CR
  CR -->|"контракты (ADR 0003; M1: org.niti.v1 + org.niti.provider.v1 как имя)"| PV
  SYS["Linux System Layer<br/>ядро, XFRM, TUN/TAP, Netlink, systemd, systemd-resolved, Polkit"]
  PV -->|"нативные API"| SYS
```

## 8. Чего нет среди реализованных компонентов (и что появилось в M1)

Разделение статусов (защита от «planned as implemented»):

**Текущее в объёме M1** (факт кода — `CURRENT.md` §2.1; ревью M1 закрыто (финальный approve, open findings нет)):
State Manager (SQLite, ограниченный контур), Connection/Profile Manager
(CRUD/connect/disconnect/lifecycle/cancel/компенсация/восстановление),
Event Publisher (журнал `CommittedEvent` → сигналы `org.niti.v1.Connection`;
`CapabilitiesChanged` объявлен, не публикуется), `niti-daemon` (`org.niti.v1` на `/org/niti/v1`,
непривилегированный, polkit по операции), `niti-system-agent` (UID-авторизация,
только read-группы + `vpn`), systemd/dbus/polkit-юниты M1 и workspace.
Историческую приёмку и покрытие см. в [TESTING.md](../development/TESTING.md).

**Целевое (не реализовано)**: Provider Registry / Lifecycle Manager (контракт
провайдеров, автозапуск движков), Policy Engine, Diagnostics как сервис
(постранично, аудит), Credential/Secret/Routing/DNS Frameworks, Versioned
Provider API с реестром манифестов, дополнительные события Event Dispatcher,
`/var/lib/niti/{profiles,credentials,migrations}`,
`/etc/niti`, `/run/niti/providers`, `/usr/share/niti`.
Состав переходных компонентов описан в [TRANSITION.md](TRANSITION.md).
