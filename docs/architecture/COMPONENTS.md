# Компоненты целевой платформы

Статус: **Целевое** — раскрывает карту компонентов из
[`TARGET.md`](TARGET.md) (раздел 1) и границы репозитория (раздел 10). Ничего
из описанного здесь не реализовано, если это не подтверждено в
[CURRENT.md](CURRENT.md) (в текущем устройстве подтверждены только Plasmoid,
два KCM, `backend.py` и одноразовый `niti-helper` — см. [CURRENT.md](CURRENT.md) §7 и
[TRANSITION.md](TRANSITION.md)). Владелец данных и интерфейсы каждого компонента фиксируются
здесь; версионированные контракты провайдеров — в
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
UI на их основе — [TARGET.md](TARGET.md) §5). Текущий Plasmoid и KCM — переходные клиенты
`backend.py` (TRANSITION.md), не целевые D-Bus-клиенты.

## 3. Niti Public API

- Версионированный D-Bus API, versioned contracts, events, polkit
  (ADR 0002, 0003). Публичные контракты/события/ошибки определяются в
  `docs/api` (другой раздел); здесь — только факт границы.
- **Граница привилегий**: polkit-авторизация каждой чувствительной операции;
  непривилегированные приложения (Plasma, KCM, CLI, third-party) не имеют
  прямого доступа к системному уровню.

## 4. Niti Core Daemon (Rust, Tokio, zbus)

| Модуль | Ответственность | Владелец данных | Примечание |
|:--|:--|:--|:--|
| State Manager | единое состояние системы | состояние (SQLite, ADR 0007) | единственный источник правды о состоянии |
| Connection Manager | жизненный цикл соединений | соединения, текущие состояния | целевой конечный автомат (TARGET.md §5.1) |
| Profile Manager | конфигурации и профили | `/var/lib/niti/profiles`, ссылки на credential id | профиль хранит ссылку на сертификат, не путь к ключу |
| Policy Engine | политики и автоматизация (M7) | `/etc/niti/policies.d` | декларативный: желаемое vs фактическое |
| Provider Registry | регистрация провайдеров, capabilities | `/usr/share/niti/provider-manifests` + runtime | реестр, не сами движки |
| Lifecycle Manager | управление движками (автозапуск, остановка) | `/run/niti/providers` | процессуальная изоляция сторонних провайдеров |
| Event Dispatcher | реактивные события | подписки клиентов | вместо постоянного polling |
| Diagnostics | диагностика, журналы | `/var/lib/niti/state`, journald | аудит операций с сертификатами |

Daemon **не** является одним root-процессом (ADR 0004): координация, состояние,
политики — непривилегированно; привилегированные операции — niti-system-agent
и Credential Broker.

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

## 7. Целевая структура репозитория (границы владения, карта)

Фиксируется в [TARGET.md](TARGET.md) §10 и ADR 0007. Правило: на первых этапах **не**
создаётся отдельный crate на каждую подсистему; разделение — по мере реальной
функциональности. Текущее дерево (`kcm/`, `kcm_certificates/`, `package/`,
`helper/`, `polkit/`) — переходное (TRANSITION.md), не целевые crates.

```mermaid
flowchart LR
  subgraph R["Целевые границы репозитория (карта, не список существующих каталогов)"]
    CR["crates/<br/>niti-core, niti-daemon, niti-api, niti-client, niti-cli,<br/>niti-network, niti-vpn, niti-credentials, niti-secrets,<br/>niti-routing, niti-dns, niti-policy, niti-diagnostics,<br/>niti-provider, niti-system-agent, niti-storage"]
    PV["providers/<br/>network, vpn, credentials, secrets"]
    CL["clients/plasma/<br/>applet, kcm-network, kcm-vpn, kcm-certificates"]
    SD["sdk/ · systemd/ · polkit/ · dbus/ · packaging/"]
    TS["tests/<br/>unit, integration, compatibility, e2e"]
    DX["docs/<br/>architecture (этот раздел), adr, security, api"]
  end
  CL -->|"D-Bus-клиенты (целевые), не запускатели процессов"| CR
  CR -->|"контракты (ADR 0003)"| PV
  SYS["Linux System Layer<br/>ядро, XFRM, TUN/TAP, Netlink, systemd, systemd-resolved, Polkit"]
  PV -->|"нативные API"| SYS
```

## 8. Чего нет среди реализованных компонентов

Явно (защита от «planned as implemented»): ни один из компонентов разделов 3–5
(Registry, Lifecycle Manager, Policy Engine, Event Dispatcher, Diagnostics,
Credential/Secret/Routing/DNS Frameworks, Versioned Provider API) **не
существует** в текущем дереве. Их наличие в этом документе — целевое описание.
Текущие компоненты перечислены в [CURRENT.md](CURRENT.md); их переходная роль — в
[TRANSITION.md](TRANSITION.md).
