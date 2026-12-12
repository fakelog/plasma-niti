# Целевая архитектура Niti (полная)

Статус: **Целевое** — принятое архитектурное направление, требующее реализации
по roadmap ([roadmap/MILESTONES.md](../roadmap/MILESTONES.md)). Начальный фокус работ: M0–M3 — архитектурная база, системный демон, реактивный Plasma UI, независимая PKI. Этот документ —
полная карта цели, а не сводка и не отчёт о выполнении. Описанное здесь не
существует в текущем коде, если только это не подтверждено в
[CURRENT.md](CURRENT.md): реализация M1 (Rust workspace, `niti-daemon`,
`org.niti.v1` на `/org/niti/v1`, версионированные события, polkit по операции,
`niti-system-agent`, SQLite-состояние) принята по локальным проверкам.
Общий клиент M2 описан в [CURRENT.md](CURRENT.md) §3, оставшиеся
переходные операции — в [TRANSITION.md](TRANSITION.md).

Основание: согласованная пользователем целевая архитектура, полностью
зафиксированная в этом документе, и принятые ADR (см. раздел 14). Границы
репозитория и crates зафиксированы здесь и в ADR 0007; остальные документы
раздела раскрывают их, не создавая конкурирующих версий.

## 1. Полная карта

```
Пользовательский уровень (клиенты, не обязательная часть архитектуры)
  Plasma Applet (быстрое управление сетью)
  Network & VPN KCM
  Certificates & Trust KCM
  Niti CLI / SDK
        │  D-Bus · versioned contracts · events · polkit
        ▼
Niti Public API
  D-Bus API (версионированный), versioned contracts, events, polkit
        │  граница привилегий: polkit-авторизация каждой чувствительной операции
        ▼
Niti Core Daemon (Rust, Tokio, zbus)
  State Manager        — единое состояние Niti
  Connection Manager   — жизненный цикл соединений
  Profile Manager      — конфигурации и профили
  Policy Engine        — политики и автоматизация
  Provider Registry    — регистрация и возможности провайдеров
  Lifecycle Manager    — управление движками провайдеров
  Event Dispatcher     — реактивные события (без постоянного polling)
  Diagnostics
        │  версионированные контракты провайдеров (capabilities, lifecycle,
        │  configuration, isolation) + API сертификатов Sfera
        ▼
Функциональные подсистемы (провайдеры, см. [PROVIDER_CONTRACTS.md](PROVIDER_CONTRACTS.md))
  Network Framework · VPN Framework · Credential Framework · Secret Framework
  Routing Framework · DNS Framework · Versioned Provider API
        │
        ▼
Network Providers: NetworkManager, systemd-networkd, iwd, wpa_supplicant, ModemManager.
VPN Providers: strongSwan / VICI, WireGuard / Netlink, OpenVPN, OpenConnect, third-party.
Sfera: API сертификатов → Credential Broker Sfera → PKCS#11, SoftHSM2, TPM 2.0, NSS / OpenSC.
System Trust Store: p11-kit Trust.
System Providers: oo7 / Secret Service, systemd, systemd-resolved, Polkit, Netlink.

Linux System Layer
  Kernel, XFRM, TUN/TAP, Netlink, network namespaces, Keyring;
  Wi-Fi, Ethernet, WWAN, TPM, Smart Card, Security Token
```

Сквозные правила карты:

- **KDE Plasma — первый графический клиент, не обязательная часть архитектуры.**
  Тот же демон и контракты обслуживают CLI, SDK и сторонние клиенты.
- **API-first, не CLI-first.** UI не запускает CLI/скрипты-посредники:
  состояние и операции принадлежат демону с версионированным D-Bus API.
- **Provider-based.** UI не знает, какой протокол/движок обслуживает запрос;
  провайдеры сообщают capabilities, Niti формирует UI на их основе.
- **Security by design, не «один огромный root-процесс».** Непривилегированные
  приложения → Public D-Bus API → niti-daemon (координация, состояние,
  политики; граница привилегий, polkit) → niti-system-agent (привилегированные
  сетевые операции), Credential Broker Sfera (контролируемое использование ключей) →
  Linux System Services / Kernel. Существующий `niti-helper` — **основа**
  привилегированного компонента M1: отдельный `niti-system-agent`
  (`crates/niti-system-agent`, `org.niti.SystemAgent1`, авторизация UID демона)
  переиспользует его обработчики как библиотеку (`niti_helper`); финальная форма —
  провайдеры по контракту + Credential Broker (M5/M9), не текущий pkexec-путь
  (TRANSITION.md).
- **Rust-first без Python в основном runtime**; event-driven вместо постоянного
  polling; переиспользование зрелой Linux-инфраструктуры вместо переписывания.

## 2. Функциональные аналоги (не буквальное соответствие внутренней архитектуре ОС)

| Niti | macOS | Windows |
|:--|:--|:--|
| Niti Core | SystemConfiguration | Network Location Awareness |
| Network Framework | CoreWLAN / SystemConfiguration | WLAN AutoConfig |
| VPN Framework | NetworkExtension | RAS / VPNv2 CSP |
| Credential Framework | Security Framework | CryptoAPI / CNG |
| Certificate Manager | Keychain Access | Certificate Store |
| Secret Framework | Keychain Services | Credential Manager |
| Policy Engine | Configuration Profiles | Group Policy / MDM |
| Provider API | Network Extensions | VPN Plug-in Platform |
| Niti Daemon | системные службы macOS | Windows Services |
| Polkit Integration | Authorization Services | UAC |

Таблица — ориентир для понятий, а не карта внутренней архитектуры ОС и не
заявление о том, что эти компоненты реализованы.

## 3. Credential Framework

Независимая от VPN и сетевых движков единая инфраструктура сертификатов и
ключей — **целевая**. Личный срез Sfera реализован; машинный каталог,
машинные ключевые операции и полноценная замена переходного хранения
сертификатов остаются задачами M3–M5 (см. [SFERA.md](../api/SFERA.md)).

### Граница Sfera и Niti

Sfera владеет сервисом сертификатов и ключей, Credential Broker и
интеграцией с ключевыми провайдерами. Niti использует версионированный API
Sfera для чтения сертификата и запроса операции с его ключом.
Системный сервис Sfera работает отдельно от пользовательской сессии.
Системное доверие обслуживает выделенный провайдер Trust Store.

Метаданные сертификатов и ключей, которыми управляет Sfera, принадлежат
Sfera. Для машинного каталога SQLite-индекс и открытый DER живут в выделенных
подкаталогах её сервиса под `/var/lib/niti/credentials/{metadata,certificates}`
(§9), личный каталог — в Secret Service. Прямого читателя этих подкаталогов
нет; Niti хранит состояние Niti и ссылки `cert_id`/`ca_id`, а не авторитетный
каталог и не материал ключей. Политики доверия и запись системных якорей
остаются в границе [ADR 0009](../adr/0009-system-trust-store-provider.md).

[ADR 0010](../adr/0010-sfera-credential-service.md) ·
[ADR 0011](../adr/0011-sfera-credential-metadata.md) ·
[Граница API](../api/SFERA.md#целевая-интеграция-с-niti) ·
[Машинный каталог](../api/SFERA_MACHINE_CERTIFICATES.md)

### 3.1. Stores

- **System Store** — машинные сертификаты.
- **User Store** — личные сертификаты и ключи.
- **Trust Store** — политики доверия CA (доверенные и недоверенные CA).
- **Hardware Store** — аппаратные ключи (TPM, smart card).

### 3.2. Services

Certificate Discovery, Import, Validation; Trust Management; Key Management;
Enrollment & Renewal; Revocation Checking; Access Control; Credential Provider
API.

### 3.3. Providers

p11-kit (system trust), SoftHSM2 (software keys), TPM (hardware keys), NSS
(application store), OpenSC (smart cards), File provider (PEM / PKCS#12), PKCS#11
(cryptoki interface for keys and certificates).

Запись системного доверия выполняет выделенный провайдер Trust Store по
[ADR 0009](../adr/0009-system-trust-store-provider.md), не сетевой агент и не
брокер ключей. [M3](../roadmap/MILESTONES.md#m3--credential-framework)
определяет приёмку этого контура.

### 3.4. Consumers

VPN, Wi-Fi, Ethernet, Apps / SDK.

### 3.5. Возможности менеджера сертификатов (целевые критерии приёмки)

- Импорт PKCS#12/PFX, PEM/DER/CER и цепочек.
- Автоматическое обнаружение через провайдеры.
- Системные и пользовательские хранилища; доверенные и недоверенные CA.
- Проверка EKU и Key Usage, цепочки доверия, CRL/OCSP.
- CSR; автоматическое продление через enrollment providers.
- Аппаратные и неэкспортируемые ключи при поддержке хранилища.
- Интеграция через SDK и совместимые стандарты.

### 3.6. Ссылочная модель VPN-профилей

VPN-профиль хранит **ссылку на идентификатор сертификата**, не абсолютный путь
к закрытому ключу. Ключи используются через криптографический интерфейс, не
извлекаясь из защищённого хранилища (см. раздел 5 и ADR 0005).

## 4. Secret Framework

**Целевой.** Не разрабатывать собственную криптографическую замену KWallet:
использовать совместимые реализации Secret Service и отдельный системный контур
секретов.

- **Niti Secret API разделяет:**
  - **User Secrets** — пользовательская сессия: oo7, KWallet, GNOME Keyring.
  - **System Secrets** — независимо от входа: systemd credentials, TPM 2.0,
    защищённое системное хранилище.
- Контуры **изолированы** друг от друга.
- Закрытые ключи предпочтительно используются через криптографический
  интерфейс, **не извлекая** из защищённого хранилища.

В текущем устройстве есть только `niti_secrets` (Secret Service поверх
KWallet) для Wi-Fi PSK и канал `NITI_SECRET_B64`; системного контура нет
(CURRENT.md §7).

## 5. VPN Framework

Каждый движок реализует единый версионированный контракт провайдера
(PROVIDER_CONTRACTS.md); UI не знает, какой протокол/движок используется.

| Provider | Движок | API |
|:--|:--|:--|
| niti-vpn-ikev2 | strongSwan | VICI |
| niti-vpn-wireguard | Linux WireGuard | Netlink |
| niti-vpn-boringtun | BoringTun | Rust API |
| niti-vpn-openvpn | OpenVPN | Management API |
| niti-vpn-openconnect | OpenConnect | libopenconnect |
| niti-vpn-tailscale | tailscaled | LocalAPI |
| niti-vpn-native-ikev2 | будущая Rust-реализация | Native API |
| niti-vpn-external | сторонний движок | Niti Provider SDK |

### 5.1. Lifecycle соединения (целевой конечный автомат)

```
Disconnected → Validating (профиль и политики)
  → Preparing credentials (разрешённые ключи и секреты)
  → Starting provider (автозапуск движка)
  → Connecting
  → Applying network policy (маршруты, DNS, проверка)
  → Connected
```

Из промежуточных состояний возможны **cancel**, **error** и **rollback**
изменений. Провайдеры сообщают capabilities; Niti формирует UI на их основе.
Соответствие текущему устройству: M0-путь (helper `vpn` connect/disconnect)
реализует только часть — без rollback и без общего автомата; это переходный
слой ([TRANSITION.md](TRANSITION.md)). M1 реализует общий автомат в объёме
профильных ссылок (`Validating → PreparingCredentials → StartingProvider →
Connecting → ApplyingNetworkPolicy → Connected`, cancel/rollback на шагах,
disconnect no-op на `Disconnected`) в `niti-daemon` (`CURRENT.md` §2.1.6);
провайдеры по контракту (capabilities/lifecycle для движков) — целевые (M5).

## 6. Network Framework

**Целевой.** Унифицированное управление:

- Ethernet: DHCP, Static IP, VLAN, 802.1X.
- Wi-Fi: WPA2, WPA3, Enterprise, EAP-TLS.
- Mobile: LTE, 5G, модемы, SIM.
- Bridge, Bonding, Virtual Network (TUN/TAP/veth), Bluetooth PAN, VPN.
- Proxy: HTTP/HTTPS/SOCKS/PAC.
- DNS: DoT/DoH через совместимые resolvers, Split DNS.
- Routing: маршруты, XFRM, rules (Routing Framework).
- DNS Framework: Split DNS, resolver (DoT/DoH через совместимые resolvers).

Правила:

- Для каждого интерфейса определён **управляющий провайдер**.
- NetworkManager и systemd-networkd **не должны одновременно изменять
  конфигурацию одного интерфейса** (исключительное владение интерфейсом — ADR 0008 (per-interface ownership state, в отличие от текущего per-call выбора)).
- Поддержка обоих backends не требует смены сетевой подсистемы дистрибутива.

## 7. Policy Engine

**Целевой** компонент корпоративной платформы (M7):

Always On, Device Tunnel до входа, User Tunnel сессии, Trusted Networks, Split
Tunnel, Split DNS, Kill Switch, Certificate Policy, разрешение конфликтов
Multiple VPN, Enterprise Profiles, Scheduled Policies, Health Monitoring.

Декларативный: определяет желаемое состояние, сравнивает с фактическим,
приводит систему в соответствие с политикой. Реактивные события вместо
polling — Event Dispatcher (раздел 1).

## 8. Безопасность (целевая модель)

Не превращать niti-daemon в один огромный root-процесс.

```
Непривилегированные приложения (Plasma, KCM, CLI, third-party)
  → Public D-Bus API
  → niti-daemon (координация, состояние, политики; граница привилегий,
                 polkit, проверка операций)
  → niti-system-agent (привилегированные сетевые операции),
     Credential Broker Sfera (контролируемое использование ключей)
  → Linux System Services / Kernel
```

Принципы (нормативные, раскрываются в `docs/security`):

- минимальные привилегии;
- авторизация **каждой** чувствительной операции (polkit);
- отсутствие секретов в argv, окружении и журналах;
- изоляция сторонних провайдеров;
- аудит операций с сертификатами;
- восстановление после сбоя.

Существующий `niti-helper` — основа привилегированного компонента M1: отдельный
`niti-system-agent` (см. §1 и `CURRENT.md` §2.1.5) переиспользует его обработчики
как библиотеку (`niti_helper`); текущий helper-протокол остаётся в `helper/PROTOCOL.md`
переходным (TRANSITION.md), а не стабильным публичным API Niti.

## 9. Физическая организация данных (целевая)

```
/etc/niti/
├── config.toml
├── policies.d/
├── providers.d/
└── profiles.d/
/var/lib/niti/
├── profiles/
├── credentials/
│   ├── metadata/
│   └── certificates/
├── state/
└── migrations/
/run/niti/
├── runtime/
└── providers/
/usr/lib/niti/
├── niti-daemon
├── niti-system-agent
└── providers/
/usr/share/niti/
├── schemas/
├── defaults/
└── provider-manifests/
~/.config/niti/preferences.toml
~/.local/share/niti/user-profiles/
```

Преимущественно конфигурация, метаданные и ссылки на криптографические
объекты. Закрытые ключи и секреты остаются в защищённых хранилищах (раздел 4;
ADR 0005, 0007). `credentials/metadata/` и `credentials/certificates/` —
целевые каталоги сервиса Sfera: в них живут его подкаталоги с SQLite-схемой
метаданных и отдельным открытым DER, прямого читателя у них нет
([ADR 0011](../adr/0011-sfera-credential-metadata.md)). Состояние Niti
(`state/`, `profiles/`, `migrations/`) и ссылки `cert_id`/`ca_id` остаются за
Niti. Эта карта — целевые границы (ADR 0007), не описание текущих файлов
репозитория.

## 10. Целевая структура репозитория (карта целевых границ)

```
plasma-niti/
├── Cargo.toml
├── crates/
│   ├── niti-core/
│   ├── niti-daemon/
│   ├── niti-api/
│   ├── niti-client/
│   ├── niti-cli/
│   ├── niti-network/
│   ├── niti-vpn/
│   ├── niti-credentials/
│   ├── niti-secrets/
│   ├── niti-routing/
│   ├── niti-dns/
│   ├── niti-policy/
│   ├── niti-diagnostics/
│   ├── niti-provider/
│   ├── niti-system-agent/
│   └── niti-storage/
│       (не по crate на подсистему на первых этапах — разделение по мере
│       реальной функциональности)
├── providers/
│   ├── network/{networkmanager,networkd,iwd,wpa_supplicant,modemmanager}/
│   ├── vpn/{strongswan,wireguard,openvpn,openconnect}/
│   ├── credentials/{p11-kit,pkcs11,tpm,nss,file}/
│   └── secrets/{secret-service,system-credentials}/
├── clients/plasma/{applet,kcm-network,kcm-vpn,kcm-certificates}/
├── sdk/
├── systemd/
├── polkit/
├── dbus/
├── packaging/
├── tests/{unit,integration,compatibility,e2e}/
└── docs/{architecture,adr,security,api}/
```

Правило: **на первых этапах не создавать отдельный crate для каждой
подсистемы; разделять по мере реальной функциональности.** Это карта целевых
границ, а не список уже существующих каталогов (текущее дерево —
`kcm/`, `kcm_certificates/`, `package/`, `helper/`, `polkit/` — описано в
[CURRENT.md](CURRENT.md) и [TRANSITION.md](TRANSITION.md)).

## 11. Стек (целевой)

- Rust; Tokio; zbus / D-Bus; Netlink; rtnetlink; Serde.
- SQLite для метаданных и состояния.
- cryptoki для PKCS#11; x509-cert для X.509; RustCrypto для PKCS#8;
  tss-esapi для TPM; oo7 для пользовательских секретов; systemd credentials
  для системных секретов.
- strongSwan / VICI; Kernel WireGuard / BoringTun; systemd D-Bus; Polkit.
- tracing / journald.
- Qt6 / QML / Kirigami для Plasma.
- Cargo test / QEMU / изолированные сетевые стенды.

## 12. Roadmap (этапы, к которым привязана реализация целевых возможностей)

| Этап | Содержание |
|:--|:--|
| M0 Architecture Baseline | аудит, ADR, документация, регрессионные тесты. Документационная часть доставлена и закоммичена (`3e9f7fe`); регрессионный базис подтверждён локальным прогоном `cargo test --locked --manifest-path helper/Cargo.toml` (37 passed / 0 failed); CI-прогон в GitHub Actions не выполнялся. Статус M0 не смешивается со статусом M1 (ворота — `../roadmap/MILESTONES.md` §2) |
| M1 Core Daemon | **Реализация и локальные проверки завершены, независимое ревью закрыто (финальный approve, open findings нет); M1 принят по локальным проверкам; GitHub Actions/`makepkg` не запускались — не засчитаны; отдельная разметка `[stable]` не применяется)**: Rust workspace (`helper` lib+bin, `crates/niti-core` с SQLite-состоянием, `crates/niti-daemon`, `crates/niti-system-agent`); непривилегированный `niti-daemon` (`org.niti.v1` на `/org/niti/v1`, systemd `Type=dbus`, `User=niti`); версионированные события (`CommittedEvent`-журнал в SQLite, `EventPublisher`, сигналы `org.niti.v1.Connection`); polkit по операции — 12 действий `org.niti.v1.*`, чтения без polkit; отдельный привилегированный `niti-system-agent` (`org.niti.SystemAgent1`, авторизация UID демона, группы `vpn`/`vpn-read`/`cert-read`/`trust-read`) на основе helper; профили CRUD/connect/disconnect, lifecycle `Validating → … → Connected`, cancel, disconnect no-op, компенсация, восстановление после перезапуска (B3). Ворота выхода и снятие звеньев — `../roadmap/MILESTONES.md` §2 M1; что осталось целевым внутри M1-границ (реестр провайдеров, Policy Engine, Diagnostics, Secret/Credential контуры) — `CURRENT.md` §7.2 |
| M2 Reactive Plasma | Plasmoid и Network & VPN KCM используют D-Bus и события для доступных операций. Приёмка совместимости iwd и systemd-networkd открыта по критерию DHCP в [MILESTONES.md](../roadmap/MILESTONES.md#m2--reactive-plasma). |
| M3 Credential Framework | первый приоритет после M1: менеджер сертификатов и доверия Sfera, независимые сертификаты и ключи |
| M4 Secret Framework | пользовательские и системные секреты |
| M5 VPN Framework | универсальные провайдеры, strongSwan/VICI |
| M6 Network Framework | перенос Python backend на нативные Rust API |
| M7 Policy Engine | Always On, Split DNS, корпоративные политики |
| M8 Multi-provider | WireGuard, OpenVPN, конфликты маршрутизации |
| M9 Public SDK | расширения, сторонние клиенты, документация |
| M10 Production Release | аудит безопасности, стабильность, пакетирование |
| M11 Native Rust Evolution | исследование собственных протокольных движков |

Привязка конкретных возможностей к этапам и проверяемая приёмка —
`roadmap/MILESTONES.md` (этот раздел только фиксирует этапы как целевые).

## 13. Целевые проекты и принципы

Из текущего `plasma-niti` развиваются два проекта.

- **Niti** (`ru.medusa.niti`) управляет сетью. В его область входят сетевые и VPN-провайдеры, сетевые политики и API для клиентов.
- **Sfera** (`ru.medusa.sfera`) управляет личными и машинными сертификатами и доверием. Владеет сервисом сертификатов и ключей и метаданными обслуживаемых объектов по [ADR 0010](../adr/0010-sfera-credential-service.md) и [ADR 0011](../adr/0011-sfera-credential-metadata.md). Это первый приоритет после M1. Начальная реализация входит в M3 и ведётся в текущем репозитории. После неё Sfera выделяется в отдельный репозиторий.

Выделение Sfera — свойство сборки и проверок, а не работающая автономия
доверия: чистая копия только будущего репозитория Sfera собирает её KCM и
сервисы, содержит собственные фикстуры и запускает изолированные проверки;
пакетный артефакт проверяется без установки. Зависимость управления системным
доверием от Niti проверяется через заглушку его API, а не через файлы соседней
рабочей копии. Сама запись системного доверия остаётся за границей
[ADR 0009](../adr/0009-system-trust-store-provider.md), поэтому готовность к
выделению не означает, что Sfera пишет системные якоря без Niti.

Принципы: Rust-first без Python в основном runtime; event-driven вместо
постоянного polling; provider-based; API-first вместо запуска CLI из UI;
security by design вместо избыточных root privileges; desktop-independent;
переиспользование зрелой Linux-инфраструктуры вместо бессмысленного
переписывания.

## 14. Принятые ADR, на которых стоит целевая архитектура

Целевые решения приняты в ADR (ссылки, без копирования содержания):

- [`0001-independent-framework-and-clients.md`](../adr/0001-independent-framework-and-clients.md) — независимый framework и клиенты (Plasma — клиент, не ядро).
- [`0002-dbus-versioned-api-and-events.md`](../adr/0002-dbus-versioned-api-and-events.md) — версионированный D-Bus API и события.
- [`0003-versioned-provider-contracts.md`](../adr/0003-versioned-provider-contracts.md) — версионированные контракты провайдеров.
- [`0004-privilege-separation.md`](../adr/0004-privilege-separation.md) — разделение привилегий (daemon/agent/broker).
- [`0005-credential-and-secret-separation.md`](../adr/0005-credential-and-secret-separation.md) — разделение credentials и секретов, хранилища.
- [`0006-rust-first-incremental-migration.md`](../adr/0006-rust-first-incremental-migration.md) — Rust-first инкрементальная миграция.
- [`0007-metadata-storage-and-filesystem-layout.md`](../adr/0007-metadata-storage-and-filesystem-layout.md) — метаданные, файловая система, границы репозитория.
- [`0008-exclusive-interface-ownership.md`](../adr/0008-exclusive-interface-ownership.md) — исключительное владение интерфейсом (один управляющий провайдер на интерфейс).
- [`0009-system-trust-store-provider.md`](../adr/0009-system-trust-store-provider.md) — отдельная граница записи системного доверия.

- [`0010-sfera-credential-service.md`](../adr/0010-sfera-credential-service.md) — Sfera владеет сервисом сертификатов и ключей.
- [`0011-sfera-credential-metadata.md`](../adr/0011-sfera-credential-metadata.md) — метаданные сертификатов и ключей Sfera принадлежат Sfera (заменяет пункт 1 ADR 0007 в этой части).

Эти ADR — основание целевых границ этого документа. Любое изменение решения —
новый ADR, не переписывание существующего (правило согласованности docs/README).

## 15. Чего целевая архитектура НЕ описывает как готовое

Явная негативная карта (защита от «planned as implemented»). Разделение
статусов: первая группа — **реализовано в объёме M1** (факт кода в
[`CURRENT.md`](CURRENT.md) §2.1; ревью M1 закрыто (финальный approve, open findings нет), `[stable]` не ставится,
этот документ не объявляет этапы принятыми (M1 принят локально — `../roadmap/MILESTONES.md`); вторая группа — **остаётся
целевым** (M2+/M3+/M4/M5/M6/M7/M9/M10). Подробности и ссылки на код — в
`CURRENT.md` §2.1, §7.1/§7.2.

Реализовано в объёме M1 (текущее; принятое по локальным проверкам) — демон `niti-daemon`
(`org.niti.v1` на `/org/niti/v1`, systemd `Type=dbus`, `User=niti`),
версионированные интерфейсы `org.niti.v1.*` + сигналы с журналом `CommittedEvent`
в SQLite, polkit по операции (12 действий `org.niti.v1.*`, чтения без polkit),
отдельный привилегированный `niti-system-agent` (авторизация UID демона, группы
`vpn`/`vpn-read`/`cert-read`/`trust-read`), профили CRUD/connect/disconnect,
lifecycle `Validating → … → Connected`, cancel, disconnect no-op, компенсация,
восстановление после перезапуска (B3), workspace + SQLite-состояние
(`StateManager`, `/var/lib/niti/state/state.sqlite3`, `schema_migrations` v1).
Клиенты M2 используют этот API в пределах доступных операций (§12).
Целевыми остаются полный перенос сетевых обвязок и доверия в провайдеры,
реестр провайдеров/Lifecycle Manager/Policy Engine/Diagnostics как компоненты,
Credential/Secret/Routing/DNS Frameworks, Versioned Provider API/контракты
провайдеров, миграции с откатом (M10), e2e/QEMU (`CURRENT.md` §7.2).
