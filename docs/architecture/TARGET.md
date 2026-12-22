# Целевая архитектура Niti (полная)

Статус: **целевое**. Здесь определены технические требования, а не состояние
реализации. Фактические компоненты и [условия перехода](CURRENT.md#transition)
описаны в [CURRENT.md](CURRENT.md), планы и приёмка — в [Linear](../README.md#linear).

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
Машинный IKEv2 (ADR 0016): VPN-движок → штатный модуль → внешний провайдер ключа.
Sfera: API сертификатов → каталоги и Credential Broker → PKCS#11, SoftHSM2, TPM 2.0, NSS / OpenSC.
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
  сетевые операции), изолированные движки и сервисы Sfera (§3, §8) →
  Linux System Services / Kernel. Существующий `niti-helper` — **основа**
  привилегированного компонента M1: отдельный `niti-system-agent`
  (`crates/niti-system-agent`, `org.niti.SystemAgent1`, авторизация UID демона)
  переиспользует его обработчики как библиотеку (`niti_helper`); финальная форма —
  провайдеры по контракту с контролем доступа к ключам (M5/M9)
  (см. [условия перехода](CURRENT.md#transition)).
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
ключей — **целевая**. Объём реализации личного и машинного контуров
описан в [SFERA.md](../api/SFERA.md) и [CURRENT.md](CURRENT.md) §7.

### Граница Sfera и Niti

Sfera ведёт каталог и управляет сертификатами. Niti использует
версионированный API Sfera для выбора и проверки открытого сертификата.
Брокер Sfera обслуживает операции с ключами по ADR 0010, включая
машинную подпись M4. Для машинного IKEv2 с явно разрешённым внешним
ключом действует [ADR 0016](https://linear.app/medusium/document/adr-0016-sfera-i-shtatnyj-dostup-vpn-dvizhka-k-vneshnemu-klyuchu-4cc3bde13254)
и описанный в §3.6 порядок доступа.
Системный сервис Sfera работает отдельно от пользовательской сессии.
Системное доверие обслуживает выделенный провайдер Trust Store.

Метаданные сертификатов и ключей, которыми управляет Sfera, принадлежат
Sfera. Для машинного каталога SQLite-индекс и открытый DER живут в выделенных
подкаталогах её сервиса под `/var/lib/niti/credentials/{metadata,certificates}`
(§9), личный каталог — в Secret Service. Прямого читателя этих подкаталогов
нет; Niti хранит состояние Niti и ссылки `cert_id`/`ca_id`, а не авторитетный
каталог и не материал ключей. Политики доверия и запись системных якорей
остаются в границе [ADR 0009](https://linear.app/medusium/document/adr-0009-provajder-sistemnogo-hranilisha-doveriya-eb16c0c1e2d0).

[ADR 0010](https://linear.app/medusium/document/adr-0010-sfera-vladeet-servisom-sertifikatov-i-klyuchej-3f24c3b8e804) ·
[ADR 0011](https://linear.app/medusium/document/adr-0011-vladelec-metadannyh-sertifikatov-i-klyuchej-sfera-ab502a678cf2) ·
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

Для записи системного доверия провайдер Trust Store использует разовый
процесс `niti-helper` по [ADR 0013](https://linear.app/medusium/document/adr-0013-razovoe-povyshenie-prav-dlya-zapisi-sistemnogo-doveriya-4465e76500ae),
не сетевой агент и не брокер ключей. [M3](https://linear.app/medusium/issue/MED-3)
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

Управление готовым движком
отделено от его полномочий на ключ по [ADR 0018](https://linear.app/medusium/document/adr-0018-upravlenie-vpn-otdelno-ot-polnomochij-na-klyuch-1bc1b43fb532).
По [ADR 0022](https://linear.app/medusium/document/adr-0022-upravlenie-vydelennym-strongswan-posle-10-177afef84342)
в 1.0 новый адаптер VICI поддерживает только наблюдение. Управление выделенным
strongSwan отложено до выхода 1.0.
После 1.0 при каждом новом подключении
машинного IKEv2 по ADR 0016 Niti авторизует операцию, сверяет `cert_id`
с каталогом Sfera и проверяет доступность выбранного способа аутентификации.
При недоступном каталоге новое подключение отклоняется. За подпись отвечает
внешний провайдер неэкспортируемого ключа. Изолированный VPN-движок
обращается к нему через штатный модуль без вызова подписи Sfera.
Допуск ограничен [контрактом VPN-провайдера](PROVIDER_CONTRACTS.md#3-vpn-провайдеры).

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

Текущие пути Wi-Fi PSK, отключение `NITI_SECRET_B64` и границы реализации
брокеров описаны в [CURRENT.md](CURRENT.md) §7. Наличие библиотеки машинного
брокера не означает, что в 1.0 он подключает Wi-Fi без сеанса:
по [ADR 0017](https://linear.app/medusium/document/adr-0017-mashinnyj-wi-fi-psk-cherez-sistemnyj-broker-posle-10-cb8a5bbf29fa) эта возможность отложена.
Пользовательский Wi-Fi, изоляция System Secrets и машинные операции Sfera
остаются в M4. Для Device Tunnel в M7 нужна уже доступная до входа сеть,
например Ethernet.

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
слой ([условия перехода](CURRENT.md#transition)). M1 реализует общий автомат в объёме
профильных ссылок (`Validating → PreparingCredentials → StartingProvider →
Connecting → ApplyingNetworkPolicy → Connected`, cancel/rollback на шагах,
disconnect no-op на `Disconnected`) в `niti-daemon` (`CURRENT.md` §2.1.6);
провайдеры по контракту (capabilities/lifecycle для движков) — целевые (M5).

Для управления через VICI [ADR 0019](https://linear.app/medusium/document/adr-0019-setevoe-prostranstvo-imyon-na-tunnel-so-shtatnym-charon-3c8b615795ba)
требует отдельного сетевого пространства имён и `charon-systemd` на туннель.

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
- [ADR 0023](https://linear.app/medusium/document/adr-0023-tranzakcionnaya-peredacha-podgotovlennogo-ethernet-3b3d09cd912e) задаёт границы
  обратимой передачи подготовленного Ethernet и восстановления после аварии.

## 7. Policy Engine

**Целевой** компонент корпоративной платформы (M7):

Always On, Device Tunnel до входа, User Tunnel сессии, Trusted Networks, Split
Tunnel, Split DNS, Kill Switch, Certificate Policy, разрешение конфликтов
Multiple VPN, Enterprise Profiles, Scheduled Policies, Health Monitoring.

Декларативный: определяет желаемое состояние, сравнивает с фактическим,
приводит систему в соответствие с политикой. Реактивные события вместо
polling — Event Dispatcher (раздел 1).

<a id="trusted-networks"></a>

**Trusted Networks ([MED-27](https://linear.app/medusium/issue/MED-27)).**
Решение о доверии принимает демон. SSID, UUID профиля, владение интерфейсом
и факт подключения позволяют сопоставить наблюдения, но не подтверждают
подлинность сети. Для доверия нужны действующая запись административного
списка и независимое подтверждение подлинности именно этой сети. Демон
связывает его с экземпляром провайдера, интерфейсом, поколением подключения
и редакцией записи списка. Клиент не может передать готовое решение.

Разрыв связи, смена любой части привязки, неоднозначность, истечение срока
подтверждения или перезапуск отменяют доверие. Просроченный ответ не
восстанавливает его даже при совпадении SSID. До определения источника
подтверждения и правил его срока действия сеть считается недоверенной,
защита VPN сохраняется. Пересмотр доверия не изменяет сохранённую политику
и не порождает `PolicyChanged`. [Проверки смены сети](../development/TESTING.md#22-изоляция-сетевых-сценариев).

**Предложение MED-27: условия приёма подтверждения.** Администратор
указывает ожидаемую идентичность сети и разрешённый независимый источник.
Демон проверяет подлинность источника и целостность ответа. Источник должен
подтвердить именно сеть текущего подключения, а не только доступность
сервера через произвольный маршрут. Демон сверяет подтверждённую идентичность
с записью списка. Ответ должен быть связан с указанной выше привязкой,
экземпляром источника и одноразовым запросом демона. Новая проверка
заменяет предыдущий незавершённый запрос. После принятия ответа, потери
источника или смены привязки старый запрос недействителен.

Демон ограничивает срок действия от момента выдачи запроса, а не от
доставки ответа. Действует более ранняя из двух границ: локальный предел
и подтверждённое окончание срока у источника. Нужна проверяемая привязка
обоих сроков к монотонным часам демона, учитывающим время сна. При
неопределённости времени, потере источника или невозможности подтвердить
непрерывность подключения после сна доверие снимается до новой проверки.
Продление требует нового запроса. Однократное уведомление по сроку
отзывает доверие без опроса и без ожидания чтения. Перед выдачей снимка
и применением решения демон также проверяет срок. Только первый обработчик
перехода публикует [событие](../api/EVENTS.md#network-trust).
Конкретный источник, способ сверки времени и предельный срок пока не выбраны.

[Certificate Policy](https://linear.app/medusium/issue/MED-28) проверяет
ссылку Sfera при её наличии. Для Always On и Device Tunnel обязательны
сетевой допуск после рестарта и проверка владения при смене SA. В рамках
ADR 0018 повторную аутентификацию контролирует политика движка. Если
требуется индивидуальный допуск перед каждой подписью, конфигурация
неподдерживаема до выполнения ADR 0016 после 1.0. User Tunnel остаётся
в пользовательском контуре.

## 8. Безопасность (целевая модель)

Не превращать niti-daemon в один огромный root-процесс.

```
Непривилегированные приложения (Plasma, KCM, CLI, third-party)
  → Public D-Bus API
  → niti-daemon (координация, состояние, политики; граница привилегий,
                 polkit, проверка операций)
  → niti-system-agent (привилегированные сетевые операции),
     сервисы Sfera (каталог и операции брокера),
     изолированный движок IKEv2 (операция у внешнего провайдера по ADR 0016)
  → Linux System Services / Kernel
```

Принципы (нормативные, раскрываются в `docs/security`):

- минимальные привилегии;
- авторизация **каждой** чувствительной операции (polkit на границе API,
  проверка права исполнителя на операцию у провайдера ключа по ADR 0016);
- отсутствие секретов в argv, окружении и журналах;
- изоляция сторонних провайдеров;
- аудит операций с сертификатами;
- восстановление после сбоя.

Существующий `niti-helper` — основа привилегированного компонента M1: отдельный
`niti-system-agent` (см. §1 и `CURRENT.md` §2.1.5) переиспользует его обработчики
как библиотеку (`niti_helper`); текущий helper-протокол остаётся в `helper/PROTOCOL.md`
переходным ([условия замены](CURRENT.md#transition)), а не стабильным публичным API Niti.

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
([ADR 0011](https://linear.app/medusium/document/adr-0011-vladelec-metadannyh-sertifikatov-i-klyuchej-sfera-ab502a678cf2)). Состояние Niti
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
[CURRENT.md](CURRENT.md)).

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

## 12. Этапы реализации

Зависимости и критерии приёмки ведутся в [Linear](../README.md#linear).
Технические [условия замены переходных маршрутов](CURRENT.md#transition)
проверяются для каждой операции отдельно.

## 13. Целевые проекты и принципы

Из текущего `plasma-niti` развиваются два проекта.

- **Niti** (`ru.medusa.niti`) управляет сетью. В его область входят сетевые и VPN-провайдеры, сетевые политики и API для клиентов.
- **Sfera** (`ru.medusa.sfera`) управляет личными и машинными сертификатами и доверием. Владеет сервисом сертификатов и ключей и метаданными обслуживаемых объектов по [ADR 0010](https://linear.app/medusium/document/adr-0010-sfera-vladeet-servisom-sertifikatov-i-klyuchej-3f24c3b8e804) и [ADR 0011](https://linear.app/medusium/document/adr-0011-vladelec-metadannyh-sertifikatov-i-klyuchej-sfera-ab502a678cf2). Это первый приоритет после M1. Начальная реализация входит в M3 и ведётся в текущем репозитории. После неё Sfera выделяется в отдельный репозиторий.

Выделение Sfera — свойство сборки и проверок, а не работающая автономия
доверия: чистая копия только будущего репозитория Sfera собирает её KCM и
сервисы, содержит собственные фикстуры и запускает изолированные проверки;
пакетный артефакт проверяется без установки. Зависимость управления системным
доверием от Niti проверяется через заглушку его API, а не через файлы соседней
рабочей копии. Сама запись системного доверия остаётся за границей
[ADR 0009](https://linear.app/medusium/document/adr-0009-provajder-sistemnogo-hranilisha-doveriya-eb16c0c1e2d0), поэтому готовность к
выделению не означает, что Sfera пишет системные якоря без Niti.

Принципы: Rust-first без Python в основном runtime; event-driven вместо
постоянного polling; provider-based; API-first вместо запуска CLI из UI;
security by design вместо избыточных root privileges; desktop-independent;
переиспользование зрелой Linux-инфраструктуры вместо бессмысленного
переписывания.

## 14. Принятые ADR, на которых стоит целевая архитектура

Целевые решения приняты в ADR (ссылки, без копирования содержания):

- [ADR 0001](https://linear.app/medusium/document/adr-0001-nezavisimyj-frejmvork-i-klienty-340416ef8f23) — независимый framework и клиенты (Plasma — клиент, не ядро).
- [ADR 0002](https://linear.app/medusium/document/adr-0002-d-bus-versionirovannyj-api-i-sobytiya-ebce395522f9) — версионированный D-Bus API и события.
- [ADR 0003](https://linear.app/medusium/document/adr-0003-versionirovannye-kontrakty-provajderov-9469931a774f) — версионированные контракты провайдеров.
- [ADR 0004](https://linear.app/medusium/document/adr-0004-razdelenie-privilegij-7da879145b95) — разделение привилегий (daemon/agent/broker).
- [ADR 0005](https://linear.app/medusium/document/adr-0005-razdelenie-uchyotnyh-dannyh-i-sekretov-9d37850c6000) — разделение credentials и секретов, хранилища.
- [ADR 0006](https://linear.app/medusium/document/adr-0006-rust-first-inkrementalnaya-migraciya-7219ae01d858) — Rust-first инкрементальная миграция.
- [ADR 0007](https://linear.app/medusium/document/adr-0007-hranilishe-metadannyh-i-fajlovaya-sistema-2902bfaa204e) — метаданные, файловая система, границы репозитория.
- [ADR 0008](https://linear.app/medusium/document/adr-0008-isklyuchitelnoe-vladenie-interfejsom-6d2e8d775730) — исключительное владение интерфейсом (один управляющий провайдер на интерфейс).
- [ADR 0009](https://linear.app/medusium/document/adr-0009-provajder-sistemnogo-hranilisha-doveriya-eb16c0c1e2d0) — отдельная граница записи системного доверия.

- [ADR 0010](https://linear.app/medusium/document/adr-0010-sfera-vladeet-servisom-sertifikatov-i-klyuchej-3f24c3b8e804) — Sfera владеет сервисом сертификатов и ключей.
- [ADR 0011](https://linear.app/medusium/document/adr-0011-vladelec-metadannyh-sertifikatov-i-klyuchej-sfera-ab502a678cf2) — метаданные сертификатов и ключей Sfera принадлежат Sfera (заменяет пункт 1 ADR 0007 в этой части).
- [ADR 0016](https://linear.app/medusium/document/adr-0016-sfera-i-shtatnyj-dostup-vpn-dvizhka-k-vneshnemu-klyuchu-4cc3bde13254) — штатный доступ VPN-движка к внешнему ключу для машинного IKEv2, исключение из обязательного посредничества брокера.
- [ADR 0019](https://linear.app/medusium/document/adr-0019-setevoe-prostranstvo-imyon-na-tunnel-so-shtatnym-charon-3c8b615795ba) — изоляция экземпляров strongSwan и условия отката.

Эти ADR — основание целевых границ этого документа. Любое изменение решения —
новый ADR, не переписывание существующего (правило согласованности docs/README).

## 15. Чего целевая архитектура НЕ описывает как готовое

Наличие интерфейса, целевого компонента или имени crate не подтверждает
реализацию. Клиенты используют только доступные операции. Фактический объём
определяют код, конфигурация и проверки, описанные в [CURRENT.md](CURRENT.md)
§2.1, §7 и [TESTING.md](../development/TESTING.md).
