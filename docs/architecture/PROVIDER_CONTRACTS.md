# Версионированные контракты провайдеров

Статус: **Целевое** — раскрывает «Versioned Provider API» из
[`TARGET.md`](TARGET.md) (разделы 1, 5) и принятое решение
[ADR 0003](../adr/0003-versioned-provider-contracts.md) (владелец — другой
писатель; ссылка, без копирования содержания). Контракты здесь описаны как
**целевая форма**; ни один из них не реализован. Текущий одноразовый
`niti-helper` реализует лишь часть VPN-группы и **не** является контрактом этой
формы — его протокол остаётся в [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md),
а переходная роль описана в [CURRENT.md#transition](CURRENT.md#transition).

## 1. Назначение контракта

Каждый функциональный движок (Network, VPN, Credential, Secret, Routing, DNS,
system) реализует единый версионированный контракт провайдера, одинаковый для
встроенных и сторонних движков (ADR 0003). Форма контракта:

- **version** — версия контракта (мажорная/минорная), D-Bus-имя и путь
  принадлежат версии; несовместимое изменение — новая версия, не «тихое»
  изменение (ADR 0002, 0003).
- **capabilities** — что движок умеет (протоколы, типы соединений, аппаратные
  возможности). Niti формирует UI на основе capabilities; UI не знает, какой
  движок/протокол обслуживает запрос (TARGET.md §5).
- **lifecycle** — состояния движка и соединения: `Disconnected → Validating →
  Preparing credentials → Starting provider → Connecting → Applying network
  policy → Connected`, с `cancel`/`error`/`rollback` из промежуточных состояний
  (TARGET.md §5.1).
- **configuration** — профиль/ссылки на credential id (не пути к ключам), не
  секреты; секреты живут в Secret Framework (ADR 0005).
- **isolation** — процессуальная изоляция сторонних провайдеров (Lifecycle
  Manager, `/run/niti/providers`), отсутствие прямого доступа стороннего движка
  к системному уровню и к секретам других контуров.

Один управляющий провайдер на интерфейс — исключительное владение интерфейсом
(ADR 0008): NetworkManager и systemd-networkd не изменяют один интерфейс
одновременно (TARGET.md §6).

## 2. Сетевые провайдеры

| Провайдер | Область | Контракт (целевой) |
|:--|:--|:--|
| NetworkManager | Ethernet/Wi-Fi/VLAN/Bridge/Bonding/VPN/Proxy/DNS | versioned capabilities + lifecycle + configuration; владелец интерфейса по ADR 0008 |
| systemd-networkd | Ethernet/Static/DHCP/VLAN, маршруты, DNS | тот же контракт; не запускается одновременно с NM на одном интерфейсе |
| iwd | Wi-Fi (WPA2/WPA3/Enterprise/EAP-TLS), скан | capabilities (без `wifi_radio`-toggle, который есть только у NM в [CURRENT.md](CURRENT.md)) |
| wpa_supplicant | Wi-Fi fallback | capabilities; в текущем устройстве подключение через wpa_supplicant не поддерживается (CURRENT.md §4) |
| ModemManager | Mobile LTE/5G/SIM | capabilities, lifecycle SIM/профиля |

Каталог сетевых провайдеров приведён в [TARGET.md](TARGET.md) §6.
В M2 `Snapshot.owner` проверяет текущего владельца для каждого интерфейса
([CURRENT.md](CURRENT.md) §4). Версионирование провайдеров и реестр
остаются целевыми ([TARGET.md](TARGET.md) §4).
Для критерия 6 M2 [ADR 0012](../adr/0012-association-dhcpv4-evidence.md)
определяет, кто подтверждает происхождение аренды. Конкретный
[контракт iwd и networkd](../api/ASSOCIATION_DHCPV4.md) предложен, не реализован.

## 3. VPN-провайдеры

Каталог движков (полный, с API каждого) — целевая карта
[`TARGET.md`](TARGET.md) §5 (таблица «Provider / Движок / API»). Ниже — не
повтор каталога, а семантика контракта VPN-провайдера, общая для всех движков
раздела 1: единый версионированный контракт, UI не знает протокол/движок,
capabilities формируют UI.

Обязанности контракта VPN-провайдера (целевые, не реализованы):

- единый lifecycle (раздел 1) для всех движков; cancel/error/rollback из
  промежуточных состояний;
- `capabilities` сообщают UI, какой протокол/движок используется — UI не знает
  этого сам (TARGET.md §5);
- профиль хранит ссылку на credential id, не путь к закрытому ключу (ADR 0005);
- автозапуск движка — Lifecycle Manager, не UI и не `pkexec`-путь.

Сейчас управляемые профили используют автомат M1 и системный агент, а старые
профили — одноразовый helper. Оба пути используют обработчики helper и
`swanctl`, а не версионированный VPN-провайдер
([CURRENT.md#transition](CURRENT.md#transition)). В M5 VICI отвечает за управление движком;
связь операции аутентификации с брокером Sfera требует документированного
интерфейса подписи движка, без передачи ключа, пути или PIN в Niti.

| Провайдер | Хранилище | Контракт |
|:--|:--|:--|
| p11-kit | system trust | discovery, trust management (не «сделать доверенным при импорте») |
| SoftHSM2 | software keys | key management, неэкспортируемые ключи при поддержке хранилища |
| TPM 2.0 | hardware keys | аппаратные ключи, не извлекаются из хранилища |
| NSS | application store | discovery/import |
| OpenSC | smart cards | discovery, hardware-backed |
| File provider | PEM / PKCS#12 | import (PKCS#12/PFX, PEM/DER/CER, цепочки) |
| PKCS#11 | cryptoki-интерфейс (ключи и сертификаты, не извлекаются) | discovery и криптографическая операция над ключом, не путь к ключу |

Провайдеры сертификатов и ключей подключает Sfera. Для сетевой
аутентификации Niti обращается к [API Sfera](../api/SFERA.md#целевая-интеграция-с-niti)
по [ADR 0010](../adr/0010-sfera-credential-service.md).

Обязанности контракта (целевые): Certificate Discovery/Import/Validation, Trust
Management (отдельно от импорта — «Импорт никогда не делает сертификат
доверенным» уже в текущем helper и сохраняется как правило контракта), Key
Management, Enrollment & Renewal, Revocation Checking (CRL/OCSP), Access
Control, Credential Provider API. Проверка EKU/Key Usage, цепочки доверия.

## 5. Secret-провайдеры

| Контур | Провайдеры | Изоляция |
|:--|:--|:--|
| User Secrets (сессия) | oo7, KWallet, GNOME Keyring | отдельно от системного контура |
| System Secrets (без входа) | systemd credentials, TPM 2.0, защищённое системное хранилище | отдельно от пользовательского контура |

Правила контракта: не разрабатывать собственную криптографическую замену KWallet
(целевой принцип); закрытые ключи используются через криптографический
интерфейс, не извлекаясь; секрет не в argv, окружении и журналах (в текущем
helper это уже обеспечивается для одноразового процесса — [CURRENT.md](CURRENT.md) §5 — и
становится контрактом всех контуров).

## 6. System-провайдеры

systemd, systemd-resolved, Polkit, Netlink — переиспользуемая системная
инфраструктура (TARGET.md §6, §11), не переписываемая. Контракт: capabilities и
lifecycle как у прочих провайдеров; polkit — граница авторизации каждой
чувствительной операции (не «один root-процесс», ADR 0004).

## 7. Версионирование и реестр

- **Provider Registry** (TARGET.md §4) регистрирует провайдеров и их
  capabilities; источник — `/usr/share/niti/provider-manifests` + runtime
  `/run/niti/providers`.
- **Lifecycle Manager** управляет движками (автозапуск, остановка, изоляция).
- Версия контракта — часть D-Bus-имени/пути (ADR 0002); несовместимое изменение
  = новая версия.
- Изоляция сторонних провайдеров — процессуальная (Lifecycle Manager), без
  прямого доступа к системному уровню и чужим секретам.

## 8. Связанные решения и разделы

- [`TARGET.md`](TARGET.md) §5 (VPN), §6 (Network), §3–4 (Credential/Secret),
  §8 (безопасность), §10 (границы репозитория, `providers/*`).
- [`TARGET.md`](TARGET.md) §5 — владельцы данных подсистем.
- [`DATA_FLOWS.md`](DATA_FLOWS.md) — потоки через контракты (как вызовы, а не
  как запуск процессов).
- [`TRUST_BOUNDARIES.md`](TRUST_BOUNDARIES.md) — где в контракте живёт граница
  привилегий (polkit между Public API и daemon; agent/broker ниже daemon).
- [`CURRENT.md#transition`](CURRENT.md#transition) — как текущий helper/backend становятся
  провайдерами этой формы (переход, не целевое описание).
- Принятые ADR:
  [0003](../adr/0003-versioned-provider-contracts.md),
  [0002](../adr/0002-dbus-versioned-api-and-events.md),
  [0007](../adr/0007-metadata-storage-and-filesystem-layout.md)
  (layout манифестов и баз версионирования), [0008](../adr/0008-exclusive-interface-ownership.md)
  (один владелец интерфейса).

## 9. Чего нет (защита от «planned as implemented»)

- Ни один контракт этого документа **не реализован**; нет ни одного
  `providers/*` crate/манифеста в текущем дереве.
- Текущий `niti-helper` — одноразовый pkexec-процесс с фиксированным набором
  групп (`vpn`, `vpn-read`, `cert`, `cert-read`, `trust`, `trust-read`), а не
  версионированный провайдер; его протокол (`helper/PROTOCOL.md`) — переходный
  (CURRENT.md#transition).
- Переходные сетевые адаптеры в `backend.py` и `niti/network.py`
  используют API служб и утилиты. Версионированного контракта
  провайдера у них пока нет (CURRENT.md §4).
