# API

> **Статус: Текущее/целевое/предложенное — по файлу.** Раздел фиксирует текущее M0-устройство
> (`CURRENT.md`: `backend.py` и переходный `niti-helper`), **текущее M1**
> (`org.niti.v1` на `/org/niti/v1` в `crates/niti-daemon`: версионированные
> интерфейсы, события, polkit по операции) и целевые контракты вне его объёма.
> M1 реализован и принят по локальным проверкам: **188/0**, независимое ревью
> закрыто — финальный approve без открытых findings. GitHub Actions и `makepkg`
> не запускались. Отдельная разметка `[stable]` не применяется.

Публичные и внутренние интерфейсы Niti. Раздел различает:

- **[CURRENT.md](CURRENT.md)** — единственное описание M0-устройства: однократные
  JSON/CLI-вызовы `backend.py` и внутренний протокол привилегированного
  `niti-helper` (переходный, `../architecture/CURRENT.md#transition`). Подтверждено кодом
  (`package/contents/scripts/backend.py`, `helper/PROTOCOL.md`).
- **Текущее M1** — реализованный версионированный D-Bus слой: `crates/niti-daemon`
  обслуживает `org.niti.v1` на `/org/niti/v1` (методы §4.2 таблицы в объёме M1:
  `Connection.{GetVersion,ListLinks,GetLink,GetCapabilities,ConnectLink,DisconnectLink,CancelOperation,GetConnectionState}`,
  `Profile.{ListProfiles,GetProfile,SaveProfile,DeleteProfile,ConnectProfile,DisconnectProfile}`,
  `Credential.ListCredentials` + `NotInstalled` для import/delete/trust, `Secret`,
  `Policy.GetPolicy`/`SetPolicy` для области `ethernet:<interface>` (MED-25: демон
  `crates/niti-daemon/src/policy.rs`; `parse_scope` принимает только `ethernet:<допустимое имя>` —
  любая другая область, включая `ethernet:` с недопустимым именем, даёт `InvalidArg` в обоих
  методах, не `NotInstalled`). `GetPolicy` не зависит от контура владения и всегда читает
  сохранённое желаемое состояние (мигрировано 6 `ethernet_policies` в
  `crates/niti-core/src/state/policy.rs`; отсутствующее — `NotFound`). `SetPolicy` требует контур
  владения и проверяет `org.niti.v1.policy.set` до валидации (повтор тоже); без контура владения
  (legacy harness) — `NotInstalled`. Демон подключает ядро `start_policies` при старте,
  `PolicyChanged` только при изменившемся сохранённом желаемом; контракт —
  [PUBLIC_API.md#med-25](PUBLIC_API.md#med-25)),
  (`EventPublisher` + журнал `CommittedEvent` в `crates/niti-core/src/state.rs`,
  сигналы `org.niti.v1.Connection`), polkit по операции (15 действий
  `org.niti.v1.*` в `polkit/org.niti.v1.policy`)).
  [Ethernet.Reconfigure](PUBLIC_API.md#ethernet-reconfigure) — расширение M6,
  не часть исторической приёмки M1; [Ethernet.TransferOwnership](PUBLIC_API.md#ethernet-transfer)
  добавлен отдельно (MED-21) и в приёмку M1 не входил.
- **[PUBLIC_API.md](PUBLIC_API.md)**, **[EVENTS.md](EVENTS.md)**,
  **[ERRORS.md](ERRORS.md)** — целевые контракты публичного D-Bus API; в объёме
  M1 реализованы демоном и исторически приняты по локальным проверкам.
  Не все объявленные операции реализованы: некоторые возвращают `NotInstalled`.
- **[ASSOCIATION_DHCPV4.md](ASSOCIATION_DHCPV4.md)** — предложение для
  интеграции iwd и networkd, не часть действующего API.

## Статусы и правило чтения

Отдельный пользовательский интерфейс [Sfera Credentials v1](SFERA.md) относится к первому срезу M3 и не меняет методы или статус системного `org.niti.v1`.
[Целевую интеграцию Niti с Sfera](SFERA.md#целевая-интеграция-с-niti)
определяет [ADR 0010](https://linear.app/medusium/document/adr-0010-sfera-vladeet-servisom-sertifikatov-i-klyuchej-3f24c3b8e804).
Для машинного IKEv2 с внешним ключом действует
[ADR 0016](https://linear.app/medusium/document/adr-0016-sfera-i-shtatnyj-dostup-vpn-dvizhka-k-vneshnemu-klyuchu-4cc3bde13254) после 1.0.
Для управления готовым движком действует [ADR 0018](https://linear.app/medusium/document/adr-0018-upravlenie-vpn-otdelno-ot-polnomochij-na-klyuch-1bc1b43fb532).

Полная статусная модель — в [docs/README.md](../README.md). Обязательное
правило для всех файлов раздела:

- перечисление интерфейса, метода, сигнала или кода ошибки в целевом документе
  не означает его наличия вне помеченного объёма M1; M1-объём явно перечислен в
  этом README и в `../architecture/CURRENT.md` §2.1;
- перечисление интерфейсов M2+ не означает их реализацию; M1 принят по
  локальным проверкам, отдельная разметка `[stable]` не применяется;
- опубликованный контракт `org.niti.v1` зафиксирован в M1. Апплет и Network &
  VPN KCM уже используют этот контракт для доступных операций. Маркер этапа
  и список реализованных возможностей не заменяют версию интерфейса.

Действующий протокол текущего привилегированного процесса **не дублируется**
в этом разделе: единственный источник его контракта —
[`helper/PROTOCOL.md`](../../helper/PROTOCOL.md) (на уровне репозитория).
CURRENT.md ссылается на него и описывает только границу (как клиент вызывает
helper), не повторяя схемы `Profile`/`Sa`/`Cert`.

## Карта файлов

| Файл | Что это | Статус |
|:--|:--|:--|
| [CURRENT.md](CURRENT.md) | M0-границы (CLI `backend.py`, helper-протокол, текущие коды ошибок, правила секретов) + M1-границы (`org.niti.v1` на `/org/niti/v1`: методы, события, polkit, SQLite-состояние, `niti-system-agent`) — факт кода в [архитектуре](../architecture/CURRENT.md) §2.1 | Текущее (M0 + M1, принятое по локальным проверкам) |
| [PUBLIC_API.md](PUBLIC_API.md) | Объекты, операции, discovery, авторизация и идемпотентность | Опубликованный контракт M1; реализация по операциям |
| [EVENTS.md](EVENTS.md) | Сигналы и восстановление снимка при переподключении | Текущие события M1 и целевые расширения, без гарантии доставки через разрыв |
| [ERRORS.md](ERRORS.md) | Имена ошибок, маппинг helper, запрет чувствительных деталей | Текущие ошибки M1 и целевые расширения |
| [ASSOCIATION_DHCPV4.md](ASSOCIATION_DHCPV4.md) | Подтверждение DHCPv4 для конкретной Wi-Fi-ассоциации, M2 | Предложенное, 1.0 |

## Нормативные ссылки (не дублируются)

- Версионирование API и событий; равноправие клиентов; правило «событие —
  факт изменения, состояние — по запросу к State Manager»:
  [ADR 0002](https://linear.app/medusium/document/adr-0002-d-bus-versionirovannyj-api-i-sobytiya-ebce395522f9).
- Версионированные контракты провайдеров; lifecycle; capabilities;
  «объявлено vs реализовано» обязано быть видимым; изоляция провайдеров:
  [ADR 0003](https://linear.app/medusium/document/adr-0003-versionirovannye-kontrakty-provajderov-9469931a774f).
- Разделение учётных данных и секретов; путь секрета не смешивается с
  публичным API; события не переносят секреты:
  [ADR 0005](https://linear.app/medusium/document/adr-0005-razdelenie-uchyotnyh-dannyh-i-sekretov-9d37850c6000).
- Разделение привилегий, polkit на границе API, Credential Broker:
  [ADR 0004](https://linear.app/medusium/document/adr-0004-razdelenie-privilegij-7da879145b95).
- Исключительное владение интерфейсом (один контракт, один владелец данных):
  [ADR 0008](https://linear.app/medusium/document/adr-0008-isklyuchitelnoe-vladenie-interfejsom-6d2e8d775730).
- Полная целевая архитектура, карта подсистем и провайдеров:
  [architecture/TARGET.md](../architecture/TARGET.md).
- Планирование и приёмка этапов M0–M11: [Linear](../README.md#linear).
- Действующий протокол helper: [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md)
  (M0 переходный контур; база `niti-system-agent` M1 — внутренний контракт, не
  публичный API, ADR 0002/0006).

## Правила согласованности раздела

1. Текущее и целевое не смешиваются в одном утверждении. У каждого
   утверждения есть метка статуса; целевое не цитируется как поведение,
   текущее не объявляется целевым.
2. Идентификаторы определяются один раз — в
   [PUBLIC_API.md § Идентификаторы](PUBLIC_API.md#3-идентификаторы-определяются-здесь-один-раз-для-раздела-eventserrorscurrent-ссылаются-не-переопределяют). EVENTS.md и
   ERRORS.md ссылаются на них и не переопределяют.
3. Секреты не появляются ни в одном документе раздела значением — только
   правила обращения с ними (ADR 0005, [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md)).
4. Диаграммы PUBLIC_API.md и EVENTS.md изображают один и тот же набор
   состояний и переходов lifecycle; расхождение — дефект, устраняемый в том
   же изменении, которое его обнаружило (правило 5 docs/README.md).
5. Противоречие между файлами раздела устраняется в том же изменении;
   две одинаково нормативные версии одного решения недопустимы.
