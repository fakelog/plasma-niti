# API

> **Статус: Текущее/целевое — по файлу.** Раздел фиксирует текущее M0-устройство
> (`CURRENT.md`: `backend.py` и переходный `niti-helper`), **текущее M1**
> (`org.niti.v1` на `/org/niti/v1` в `crates/niti-daemon`: версионированные
> интерфейсы, события, polkit по операции) и целевые контракты вне его объёма.
> M1 реализован и принят по локальным проверкам: **188/0**, независимое ревью
> закрыто — финальный approve без открытых findings. GitHub Actions и `makepkg`
> не запускались. Отдельная разметка `[stable]` не применяется.

Публичные и внутренние интерфейсы Niti. Раздел фиксирует три разные вещи под
одной крышей и строго их разделяет:

- **[CURRENT.md](CURRENT.md)** — единственное описание M0-устройства: однократные
  JSON/CLI-вызовы `backend.py` и внутренний протокол привилегированного
  `niti-helper` (переходный, `../architecture/TRANSITION.md`). Подтверждено кодом
  (`package/contents/scripts/backend.py`, `helper/PROTOCOL.md`).
- **Текущее M1** — реализованный версионированный D-Bus слой: `crates/niti-daemon`
  обслуживает `org.niti.v1` на `/org/niti/v1` (методы §4.2 таблицы в объёме M1:
  `Connection.{GetVersion,ListLinks,GetLink,GetCapabilities,ConnectLink,DisconnectLink,CancelOperation,GetConnectionState}`,
  `Profile.{ListProfiles,GetProfile,SaveProfile,DeleteProfile,ConnectProfile,DisconnectProfile}`,
  `Credential.ListCredentials` + `NotInstalled` для import/delete/trust, `Secret`,
  `Policy`, `Diagnostics` → `org.niti.error.NotInstalled`), события
  (`EventPublisher` + журнал `CommittedEvent` в `crates/niti-core/src/state.rs`,
  сигналы `org.niti.v1.Connection`), polkit по операции (12 действий
  `polkit/org.niti.v1.policy`).
- **[PUBLIC_API.md](PUBLIC_API.md)**, **[EVENTS.md](EVENTS.md)**,
  **[ERRORS.md](ERRORS.md)** — целевые контракты публичного D-Bus API; в объёме
  M1 реализованы демоном и приняты по локальным проверкам (ревью M1 закрыто (финальный approve, open findings нет)). Вне объёма M1
  (M2 UI на D-Bus, M3+ credential/secret/policy/diagnostics, контракты
  провайдеров) — целевое, `NotInstalled` где объявлено на API.

## Статусы и правило чтения

Отдельный пользовательский интерфейс [Sfera Credentials v1](SFERA.md) относится к первому срезу M3 и не меняет методы или статус системного `org.niti.v1`.

Полная статусная модель — в [docs/README.md](../README.md). Обязательное
правило для всех файлов раздела:

- перечисление интерфейса, метода, сигнала или кода ошибки в целевом документе
  не означает его наличия вне помеченного объёма M1; M1-объём явно перечислен в
  этом README и в `../architecture/CURRENT.md` §2.1;
- перечисление интерфейсов M2+ не означает их реализацию; M1 принят по
  локальным проверкам, отдельная разметка `[stable]` не применяется;
- выполняющийся код объявляет `org.niti.v1` с `milestone: "M1"`, а клиенты
  (Plasma/KCM) остаются на M0-пути до M2.

Действующий протокол текущего привилегированного процесса **не дублируется**
в этом разделе: единственный источник его контракта —
[`helper/PROTOCOL.md`](../../helper/PROTOCOL.md) (на уровне репозитория).
CURRENT.md ссылается на него и описывает только границу (как клиент вызывает
helper), не повторяя схемы `Profile`/`Sa`/`Cert`.

## Карта файлов

| Файл | Что это | Статус |
|:--|:--|:--|
| [CURRENT.md](CURRENT.md) | M0-границы (CLI `backend.py`, helper-протокол, текущие коды ошибок, правила секретов) + M1-границы (`org.niti.v1` на `/org/niti/v1` в объёме M1: методы/события/polkit 12 действий, SQLite-состояние, `niti-system-agent`) — факт кода в `../architecture/CURRENT.md` §2.1 | Текущее (M0 + M1, принятое по локальным проверкам) |
| [PUBLIC_API.md](PUBLIC_API.md) | Целевой версионированный D-Bus контракт: объекты, интерфейсы, методы, discovery возможностей, отмена, идемпотентность/конкурентность, каналы секретов. В объёме M1 реализован `crates/niti-daemon` (M1 принят по локальным проверкам; вне M1 — целевое) | Целевое, нестабильно; M1-объём реализован и принят по локальным проверкам (188/0 workspace; ревью закрыто — финальный approve); отдельная разметка `[stable]` не применяется |
| [EVENTS.md](EVENTS.md) | Целевые сигналы и жизненный цикл соединения: состояния, порядок, replay/reconciliation, потеря соединения, версионирование. M1: `EventPublisher` + журнал `CommittedEvent` (SQLite) → сигналы `org.niti.v1.Connection` (одно событие на переход); `CapabilitiesChanged` объявлен, но не публикуется; клиентские подписки/replay — M2 (приёмка открыта) | Целевое, нестабильно; M1-объём реализован и принят по локальным проверкам (188/0 workspace; ревью закрыто — финальный approve); отдельная разметка `[stable]` не применяется |
| [ERRORS.md](ERRORS.md) | Стабильное пространство имён ошибок, правила маппинга из текущих кодов helper, запрет чувствительных деталей. M1: `NitiError` (`crates/niti-daemon/src/authorization.rs`, префикс `org.niti.error.`), `ApiError::NotInstalled` для M3+/secret/policy/diagnostics; маппинг из helper-кодов остаётся правилом переходного M0-контура | Целевое, нестабильно; M1-объём реализован и принят по локальным проверкам (188/0 workspace; ревью закрыто — финальный approve); отдельная разметка `[stable]` не применяется |

## Нормативные ссылки (не дублируются)

- Версионирование API и событий; равноправие клиентов; правило «событие —
  факт изменения, состояние — по запросу к State Manager»:
  [ADR 0002](../adr/0002-dbus-versioned-api-and-events.md).
- Версионированные контракты провайдеров; lifecycle; capabilities;
  «объявлено vs реализовано» обязано быть видимым; изоляция провайдеров:
  [ADR 0003](../adr/0003-versioned-provider-contracts.md).
- Разделение учётных данных и секретов; путь секрета не смешивается с
  публичным API; события не переносят секреты:
  [ADR 0005](../adr/0005-credential-and-secret-separation.md).
- Разделение привилегий, polkit на границе API, Credential Broker:
  [ADR 0004](../adr/0004-privilege-separation.md).
- Исключительное владение интерфейсом (один контракт, один владелец данных):
  [ADR 0008](../adr/0008-exclusive-interface-ownership.md).
- Полная целевая архитектура, карта подсистем и провайдеров:
  [architecture/TARGET.md](../architecture/TARGET.md).
- Roadmap, связывающий контракты с этапами M0–M11:
  [roadmap/MILESTONES.md](../roadmap/MILESTONES.md).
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