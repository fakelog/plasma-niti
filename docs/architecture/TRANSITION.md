# Переходная архитектура

Статус: **Переходное** — единственное место в этом разделе, где временное
устройство описывается как действующее с известным сроком жизни и с **условием
замены или вывода из эксплуатации** для каждой конструкции (статусная модель —
[`../README.md`](../README.md); карта раздела — [`OVERVIEW.md`](OVERVIEW.md)).

Этот документ **не** целевая архитектура (цель — [`TARGET.md`](TARGET.md)) и
**не** отчёт о текущем коде (подтверждённое текущее — [`CURRENT.md`](CURRENT.md):
§1 — M0-слой, §2.1 — M1-слой). Он отвечает на один вопрос: **какие переходные
звенья существуют сегодня, чем каждое заменяется, по какому условию выводится, и
к какому этапу roadmap это привязано** ([`../roadmap/MILESTONES.md`](../roadmap/MILESTONES.md)).

**Текущее M1 (не переходное; не снимается документацией).** Реализация M1
завершена с локальными проверками; независимое ревью M1 закрыто: финальный approve, open findings нет (не accepted,
`[stable]` не ставится): Rust workspace (`crates/niti-core` SQLite-состояние,
`crates/niti-daemon` — `org.niti.v1` на `/org/niti/v1`, версионированные события,
polkit по операции 12 действий `org.niti.v1.*`), `crates/niti-system-agent`
(`org.niti.SystemAgent1`, UID-авторизация, группы `vpn`/`vpn-read`/`cert-read`/
`trust-read`), systemd/dbus/polkit-юниты пакета (детали и ссылки на код —
`CURRENT.md` §2.1). M1-компоненты не являются переходными конструкциями: они не
имеют «условия вывода» в этом документе, их ворота — приёмка M1 (`MILESTONES.md`
§2) и снятие звеньев M2+/M5/M6 (§3 ниже: часть условий уже выполнена — демон
существует и держит состояние/события, polkit по операции есть; звенья 1/2/3/10/11
остаются переходными, т.к. UI по-прежнему на M0-пути).

## 1. Принцип переходного слоя

1. Переходная конструкция — действующее звено текущего кода (`CURRENT.md`),
   не целевая возможность. Её наличие не означает, что целевой эквивалент
   существует.
2. У каждой переходной конструкции есть: (а) чем заменяется (целевой компонент
   + ADR), (б) условие замены/вывода (проверяемое), (в) этап roadmap, к
   которому привязана замена.
3. Пока условие не выполнено, переходная конструкция остаётся источником
   фактического поведения (`CURRENT.md`), а не `TARGET.md`.
4. Противоречие между переходным описанием и кодом устраняется в том же
   изменении, которое его обнаружило (docs/README, правило 1 и 5).

## 2. Инвентаризация переходных конструкций

| # | Конструкция | Где подтверждена | Чем заменяется (цель) | Условие замены/вывода | Этап |
|:--|:--|:--|:--|:--|:--|
| 1 | Plasmoid `org.kde.plasma.networkmanagement` как drop-in `plasma-nm` | `package/metadata.json`, `CURRENT.md` §3.1 | Целевой Plasma-клиент версионированного D-Bus API (ADR 0001, 0002) | Plasmoid перестаёт быть единственным потребителем сети/VPN: есть D-Bus API и события, UI не запускает процессы | M2 |
| 2 | Network & VPN KCM (`kcm/`) через QProcess → `backend.py` | `kcm/kcm.cpp:88-96,107-137`, `CURRENT.md` §3.2 | KCM-клиент D-Bus API + events | KCM вызываёт D-Bus, а не `QProcess backend.py`; `m_pollTimer` заменён подпиской событий | M2 |
| 3 | Certificates & Trust KCM (`kcm_certificates/`) через тот же `backend.py` | `kcm_certificates/kcm_certificates.cpp`, `CURRENT.md` §3.3 | D-Bus-клиент Credential/Trust-провайдера | Импорт/доверие идут через провайдер + store (TARGET.md §3), не через `pkexec cert`-группу | M3 |
| 4 | `backend.py`: один процесс на команду, `detect_backend()` выбирает драйвер на вызов | `package/contents/scripts/backend.py`, `CURRENT.md` §4 | niti-daemon (State/Connection/Profile Manager, Provider Registry, Lifecycle Manager) | **M1 частично выполнено**: демон существует, держит состояние (SQLite) и события; `backend.py` остаётся единственным UI-путём (звенья 1/2) — полностью снимается M2 (UI на D-Bus) и M6 (`detect_backend()` не выбирает драйвер) | M1 частично, M2, M6 |
| 5 | `NITI_SECRET_B64` (env) как одноразовый канал секрета | `backend.py` `load_secret()`, `main.qml:290`, `CURRENT.md` §4 | Secret Framework, User/System контуры (ADR 0005) | Секрет не проходит через env ни одного дочернего процесса контура; Wi-Fi PSK и VPN-секреты — через Secret API; `Secret.AuthorizeSecret` объявлен (M1) → `NotInstalled` до M4 | M4 |
| 6 | `pkexec niti-helper <group>` — один процесс на запрос, гранулярность по argv1 | `helper/src/main.rs`, `helper/PROTOCOL.md`, `CURRENT.md` §5 | niti-system-agent + Credential Broker + polkit по операции (ADR 0004) | **M1 частично выполнено**: демон авторизует `org.niti.v1.*` по операции (12 действий, чтения без polkit, live-тест); pkexec-группа остаётся действующей границей helper-контура до M5 | M1 частично, M5 |
| 7 | helper-группы `vpn`/`vpn-read`/`cert`/`cert-read`/`trust`/`trust-read` (фиксированный набор, без версии контракта) | `helper/PROTOCOL.md`, `CURRENT.md` §5 | Версионированные контракты провайдеров (ADR 0003) | Провайдер зарегистрирован в Provider Registry с версией контракта; `PROTOCOL.md` перестаёт быть единственным контрактом | M5, M9 |
| 8 | Профили IKEv2 как файлы `niti-<id>.conf` + `swanctl --initiate/--terminate` | `helper/src/vpn.rs`, `CURRENT.md` §5 | VPN-провайдер `niti-vpn-ikev2` (strongSwan/VICI) по контракту | Движок управляется Lifecycle Manager по контракту (capabilities/lifecycle), не `pkexec`-группой | M5 |
| 9 | `niti_secrets` (KWallet/Secret Service) только User-контур для Wi-Fi PSK | `package/contents/scripts/niti/secrets.py`, `CURRENT.md` §4, §7 | Secret Framework: User-контур + System-контур (systemd credentials/TPM) | Есть System-контур; ключи не извлекаются (broker) | M4 |
| 10 | poll `backend.py` из QTimer (`m_pollTimer`) как «реактивность» | `kcm/kcm.h`, `CURRENT.md` §7.2 | Event Dispatcher (реактивные события, без polling) | **M1 частично**: `EventPublisher` существует (журнал `CommittedEvent` → сигналы `org.niti.v1.Connection`) — снятие когда UI подписан (M2); пока UI опрашивает | M1 (частично), M2 |
| 11 | `org.kde.plasma.networkmanagement` = совместимость, не публичный API | `package/metadata.json`, `CURRENT.md` §7.2 | Публичный Niti API в `docs/api/PUBLIC_API.md` | Существует версионированный D-Bus API в объёме M1 (`org.niti.v1`) — совместимость перестаёт быть единственным интерфейсом только когда UI на D-Bus (M2/M9) | M2, M9 |

### 2.1. Текущее M1 (не переходное; не снимается документацией)

Компоненты ниже — **текущие в объёме M1** (`CURRENT.md` §2.1: реализация и
локальные проверки завершены, ревью M1 закрыто (финальный approve, open findings нет)). Они не переходные
конструкции: у них нет строки-условия вывода в §3; их «снятие» — это ворота
приёмки M1 и снятие M0-звеньев по условиям §3 (частично выполнено для звеньев
4/6/10 — как отмечено в таблице).

- **niti-daemon**: `org.niti.v1` на `/org/niti/v1`, systemd `Type=dbus`/`User=niti`
  (`systemd/niti-daemon.service`); интерфейсы Connection/Profile/Credential/Secret/
  Policy/Diagnostics; `GetVersion` (`api: "org.niti.v1"`, `milestone: "M1"`,
  `provider_contract: "org.niti.provider.v1"`), `GetCapabilities` declared vs
  implemented.
- **События**: `EventPublisher` + журнал `CommittedEvent` (SQLite) → сигналы
  `org.niti.v1.Connection` (одно событие на переход); CapabilitiesChanged без тела.
- **polkit по операции**: 12 действий `org.niti.v1.*` (`polkit/org.niti.v1.policy`),
  чтения без polkit; `crates/niti-daemon/src/authorization.rs`.
- **niti-system-agent**: `org.niti.SystemAgent1`/`/org/niti/SystemAgent`,
  UID-авторизация, группы `vpn`/`vpn-read`/`cert-read`/`trust-read`, отказ
  `cert`/`trust`-записи и секретных полей; systemd-юнит + dbus conf/service.
- **SQLite-состояние**: `StateManager` (`/var/lib/niti/state/state.sqlite3`,
  `schema_migrations` v1), профили (ссылки `cert_id`/`ca_id`), lifecycle автомата,
  cancel/recovery (B3), компенсация save/delete.
- **systemd/dbus/polkit пакета**: юниты, sysusers, dbus conf + system-services,
  `polkit/org.niti.v1.policy` + переходная `polkit/org.kde.niti.helper.policy`.
- **Workspace**: корневой `Cargo.toml` + `crates/niti-core`, `crates/niti-daemon`,
  `crates/niti-system-agent`, `helper` (lib `niti_helper` + bin); локальный прогон
  `cargo test --workspace --locked` — 188 passed / 0 failed (включая live-polkit sandbox);
  `makepkg` и GitHub Actions не выполнялись.

## 3. Условия замены: проверяемые критерии (привязка к приёмке roadmap)

Условия сформулированы как проверяемые утверждения, а не намерения. Приёмка
каждого этапа — [`../roadmap/MILESTONES.md`](../roadmap/MILESTONES.md) (этот
раздел не дублирует критерии, а связывает конструкции с этапами).

1. **M1 (Core Daemon)**: существует долгоживущий Rust-демон с D-Bus API и
   состоянием; `backend.py` больше не единственный путь запроса (путь демона
   `org.niti.v1` на `/org/niti/v1` есть: события, SQLite — `CURRENT.md` §2.1);
   UI остаётся на M0-пути, поэтому звено 4 снимается частично (полностью M2/M6),
   а polkit по операции для API (12 действий) частично снимает звено 6 (pkexec-
   группа остаётся helper-границей до M5); EventPublisher существует — звено 10
   частично (снятие при UI-подписке M2). Вывод: звенья 4 (частично), 5 (частично —
   демон не принимает секрета от агента; контур секретов M4), 6 (частично), 10
   (частично).
2. **M2 (Reactive Plasma)**: Plasmoid и KCM читают состояние по D-Bus и
   подписываются на события; ни один UI не делает `QProcess backend.py`.
   Вывод: звенья 1, 2, 3 (UI-часть), 10 (полностью), 11 (совместимость не
   единственный интерфейс — API M1 существует).
3. **M3 (Credential Framework)**: импорт/доверие — провайдер + store
   (System/User/Trust/Hardware); «импорт не делает доверенным» остаётся правилом
   контракта. Вывод: звено 3, часть 9.
4. **M4 (Secret Framework)**: два изолированных контура (User/System); секрет
   не в env/argv/журналах как контракт, не как свойство одноразового процесса.
   Вывод: звенья 5, 9.
5. **M5 (VPN Framework)**: движки по контракту (capabilities/lifecycle), включая
   strongSwan/VICI; автозапуск — Lifecycle Manager. Вывод: звенья 6 (частично),
   7, 8.
6. **M6 (Network Framework)**: перенос Python backend на нативные Rust API;
   `detect_backend()` не выбирает драйвер на вызов. Вывод: звено 4 полностью.
7. **M9 (Public SDK)**: публичный версионированный API; `PROTOCOL.md` —
   исторический внутренний контракт переходной реализации, не единственный
   интерфейс. Вывод: звено 7, 11 полностью.

## 4. Что остаётся действующим до выполнения условия

- `helper/PROTOCOL.md` — нормативный контракт переходного звена 6–8 (группы
  `vpn`/`vpn-read`/`cert`/`cert-read`/`trust`/`trust-read`, pkexec-граница
  звена 6). Раздел архитектуры на него **ссылается** (`CURRENT.md` §5,
  `DATA_FLOWS.md` §5, `TRUST_BOUNDARIES.md` §3), **не копирует** его схемы
  (правило согласованности docs/README: не создавать конкурирующие версии
  одного решения). M1: те же обработчики переиспользуются `niti-system-agent`
  как библиотека (`niti_helper`) — контракт остаётся переходным, интерфейс
  агента (только read-группы + `vpn`, отказ секретных полей) — текущий M1.
- `polkit/org.kde.niti.helper.policy` (6 действий по argv1) и
  `10-plasma-niti.rules` — действующая polkit-грань звена 6 для UI-пути
  (M0), до замены на daemon→agent + polkit по операции (M1 частично: для
  API есть `polkit/org.niti.v1.policy` — 12 действий по операции).
- `package/contents/scripts/{backend.py,niti/{paths,secrets}.py}` — действующие
  M0-звенья 4/5/9: `backend.py` остаётся единственным UI-путём (не
  единственным путём запроса после M1); `NITI_SECRET_B64` — переходное
  исключение K-1/A-1 (снятие M4), не соответствие запрету.
- M1-слой (`CURRENT.md` §2.1) — **текущий**, не переходный и не «остаётся
  действующим до условия»: `niti-daemon` + `org.niti.v1` (события, polkit 12
  действий), `niti-system-agent`, SQLite-состояние, systemd/dbus-юниты и
  сервисы. Он не снимается документацией; ворота — приёмка M1
  (`MILESTONES.md` §2) и события M2+/M5/M6 по звеньям §2.

Этот раздел фиксирует переходный статус M0-звеньев и условия вывода; фактическое
поведение изменяется только вместе с кодом и конфигурацией.

## 5. Как читать статусы в этом разделе

- `CURRENT.md` описывает **что есть** (подтверждено кодом: M0-слой §1 —
  Plasmoid/KCM/`backend.py`/helper/polling; M1-слой §2.1 — `niti-daemon`,
  `org.niti.v1`, события, polkit 12 действий, `niti-system-agent`, SQLite-состояние,
  systemd/dbus/polkit-юниты, workspace) и не объявляет переходные конструкции
  целевыми. M1 — «текущее: реализация и локальные проверки завершены,
  независимое ревью M1 закрыто (финальный approve, open findings нет); M1 принят по локальным проверкам — не «документацией»; отдельная разметка `[stable]` не применяется.
- `TARGET.md` описывает **что должно быть** и не утверждает, что переходные
  звенья уже готовы (§12/§15: M1 — «реализовано в объёме и принято по локальным проверкам (ревью закрыто)»; M2+ —
  целевые).
- `TRANSITION.md` (этот файл) — единственное место, где временное устройство
  описывается как действующее **с известным сроком жизни** (условие замены +
  этап). M1-компоненты выведены из переходной инвентаризации (§2.1): у них нет
  условия документационного вывода, только ворота этапов.
## 6. Нормативные связи

1. Версионированные публичные методы, события и ошибки для замены внутреннего
   транспорта определены в `docs/api/PUBLIC_API.md`, `docs/api/EVENTS.md` и
   `docs/api/ERRORS.md` (ADR 0002, 0003).
2. Авторизация по операции, изоляция контуров и запрет секретов в
   argv/env/журналах определяются в `docs/security/AUTHORIZATION.md`,
   `docs/security/KEY_MANAGEMENT.md` и `docs/security/THREAT_MODEL.md`.
3. Исключительное владение интерфейсом зафиксировано в
   [ADR 0008](../adr/0008-exclusive-interface-ownership.md); документы
   архитектуры применяют это решение, не создавая альтернативную версию.
4. Проверяемая приёмка M0–M11 находится в
   [roadmap/MILESTONES.md](../roadmap/MILESTONES.md), а порядок миграции и
   условия сосуществования — в [roadmap/MIGRATION.md](../roadmap/MIGRATION.md).
   Изменение этапов или критериев требует синхронной сверки таблиц §2–§3.
5. Изменение действующего `helper/PROTOCOL.md` требует синхронного обновления
   его реализации, вызовов и polkit-политики. До вывода переходного звена
   документ остаётся его внутренним контрактом.
6. Навигация по всем нормативным разделам поддерживается в `docs/README.md`;
   новые документы добавляются туда вместо создания параллельных индексов.
