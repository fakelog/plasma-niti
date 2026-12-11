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
§2). Сетевые клиенты M2 используют API M1 для профилей, их
состояний и метаданных сертификатов; приёмка M2 открыта. Остальные операции
описаны в [CURRENT.md](CURRENT.md) §4.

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
| 1 | Апплет Plasma | `package/contents/ui/main.qml` | Клиент D-Bus (ADR 0002) | Проверка подписки и совместимости по воротам M2 | M2 |
| 2 | Network & VPN KCM | `kcm/ui/main.qml`, `package/plugin/niticlient.cpp` | Тот же API и события | Доступные методы вызываются по D-Bus, остальные переходят по мере готовности | M2, M5, M6 |
| 3 | Certificates & Trust KCM (`kcm_certificates/`) через тот же `backend.py` | `kcm_certificates/kcm_certificates.cpp`, `CURRENT.md` §3.3 | D-Bus-клиент Credential/Trust-провайдера | Импорт/доверие идут через провайдер + store (TARGET.md §3), не через `pkexec cert`-группу | M3 |
| 4 | Процесс Python на переходную операцию | `backend.py`, `niti/network.py`, `CURRENT.md` §4 | Нативные провайдеры | Оставшиеся вызовы перенесены с сохранением единственного владельца интерфейса | M3, M5, M6 |
| 5 | `NITI_SECRET_B64` (env) как одноразовый канал секрета | `backend.py` `load_secret()`, `kcm_certificates.cpp`, `CURRENT.md` §4 | Secret Framework, User/System контуры (ADR 0005) | Секрет не проходит через env ни одного дочернего процесса контура; Wi-Fi PSK и VPN-секреты — через Secret API; `Secret.AuthorizeSecret` объявлен (M1) → `NotInstalled` до M4 | M4 |
| 6 | `pkexec niti-helper <group>` — один процесс на запрос, гранулярность по argv1 | `helper/src/main.rs`, `helper/PROTOCOL.md`, `CURRENT.md` §5 | niti-system-agent + Credential Broker + polkit по операции (ADR 0004) | **M1 частично выполнено**: демон авторизует `org.niti.v1.*` по операции (12 действий, чтения без polkit, live-тест); pkexec-группа остаётся действующей границей helper-контура до M5 | M1 частично, M5 |
| 7 | helper-группы `vpn`/`vpn-read`/`cert`/`cert-read`/`trust`/`trust-read` (фиксированный набор, без версии контракта) | `helper/PROTOCOL.md`, `CURRENT.md` §5 | Версионированные контракты провайдеров (ADR 0003) | Провайдер зарегистрирован в Provider Registry с версией контракта; `PROTOCOL.md` перестаёт быть единственным контрактом | M5, M9 |
| 8 | Профили IKEv2 как файлы `niti-<id>.conf` + `swanctl --initiate/--terminate` | `helper/src/vpn.rs`, `CURRENT.md` §5 | VPN-провайдер `niti-vpn-ikev2` (strongSwan/VICI) по контракту | Движок управляется Lifecycle Manager по контракту (capabilities/lifecycle), не `pkexec`-группой | M5 |
| 9 | `niti_secrets` (KWallet/Secret Service) только User-контур для Wi-Fi PSK | `package/contents/scripts/niti/secrets.py`, `CURRENT.md` §4, §7 | Secret Framework: User-контур + System-контур (systemd credentials/TPM) | Есть System-контур; ключи не извлекаются (broker) | M4 |
| 10 | Периодический опрос состояния демона заменён подписками | `kcm/nitidbus.cpp`, `package/plugin/niticlient.cpp` | События и перечитывание состояния | Проверки подписок, смены владельца и устаревших ответов (M2 открыт); переходный `vpn_status` остаётся на таймере только при видимой панели | M2 |
| 11 | `org.kde.plasma.networkmanagement` | `package/metadata.json` | Отдельный API Niti | Сохранение ID для совместимости при переходе клиентов на API | M2, M9 |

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
  `org.niti.v1.Connection` (одно событие на переход); `CapabilitiesChanged`
  объявлен с сигнатурой `a{sv}`, но не публикуется (TODO).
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

1. **M1 (Core Daemon)**. Демон хранит состояние и публикует события.
   Для его API действуют 12 действий polkit. Граница pkexec сохраняется
   для переходных операций.
2. **M2 (Reactive Plasma)**: Plasmoid и Network & VPN KCM используют D-Bus
   и события для доступных операций; приёмка M2 открыта. Совместимость iwd
   и systemd-networkd проверяется по воротам
   [M2](../roadmap/MILESTONES.md#m2--reactive-plasma).
   Звенья 1, 2 и 10 переходят в объёме доступных операций, а звено 11 —
   в части использования API клиентами. Переходные операции сохраняют
   маршрут до M3/M5/M6.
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
   выбор владельца переходит из Python в нативный провайдер. Снимается звено 4.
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
- `backend.py` обслуживает физическую сеть, старые VPN-профили,
  диагностику и Certificates & Trust KCM. Для импорта сертификатов
  остаётся временный канал `NITI_SECRET_B64` (K-1/A-1, снятие в M4).
- M1-слой (`CURRENT.md` §2.1) — **текущий**, не переходный и не «остаётся
  действующим до условия»: `niti-daemon` + `org.niti.v1` (события, polkit 12
  действий), `niti-system-agent`, SQLite-состояние, systemd/dbus-юниты и
  сервисы. Он не снимается документацией; ворота — приёмка M1
  (`MILESTONES.md` §2) и события M2+/M5/M6 по звеньям §2.

Этот раздел фиксирует переходный статус M0-звеньев и условия вывода; фактическое
поведение изменяется только вместе с кодом и конфигурацией.

## 5. Как читать статусы в этом разделе

- [CURRENT.md](CURRENT.md) описывает код M1, общий клиент M2 и
  оставшиеся переходные операции.
- [TARGET.md](TARGET.md) задаёт направление. Приёмка каждого этапа
  рассматривается отдельно в [дорожной карте](../roadmap/MILESTONES.md).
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
