# Потоки данных

Статус: **Целевое** (потоки целевой платформы) с явно помеченными **Переходным**
слоем (текущий одноразовый путь `backend.py` → `pkexec niti-helper`, действующий
для UI) и **Текущим M1** (поток D-Bus API демона: клиент → `org.niti.v1` на
`/org/niti/v1` → polkit по операции → `StateManager` (SQLite) → `niti-system-agent`
`vpn`/`vpn-read` → strongSwan; реализован в объёме M1, `CURRENT.md` §2.1; ревью M1
закрыто (финальный approve)). Диаграммы валидны для Mermaid (flowchart/sequence; без `---` внутри
узлов, без неэкранированных `|`/`(` внутри текстовых узлов — метки в кавычках).

Источники формы потоков:
- целевые границы — [`TARGET.md`](TARGET.md) (§1, §5–8), [`TARGET.md`](TARGET.md),
  [`PROVIDER_CONTRACTS.md`](PROVIDER_CONTRACTS.md);
- переходный фактический путь — [`CURRENT.md`](CURRENT.md) §4–5, §8 и
  [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md) (не копируется, ссылка);
- текущий M1-путь — [`CURRENT.md`](CURRENT.md) §2.1 (демон/агент/события/SQLite),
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
  CAT["Каталог Sfera<br/>открытый сертификат по cert_id"]
  CB["Credential Broker Sfera<br/>авторизация операций с ключами"]
  KP["Провайдер сертификатов и ключей Sfera"]
  PF["Провайдер Niti (Network / VPN / Routing / DNS)"]
  EXT["Внешний провайдер ключа<br/>проверка допуска и подпись"]
  SYS["Linux System Layer<br/>ядро, XFRM, TUN/TAP, Netlink, systemd, systemd-resolved, Polkit"]

  C -->|"запрос (D-Bus, версия контракта)"| API
  API --> AUTH
  AUTH -->|"разрешено (по операции, не по группе)"| D
  D --> SM
  D --> PM
  D --> PE
  D --> PR
  D -->|"проверка сертификата при подключении"| CAT
  D -->|"операция брокера (ADR 0010)"| CB
  CB -->|"операция у провайдера"| KP
  D -->|"контракт провайдера (ADR 0003)"| PF
  PF -->|"только машинный IKEv2 через штатный модуль (ADR 0016)"| EXT
  PF -->|"нативный API (VICI / Netlink / systemd / ...)"| SYS
  SYS -->|"фактическое состояние/события"| PF
  PF -->|"событие контракта (не poll)"| D
  D -->|"Event Dispatcher (реактивно)"| API
  API -->|"событие (подписка)"| C
```

Правила потока и текущие ограничения

1. **D-Bus API** (ADR 0001, 0002). Сетевые клиенты M2 используют API M1.
   Для операций §5 переходный маршрут `niti-network` диспетчеризует восемь
   сетевых команд (`network_status`, `wifi_*`, `link_action`, `flush_dns`,
   `service_action`) из `NitiClient::adapterCommand` напрямую в
   непривилегированный `/usr/lib/niti/niti-network` (тот же JSON); `backend.py`
   сохраняет диспетчер совместимости (`os.execv` того же бинарника) и
   объединённые `status`/`get_status` (`network_status` + `vpn_summary`);
   `vpn_*`/`open_settings` остаются на Python (звено 8 перехода).
2. **Авторизация по операции**, не по группе argv1 (целевой принцип, ADR 0004).
   **M1 — текущее**: демон авторизует `org.niti.v1.*` действие на каждый метод
   (`zbus_polkit` в `crates/niti-daemon/src/authorization.rs`); 15 действий
   в `polkit/org.niti.v1.policy`,
   прочие методы чтения (`ListLinks`/`GetLink`/`GetCapabilities`/
   `GetConnectionState`/`ListProfiles`/`GetProfile`/`GetPolicy`) polkit не
   авторизует; `GetEntries` авторизуется `org.niti.v1.diagnostics.read`
   (исходный отправитель и точная операция); `ObserveVpn` отдельно требует
   поставляемое администратором `org.niti.v1.profile.observe` (не входит в 15
   поставляемых действий). Групповая гранулярность
   pkexec остаётся переходной для M0 helper-пути (CURRENT.md#transition звено 6).
3. **Секрет не проходит через daemon**. Брокер возвращает результат
   операции (ADR 0005). В сценарии §2 по ADR 0016 подпись получает сам
   VPN-движок от внешнего провайдера. Секрет контура
   (User/System) остаётся в Secret-провайдере. M1: агент принимает только
   команды без секретных полей (отклон до обработчика), события не несут
   секретов; полный брокер — целевой (M3/M4).
4. **События**. M1 публикует сигналы из журнала `CommittedEvent`.
   В M2 клиент перечитывает состояние после сигналов и смены владельца.
   После переподключения перечитывается снимок, пропущенные сигналы не воспроизводятся.

## 2. Целевой поток: VPN-соединение (lifecycle по контракту)

```mermaid
flowchart TD
  Start(("Начало: Disconnected"))
  V["Validating<br/>профиль и политики (Policy Engine)"]
  PC["Preparing credentials<br/>проверка ссылок и допуска к операции"]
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
  X -->|"rollback изменений"| Start
  E -->|"rollback изменений"| Start
```

Из промежуточных состояний (Validating, Preparing credentials, Starting
provider, Connecting, Applying network policy) возможны cancel, error и
rollback. Провайдер сообщает capabilities; Niti формирует UI (TARGET.md §5.1).

**Машинный IKEv2 с индивидуальным разрешением после 1.0** ([ADR 0016](https://linear.app/medusium/document/adr-0016-sfera-i-shtatnyj-dostup-vpn-dvizhka-k-vneshnemu-klyuchu-4cc3bde13254),
[MED-54](https://linear.app/medusium/issue/MED-54)). В `Preparing credentials`
Niti проверяет доступность и актуальность выбранного сертификата через
каталог Sfera. Отказ завершает подготовку до запуска движка. В `Connecting`
штатный модуль движка вызывает разрешённую операцию у внешнего провайдера
без обращения к брокеру Sfera за подписью. Эти два пути использования
ключей на схеме §1 не служат запасными вариантами друг для друга.
При отзыве Niti блокирует новый допуск и инициирует завершение уже
открытого туннеля с проверкой отката только его сетевых изменений.

Общий автомат для профилей в объёме M1 описан в [TARGET.md](TARGET.md) §5.1.
Управление через `swanctl` остаётся [переходным](CURRENT.md#transition).

## 3. Целевой поток: импорт сертификата (Credential Framework)

```mermaid
sequenceDiagram
  autonumber
  actor U as Пользователь (KCM / CLI / SDK)
  participant API as API Sfera
  participant CF as Сервис сертификатов Sfera
  participant CB as Credential Broker Sfera
  participant ST as Хранилище сертификатов
  participant KP as Провайдер ключей

  U->>API: import (PKCS#12/PFX, PEM/DER/CER, цепочка)
  API->>CF: проверка и авторизация импорта (polkit)
  opt Контейнер включает закрытый ключ
    CF->>CB: импорт ключа в соответствующем контуре
    CB->>KP: сохранить ключ в защищённом хранилище
    KP-->>CB: идентификатор ключа
    CB-->>CF: ссылка на ключ
  end
  CF->>ST: сохранить открытый сертификат и метаданные
  CF-->>API: идентификатор сертификата
  API-->>U: результат импорта
  Note over U,ST: Импорт не делает сертификат доверенным.<br/>Доверие — отдельная операция Trust Store.
```

Личный срез уже обслуживает [сессионный сервис Sfera](https://linear.app/medusium/issue/MED-30); его код и контракты находятся в отдельном проекте
`/home/fakelog/Проекты/Sfera`. У машинного каталога M3 отдельный
публичный контракт только для открытого сертификата; привязка ключа — M4.
Переходный Certificates & Trust KCM в пакет не входит (MED-12); `cert`-маршрут
helper и env-канал `NITI_SECRET_B64` для сохранений закрыты
([CURRENT.md#transition](CURRENT.md#transition)).

## 4. Целевой поток: доверие (Trust Store) — отдельная операция

```mermaid
sequenceDiagram
  participant S as Sfera KCM
  participant N as Niti API
  participant T as Trust Store
  S->>N: SetTrust для управляемого CA
  N->>N: polkit для исходного вызывающего
  N->>T: Типизированная операция по идентификатору CA
  T->>T: Проверить UID Niti и происхождение CA
  T-->>N: Результат применения или восстановления
  N->>N: Аудит результата
  opt Изменение подтверждено
    N->>N: Записать CredentialChanged
  end
  N-->>S: Результат
```

Импорт в Sfera не создаёт якорь или кандидата автоматически. Новый
исполнитель — единственный писатель после отключения старых путей записи;
при неподтверждённом восстановлении новые записи блокируются
([ADR 0009](https://linear.app/medusium/document/adr-0009-provajder-sistemnogo-hranilisha-doveriya-eb16c0c1e2d0)).

## 5. Переходные операции клиентов

Клиенты M2 используют [публичный контракт M1](../api/PUBLIC_API.md)
для профилей Niti и их состояний. [Внутренний контракт](../api/CURRENT.md)
описывает команды для оставшихся операций. Они сохраняются до приёмки
соответствующего провайдера по [плану перехода](CURRENT.md#transition).

Например, при запросе диагностики VPN применяются права группы `vpn`.
Загрузка профиля через API M1 не даёт права читать диагностику.

Для [сетевых команд](../api/CURRENT.md) Qt запускает `niti-network` напрямую.
Адаптер читает снимок, проверяет привязку и передаёт запрос владельцу. Для
`Ethernet.Reconfigure` и пользовательского PSK NetworkManager он вызывает
демон Niti. В совместимом CLI `backend.py` передаёт управление тому же бинарнику;
для объединённого статуса добавляет к `network_status` результат `vpn_summary()`.

```mermaid
sequenceDiagram
  participant Q as NitiClient
  participant B as backend.py
  participant H as niti-helper
  Q->>B: vpn_diagnostics и идентификатор профиля
  B->>B: Проверка идентификатора
  B->>H: pkexec с группой vpn и JSON в stdin
  H-->>B: Ответ или ошибка
  B-->>Q: JSON
  Q->>Q: Проверка актуальности запроса
```

## 6. Выбор владельца интерфейса

```mermaid
flowchart TD
  S["Снимок служб для интерфейса"] --> O{"Кто управляет IP?"}
  O -->|"Только NetworkManager"| M["Операция через NetworkManager"]
  O -->|"Только networkd, Wi-Fi через iwd"| I{"iwd подтвердил отключение IP?"}
  O -->|"Конфликт или неизвестно"| R["Отказ без записи"]
  I -->|"Нет"| R
  I -->|"Да"| A["Ассоциация через iwd"]
  A --> L["Ожидание настройки IP через networkd"]
```

Для Wi-Fi показан сценарий iwd. В M2 `Snapshot.owner` проверяет фактического
владельца перед операцией и при ожидании настройки IP. При смене владельца
клиент завершает ожидание с ошибкой. Реестр провайдеров и передача управления
с откатом остаются целевыми (ADR 0008, [CURRENT.md](CURRENT.md) §4).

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

Пользовательский брокер `niti-user-session` работает с Secret Service для Wi-Fi PSK
NetworkManager. Машинный контур не используется как запасной. Присутствие
`NITI_SECRET_B64` для сохранений Wi-Fi/VPN отклоняется до записи; файлы
секретов не пишутся, не читаются и не удаляются, `swanctl --load-conns`
вызывается без `--load-creds`. M1 добавляет объявление `Secret.AuthorizeSecret`
с polkit-действием `org.niti.v1.secret.authorize` (чтения без секрета через
агента; сама авторизация секрета без таблицы допусков возвращает `NotInstalled`,
при таблице без допуска для операции — `InvalidArg`; диспетчеризация
зарегистрированных допусков — рабочее дерево MED-130, не-Wi-Fi контуры — M4).
Системного контура (systemd credentials/TPM) нет — целевой (TARGET.md §4, ADR 0005).

## 8. Чего нет в потоках (защита от «planned as implemented»)

Разделение статусов (ревью M1 закрыто (финальный approve, open findings нет); `[stable]` не ставится).

**Текущее в объёме M1** (факт кода — `CURRENT.md` §2.1):
- D-Bus-поток раздела 1 реализован в объёме M1 для профильных/connection-операций:
  клиент → `org.niti.v1` на `/org/niti/v1` → polkit по операции
  (`org.niti.v1.*`, 15 действий) → `StateManager` (SQLite: профиль, состояние
  линка, журнал `CommittedEvent`) → `niti-system-agent` (`vpn` connect/disconnect).
  Апплет и Network & VPN KCM подписаны на реализованные события (M2).
- [MED-22](https://linear.app/medusium/issue/MED-22):
  [Ethernet.Reconfigure](../api/PUBLIC_API.md#ethernet-reconfigure) →
  polkit → резервирование в `StateManager` → `SystemAgent1.ReconfigureEthernet`.
  Агент проверяет UID демона, назначение и данные обеих служб, затем вызывает
  у владельца `Device.Reapply` или `Link.Reconfigure`, без перехода на второй бэкенд.
- [MED-21](https://linear.app/medusium/issue/MED-21):
  [Ethernet.TransferOwnership](../api/PUBLIC_API.md#ethernet-transfer) →
  отдельная авторизация `org.niti.v1.connection.transfer-ownership` → проверка
  исходного и целевого провайдера → резервирование в SQLite → подготовка,
  освобождение и захват в агенте → повторное наблюдение в демоне →
  фиксация с событием или откат → подтверждение завершения агентом.
  [Устойчивое решение](https://linear.app/medusium/document/adr-0023-tranzakcionnaya-peredacha-podgotovlennogo-ethernet-3b3d09cd912e)
  сохраняется до подтверждения, включая перезапуск.
- SQLite-состояние: `/var/lib/niti/state/state.sqlite3` (WAL, `schema_migrations`
  v5), journal drains → сигналы `org.niti.v1.Connection` (§2.1.3 CURRENT.md).

**Остаётся целевым** (не реализовано):
- D-Bus-потоки разделов 1–4 в полном целевом виде: Credential Framework
  (импорт/доверие через провайдер + store), Secret `AuthorizeSecret` канал
  (`Secret.AuthorizeSecret` → `NotInstalled` без таблицы допусков,
  `InvalidArg` при таблице без допуска для операции; диспетчеризация
  зарегистрированных допусков — рабочее дерево MED-130), Policy Engine, Diagnostics
  (минимальная VPN-диагностика в M5), провайдеры по контракту
  (Lifecycle Manager, реестр, движки).
- Переходные операции §5 сохраняют условия замены из [CURRENT.md#transition](CURRENT.md#transition).
- [Протокол helper](../../helper/PROTOCOL.md) описывает одноразовые запросы.
- Диаграммы показывают границы доверия (polkit по операции, изоляция контуров,
  UID авторизация агента), но нормативные требования авторизации — в
  `docs/security`, не здесь (правило согласованности docs/README).
