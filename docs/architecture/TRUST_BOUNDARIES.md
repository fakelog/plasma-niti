# Границы доверия

Статус: **Целевое** (границы целевой платформы) с явно помеченными **Переходным**
слоем (текущая граница M0-пути — `pkexec` по группе argv1) и **Текущим M1**
(граница D-Bus API: polkit по операции, 15 действий `org.niti.v1.*`; агент —
UID-авторизация). Диаграммы валидны для Mermaid (flowchart; метки в кавычках,
без неэкранированных `|` внутри узлов). Нормативные требования авторизации — в
[`../security/AUTHORIZATION.md`](../security/AUTHORIZATION.md)
и [`../security/THREAT_MODEL.md`](../security/THREAT_MODEL.md); здесь —
архитектурное расположение границ и соответствие им потоков
([`DATA_FLOWS.md`](DATA_FLOWS.md)), а не сами правила.

Принятые ADR, задающие границы:
[0004](https://linear.app/medusium/document/adr-0004-razdelenie-privilegij-7da879145b95) (разделение привилегий),
[0001](https://linear.app/medusium/document/adr-0001-nezavisimyj-frejmvork-i-klienty-340416ef8f23) (клиенты вне ядра),
[0002](https://linear.app/medusium/document/adr-0002-d-bus-versionirovannyj-api-i-sobytiya-ebce395522f9) (публичный API — граница),
[0005](https://linear.app/medusium/document/adr-0005-razdelenie-uchyotnyh-dannyh-i-sekretov-9d37850c6000) (секреты/ключи),
[0008](https://linear.app/medusium/document/adr-0008-isklyuchitelnoe-vladenie-interfejsom-6d2e8d775730) (владение интерфейсом),
[0009](https://linear.app/medusium/document/adr-0009-provajder-sistemnogo-hranilisha-doveriya-eb16c0c1e2d0) (запись системного доверия),
[0010](https://linear.app/medusium/document/adr-0010-sfera-vladeet-servisom-sertifikatov-i-klyuchej-3f24c3b8e804) (брокер Sfera),
[0016](https://linear.app/medusium/document/adr-0016-sfera-i-shtatnyj-dostup-vpn-dvizhka-k-vneshnemu-klyuchu-4cc3bde13254) (машинный IKEv2 с внешним ключом),
[0019](https://linear.app/medusium/document/adr-0019-setevoe-prostranstvo-imyon-na-tunnel-so-shtatnym-charon-3c8b615795ba) (изоляция экземпляров strongSwan).

## 1. Целевая карта границ (диаграмма)

```mermaid
flowchart TD
  subgraph U["Непривилегированный пользовательский уровень"]
    A["Plasma Applet / KCM / CLI / SDK / third-party"]
  end
  subgraph API["Граница 1 — Публичный D-Bus API (ADR 0001, 0002)"]
    B["Версионированный D-Bus API · события · versioned contracts"]
  end
  subgraph D["Граница 2 — niti-daemon (непривилегированный координатор)"]
    C["State/Connection/Profile/Policy/Registry/Lifecycle/Event/Diagnostics"]
  end
  subgraph AUTH["Граница 3 — polkit: авторизация КАЖДОЙ чувствительной операции"]
    P{"polkit: операция, не группа"}
  end
  subgraph AG["Граница 4 — привилегированные компоненты"]
    SA["niti-system-agent (привилегированные сетевые операции)"]
    CAT["Каталог Sfera (открытые сертификаты)"]
    CB["Credential Broker (контролируемое использование ключей, без извлечения)"]
  end
  subgraph SE["Граница 5 — изоляция контуров секретов"]
    US["User Secrets: oo7 / KWallet / GNOME Keyring (сессия)"]
    SS["System Secrets: systemd credentials / TPM 2.0 (без входа)"]
  end
  VPN["Изолированный движок IKEv2"]
  EXT["Внешний провайдер<br/>отдельная авторизация операции с ключом"]
  SYS["Linux System Layer / Kernel (XFRM, TUN/TAP, Netlink, namespaces, Keyring)"]

  U -->|"запрос (D-Bus, версия контракта)"| B
  B -->|"проверка операции"| AUTH
  AUTH -->|"разрешено"| D
  AUTH -->|"запрещено (нет обхода через другое звено)"| U
  D -->|"сетевые операции"| SA
  D -->|"проверка cert_id"| CAT
  D -->|"операция брокера (ADR 0010)"| CB
  D -->|"разрешённое машинное подключение (ADR 0016)"| VPN
  VPN -->|"штатный модуль движка"| EXT
  CB -->|"криптографическая операция, не ключ"| SE
  SA -->|"нативные privileged APIs"| SYS
  SE -->|"User контур"| US
  SE -->|"System контур"| SS
  US -.->|"ИЗОЛЯЦИЯ: нет доступа"| SS
  SS -.->|"ИЗОЛЯЦИЯ: нет доступа"| US
```

Границы (целевые). Отметка «M1 — текущее» показывает реализованное в объёме M1
(принятое по локальным проверкам — ревью M1 закрыто, финальный approve, open findings нет; отдельная разметка `[stable]` не применяется):

1. **Клиент ↔ Public API**: клиенты не имеют прямого доступа к системному
   уровню и не запускают процессы-операции (ADR 0001). `org.kde.plasma.networkmanagement`
   текущего Plasmoid — идентификатор совместимости, не доказательство этой границы.
   M1: API `org.niti.v1` на `/org/niti/v1` существует (тесты, не UI-клиенты).
2. **Public API ↔ daemon**: polkit-авторизация каждой чувствительной операции
   (не по группе argv1). Обход границы через другое звено запрещён. **M1 —
   текущее**: в `polkit/org.niti.v1.policy` 15 действий `org.niti.v1.*`
   ([состав и уровни прав](../security/AUTHORIZATION.md#12-действующая-polkit-политика-api)).
   `ObserveVpn` отдельно требует поставляемое администратором
   `org.niti.v1.profile.observe` (не входит в 15 поставляемых).
   Проверка `zbus_polkit` — в `crates/niti-daemon/src/authorization.rs`;
   отказ проверяется изолированно, без реального `polkitd`
   ([TESTING.md](../development/TESTING.md#23-d-bus-контрактные-тесты)).
3. **daemon ↔ agent/broker**: daemon координирует и хранит состояние
   непривилегированно; привилегированные сетевые операции — только agent;
   доступ к ключам контролирует брокер (ADR 0004, 0005) с исключением
   для внешнего ключа в п. 5. **M1 —
   текущее**: `niti-system-agent` (отдельный бинарник, системная шина,
   `org.niti.SystemAgent1`, авторизация UID демона, группы `vpn`/`vpn-read`/
   `cert-read`/`trust-read`; отклонение `cert`/`trust`-записи и секретных полей
   до обработчика). Личный Credential Broker обслуживает Sfera.
   Машинная операция через `MachineKeys1` и её проверка в Niti относятся к M4.
   Целевой писатель системного доверия (M3) — разовый процесс `niti-helper`
   по [ADR 0013](https://linear.app/medusium/document/adr-0013-razovoe-povyshenie-prav-dlya-zapisi-sistemnogo-doveriya-4465e76500ae), не служба чтения.
4. **User/System secret contours**: изолированы друг от друга (TARGET.md §4).
   Пользовательский PSK NetworkManager обслуживает сеансовый брокер
   `niti-user-session`, без перехода к машинному контуру. `Secret.AuthorizeSecret`
   объявлен на шине — в рабочем дереве MED-130 диспетчеризует зарегистрированные
   допуски (без таблицы допусков `NotInstalled`, при живой таблице без допуска
   для операции `InvalidArg`).
5. **Сторонние провайдеры**: процессуальная изоляция (Lifecycle Manager,
   `/run/niti/providers`), без доступа к системному уровню и чужим секретам —
   целевое (M5). Доступ к VICI привилегирован даже при наблюдении:
   проверку собеседника и ограничение команд задаёт [ADR 0018](https://linear.app/medusium/document/adr-0018-upravlenie-vpn-otdelno-ot-polnomochij-na-klyuch-1bc1b43fb532).
   По [ADR 0019](https://linear.app/medusium/document/adr-0019-setevoe-prostranstvo-imyon-na-tunnel-so-shtatnym-charon-3c8b615795ba) администратор
   изолирует каждый управляемый туннель в отдельном сетевом пространстве имён.
   Niti не получает дополнительных прав на управление сетью или systemd.
   По [ADR 0020](https://linear.app/medusium/document/adr-0020-nezavisimaya-proverka-otkata-vydelennogo-vpn-kontura-e2a2247936fe) остановку юнита
   запрашивает администратор, а системный агент независимо проверяет результат.
   Это целевое разделение ролей, не действующее право управления.
   [ADR 0021](https://linear.app/medusium/document/adr-0021-edinyj-koordinator-komand-niti-dlya-vpn-tunnelya-be3b874987ea)
   закрепляет за `niti-daemon` координацию команд Niti для каждого туннеля
   после 1.0. Это не даёт агенту права управлять юнитом и не ограничивает
   администратора. Потеря связи и подтверждение отката — разные события.
   В 1.0 новый адаптер VICI не меняет состояние движка
   ([ADR 0022](https://linear.app/medusium/document/adr-0022-upravlenie-vydelennym-strongswan-posle-10-177afef84342)).
   Для машинного IKEv2 по ADR 0016 после 1.0 Niti проверяет сетевую
   операцию и обращается за открытым сертификатом к Sfera. Внешний
   провайдер отдельно проверяет идентичность движка, назначение и доступ
   к конкретному ключу. Движку запрещён доступ к хранилищам и внутренним
   привязкам Sfera. Ни чтение сертификата, ни разрешение на подключение
   не предоставляют права подписи.

## 2. Где живут секреты (целевое, ADR 0005)

- Секрет не в argv, окружении и журналах — целевое правило для всех контуров.
- Закрытый ключ остаётся в хранилище. Для сценария ADR 0016 подпись
  выполняет внешний провайдер через штатный модуль VPN-движка.
  При отказе переход к брокеру или другому источнику ключа запрещён.
- VPN-профиль хранит ссылку на credential id, не путь к ключу и не сам секрет.
- Секреты остаются в защищённых хранилищах. Дерево `/var/lib/niti/credentials/`
  содержит несекретные метаданные и открытые сертификаты; Sfera владеет
  своим каталогом, Niti использует ссылки и API
  ([ADR 0011](https://linear.app/medusium/document/adr-0011-vladelec-metadannyh-sertifikatov-i-klyuchej-sfera-ab502a678cf2)).

## 3. Переходная граница M0 (фактическая для UI-пути, подтверждена кодом)

Статус: **Переходное** (действующая граница Plasmoid/KCM сегодня). M1 добавляет
вторую, **текущую** границу для D-Bus API (см. §3.1), а не заменяет эту: звено 6
`CURRENT.md#transition` снимается для сертификатов и доверия на M3 после проверки
замены, а для VPN — только после 1.0 при доказанном паритете и проверенном
откате ([MED-59](https://linear.app/medusium/issue/MED-59)).
Для доверия снимается прямой вызов записи без
резерва демона, а не сам механизм повышения прав.

Граница привилегий для переходных операций helper — `pkexec /usr/lib/niti/niti-helper <group>`
с гранулярностью по **группе argv1**: остались `vpn`/`vpn-read` (запись `vpn` —
`auth_admin_keep`, чтение `vpn-read` — `allow_active=yes`; снятые `cert`/`cert-read`/`trust`/`trust-read`
и их polkit-действия удалены, MED-12; разовый `trust-dispatch` Arch-сборки имеет
своё `org.kde.niti.trust` `auth_admin`) (политика
`/usr/share/polkit-1/actions/org.kde.niti.helper.policy`,
`helper/PROTOCOL.md` «Права»; ссылка, не копия). Секрет не пишется в
stdout/stderr/журнал/argv (подтверждено `helper/src/vpn.rs`, `backend.py`):
`backend.py` для `vpn_save` и `niti-network` для `wifi_connect` отклоняют
`NITI_SECRET_B64` даже с пустым значением. Введённый пароль Wi-Fi поступает
через stdin; сохранённый PSK NetworkManager читает сеансовый брокер. После M1
у демона есть и вторая практика секретов: агент отклоняет секретные поля до
обработчика; события не несут секретов. Сохранение VPN не пишет файлы
секретов, не читает и не удаляет их и не вызывает `--load-creds` —
только `swanctl --load-conns`.

```mermaid
flowchart TD
  subgraph NOW["Переходная граница (CURRENT.md §5–6, helper/PROTOCOL.md)"]
    Q["QML/KCM (непривилегированный)"]
    BP["backend.py (pkexec только для vpn; cert/trust сняты, MED-12)"]
    H["niti-helper (один процесс, pkexec)"]
    SW["strongSwan (/etc/swanctl)"]
  end
  Q -->|"VPN и запуск настроек"| BP
  BP -->|"pkexec niti-helper <group> · stdin JSON"| H
  H -->|"перезагрузка VPN: swanctl --load-conns (без --load-creds)"| SW

  subgraph M23["Переходный маршрут niti-network"]
    NN["/usr/lib/niti/niti-network (непривилегированный Rust-процесс, один на запрос)"]
    NET["NetworkManager / networkd + iwd / wpa_supplicant (нативные API)"]
  end
  Q -->|"Сетевые команды; пароль только через stdin"| NN
  NN -->|"Ethernet.Reconfigure и пользовательский PSK NetworkManager"| ND["niti-daemon"]
  NN -->|"без pkexec, без polkit-действия маршрута, stderr игнорируется клиентом"| NET
```

`niti-network` работает от UID клиента без `pkexec`. Права проверяют владельцы
операций; у адаптера нет собственного polkit-действия. Для Ethernet и
пользовательского PSK NetworkManager адаптер вызывает демон Niti. Повторная
проверка привязки интерфейса не заменяет авторизацию у демона или провайдера.
Отказ не вызывает повторной попытки через Python.

Вместо авторизации группы требуется авторизация конкретной операции
([условие замены звена 6](CURRENT.md#transition)). Для сети действуют демон
и агент по ADR 0004. Для записи доверия сохраняется разовый запуск через
`pkexec` по ADR 0013. `helper/PROTOCOL.md` остаётся источником переходного
контракта и не объявляется стабильным публичным API Niti.

## 3.1. Текущая граница M1 (фактическая для D-Bus API, подтверждена кодом)

Статус: **Текущее (M1)** — реализация и локальные проверки завершены, ревью M1
закрыто (финальный approve; M1 принята локально). Не снимает звено 6 CURRENT.md#transition (pkexec-граница M0-пути остаётся
действующей для переходных операций). Сетевые клиенты M2 используют обе границы.

- **Демон → polkit по операции (не pkexec, не группа)**: каждый чувствительный
  метод `org.niti.v1.*` авторизуется действием `org.niti.v1.<ресурс>.<операция>`
  через `zbus_polkit` (`crates/niti-daemon/src/authorization.rs`,
  `Authorizer::system` + `MockAuthorization` для тестов).
  `polkit/org.niti.v1.policy` — 15 действий `org.niti.v1.*` по операции
  (`connection.{connect,disconnect,cancel,reconfigure,transfer-ownership}`,
  `profile.{save,delete,connect,disconnect}`,
  `credential.{import,delete,trust}`, `secret.authorize`, `policy.set`,
  `diagnostics.read`). `credential.trust`, `connection.reconfigure`,
  `connection.transfer-ownership` и
  `diagnostics.read` — `allow_active=auth_admin` (подтверждение администратора не
  сохраняется между вызовами), остальные записи — `auth_admin_keep`, чтения
  (`ListLinks/GetLink/GetCapabilities/GetConnectionState/ListProfiles/
  GetProfile/GetPolicy`) polkit не проверяет; `GetEntries` авторизуется
  `org.niti.v1.diagnostics.read`. `owner`-аннотация `unix-user:niti`
  позволяет непривилегированному демону спрашивать polkit о вызывающих.
  Live-проверка: `crates/niti-daemon/tests/polkit_live.rs` — ровно 15
  действий, fail-closed
  для `org.niti.v1.unknown`.
- **Демон → агент**: отдельная привилегированная граница — не по polkit, а по
  факту шины: `niti-system-agent` выполняет только вызовы от UID демона
  (`daemon_uid` из конфигурации, `.service`/`main.rs`: системная шина,
  `NITI_SESSION_BUS=0`); всё прочее — `denied` без деталей. Группы M1:
  `vpn`, `vpn-read`, `cert-read`, `trust-read` (чтения через helper-обработчики,
  read-only по правилу протокола); запись `cert`/`trust` (M3) отклоняется даже
  для UID демона; секретные поля отвергаются до обработчика.
  Для [Ethernet](PROVIDER_CONTRACTS.md#ethernet-transfer) агент принимает
  только типизированный `ReconfigureEthernet`, а не произвольный метод
  провайдера. Перед записью он повторно проверяет назначение и владельца.
- **События/состояние**: журнал `CommittedEvent` в SQLite (без секретов),
  демон дренирует и публикует сигналы — граница «событие не несёт секретов»
  (ADR 0002/0005) проверяема в M1 (тесты).

## 4. Секреты: переходный контур vs целевой

```mermaid
flowchart TD
  subgraph TN["Переходное (CURRENT.md §4, §7)"]
    N1["присутствие NITI_SECRET_B64 для Wi-Fi/VPN-сохранений отклоняется до записи"]
    N2["niti-user-session: Secret Service для пользовательского PSK"]
    N3["niti-network: stdin, затем авторизованный FD для NM или агент iwd"]
  end
  subgraph TG["Целевое (TARGET.md §4, ADR 0005)"]
    T1["User Secrets: oo7 / KWallet / GNOME Keyring — изолированный контур"]
    T2["System Secrets: systemd credentials / TPM 2.0 — изолированный контур"]
    T3["Операции брокера Sfera без передачи ключа клиенту"]
    T4["Машинный IKEv2: неэкспортируемый ключ внешнего провайдера (ADR 0016)"]
  end
  TN -.->|"условия замены звеньев 5 и 6: env-канал и pkexec-путь секрета"| TG
```

Ввод Wi-Fi PSK из UI поступает по stdin. Сохранённый PSK для NetworkManager
получает только сеансовый брокер по явному запросу в авторизованном канале
([публичный API](../api/PUBLIC_API.md), §9.6). Отказ не переводит операцию в
машинный контур. Сетевой адаптер не записывает секреты в файлы.

## 5. Чего нет (защита от «planned as implemented») — и что появилось в M1

**Текущее в объёме M1** (факт кода — `CURRENT.md` §2.1; ревью M1 закрыто (финальный approve, open findings нет)):
- Граница 2 (polkit по операции) реализована для D-Bus API: 15 действий
  `org.niti.v1.*` (§3.1),
  прочие чтения `ListLinks`/`GetLink`/`GetCapabilities`/`GetConnectionState`/`ListProfiles`/`GetProfile`/`GetPolicy` polkit не авторизует; `GetEntries` авторизуется `org.niti.v1.diagnostics.read`, `ObserveVpn` отдельно требует поставляемое администратором `org.niti.v1.profile.observe` (не входит в 15 поставляемых), live-тест fail-closed; демон
  непривилегирован (`User=niti`), агент — отдельная привилегированная граница
  (UID демона). Обход через другое звено запрещён и проверяемо для API-пути.
- Граница 3 (daemon ↔ agent) реализована в M1-форме: `niti-system-agent`
  (без pkexec, без собственного polkit-совета; UID-авторизация, только группы
  чтения + `vpn`). Credential Broker — целевой.
- `helper/PROTOCOL.md` остаётся переходным внутренним контрактом и базой агента
  (не стабильный публичный API Niti; ADR 0002/0006).
- `org.kde.plasma.networkmanagement` — идентификатор совместимости Plasmoid, не
  доказательство границы «клиент ↔ публичный API» (см. CURRENT.md §3).

**Остаётся целевым** (не реализовано):
- Границы 1 (клиенты не запускают процессы-операции — UI на `QProcess backend.py`
  до M2), 4 (изоляция User/System контуров как сервис — только User-контур M0 +
  `Secret.AuthorizeSecret` → `NotInstalled` без таблицы допусков, `InvalidArg`
  при таблице без допуска для операции; диспетчеризация зарегистрированных
  допусков — рабочее дерево MED-130), 5 (сторонние провайдеры, Lifecycle
  Manager реестр — M5/M9).
- Целевая карта 1–5 «полностью как сервис» не выполнена: 2/3 — в объёме M1
  (принятое по локальным проверкам); брокер ключей, изоляция контуров, реестр провайдеров — целевые.
