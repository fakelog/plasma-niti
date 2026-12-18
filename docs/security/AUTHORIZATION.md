# Авторизация: polkit по операции на API, pkexec-группы helper-контура, идентичность вызывающего

Нормативный документ правил авторизации Niti. Источник истины для
**действующего** поведения — код и действующие файлы политик
(`polkit/org.niti.v1.policy`, `polkit/org.kde.niti.helper.policy`,
`10-plasma-niti.rules`, `helper/src/main.rs`, `helper/src/vpn.rs`,
`crates/niti-daemon/src/authorization.rs`,
`crates/niti-system-agent/src/service.rs`,
`package/contents/scripts/backend.py`).

Действующих границ авторизации три, и они не взаимозаменяемы:

1. **D-Bus API `org.niti.v1`**. Проверка polkit по операции
   в `crates/niti-daemon/src/authorization.rs`. M2 использует действия M1.
2. **Привилегированный агент `org.niti.SystemAgent1`**. UID вызывающего
   должен совпадать с UID демона. Группы маршрутизации —
   `vpn`, `vpn-read`, `cert-read`, `trust-read`. Агент отклоняет
   запись `cert` и `trust` даже для UID демона.
3. **Переходный helper-контур M0** — **три polkit-действия, ключ которых —
   группа argv1**: `org.kde.niti.vpn` покрывает `save`/`delete`/`connect`/
   `disconnect`/`diagnostics` (решение о действии принимает Rust-диспетчер
   `main.rs`, не polkit); `org.kde.niti.vpn.read` — чтение `list`/`status`;
   `org.kde.niti.trust` — единственное действие `trust_dispatch` писателя
   доверия, только в сборке `--features trust-arch` (argv1 `trust-dispatch`).
   Переходные группы `cert`/`cert-read`/`trust`/`trust-read` и их действия
   сняты (MED-12); `backend.py` их больше не вызывает. Метаданные сертификатов
   и якорей читает авторизованный агентский маршрут демона
   (`cert-read`/`trust-read` через библиотеку `niti_helper`, проверка UID
   демона). `pkexec /usr/lib/niti/niti-helper <группа>` вызывает `backend.py`
   только для оставшихся переходных VPN-операций. Таблица прав —
   `helper/PROTOCOL.md` (три группы argv1, `allow_active` по группе); этот
   документ не дублирует её, а описывает гранулярность и границы.

Сервис `org.niti.TrustStore1` (`niti-trust-store`,
systemd `User=niti-trust`, `Group=niti-trust`, `NoNewPrivileges=yes`, пустой
`CapabilityBoundingSet`) обслуживает только `ListManagedTrustCandidates`,
`IsReady` и `GetTrustOutcome`. Вызовы разрешены только UID демона `niti`
(ADR 0009). Для `Credential.SetTrust` демон уже
проверяет `org.niti.v1.credential.trust` через polkit и фиксирует результат в
аудите.
В поставляемой конфигурации исполнитель записи не подключён, поэтому после
успешной авторизации метод возвращает `NotInstalled`.

Переходный Certificates & Trust KCM (`kcm_certificates`) больше не
поставляется в пакете (MED-12); исходник сохранён для справки. Запись доверия
в Arch-сборке `--features trust-arch` выполняет единственный писатель —
`pkexec /usr/lib/niti/niti-helper trust-dispatch` (argv1), JSON-действие
`trust_dispatch`, polkit `org.kde.niti.trust` с `auth_admin`; без feature
писателя доверия нет. Пропуск диалога в UI не меняет права процесса. Если
уязвимость позволяет получить root, проверка UID от неё не защищает. Условия
безопасного переключения на `SetTrust` — [ADR 0013](../adr/0013-one-shot-trust-writer.md).

Статусы — как в [docs/README.md](../README.md): **Текущее** (проверено),
**Переходное** (временное, с условием вывода), **Целевое** (требование,
требует реализации).

## 1. Действующая модель авторизации (Текущее)

### 1.1 Транспорт: D-Bus для UI, pkexec + argv1 для helper-контура

Апплет и Network & VPN KCM используют API M1 и отдельный переходный
адаптер. Маршруты операций перечислены в [текущем контракте](../api/CURRENT.md).
Отказ авторизации на шине не даёт разрешения попробовать helper.

```mermaid
flowchart TD
  UI["Апплет и Network & VPN KCM"] -->|"org.niti.v1"| D["niti-daemon"]
  D -->|"Проверка операции"| PK["polkit"]
  D -->|"UID демона"| A["niti-system-agent"]
  UI -->|"Переходные операции"| BE["backend.py"]
  C["Sfera TrustPanel"] -->|"SetTrust"| D
  D -->|"Launch"| L["niti-trust-session"]
  L -->|"trust-dispatch"| H
  BE -->|"Группа argv1"| H["pkexec niti-helper"]
  BE -->|"Права пользователя"| N["Сетевые службы"]
```

### 1.2 Действующая polkit-политика API

В `polkit/org.niti.v1.policy` 13 поставляемых действий: 12 действий M1 и
`org.niti.v1.diagnostics.read`. У одиннадцати `allow_active=auth_admin_keep`,
у `org.niti.v1.credential.trust` и `org.niti.v1.diagnostics.read` —
`auth_admin` (подтверждение администратора на каждый вызов, не сохраняется
между вызовами); `allow_any=no`, `allow_inactive=no`.
Клиент M2 вызывает действия `profile.save`, `profile.delete`,
`profile.connect` и `profile.disconnect`. Чтение через `ListLinks`,
`ListProfiles` и `ListCredentials` не требует отдельного действия polkit.
Запись сертификатов, секреты и политика остаются за пределами M2; запись
доверия (`Credential.SetTrust`) авторизуется действием
`org.niti.v1.credential.trust` и в Arch-сборке `--features trust-arch`
выполняется единственным писателем `pkexec niti-helper trust-dispatch`
(ADR 0013); без feature метод остаётся `NotInstalled`.

Для [Profile.ObserveVpn](../api/PUBLIC_API.md#vpn-observation) в рабочем дереве
демон отдельно проверяет `org.niti.v1.profile.observe` для отправителя и
фиксирует итог в аудите. Это действие не входит в 13 действий поставляемой
политики. Без отдельной политики администратора, разрешающей демону запрашивать
это решение, операция закрыта. Права на подключение и переходные группы
helper не используются. Независимо от решения polkit агент требует UID демона
на шине и [разрешённую пару ссылки и UID](../architecture/PROVIDER_CONTRACTS.md#31-управление-готовой-конфигурацией-vpn).
UID пользователя получает демон из шины, не из аргументов клиента.

### 1.3 Действующая polkit-политика helper-контура: три действия, ключ — группа argv1

Политика — **три polkit-действия, ключ которых — группа argv1**, а не
отдельная операция. Один `org.kde.niti.vpn` покрывает `save`/`delete`/
`connect`/`disconnect`/`diagnostics`; решение, какое действие внутри группы
выполнить, принимает Rust-диспетчер `main.rs` (по `action` поля JSON), не
polkit. То же для `org.kde.niti.vpn.read` (`list`/`status`) и
`org.kde.niti.trust` (единственное действие `trust_dispatch`, только
`--features trust-arch`, argv1 `trust-dispatch`). Разделение «чтение vs запись»
проходит по оставшимся действиям/группам (`vpn-read` vs `vpn`); переходные
`cert`/`cert-read`/`trust`/`trust-read` сняты (MED-12). Нормативная таблица
прав находится в [протоколе helper](../../helper/PROTOCOL.md).

Правила:

1. polkit различает **группу argv1**, не операцию внутри группы. Одна
   авторизация на группу; выбор `action` внутри группы не авторизуется
   отдельно (это диспетчеризация Rust, а не polkit). Граница API делает это
   по-другому — §1.2.
2. `allow_active yes` — только у `vpn-read`. Записывающая группа
   `vpn` — `auth_admin_keep`, `trust-dispatch` — `auth_admin` (подтверждение
   администратора на каждый вызов, не сохраняется между вызовами).
   `allow_any`/`allow_inactive` — `no` везде.
3. Каждая аннотация несёт `org.freedesktop.policykit.exec.path` и
   `org.freedesktop.policykit.exec.argv1` — pkexec сверяет бинарник и первый
   аргумент с действием. Без совпадения авторизация не проходит.
4. Записывающая группа `vpn` дополнительно принимает собственные read-действия
   при прямом вызове (`list`/`status`) и тогда требует `auth_admin_keep`;
   `trust-dispatch` при прямом вызове (`trust_dispatch`) требует `auth_admin`.
   Метаданные сертификатов и якорей читаются агентским маршрутом демона
   (UID демона), а не pkexec-группой; ключи командами чтения не
   возвращаются. Таблица — в `helper/PROTOCOL.md` (действующая, не расходится).
5. `vpn::handle_read` допускает только `list` и `status`. Диагностика
   проходит через группу `vpn` с `auth_admin_keep` в `backend.py`.
6. Группа `status` отсутствует. Статус читается через `vpn-read`.

### 1.4 Идентичность вызывающего

- polkit различает сессии и UID. Действия API требуют административного
  подтверждения. Для helper действуют правила §1.3. Агент проверяет UID
  демона. Идентичность конкретного клиента внутри сессии не устанавливается.
- `10-plasma-niti.rules` возвращает `YES` только для членов `wheel` или
  `sudo` и только при точном совпадении с таблицей ниже ([MED-20](https://linear.app/medusium/issue/MED-20)).
  Правило проверяет группу, а не приложение, активность сессии или выбранный
  интерфейс. Например, переключение Wi-Fi действует глобально.

| Операция клиента (код) | Вызов | Действие polkit | Решение (wheel/sudo) |
|:--|:--|:--|:--|
| линк up/down networkd (`netd_link_action`) | `networkctl up/down` | `org.freedesktop.network1.manage-links` | YES |
| Повторное применение настроек | `networkctl reconfigure` | `org.freedesktop.network1.reconfigure` | YES |
| Обновление адреса | `networkctl renew` | `org.freedesktop.network1.renew` | YES |
| Перечитывание конфигурации | `networkctl reload` | `org.freedesktop.network1.reload` | YES |
| flush DNS (`flush_dns`) | `resolvectl flush-caches` / `systemd-resolve --flush-caches` | `org.freedesktop.resolve1.flush-caches` | YES |
| Wi-Fi scan (`nm_wifi_scan`) | `nmcli device wifi list` | `org.freedesktop.NetworkManager.wifi.scan` | YES |
| Wi-Fi radio (`wifi_radio`) | `nmcli radio wifi on/off` | `org.freedesktop.NetworkManager.enable-disable-wifi` | YES |
| NM линк (`nm_link_action`) | `nmcli device connect/disconnect/reapply` | `org.freedesktop.NetworkManager.network-control` | YES |
| NM профиль add/delete (`wifi_connect` с PSK) | `nmcli connection add/delete` | действия настроек NM (в правиле отсутствуют) | `NOT_HANDLED` → политика провайдера |
| systemd-networkd start/stop/restart (`service_action`) | `systemctl start/stop/restart systemd-networkd` | `org.freedesktop.systemd1.manage-units` (`unit`=`systemd-networkd.service`, `verb`=`start`/`stop`/`restart`; обе детали обязательны) | YES только при обеих деталях; иначе `NOT_HANDLED` |
| Автозагрузка службы | `systemctl enable/disable` | `org.freedesktop.systemd1.manage-unit-files` | `NOT_HANDLED` |

Имена действий сверены с политиками systemd v262.2
([network1](https://github.com/systemd/systemd/blob/v262.2/src/network/org.freedesktop.network1.policy),
[resolve1](https://github.com/systemd/systemd/blob/v262.2/src/resolve/org.freedesktop.resolve1.policy),
[systemd1](https://github.com/systemd/systemd/blob/v262.2/src/core/org.freedesktop.systemd1.policy.in))
и [NetworkManager 1.58.0](https://github.com/NetworkManager/NetworkManager/blob/1.58.0/data/org.freedesktop.NetworkManager.policy.in).
Команда `service_action` остаётся в [диспетчере](../api/CURRENT.md), но не в UI M2.

В остальных случаях, включая iwd и отсутствие `unit` или `verb` для
`manage-units`, правило возвращает `NOT_HANDLED`. Это не системный отказ:
действует обычная политика, возможны запрос подтверждения или отказ.

### 1.5 Least privilege: текущее разделение

| Компонент | Привилегия | Что делает | Граница |
|:--|:--|:--|:--|
| Plasmoid / KCM / CLI | UID сессии | API M1 и переходные операции | Каналы секретов описаны в [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md) |
| `niti-daemon` | UID `niti` (systemd `User=niti`) | состояние (SQLite), события, polkit по операции, делегирование агенту | единственный путь к агенту; секрет не принимает и не переносит |
| `niti-system-agent` | root (systemd-юнит) | обработчики `niti_helper` и отдельное наблюдение VPN (§1.2) по D-Bus | только UID демона; группы — маршрутизация; секретные поля отклоняются; запись `cert`/`trust` (M3) отсутствует |
| `backend.py` | UID сессии | Сеть, Secret Service, запуск helper | Удаляет `NITI_SECRET_B64` из окружения helper |
| `niti-helper` | root (pkexec) | strongSwan; разовый писатель доверия в `trust-arch` | Фиксированная группа argv1 (`vpn`, `vpn-read`; `trust-dispatch` только в `trust-arch`) и проверенные идентификаторы |
| Сетевые службы | системные службы | Управление сетью по §1.4 | Отдельное правило polkit, не часть helper |

Переходный root-helper обслуживает VPN и (только в Arch-сборке `--features
trust-arch`) разовую передачу доверия демона через `trust-dispatch`;
сертификаты, ключи и метаданные доверия больше не входят в pkexec-контур.
Демон и агент уже разделены, а агент использует те же обработчики
`niti_helper` для авторизованного чтения метаданных (ADR 0004).

## 2. Что НЕ является авторизацией (проверенные факты, не объявлять выполненным)

- **Имя группы агента — не авторизация.** `handler_for`
  (`crates/niti-system-agent/src/service.rs`) маршрутизирует запрос к
  обработчику. Решение о доступе принимает проверка UID демона в `Execute`.
- **Отсутствие polkit-действия у чтения — не «безопасно по умолчанию»:**
  чтения `ListLinks`/`GetLink`/`GetCapabilities`/`GetConnectionState`/
  `ListProfiles`/`GetProfile`/`GetVersion` не авторизуются осознанно (это
  решение по операции, ADR 0002 §5), а не забытая проверка.
- **Аудит границы авторизации демона.** `niti-daemon` проверяет каждую из 12
  операций `polkit/org.niti.v1.policy` через `Authorizer::begin`. На каждый
  завершившийся вызов защищённого метода демон пытается записать одну JSON-строку
  в stderr. Само разрешение polkit не создаёт отдельной записи. Чтения без
  действия polkit не записываются. Поля записи (`crates/niti-daemon/src/audit.rs`):
  - `sender` — уникальное имя отправителя из заголовка D-Bus, `uid` — Unix UID
    по `GetConnectionUnixUser` на той же шине. Недоступные значения равны `null`.
    Это не идентификатор сеанса или приложения.
  - `action` — имя действия polkit. `object_id` — проверенный по формату
    идентификатор профиля или сертификата, если его установил обработчик, иначе
    `null`. `trusted` — запрошенное значение для `SetTrust`, иначе `null`.
  - `result` — `Denied` при отказе polkit и `AuthorizationFailed` при сбое
    проверки. В обоих случаях клиент получает `AuthRequired`. После разрешения
    `Attempt::finish` фиксирует `Success`, `Accepted`, `NotAccepted` либо имя
    варианта `NitiError`. Это результат вызова, не итог асинхронной операции.

  Тело запроса и токен операции не записываются. Ошибка вывода не меняет ответ.
  У `Authorizer::mock` по умолчанию нет приёмника. Хранение и ротация не
  гарантированы. В штатной конфигурации запись `credential.*` после разрешения
  возвращает `NotInstalled`. Строка демона не покрывает действия helper и агента
  и не заменяет журнал операций с сертификатами (§4, A-5).
- **Отдельной идентичности компонента по-прежнему нет.** polkit различает
  сессию и UID, не «апплет vs CLI vs сторонний процесс»; агент различает только
  UID демона, не клиента, от имени которого пришёл вызов. Строка аудита демона
  при наличии данных содержит имя из заголовка и UID с той же шины — это
  идентификатор соединения на шине (перераспределяемые имена `:1.x`, любой
  процесс того же UID), не идентификатор сессии и не стабильная идентичность
  компонента; запись только у polkit-защищённых вызовов через `begin`,
  best-effort (см. пункт «Аудит границы авторизации демона» выше).

## 3. Целевые требования (ТРЕБОВАНИЕ, не реализовано; реализация — roadmap)

1. **Непривилегированный `niti-daemon`** — координатор, состояние, политики;
   граница привилегий; D-Bus API версионирован (ADR 0002). Не root-процесс.
2. **`niti-system-agent`** — только привилегированные сетевые операции
   (Netlink, маршруты, юниты). Не владеет ключами/секретами.
3. **Полномочия на использование ключа** проверяет Credential Broker Sfera
   для операций `Credentials1` и `MachineKeys1`. Отдельный путь по
   [ADR 0016](../adr/0016-vpn-native-key-provider.md) допускается только для
   машинного IKEv2 с явно разрешённым внешним неэкспортируемым ключом.
   При каждом новом подключении Niti авторизует инициатора, проверяет
   машинный контур, актуальность сертификата через API Sfera и совместимость
   связки. Провайдер отдельно проверяет право изолированного движка на
   конкретный объект и назначение по политике администратора. Чтение
   каталога, импорт DER и привязка `MachineKeys1` таких прав не дают.
   После перезапуска и перед повторной аутентификацией движка требуется
   новая авторизация. Если ограничение доступа, отзыв или аудит нельзя подтвердить, Niti
   не объявляет эту возможность. Сетевой агент не получает ключей.
4. **polkit на каждой чувствительной операции границы API** — авторизация —
   часть контракта операции, а не свойство клиента (ADR 0002 §5). «Без
   пароля» — только явные, узкие действия, не общее правило.
5. **Идентичность вызывающего** — per-operation решение учитывает не только
   «активная сессия», но и компонент/роль (UI, CLI, SDK, сторонний клиент)
   там, где это требуется политикой. Как именно — предмет D-Bus-контракта и
   отдельного ADR; здесь фиксируется требование, не форма.
6. **Пользовательские vs системные секреты изолированы** (см.
   KEY_MANAGEMENT.md): пользовательский контур — Secret Service сессии;
   системный — `systemd credentials`/TPM/защищённое хранилище, независимо от
   входа. Никакого общей выдачи секретов между контурами.
7. **Переходные конструкции §4 имеют условия вывода** — до вывода они
   помечаются как отклонения от целевого запрета, никогда как соответствие.

## 4. Переходные риски авторизации и условия вывода

| # | Отклонение | Действующий контроль | Условие вывода (что должно появиться, чтобы снять) |
|:--|:--|:--|:--|
| A-1 | Пароль в окружении Python | Маршрут импорта снят (MED-12). `wifi_connect` и `vpn_save` отклоняют `NITI_SECRET_B64` до обращения к провайдеру. Для Wi-Fi применяется stdin | Проверка переноса и отказа от старых файлов (ADR 0005, M4) |
| A-2 | Общий root-helper | Для API действуют демон и агент с проверкой UID; `org.niti.TrustStore1` читает кандидатов только для UID демона | Контроль доступа к ключам по §3 п. 3, разовый писатель доверия по ADR 0013, вывод остальных вызовов pkexec (M3–M5) |
| A-3 | Чтения helper без пароля | Три группы `*-read` отдают метаданные, диагностика требует действия `vpn` | Вывод политик M0 после приёмки замены |
| A-4 | Сетевые права группы без привязки к клиенту и интерфейсу | Точные действия по §1.4, для юнита проверяется также операция | После перехода на авторизацию операций API снять прямые разрешения переходного клиента |
| A-5 | Нет гарантированного журнала операций | Демон фиксирует исход вызова (§2), но не обеспечивает хранение | Журнал на границе авторизации: UID/сессия, действие, идентификатор объекта, результат. Для сертификатов обязателен ([TARGET.md](../architecture/TARGET.md) §3.5/§8, §12). Журнал strongSwan его не заменяет |

## 5. Проверяемые ожидания (что подтверждается из репозитория)

- `polkit/org.niti.v1.policy` содержит 13 действий `org.niti.v1.*` с уровнями
  из §1.2 (12 из M1 и `org.niti.v1.diagnostics.read`; состав — в §1.2). У них
  нет `exec.path` или `exec.argv1`.
- `polkit/org.kde.niti.helper.policy`: ровно шесть действий; у двух write
  (`vpn`, `cert`) — `auth_admin_keep`, у `trust` — `auth_admin`; у трёх read —
  `allow_active yes`; `allow_any`/`allow_inactive` = `no` везде; каждое действие
  несёт `exec.path` и `argv1`; записей `network`/`network-read`/`vpn-diagnostics`
  нет.
- `tests/polkit.test.mjs` исполняет `10-plasma-niti.rules` на фикстурах
  ролей и действий. `tests/test_polkit.py` сверяет команды `service_action`
  на заглушке с юнитом и операциями из общей фикстуры `tests/polkit-actions.json`.
- `helper/src/main.rs` принимает две переходные группы argv1 (`vpn`,
  `vpn-read`) в обычной сборке и `trust-dispatch` (действие `trust_dispatch`)
  только при `--features trust-arch`; снятые группы `cert`/`cert-read`/`trust`/
  `trust-read` дают `InvalidRequest`. Тело — stdin JSON; ответ — stdout JSON;
  один процесс на запрос.
- `crates/niti-system-agent/src/service.rs` проверяет UID, отклоняет
  секретные поля и выбирает обработчик из групп агента; маршрутизация чтения
  метаданных `cert-read`/`trust-read` остаётся (авторизация — UID демона),
  запись `cert`/`trust` отклоняется даже для UID демона.
- `crates/niti-daemon/src/other.rs` направляет `ListCredentials` и
  `ListTrustAnchors` через агентский `cert-read list`/`trust-read list`;
  `Credential.SetTrust` при наличии исполнителя (только `trust-arch`) передаёт
  разовый запрос писателю `trust-dispatch`, иначе `NotInstalled`.
- `crates/niti-daemon/tests/polkit_live.rs` перечисляет 13 действий
  `org.niti.v1.*` и fail-closed для неизвестного; без `bwrap`/`dbus-daemon`
  /`busctl`/`polkitd` он делает capability-skip — такой прогон **не** является
  живым подтверждением политики. Несетевых действий M2 в нём нет: M2 вызывает
  действия M1.
- `crates/niti-system-agent/src/trust_store_main.rs`: read-only
  `org.niti.TrustStore1`, авторизация — только UID демона `niti`; записи нет.
- `backend.py`: `run_helper` — единственный путь к helper; фильтрация
  `NITI_SECRET_B64` из env порождённого процесса; `HELPER_GROUPS` содержит
  только оставшиеся переходные группы (`vpn`, `vpn-read`); `vpn diagnostics`
  идёт группой `vpn`. Обработчики `cert_import`/`cert_delete`/`certs_list`/
  `trust_list`/`trust_add`/`trust_remove` и вызовы снятых групп удалены.
- `sfera/client.cpp` (TrustPanel) вызывает `org.niti.v1.Credential.SetTrust`
  (подпись sbs: `id`, `trusted`, токен операции); действие polkit
  `org.niti.v1.credential.trust`. Старый Certificates & Trust KCM
  (`kcm_certificates`) в пакет не входит, исходник сохранён для справки.
- Проверки аудита на приватной шине описаны в
  [TESTING.md §2.5](../development/TESTING.md#25-polkit-авторизация).
  Наличие проверок не подтверждает их прохождение или хранение журнала.
