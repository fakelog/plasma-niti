# Авторизация: polkit по операции на API, pkexec-группы helper-контура, идентичность вызывающего

Нормативный документ правил авторизации Niti. Источник истины для
**действующего** поведения — код и действующие файлы политик
(`polkit/org.niti.v1.policy`, `polkit/org.kde.niti.helper.policy`,
`10-plasma-niti.rules`, `helper/src/main.rs`, `helper/src/vpn.rs`,
`crates/niti-daemon/src/authorization.rs`,
`crates/niti-system-agent/src/service.rs`,
`package/contents/scripts/backend.py`,
`crates/niti-daemon/src/bin/niti-network/main.rs`,
`package/plugin/niticlient.cpp` (`adapterCommand`)).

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
безопасного переключения на `SetTrust` — [ADR 0013](https://linear.app/medusium/document/adr-0013-razovoe-povyshenie-prav-dlya-zapisi-sistemnogo-doveriya-4465e76500ae).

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
  UI -->|"Восемь сетевых команд"| NN["/usr/lib/niti/niti-network"]
  NN -->|"Ethernet.Reconfigure и пользовательский PSK NetworkManager"| D
  NN -->|"D-Bus и Unix-сокет, без pkexec"| N["Сетевые службы"]
  N -->|"системные polkit-действия §1.4"| PK
  UI -->|"VPN / open_settings"| BE["backend.py"]
  C["Sfera TrustPanel"] -->|"SetTrust"| D
  D -->|"Launch"| L["niti-trust-session"]
  L -->|"trust-dispatch"| H
  BE -->|"Группа argv1"| H["pkexec niti-helper"]
```

Сохранённый PSK из Secret Service читает сеансовый брокер `niti-user-session`,
а не сетевой адаптер или `backend.py`.

Маршрут восьми сетевых команд (`network_status`, `wifi_scan`, `wifi_connect`,
`wifi_disconnect`, `wifi_radio`, `link_action`, `flush_dns`, `service_action`)
в M2 разбирает Qt-клиент (`NitiClient::adapterCommand`) и запускает
непривилегированный Rust-бинарник `/usr/lib/niti/niti-network`
(`crates/niti-daemon/src/bin/niti-network/main.rs`, один процесс на запрос,
UID сессии, без `pkexec` и без root). Провайдерные вызовы (D-Bus NM/systemd/iwd,
Unix-сокет `io.systemd.Network`) идут внутри него; возникающие при этом
системные polkit-действия из §1.4 по-прежнему матчит `10-plasma-niti.rules`.
`backend.py` вызывает `pkexec niti-helper` только для VPN (группы `vpn`/`vpn-read`).
Команда `open_settings` не требует helper. Совместимый CLI передаёт сетевые
команды `niti-network`. Для `status`/`get_status` он добавляет к снимку интерфейсов
результат `vpn_summary()`; сам `network_status` к VPN не обращается.

### 1.2 Действующая polkit-политика API

В `polkit/org.niti.v1.policy` 15 поставляемых действий: 12 действий M1,
`org.niti.v1.diagnostics.read`, `org.niti.v1.connection.reconfigure` и
`org.niti.v1.connection.transfer-ownership`. У одиннадцати
`allow_active=auth_admin_keep`, у `org.niti.v1.credential.trust`,
`org.niti.v1.connection.reconfigure`, `org.niti.v1.connection.transfer-ownership`
и `org.niti.v1.diagnostics.read` —
`auth_admin` (подтверждение администратора на каждый вызов, не сохраняется
между вызовами); `allow_any=no`, `allow_inactive=no`.
Клиент M2 вызывает действия `profile.save`, `profile.delete`,
`profile.connect` и `profile.disconnect`. Чтение через `ListLinks`,
`ListProfiles` и `ListCredentials` не требует отдельного действия polkit.
Запись сертификатов и секреты остаются за пределами M2 (секреты — контур
§9 PUBLIC_API, не polkit-граница политики); запись доверия
(`Credential.SetTrust`) авторизуется действием
`org.niti.v1.credential.trust` и в Arch-сборке `--features trust-arch`
выполняется единственным писателем `pkexec niti-helper trust-dispatch`
(ADR 0013); без feature метод остаётся `NotInstalled`.

Политика Ethernet — контракт [MED-25](https://linear.app/medusium/issue/MED-25)
(PUBLIC_API §5.10, EVENTS §3.6, ERRORS §2): `GetPolicy` читает сохранённое желаемое
состояние без polkit (корректный отсутствующий scope — `NotFound`, некорректный —
`InvalidArg`), `SetPolicy` авторизуется `org.niti.v1.policy.set` до валидации и
при повторе; резервирование/переход (не живая подписка) — `Conflict`; квитанция и
желаемое изменение атомарны; событие — только при зафиксированном изменении
желаемого состояния, владение его не определяет; движок не пишет без
подтверждённого владения и не выполняет фоновых привилегированных действий;
исполнение — только per-call авторизованный `Ethernet.TransferOwnership` (§1.2
ниже, PUBLIC_API §5.9), сверяемый с подготовленным назначением; политика не
предварительное условие для устаревших клиентов; ADR 0023 не меняется.

Для [Ethernet.Reconfigure](../api/PUBLIC_API.md#ethernet-reconfigure) демон
проверяет `org.niti.v1.connection.reconfigure` по отправителю каждого вызова.
Разрешение не передаётся конкурентному запросу и не заменяет проверку
владельца интерфейса.

Для [Ethernet.TransferOwnership](../api/PUBLIC_API.md#ethernet-transfer) демон
отдельно проверяет `org.niti.v1.connection.transfer-ownership` по отправителю
каждого вызова, без сохранения подтверждения между вызовами. Исходный и целевой
провайдеры должны быть разными значениями; исходный сверяется с подтверждённым
владельцем до и после авторизации, целевой — с назначением администратора.
Разрешение не заменяет проверку владельца. Внутренние методы
`StageEthernetTransfer` и `FinishEthernetTransfer` требуют системного
режима агента, UID демона и фактического владения именем `org.niti.v1`
отправителем. Восстановление использует сохранённое решение и снимок
агента, а не новые параметры от публичного клиента. Повторное применение
настроек и передача не разрешают друг друга. Допустимые изменения
ограничены [ADR 0023](https://linear.app/medusium/document/adr-0023-tranzakcionnaya-peredacha-podgotovlennogo-ethernet-3b3d09cd912e).
В рамках этого решения [ADR 0024](https://linear.app/medusium/document/adr-0024-podtverzhdenie-selektora-networkd-pri-peredache-ethernet-3fc5926d4d47)
допускает внутренний `Link.Reconfigure` только для подтверждения записи
селектора или её компенсации на проверенном объекте networkd. Это не
разрешение клиенту вызвать `Ethernet.Reconfigure` или выбрать иной объект.

Для [Profile.ObserveVpn](../api/PUBLIC_API.md#vpn-observation) в рабочем дереве
демон отдельно проверяет `org.niti.v1.profile.observe` для отправителя и
фиксирует итог в аудите. Это действие не входит в 15 действий поставляемой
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
  интерфейс. Например, переключение Wi-Fi действует глобально. Восемь сетевых
  команд клиент (`NitiClient::adapterCommand`) выполняет нативным
  непривилегированным `/usr/lib/niti/niti-network` (UID сессии, один процесс
  на запрос, без `pkexec`); правило матчит возникающие при этом системные
  polkit-действия, а не бинарник клиента. `backend.py` остаётся только для
  VPN-операций и `open_settings` (группы `vpn`/`vpn-read`/`trust-dispatch`
  `pkexec niti-helper`).

| Операция клиента (код) | Вызов | Действие polkit | Решение (wheel/sudo) |
|:--|:--|:--|:--|
| линк up/down networkd (`link_action up/down`) | `niti-network link_action up/down <имя> <привязка>` (привязка владения из текущего статуса обязательна и перепроверяется до мутации; NM: D-Bus `ActivateConnection`/`Disconnect`; networkd: Unix-сокет `io.systemd.Network`) | `org.freedesktop.network1.manage-links` | YES |
| Повторное применение настроек networkd | `niti-network link_action reconfigure <имя> <привязка>` (`Link.Reconfigure`; для Ethernet сначала авторизация `Ethernet.Reconfigure` у Niti) | `org.freedesktop.network1.reconfigure` | YES |
| Обновление адреса | `niti-network link_action renew <имя> <привязка>` (networkd `org.freedesktop.network1.Link.Renew`, D-Bus) | `org.freedesktop.network1.renew` | YES |
| Перечитывание конфигурации | `niti-network service_action reload` (networkd `org.freedesktop.network1.Manager.Reload`, D-Bus) | `org.freedesktop.network1.reload` | YES |
| flush DNS (`flush_dns`) | `niti-network flush_dns` (`org.freedesktop.resolve1.Manager.FlushCaches`, D-Bus) | `org.freedesktop.resolve1.flush-caches` | YES |
| Wi-Fi scan (`wifi_scan`) | `niti-network wifi_scan [iface]` (NM/iwd scan, D-Bus) | `org.freedesktop.NetworkManager.wifi.scan` (только NM-скан; iwd-скан не матчит NM-действие → `NOT_HANDLED`) | YES (NM) |
| Wi-Fi radio (`wifi_radio`) | `niti-network wifi_radio on/off [iface]` (NM radio, D-Bus) | `org.freedesktop.NetworkManager.enable-disable-wifi` | YES |
| NM линк (`link_action` на NM) | `niti-network link_action connect/disconnect/reconfigure <имя> <привязка>` (D-Bus `ActivateConnection`/`Disconnect`/`Reapply`; для Ethernet `reconfigure` через демон Niti) | `org.freedesktop.NetworkManager.network-control` | YES |
| Wi-Fi подключение (`wifi_connect`) | `niti-network wifi_connect <ssid> <iface> [--stdin]`: открытая сеть NM — совместимый профиль или `AddAndActivateConnection2` с временным профилем; PSK NM — авторизованный FD и сеансовый брокер; iwd — временный агент | `org.freedesktop.NetworkManager.network-control` при активации NM; iwd не использует это действие | YES (NM) / `NOT_HANDLED` (iwd) → политика провайдера |
| systemd-networkd start/stop/restart (`service_action start/stop/restart`) | `niti-network service_action start/stop/restart` (поддержка только в диспетчере `niti-network`, вызывающего из UI M2 нет; systemd `org.freedesktop.systemd1.Manager.StartUnit`/`StopUnit`/`RestartUnit`, D-Bus) | `org.freedesktop.systemd1.manage-units` (`unit`=`systemd-networkd.service`, `verb`=`start`/`stop`/`restart`; обе детали обязательны) | YES только при обеих деталях; иначе `NOT_HANDLED` |
| Автозагрузка службы (`service_action enable/disable`) | `niti-network service_action enable/disable` (поддержка только в диспетчере, вызывающего из UI M2 нет; systemd `EnableUnitFiles`/`DisableUnitFiles`, D-Bus) | `org.freedesktop.systemd1.manage-unit-files` | `NOT_HANDLED` |

Имена действий сверены с политиками systemd v262.2
([network1](https://github.com/systemd/systemd/blob/v262.2/src/network/org.freedesktop.network1.policy),
[resolve1](https://github.com/systemd/systemd/blob/v262.2/src/resolve/org.freedesktop.resolve1.policy),
[systemd1](https://github.com/systemd/systemd/blob/v262.2/src/core/org.freedesktop.systemd1.policy.in))
и [NetworkManager 1.58.0](https://github.com/NetworkManager/NetworkManager/blob/1.58.0/data/org.freedesktop.NetworkManager.policy.in).
Диспетчер Qt поддерживает `service_action`, но UI M2 её не вызывает.

В остальных случаях, включая iwd и отсутствие `unit` или `verb` для
`manage-units`, правило возвращает `NOT_HANDLED`. Это не системный отказ:
действует обычная политика, возможны запрос подтверждения или отказ.

### 1.5 Least privilege: текущее разделение

| Компонент | Привилегия | Что делает | Граница |
|:--|:--|:--|:--|
| Plasmoid / KCM / CLI | UID сессии | API M1 и переходные операции | Каналы секретов описаны в [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md) |
| `niti-daemon` | UID `niti` (systemd `User=niti`) | состояние (SQLite), события, polkit по операции, делегирование агенту | единственный путь к агенту; секрет не принимает и не переносит |
| `niti-system-agent` | root (systemd-юнит) | обработчики `niti_helper`, наблюдение VPN и повторное применение конфигурации Ethernet (§1.2) по D-Bus | только UID демона; группы — маршрутизация; секретные поля отклоняются; запись `cert`/`trust` (M3) отсутствует |
| `niti-network` | UID сессии (один процесс на запрос), без `pkexec`, не root | восемь сетевых команд через D-Bus NM/systemd/iwd и Unix-сокет networkd; PSK Wi-Fi — stdin/fd, `NITI_SECRET_B64` отклоняется | непривилегированный процесс клиента; системные polkit-действия §1.4 возникают из его D-Bus/socket-вызовов и матчатся `10-plasma-niti.rules`; не путь к `niti-helper` и не источник секретов |
| `backend.py` | UID сессии | VPN-операции через `run_helper` (`pkexec niti-helper`, группы `vpn`/`vpn-read`) и `open_settings` (без helper) | единственный путь к helper — `pkexec` (группы `vpn`/`vpn-read`); `trust-dispatch` — группа `niti-helper`, не маршрута `backend.py`; доступа к Secret Service и к `niti-helper` группе trust в оставшемся маршруте нет; сетевые команды M2 клиент ведёт в `niti-network`, не сюда |
| `niti-helper` | root (pkexec) | strongSwan; разовый писатель доверия в `trust-arch` | Фиксированная группа argv1 (`vpn`, `vpn-read`; `trust-dispatch` только в `trust-arch`) и проверенные идентификаторы |
| Сетевые службы | системные службы | Управление сетью по §1.4 | Отдельное правило polkit, не часть helper |

`org.niti.SystemAgent1.ReconfigureEthernet` — отдельный метод, не группа
`Execute`. Проверив UID демона, агент независимо сверяет назначение и
[владение интерфейсом](../architecture/PROVIDER_CONTRACTS.md#ethernet-transfer)
у обеих служб. Клиент не задаёт путь объекта или произвольную команду.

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
- **Аудит границы авторизации демона.** `niti-daemon` проверяет каждую из 15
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
- **Неподтверждённое владение не инициирует запись (MED-25).** Отсутствие подтверждённого владельца интерфейса в снимке `ethernet_ownership` не инициирует движком запись, резервирование или передачу владения; на `PolicyChanged` это не влияет (EVENTS §3.6). Сравнение желаемого назначения с подтверждённым владельцем — чтение, не привилегия.
- **`policy.set` — не разрешение на исполнение.** Разрешение
  `org.niti.v1.policy.set` авторизует `Policy.SetPolicy` (до валидации, в том
  числе при повторе) и ничего более: никакого фонового выполнения, никакой
  автоматической передачи владения, никакого изменения staged-конфигурации.
  Исполнение — только отдельный per-call авторизованный
  `Ethernet.TransferOwnership`, сверяемый с подготовленным назначением
  (PUBLIC_API §5.9/§5.10). Разрешение `policy.set` не является предварительным
  условием: `TransferOwnership` без `SetPolicy` допустим (устаревшие клиенты).
- **Подписка и сравнение — не привилегия.** Подписка `watch_policy` — один раз на область: при первом `watch_policy` для неё (в том числе новая область, не только при перезапуске), при старте и после перезапуска; уведомления будят сравнение, подписка не переустанавливается. Polkit не требуется, права записи не даёт; событие публикует только зафиксированное изменение желаемого состояния.
- **Квитанция — не событие и не передача.** Персистентная квитанция
  `SetPolicy` и изменение желаемого состояния атомарны (PUBLIC_API §5.10);
  `PolicyChanged` не подтверждает успех `TransferOwnership` и не порождает
  `OwnershipChanged` (EVENTS §3.5/§3.6).

## 3. Целевые требования (ТРЕБОВАНИЕ, не реализовано; реализация — roadmap)

1. **Непривилегированный `niti-daemon`** — координатор, состояние, политики;
   граница привилегий; D-Bus API версионирован (ADR 0002). Не root-процесс.
2. **`niti-system-agent`** — только привилегированные сетевые операции
   (Netlink, маршруты, юниты). Не владеет ключами/секретами.
3. **Полномочия на использование ключа** проверяет Credential Broker Sfera
   для операций `Credentials1` и `MachineKeys1`. Отдельный путь по
   [ADR 0016](https://linear.app/medusium/document/adr-0016-sfera-i-shtatnyj-dostup-vpn-dvizhka-k-vneshnemu-klyuchu-4cc3bde13254) допускается только для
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

- `polkit/org.niti.v1.policy` содержит 15 действий `org.niti.v1.*` с уровнями
  из §1.2 (12 из M1, `org.niti.v1.diagnostics.read`,
  `org.niti.v1.connection.reconfigure` и
  `org.niti.v1.connection.transfer-ownership`; состав — в §1.2). У них
  нет `exec.path` или `exec.argv1`.
- `polkit/org.kde.niti.helper.policy`: ровно шесть действий; у двух write
  (`vpn`, `cert`) — `auth_admin_keep`, у `trust` — `auth_admin`; у трёх read —
  `allow_active yes`; `allow_any`/`allow_inactive` = `no` везде; каждое действие
  несёт `exec.path` и `argv1`; записей `network`/`network-read`/`vpn-diagnostics`
  нет.
- `tests/polkit.test.mjs` исполняет `10-plasma-niti.rules` на фикстурах
  ролей и действий. `tests/test_polkit.py` проверяет XML политик. Вызовы
  `service_action` и `flush_dns` на отдельной шине проверяет
  `crates/niti-daemon/src/bin/niti-network/actions/tests.rs`; юнит и операции
  берутся из общей фикстуры `tests/polkit-actions.json`.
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
- `crates/niti-daemon/tests/polkit_live.rs` перечисляет 15 действий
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
- Sfera TrustPanel (отдельный проект `/home/fakelog/Проекты/Sfera`) вызывает `org.niti.v1.Credential.SetTrust`
  (подпись sbs: `id`, `trusted`, токен операции); действие polkit
  `org.niti.v1.credential.trust`. Старый Certificates & Trust KCM
  (`kcm_certificates`) в пакет не входит, исходник сохранён для справки.
- Проверки аудита на приватной шине описаны в
  [TESTING.md §2.5](../development/TESTING.md#25-polkit-авторизация).
  Наличие проверок не подтверждает их прохождение или хранение журнала.
