# Текущие интерфейсы (CURRENT)

Статус — **текущее и переходное**. [M2](../README.md#linear)
использует [интерфейсы M1](PUBLIC_API.md) без новых публичных методов.
Апплет и Network & VPN KCM читают `ListProfiles`, `ListLinks` и
`ListCredentials(personal|ca)`. [Сигналы](EVENTS.md) вызывают повторное чтение.
Состояние профиля берётся по `profile_id` из `vpn-profile`. Данные переходного
`vpn_status` дополняют сведения о службе и профилях вне каталога демона.
Запись профиля Niti проходит по `org.niti.v1.Profile`, отказ не повторяется
через helper. Диагностика и управление старыми профилями остаются переходными.
Клиентские сценарии подтверждены изолированными проверками M2.

## 0. Границы

`backend.py` обрабатывает одну команду за процесс. Внутренний протокол
[niti-helper](../../helper/PROTOCOL.md) не является публичным API.
Внутри графического клиента `state` нормализуется к `Connected`,
`Connecting` или `Disconnected`. Поля `provider_state` и `provider_id` описывают
исходное состояние и владельца. При конфликте запись запрещена.

## 1. CLI `backend.py` — диспетчер команд

Вызывается с аргументами; одна команда на процесс; результат — JSON на stdout.
Команды диспетчеризуются по `sys.argv[1]`. Поведение подтверждено кодом
(`main()`, `package/contents/scripts/backend.py`).

### 1.1. Команды (текущий набор)

| Команда | Аргументы | Что делает | Источник |
|:--|:--|:--|:--|
| `status` / `get_status` / без аргумента | — | статус бэкенда + `vpn_summary` | `main()` |
| `network_status` | — | состояние интерфейсов без запроса VPN | `Network.status` |
| `wifi_scan` | `[iface]` | список сетей с именем интерфейса | `Network.scan` |
| `wifi_connect` | `ssid [iface]` | для Plasma пароль в stdin при флаге `--stdin` после iface, запасной источник — Secret Service | `Network.connect` |
| `wifi_disconnect` | `[iface]` | отключение от станции | `Network.disconnect` |
| `wifi_radio` | `on/off [iface]` | глобально через NetworkManager; выбран другой провайдер — `radio_unavailable`, другой Wi-Fi-интерфейс вне управления NM — `owner_conflict`, неизвестен тип другого линка networkd (кроме `lo`) — `owner_unknown` | `Network.radio` |
| `link_action` | `action link` | `up` / `down` / `reconfigure` / `renew`; для NetworkManager `renew` возвращает `renew_unsupported` | `Network.link_action` |
| `service_action` | `start\|stop\|...` | `systemctl`/`networkctl reload` для `systemd-networkd` | `service_action` |
| `vpn_status` | — | `vpn_status` (profiles/sas/service) | `vpn_status` |
| `vpn_save` | stdin JSON | `run_helper("vpn","save")`; `NITI_SECRET_B64` и секретные поля запрещены | `vpn_save` |
| `vpn_delete` | `profile_id` | удаление профиля | `vpn_delete` |
| `vpn_connect` | `profile_id` | запуск соединения | `vpn_connect` |
| `vpn_disconnect` | `profile_id` | завершение соединения | `vpn_disconnect` |
| `vpn_diagnostics` | `profile_id` | последние записи журнала | `vpn_diagnostics` |
| `open_settings` | `[kcm_id]` | запускает `systemsettings`/`kcmshell6` | `open_settings` |
| `flush_dns` | — | `resolvectl flush-caches` / `systemd-resolve` | `flush_dns` |

Всё остальное — `{"error": "Unknown command ..."}` (ветка `else` в `main()`).

**`wifi_connect` через iwd и networkd.** Пока [происхождение аренды](../development/TESTING.md#28-plasma-совместимость)
нельзя подтвердить, этот маршрут не возвращает `success: true` и backend
не сохраняет PSK в Secret Service. При готовом IPv4 непустой `DHCPv4Client.State`
даёт `dhcp_unconfirmed`, отсутствие интерфейса, свойства или пригодного
значения — `dhcp_status_unavailable`. Дедлайн опроса IPv4 — 30 с
(`ip_configuration_timeout`); синхронные запросы к провайдерам могут
завершиться позже. `AdministrativeState=failed` означает
`ip_configuration_failed`, потеря ассоциации — `association_lost`.
Ни один из этих кодов не означает DHCPNAK. Команда не отменяет ассоциацию:
`network_status` может независимо показать готовый линк.

### 1.2. Границы диспетчера (факты из кода)

- **Однократность.** Один вызов — одна команда — один JSON-ответ. Нет
  сессии, подписки, потока событий. Реактивность UI на стороне клиента.
- **Секреты.** `backend.py` отклоняет присутствие `NITI_SECRET_B64` для
  сохранений Wi-Fi и VPN — до записи, пустое значение тоже. Пароль Wi-Fi
  приходит через stdin (`wifi_connect --stdin`) или Secret Service
  (`niti_secrets`); env-канал для сохранений не используется. `vpn_save` и
  helper отклоняют секретные поля из [протокола](../../helper/PROTOCOL.md) до записи,
  включая пустые; файлы секретов не пишутся, не читаются и не удаляются.
  Переходный env-канал Certificates & Trust KCM снят вместе с KCM (в пакет
  не входит); исключение A-1 закрыто. `run_helper`
  фильтрует окружение перед вызовом helper,
  который получает тело запроса как JSON через stdin.
- **`service_action`.** Команда остаётся в диспетчере для
  `systemctl`/`networkctl reload` переходного маршрута; клиенты M2 её не
  вызывают, поэтому действий в UI для неё нет.
- **Идентификаторы.** Текущие правила валидации кода — `valid_profile_id`
  (`valid_profile_id` → `paths.check_id`) и `_CERT_ID_RE`; контрактные имена (`profile_id`,
  `credential_id`, `link_name`, `operation_id`) и их определения — один раз
  в [PUBLIC_API.md](PUBLIC_API.md) §3, на них ссылка из §5 (п.3), не повторяются.
- **Владение интерфейсом.** `Snapshot.owner` в `niti/network.py` проверяет
  ответы служб перед вызовом провайдера. Правила приведены в
  [текущей архитектуре](../architecture/CURRENT.md) §4 (ADR 0008).
- **Авторизация — вне процесса.** helper вызывается только через `pkexec`
  (группы `HELPER_GROUPS` — `vpn`/`vpn-read`; переходные `cert`/`cert-read`/`trust`/`trust-read`
  сняты вместе с обработчиками, MED-12); действие выбирается по `argv1` из
  оставшихся переходных polkit-действий (`org.kde.niti.vpn` `auth_admin_keep`,
  `org.kde.niti.vpn.read` `allow_active=yes`; в Arch-сборке у разового
  `trust-dispatch` своё `org.kde.niti.trust` `auth_admin`), каждое с
  `exec.path` и `exec.argv1`. Чтение (`vpn-read`) —
  `allow_active=yes` (любая активная сессия, без пароля); запись группы
  `vpn` — `auth_admin_keep`; `allow_any`/`allow_inactive=no`
  везде. Чтение закрытых
  ключей и профилей в действующей установке доступно root-процессу helper
  (каталоги `/etc/swanctl/x509`, `/etc/swanctl/private` недоступны
  пользователю): листинги возвращают метаданные, не материал ключей, и
  доступны активной сессии без пароля (`allow_active=yes`) — свойство текущей установки, не
  целевая модель авторизации (целевое — polkit на каждой чувствительной
  операции, ADR 0004; явное per-operation решение для чтений — ADR 0002 §5,
  переходное исключение A-3 в `security/AUTHORIZATION.md`).
- **Ответ helper.** `run_helper` различает успех и ошибку по
  [формату helper](../../helper/PROTOCOL.md#формат). Некорректный ответ даёт
  `failed` без копирования `detail` или stderr и без заполнения кэша.
  Коды `pkexec` 126/127 дают `auth_required` независимо от stdout.
- **Кэш отказа.** `not_installed` от helper кэшируется в `_helper_state`
  и дальше отвечается из кэша без порождения `pkexec` на каждое чтение в рамках процесса —
  деталь текущей реализации, не обещание поведения.

### 1.3. Форма ответа (текущая)

```json
{"success": true, ...}        // команды сети
{"ok": true, "data": {...}}   // путь helper (vpn)
{"ok": false, "error": "...", "detail": "..."}   // ошибка (см. ERRORS.md-маппинг)
{"error": "Unknown command ..."}                 // диспетчер
```

Форма не стабильна: это форма текущего кода, не контракт. Целевая форма —
в [PUBLIC_API.md](PUBLIC_API.md) (D-Bus) и [ERRORS.md](ERRORS.md) (имена).

## 2. Внутренний протокол `niti-helper`

Коды ошибок, запрещённые поля и права polkit определены в
[`helper/PROTOCOL.md`](../../helper/PROTOCOL.md). Этот раздел фиксирует только то, как диспетчер вызывает
helper (§2.1), и правила маппинга его кодов в целевое пространство —
[ERRORS.md](ERRORS.md) §3;
сами коды здесь не повторяются.

```text
pkexec /usr/lib/niti/niti-helper <group>   # один процесс на запрос
stdin  = {"action": "...", "payload": {...}}
stdout = {"ok": true, "data": {...}} | {"ok": false, "error": "...", "detail": "..."}
```

Группа выбирается из фиксированного набора `HELPER_GROUPS`
(`vpn`, `vpn-read`); снятые `cert`/`cert-read`/`trust`/`trust-read` дают
`ValueError` до вызова. Действующие права оставшихся действий
(`allow_active=yes` у `vpn-read`, `auth_admin_keep` у записи `vpn`) —
`security/AUTHORIZATION.md` §1.2; живой источник таблицы — `helper/PROTOCOL.md`
(ссылка, не копия). Закрытые ключи командами чтения не возвращаются. Целевая модель авторизации —
polkit на каждой чувствительной операции границы API (ADR 0004), не свойство
текущей установки.

## 3. Что не является текущим публичным API (явно)

- CLI `backend.py` — **не** публичный API Niti. Это переходный клиентский
  транспорт текущей реализации (до M6/ADR 0006). Целевой принцип —
  «API-first вместо запуска CLI из UI» (ADR 0002, раздел «Рассмотренные
  альтернативы»).
- `niti-helper` — внутренний контракт текущей реализации, не стабильный
  публичный API. Заменяется версионированным D-Bus API по мере реализации
  (ADR 0002, ADR 0006).
- Набор команд, форм ответов и кодов ошибок выше — снимок кода на дату
  раздела, не обещание совместимости.

## 4. Связь с целевыми контрактами

| Текущее (этот файл) | Целевое | Где определено |
|:--|:--|:--|
| команды `vpn_*`/`cert_*`/`trust_*` | методы версионированных D-Bus-интерфейсов | [PUBLIC_API.md](PUBLIC_API.md) |
| `status`/`wifi_scan`/`link_action` | методы + query-состояние State Manager | [PUBLIC_API.md](PUBLIC_API.md) |
| сигналы M1 и повторное чтение | сигналы `org.niti.v1.Connection`, replay/reconciliation | [EVENTS.md](EVENTS.md) |
| действующие коды `helper` (каталог — только [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md)) | стабильное пространство `org.niti.error.*`, маппинг — правило §3, не копия каталога | [ERRORS.md](ERRORS.md) §3 |
| присутствие `NITI_SECRET_B64` отклоняется для сохранений Wi-Fi/VPN; пароль Wi-Fi — stdin или Secret Service | секрет не в ответах/событиях/журналах; файлы секретов не пишутся, `--load-creds` не вызывается | [PUBLIC_API.md](PUBLIC_API.md), ADR 0005 |
| `Snapshot.owner` (выбор на интерфейс) | Provider Registry + capabilities, «объявлено vs реализовано» | ADR 0003 |

Переходное устройство (CLI + helper до переноса на Rust) — не предмет этого
раздела; условия замены/вывода фиксирует `../architecture/CURRENT.md#transition`.

## 5. Внутренняя граница машинных секретов

Контракт [MED-126](https://linear.app/medusium/issue/MED-126) для изолированного
брокера, не публичный метод `Secret` и не объявление установленной службы.
Объект `/org/niti/MachineSecret1` на уникальном имени брокера принимает
`org.niti.MachineSecret1.Apply(t slot, s operation_id) → ()`. Номер допуска
выдаёт брокер, он не переиспользуется в пределах соединения. Выбор ссылки,
назначения и обработчика остаётся за машинной политикой вне этого вызова.

Допуск одноразовый. Проверяются отправитель из заголовка, UID, непрерывное
владение `org.niti.v1` и идентификатор операции. Несовпадение отправителя
или операции не расходует чужой допуск. Отзыв, повтор и отсутствие допуска
дают `org.niti.MachineSecret1.Error.Denied`, ошибка чтения или применения —
`org.niti.MachineSecret1.Error.Unavailable`. Ответ не содержит данных
провайдера. Потеря ответа не разрешает повторное применение.

## 6. Внутренняя граница пользовательских секретов

`org.niti.UserSecret1.Open(t slot, s operation_id) → h` на объекте
`/org/niti/UserSecret1` возвращает только записывающий конец канала.
Это внутренний интерфейс [MED-127](https://linear.app/medusium/issue/MED-127)
на уникальном имени процесса сессии, не публичный `Secret.AuthorizeSecret`.
Инициатор, назначение, получатель и срок определены до вызова локальной
политикой брокера. Через `Open` нельзя зарегистрировать операцию, выбрать
хранилище или получить сохранённый пароль.

Вызов разрешён только владельцу `org.niti.v1` с настроенным UID на той же
шине. Чужое соединение и подмена операции не расходуют допуск. Повтор,
отзыв, несовпадение сессии и потеря имени дают
`org.niti.UserSecret1.Error.Denied`, недоступность канала —
`org.niti.UserSecret1.Error.Unavailable`. Потеря имени после выдачи fd
отзывает незавершённый канал. Успешный ответ не подтверждает подключение.

Для Wi-Fi PSK локальная политика пользовательского брокера привязывает
к допуску UUID профиля, SSID, путь устройства и ожидаемый UID NetworkManager
до публикации номера слота. После `Open` брокер передаёт политике уникальное
имя провайдера, путь профиля и устройство для проверки исключительного
владения. Только после разрешения он регистрирует одноразовый `SecretAgent`
и вызывает `ActivateConnection` на том же выделенном соединении. Путь
активного подключения берётся из ответа NetworkManager, не от клиента.
Ожидание `Open` и регистрации не продлевает срок канала. Выбор владельца
интерфейса остаётся обязанностью политики демона.

### 6.1. Управление сеансовой операцией Wi-Fi

Внутренний интерфейс `org.niti.UserWifi1` по пути `/org/niti/UserWifi1`
на соединении `org.niti.UserSecret1.u<uid>` предназначен только для текущего
владельца `org.niti.v1` с UID службы `niti`. Демон обязан проверить UID
владельца сеансового имени и сеанс инициатора, обращаться по уникальному
имени, авторизовать операцию и удерживать исключительное владение устройством
по ADR 0008 до завершения. Номер слота не является полномочием.

- `Prepare(s operation_id, s initiator, s uuid, s ssid, o device, t ttl_ms) → t slot`
  передаёт решение политики демона для существующего профиля. `initiator` —
  уникальное имя клиента на той же шине. Принимается одна операция за раз.
  Срок охватывает ожидание `Open` и `Run`. `Prepare` сам не активирует сеть.
- `Run(t slot, s operation_id) → ()` однократно запускает ожидание `Open`
  и применение. Допускается любой порядок `Open` и `Run`. Успех подтверждает
  применение и запись PSK, но не доступность Интернета.
- `Cancel(t slot, s operation_id) → ()` отзывает незавершённый допуск.
  Отзыв не откатывает уже отправленный вызов провайдера или начатую запись.

Ошибки `org.niti.UserWifi1.Error`: `Denied` — неверный отправитель, слот,
операция или утраченная привязка; `Busy` — занят сеансовый агент;
`Cancelled` — отзыв ожидающего `Run`; `Unavailable` — сбой зависимости
или истечение срока во время `Run`. После удаления допуска новый вызов
с его номером получает `Denied`, включая вызов после отмены или истечения срока.
Потеря ответа не допускает автоматического повтора. Это не публичное API:
пока демон не выдаёт таких допусков, запуск процесса не включает Wi-Fi
через `Secret.AuthorizeSecret`.

## 7. Правила согласованности

1. Каждая строка этого файла проверяема по коду или `helper/PROTOCOL.md`.
   Целевое здесь не утверждается (для него — PUBLIC_API/EVENTS/ERRORS).
2. Схемы `Profile`/`Sa`/`Cert` не повторяются — только ссылка на
   [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md).
3. Текущие правила валидации идентификаторов — в коде (`valid_profile_id`,
   `_CERT_ID_RE`, §1.2) и [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md);
   контрактные определения имён (`profile_id`, `credential_id`,
   `link_name`, `operation_id`) — в [PUBLIC_API.md](PUBLIC_API.md) §3,
   который их определяет один раз для раздела; здесь они не переопределяются.
