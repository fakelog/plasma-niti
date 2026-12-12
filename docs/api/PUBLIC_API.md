# Публичный D-Bus API (PUBLIC_API) — контракт и состояние реализации M1

> **Статус: M1 реализован и принят по локальным проверкам.** `crates/niti-daemon`
> обслуживает `org.niti.v1` на `/org/niti/v1` с версионированными событиями и
> polkit по операции. Полный workspace проходит **188/0** локально, включая
> D-Bus contract tests и live-polkit sandbox; независимое ревью закрыто —
> финальный approve без открытых findings. GitHub Actions и `makepkg` не
> запускались. Запись сертификатов, секреты, политика и диагностика через API демона
> возвращают `org.niti.error.NotInstalled`. Отдельная разметка `[stable]` в
> этом документе не применяется.

## 0. Нормативные ссылки (не дублируются)

- Версионирование, равноправие клиентов, «событие — факт изменения, состояние — запрос к State Manager», полиси polkit на границе: **ADR 0002** [`../adr/0002-dbus-versioned-api-and-events.md`](../adr/0002-dbus-versioned-api-and-events.md).
- Версионированные контракты провайдеров, lifecycle, capabilities, «объявлено vs реализовано», изоляция: **ADR 0003** [`../adr/0003-versioned-provider-contracts.md`](../adr/0003-versioned-provider-contracts.md).
- Разделение credentials/секретов; путь секрета не смешивается с публичным API; события не переносят секреты: **ADR 0005** [`../adr/0005-credential-and-secret-separation.md`](../adr/0005-credential-and-secret-separation.md).
- Разделение привилегий, polkit на каждой чувствительной операции, Credential Broker: **ADR 0004** [`../adr/0004-privilege-separation.md`](../adr/0004-privilege-separation.md).
- Исключительное владение интерфейсом и данными: **ADR 0008** [`../adr/0008-exclusive-interface-ownership.md`](../adr/0008-exclusive-interface-ownership.md).
- Действующий протокол текущей реализации — единственный источник его схем: [`../../helper/PROTOCOL.md`](../../helper/PROTOCOL.md).
- Полная карта подсистем и провайдеров: [`../architecture/TARGET.md`](../architecture/TARGET.md).
- Связь этапов с приёмкой: [`../roadmap/MILESTONES.md`](../roadmap/MILESTONES.md).

## 1. Область действия и статус стабильности

1.1. Публичный интерфейс Niti — **D-Bus API** (ADR 0002). Это единственный
путь непривилегированных клиентов к ядру; CLI, запуск процессов и прямые
обращения клиентов к системным сервисам не являются публичным API
(«API-first», ADR 0001/0002).

1.2. **Клиенты равноправны.** Plasma-апплет, Network & VPN KCM,
Certificates & Trust KCM, Niti CLI, SDK и сторонние приложения — один и тот
же контракт, один и тот же набор методов/событий. Смена клиента не меняет
интерфейс и не даёт ему дополнительных возможностей (ADR 0002). CLI —
клиент API, а не сам API (ADR 0002, «Рассмотренные альтернативы»).

1.3. **Стабильность.** Все имена в этом документе до приёмки M1 —
*нестабильно*: могут измениться без периода сосуществования. Стабильность
начинается с фиксации версии (ADR 0002 §2); сломать мажорную версию можно
только новой мажорной версией с совместимым периодом сосуществования.
M1 реализован и принят по локальным проверкам (независимое ревью закрыто — финальный approve без открытых findings; GitHub Actions не запускался):

- демон публикует интерфейсы `org.niti.v1.*` на `/org/niti/v1` в объёме M1 с
  маркером `milestone: "M1"` в `Connection.GetVersion` — маркер реализации,
  **не** `[stable]`; тестовые/внутренние имена отделены и явно помечены
  (`MockAuthorization`; тесты `crates/niti-daemon/tests/{polkit_live,
  dbus_integration_tests,connect_regression}.rs`);
- клиенты (Plasma/KCM) остаются на M0-контуре (`backend.py`); к D-Bus API —
  только как к нестабильному до M2/приёмки;
- приёмка контракта (M1) — проверяемая, не декларативная: интерфейсы объявлены на шине `/org/niti/v1` (zbus), контрактные тесты
  объявлены на шине на `/org/niti/v1` (zbus), контрактные тесты —
  `crates/niti-daemon/tests/{dbus_integration_tests,connect_regression,
  polkit_live}.rs` (методы/сигналы/коды/12 polkit-действий fail-closed),
  правила §5/§6/§7/§9 (`../development/TESTING.md` §1.2/§2.3). Приёмка M1
  завершена по локальным проверкам; отдельная разметка `[stable]` не применяется.

1.4. **Один контракт, один владелец.** Объект и интерфейс принадлежат
State Manager / Connection Manager (ADR 0008). Провайдеры не публикуют
собственную клиентскую поверхность; их поверхность — Versioned Provider API
(внутренний, ADR 0003), не этот раздел. M1: `GetCapabilities` различает
`declared` (vpn-profile + connect/disconnect/save/delete/list/get + lifecycle
states) и `implemented` (что реально в State Manager); реестр провайдеров и
контракты движков — целевые (M5/M9).

## 2. Версионирование

2.1. Версия — часть контракта (имя интерфейса и/или мажорная версия в
объявленном имени), не деталь реализации (ADR 0002 §2).

2.2. Форма имён (нестабильно до фиксации):

```
org.niti.v1.Connection        # жизненный цикл соединения (состояния, события)
org.niti.v1.Profile           # профили VPN/сети (CRUD + ссылка на credential id)
org.niti.v1.Credential        # сертификаты/ключи (обнаружение, импорт, доверие)
org.niti.v1.Secret            # контролируемый канал секретов (см. §9)
org.niti.v1.Policy            # политики (декларативное желаемое состояние)
org.niti.v1.Diagnostics       # журналы/диагностика (постранично, без секретов)
```

`v1` — часть имени. Минорные изменения — добавление без снятия старой формы;
ломающие — только `v2` с периодом сосуществования `v1`/`v2` (ADR 0002 §2).
Снятие версии — отдельный осознанный шаг со своим ADR.

2.3. Discovery версии — метод `Connection.GetVersion()` (§4.2) и
поле версии контракта в `GetCapabilities()` (§5). Клиент читает объявленную
версию, а не угадывает по наличию метода.

## 3. Идентификаторы (определяются здесь один раз для раздела; EVENTS/ERRORS/CURRENT ссылаются, не переопределяют)

3.1. Профиль (VPN/сетевой): `profile_id` — строка
`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. Текущее правило кода
(`valid_profile_id`, CURRENT.md §1.2); здесь фиксируется как контракт.
Не пустой; ведёт себя как непрозрачный ключ: клиент не строит из него пути
(путь вычисляется из проверенного id, [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md)).
**Определяется один раз; CURRENT.md §5.3 ссылается, не повторяет regex
(правило 2 README раздела).**

3.2. Сертификат / якорь доверия: `credential_id` — строка `^sha256:[0-9a-fA-F]{64}$`
(DER-отпечаток, hex без разделителей). Единственный публичный идентификатор
сертификата (CURRENT.md §2). Профиль хранит **ссылку на credential_id**, не
абсолютный путь к закрытому ключу (ADR 0003 §4, ADR 0005). **Определяется
здесь один раз; CURRENT.md §5.3 ссылается, не повторяет regex.**

3.3. Интерфейс/соединение: `link_name` — имя интерфейса (например `wlan0`,
`wg0`); не секрет, не путь. Провайдер-связка (`provider_id`) — непрозрачный
идентификатор провайдера из Provider Registry (ADR 0003), не имя движка;
клиент не разбирает его содержимое.

3.4. Операция (для отмены и идемпотентности): `operation_id` — клиентский
непрозрачный токен, **необязательный для асинхронных методов** (§4.2/§7.1):
если клиент не передаёт, сервер создаёт токен. Переданный клиентом токен
обязан указывать на живую операцию только у `CancelOperation`/`AuthorizeSecret`
(§6.3/§9.2); у создающих методов тот же `operation_id` служит идемпотентным
ключом (§7.1/§7.2). Уникален в рамках вызова; сервер возвращает его в
событиях операции (EVENTS.md §4). Не семантичен, не угадывается клиентом;
не секрет (§3.5).

3.5. Никакой идентификатор не является секретом и не выводится из секрета.
Секреты идентификаторами не являются (ADR 0005).

## 4. Объекты и интерфейсы (целевые, нестабильно)

4.1. **Объект `/org/niti/v1`** — корневой объект API; интерфейсы §2.2 —
собственные интерфейсы этого объекта (один контракт, один владелец —
ADR 0008). Дополнительные объекты не вводятся без ADR: расширенные/провайдерные
объекты — внутренняя поверхность Versioned Provider API, не публичная.

4.2. Конкретный набор методов (таблица — контракт; имена не помечены
`[stable]`, все *нестабильно* до приёмки M1). Статус объёма M1 (реализовано
демоном, принято по локальным проверкам, не в CI): `GetVersion` (`api: "org.niti.v1"`, `milestone: "M1"`,
`provider_contract: "org.niti.provider.v1"`), `ListLinks`/`GetLink`,
`GetCapabilities` (declared/implemented из State Manager), `ConnectLink`/
`DisconnectLink`/`CancelOperation`/`GetConnectionState`, `Profile`
`ListProfiles`/`GetProfile`/`SaveProfile`/`DeleteProfile`/`ConnectProfile`/
`DisconnectProfile` (идемпотентность §7, конфликт §7.3, disconnect no-op на
`Disconnected`), `Credential.ListCredentials` (метаданные через агента
`cert-read`; без секретов). **Вне объёма M1 — объявлены, возвращают
`org.niti.error.NotInstalled`** (M3+/secret/policy/diagnostics не реализованы):
`Credential.ImportCredential`/`DeleteCredential`/`SetTrust`, `Secret.AuthorizeSecret`
(polkit-действие есть, реализация `NotInstalled` — M4), `Policy.GetPolicy`/
`SetPolicy` (M7), `Diagnostics.GetEntries` (M10). Таблица ниже — полный контракт;
столбец «Реализовано (M1)» помечает объём.

| Интерфейс | Метод | Чтение/запись | Операция | Возвращает (секретов нет) |
|:--|:--|:--|:--|:--|
| `Connection` | `GetVersion()` | чтение | нет | `{api: "org.niti.v1", milestone: "M1"|"unstable", provider_contract: string}` |
| `Connection` | `ListLinks()` | чтение | нет | `[{link_name, type, state, carrier, ...}]` |
| `Connection` | `GetLink(link_name)` | чтение | нет | состояние линка (query, §6) |
| `Connection` | `GetCapabilities()` | чтение | нет | `{declared: {...}, implemented: {...}}` (§5) |
| `Connection` | `ConnectLink(link_name, operation_id?)` | запись | connect | `{operation_id}` — клиентский токен (§3.4) обязателен для идемпотентности (§7), сервер создаёт его, если не передан |
| `Connection` | `DisconnectLink(link_name, operation_id?)` | запись | disconnect | `{operation_id}` |
| `Connection` | `CancelOperation(operation_id)` | запись | cancel | `{accepted: bool}` (§6.3) — `operation_id` живой операции; неизвестный/завершённый → `{accepted:false}`, не ошибка |
| `Connection` | `GetConnectionState(link_name)` | чтение | нет | текущее состояние lifecycle (§EVENTS) |
| `Profile` | `ListProfiles()` | чтение | нет | `[{profile_id, name, enabled, ...}]` |
| `Profile` | `GetProfile(profile_id)` | чтение | нет | профиль без секретов |
| `Profile` | `SaveProfile(profile, operation_id?)` | запись | save | `{operation_id}` |
| `Profile` | `DeleteProfile(profile_id, operation_id?)` | запись | delete | `{operation_id}` |
| `Profile` | `ConnectProfile(profile_id, operation_id?)` | запись | connect | `{operation_id}` |
| `Profile` | `DisconnectProfile(profile_id, operation_id?)` | запись | disconnect | `{operation_id}` |
| `Credential` | `ListCredentials(kind)` | чтение | нет | `[{credential_id, kind, subject, issuer, not_after, ...}]` |
| `Credential` | `ListTrustAnchors()` | чтение | нет | `as`: отображаемые метки системных якорей доверия (M3) |
| `Credential` | `ImportCredential(payload, operation_id?)` | запись | import | `{operation_id}` (payload — §9) |
| `Credential` | `DeleteCredential(credential_id, operation_id?)` | запись | delete | `{operation_id}` |
| `Credential` | `SetTrust(credential_id, trusted, operation_id?)` | запись | trust add/remove | `{operation_id}` |
| `Secret` | `AuthorizeSecret(operation_id, purpose)` | запись | authorize | `{channel: <Unix fd>, token: <opaque>, expires: <monotonic-ms>}` — `operation_id` обязан существовать и быть авторизованной/живой операцией (§9.2); канал: запись у клиента, чтение у сервера/брокера (§9.2) |
| `Policy` | `GetPolicy(scope)` | чтение | нет | декларативное желаемое состояние |
| `Policy` | `SetPolicy(scope, policy, operation_id?)` | запись | policy | `{operation_id}` |
| `Diagnostics` | `GetEntries(operation_id, lines)` | чтение | нет | `[{ts, level, message}]` — без секретов |

4.3. **Состав полей объектов не дублирует схемы helper.** Полные схемы
`Profile`/`Sa`/`Cert`/`Service` — только в
[`helper/PROTOCOL.md`](../../helper/PROTOCOL.md) (M0 переходный контур) и
`architecture/PROVIDER_CONTRACTS.md` (целевое). Здесь фиксируется граница:
`GetProfile` возвращает профиль **без** секретных полей (`eap_secret`,
пароль, закрытый ключ); аналогично `ListCredentials` — метаданные, не
ключи. Секретное значение через метод не возвращается никогда (§9, ADR 0005).
M1: агент отклоняет секретные поля до обработчика — демон не переносит
секрет; события не несут секретов.

**Чтение системного доверия (M3).** `Credential.ListTrustAnchors()` на
`/org/niti/v1` возвращает по одной строке на якорь из `trust-read/list`.
Метки могут повторяться или быть пустыми; они не являются идентификаторами
и не используются для записи. Ответ не содержит PKCS#11 URI, ключей или
личных сертификатов Sfera. Пустой массив означает успешное чтение без
якорей. Недоступность агента или провайдера передаётся ошибкой, а
некорректный ответ агента — `org.niti.error.Failed`. Метод не меняет доверие
и не требует нового действия polkit. Более ранний демон может вернуть
`org.freedesktop.DBus.Error.UnknownMethod`.

4.4. **Легенда объёма M1.** Методы без пометки в §4.2 реализованы демоном
(`crates/niti-daemon/src/{connection,profile,other}.rs`). Строки `Credential`
import/delete/trust, `Secret.AuthorizeSecret`, `Policy.*`,
`Diagnostics.GetEntries` объявлены на шине, но возвращают
`org.niti.error.NotInstalled`: эти операции остаются целевыми.

4.5. **Разметка стабильности.** Отдельная пометка `[stable]` в этом документе
не применяется. Опубликованный `milestone: "M1"` обозначает реализацию и
локальную приёмку M1, а не дополнительную гарантию стабильности.

4.6. **M1-реализация.** Демон объявляет `org.niti.v1.*` на `/org/niti/v1`
(системная шина, `User=niti`). Контракт подтверждён тестами
`dbus_integration_tests`, `connect_regression`, `polkit_live` (12 действий
fail-closed) и независимым ревью — финальный approve без открытых findings.

## 5. Discovery возможностей

5.1. **`Connection.GetCapabilities()`** (нестабильно) возвращает объявленные
провайдером возможности: поддерживаемые типы линков (ether/wlan/wireguard/
bridge/…), операции (connect/disconnect/reconfigure/renew), состояния
lifecycle, которые провайдер реально реализует (ADR 0003 §3: «не обязан
реализовать все шаги, но обязан сообщить, какие реализует»). Discovery
версии — отдельный метод `Connection.GetVersion()` (§4.2), не угадывание по
наличию метода: клиент читает объявленную версию интерфейса (§2.3).

5.2. **«Объявлено vs реализовано» обязано быть видимым** (ADR 0003,
последствия). `GetCapabilities` различает `declared` и `implemented`; клиент
не предполагает операцию по типу интерфейса. UI строится из capabilities, не
из списка протоколов (ADR 0003 §2).

5.3. Версия API и версия контракта провайдера — раздельные поля discovery
(ADR 0002 §2, ADR 0003 §1): клиент не связывает версию D-Bus с версией
движка. `GetVersion` возвращает `api` (имя версии интерфейса из §2.2) и
статус стабильности (`"unstable"` до M1, конкретная веха после приёмки);
`GetCapabilities` — возможности провайдера. Оба — чтение, не требуют
авторизации чувствительной операции; авторизация каждой операции — отдельно
(§8).

## 6. Запрос состояния vs событие; отмена

6.1. **Событие — факт изменения; авторитетное состояние — запрос к State
Manager** (ADR 0002, последствия; EVENTS.md §3). Клиент не восстанавливает
состояние из потока событий; после подписки/подключения он запрашивает
текущее состояние (`GetConnectionState`, `GetLink`, `GetProfile`) и затем
применяет события.

6.2. **Отмена** — метод `Connection.CancelOperation(operation_id)` (§4.2), не
отдельный сигнал отмены, не конкурентное переиспользование токена. Это
**управляющий запрос к одной уже существующей операции**: `operation_id`
обязан указывать на живую (не завершённую) операцию; сервер применяет
отмену к *той самой* операции и публикует её результат через
`ConnectionStateChanged` EVENTS.md §3, не ошибку метода. Отмена допустима
из промежуточных состояний lifecycle (Validating, PreparingCredentials,
StartingProvider, Connecting, ApplyingNetworkPolicy — EVENTS.md §2).
Результат отмены — переход `state=Disconnected, reason=cancelled` через
**единственный** сигнал §3 — `reason` ∈ `requested`/`cancelled`/`failed`/`lost`
согласованно во всех файлах раздела. Отмена не является ошибкой или
отдельными событиями `Disconnected`/`Cancelled`/`Failed` (EVENTS
§3). Из `Connected` отмена не определена; применяется `Disconnect*`.

6.3. **Отмена — одна модель (определена здесь; EVENTS.md §4, ERRORS.md §5.2
ссылаются, не переопределяют).** Сервер различает ровно три случая:
1. `operation_id` живой операции → управляющий запрос к ней, публикация
   `ConnectionStateChanged(state=Disconnected, reason=cancelled)`, метод
   возвращает `{accepted: true}`;
2. `operation_id` неизвестен / уже завершён / нет токена → `{accepted: false}`,
   не ошибка, событие не публикуется (нет операции для отмены; пустое событие не порождается);
3. тот же `operation_id` отправлен как токен для **другой новой** операции
   (§7.2) → `org.niti.error.Conflict`: это не отмена, а занятый токен.
Повторная отмена одного `operation_id` не создаёт второй операции и не
возвращает ошибку (§7.1).

## 7. Идемпотентность и конкурентность

7.1. **Идемпотентность вызова (тот же `operation_id`).** Асинхронные методы
(§4.2: `ConnectLink`/`DisconnectLink`/`SaveProfile`/`DeleteProfile`/
`ConnectProfile`/`DisconnectProfile`/`ImportCredential`/`DeleteCredential`/
`SetTrust`/`SetPolicy`) принимают клиентский `operation_id` (§3.4,
необязательный: сервер создаёт токен, если клиент не передал). С тем же
`operation_id` и тем же целевым состоянием вызов идемпотентен: сервер
распознаёт повтор для той же операции, не создаёт вторую операцию, не
возвращает ошибку; возвращает существующий `operation_id` (или текущее
состояние). Повтор без `operation_id` с тем же целевым состоянием при уже
достигнутом `Connected` идемпотентен. В переходном состоянии запрос без
токена не считается повтором существующей операции: сервер создаёт новый
токен, поэтому применяется правило конфликта §7.3.
`Disconnect*` идемпотентны: повтор на `Disconnected` — `ok`, состояние
`Disconnected`, не ошибка. `SaveProfile` с идентичным содержимым —
идемпотентен (`ok`, без новой операции). **`Connect*`/`Disconnect*`
после достижения `Connected` с семантически идентичным connect (тот же
профиль/линк, то же целевое состояние) — успех без новой операции,
не `Conflict`.**

7.2. **`operation_id` — клиентский токен.** Повторная отправка того же
`operation_id` для той же операции не дублирует её (сервер распознаёт
повтор) и возвращает существующую операцию/результат (§7.1). **тот же `operation_id` с другим запросом (другой метод или другой целевой
объект/состояние) — ошибка `org.niti.error.Conflict`** (ERRORS.md §2):
токен принадлежит живой первой операции, пока она жива; после завершения
операции токен **никогда не выдаётся повторно**. Это исключает отмену новой
операции по запаздавшему `CancelOperation` со старым токеном.
`CancelOperation(operation_id)` (§6.2/§6.3) — не
переиспользование токена и не конфликт: он обращается к уже существующей
операции и не создаёт новую; конфликт возникает только когда тот же
`operation_id` подаётся как токен **новой** операции (§7.2 выше). Разные
`operation_id` для конфликтующей операции на том же объекте — `Conflict`
(§7.3).

7.3. **Конкурентность.** Один профиль/линк — одна переходная операция в
момент времени (исключительное владение состоянием, ADR 0008). Второй конкурирующий `ConnectProfile` того же профиля **с новым `operation_id`** на том же объекте в **переходном состоянии** —
`org.niti.error.Conflict` с существующим `operation_id` в детали и без
секретов (существующее состояние не раскрывается: только токен; ERRORS.md §2,
§5.3(a)). Повтор того же `operation_id` — §7.1, не
§7.3. State Manager — единственный источник правды; Event Dispatcher не
второй источник (ADR 0002).

7.4. **Порядок.** Сервер обрабатывает вызовы одного клиента в порядке
получения на шине; между клиентами порядок не гарантирован (D-Bus), поэтому
состояние — по запросу, не по порядку событий (EVENTS.md §5).

## 8. Авторизация и ошибки авторизации

8.1. **polkit на границе API, каждая чувствительная операция отдельно**
(ADR 0002 §5, ADR 0004). Чтение состояния — не чувствительно; какие именно
чтения без пароля и почему — явное per-operation решение в контракте
(ADR 0002 §5), не blanket-правило активной сессии (переходное исключение
A-3 текущей установки — `security/AUTHORIZATION.md`, не целевая форма).
Действующая грань авторизации пока — `pkexec`/argv1, не D-Bus/polkit-operation
(проверенный факт, `security/AUTHORIZATION.md` §2): этот раздел описывает
целевую границу, не объявляет её реализованной. Запись
(connect/disconnect/save/delete/import/trust/policy) — чувствительна.

8.2. **Ошибка авторизации — стабильное имя, без деталей.** Отказ polkit —
`org.niti.error.AuthRequired` (ERRORS.md §2). Сообщение — для человека,
не содержит секрета, пути закрытого ключа, содержимого профиля. Правило
«не раскрывать чувствительное в ошибке» — ADR 0005, ERRORS.md §4.
`AuthRequired` не раскрывает, какая операция/какой polkit-результат/какой
компонент (идентичность вызывающего в целевой модели — per-operation решение,
ADR 0002 §5 / ADR 0004). Действующая установка даёт `*-read` активной сессии
без пароля (`allow_active=yes`, свойство установки, `security/AUTHORIZATION.md`
§1.2); PUBLIC_API не объявляет, что чтения требуют админ-прав; целевая форма —
явное per-operation решение (ADR 0002 §5, переходное исключение A-3).

8.3. Авторизация — свойство операции, не клиента (ADR 0002 §5). CLI не
получает обхода авторизации потому, что он CLI.

## 9. Секреты: только через контролируемый канал

9.1. **Секрет не появляется в:** аргументах метода, возвращаемом значении
метода (возвращаемый `channel` — D-Bus Unix fd, handle, не содержимое),
сигналах/событиях (EVENTS.md §6), журналах, argv, окружении процесса
(ADR 0005; текущее правило `helper/PROTOCOL.md` — то же свойство, здесь —
контракт). Возвращаемое значение несёт fd/токен/expiry — секрет в нём не
передаётся; секрет идёт только по каналу (§9.2).

9.2. **Единственный путь секрета в API — `Secret.AuthorizeSecret`.**
Сигнатура (нестабильно): `AuthorizeSecret(operation_id, purpose) -> {channel,
token, expires}`. `purpose` — строка (`"eap_secret"`, `"pkcs12_password"`,
`"private_key_ref"`…), ограничивает назначение канала; неизвестный/несовместимый
с `operation_id` purpose — `org.niti.error.InvalidArg`.

Семантика (проверяемо):
- **`channel` — D-Bus Unix fd (тип `h`)**, одноразовый однонаправленный канал,
  созданный брокером. **Владение записью — у клиента** (пишет секрет, затем
  закрывает). **Владение чтением — у сервера/брокера** (читает после EOF
  клиента; демон сам секрет не читает и не хранит). Секретная ценность в
  возвращаемом значении отсутствует: возвращается handle, не содержимое.
- **Роль «не раскрывается клиенту» относится к провайдеру**, не к самому
  клиенту: секрет поставляет клиент; брокер раскрывает его разрешённому
  провайдеру по `operation_id` (ADR 0003 §4, ADR 0004). Формулировка «не
  раскрывая клиенту» означает: брокер не отдаёт клиенту чужой секрет и не
  возвращает поставленный секрет обратно (значение не в reply/events/journal).
- **EOF = commit.** Закрытие клиентом write-стороны фиксирует секрет для
  `operation_id`; сервер применяет его к операции и публикует обычный
  `ConnectionStateChanged` (без секрета, EVENTS §3/§6). Тайм-аут/`CancelOperation`
  до EOF закрывает канал без commit: секрет не применяется, терминальный
  переход содержит соответствующий `reason=cancelled` или `reason=failed`.
- **Время жизни (относительное монотонное).** `expires` — относительное
  монотонное время жизни канала в миллисекундах (`monotonic-ms`); отсчёт от
  момента `AuthorizeSecret`, не от wall-clock; после истечения handle
  недействителен (новое `AuthorizeSecret` для того же `operation_id` даёт
  новый fd; монотонный счётчик не уходит назад при сдвиге часов). Один
  `operation_id` — не более одного живого канала.
- **Ответ метода.** До возврата fd `AuthorizeSecret` может завершиться успехом,
  `InvalidArg` (неизвестный/несовместимый `purpose`, отсутствующая,
  завершённая или неавторизованная операция), `AuthRequired` либо `Conflict`
  (токен занят §7.2). Это ответы **метода**, не события. Ошибки последующей
  записи невозможно вернуть в уже отправленном ответе.
- **Запись после ответа.** Превышение 4 KiB или тайм-аута обнаруживается при
  чтении сервером: он закрывает read-сторону, клиент наблюдает закрытие fd
  или `EPIPE`, а операция после rollback публикует ровно один
  `ConnectionStateChanged(state=Disconnected, reason=failed,
  error=org.niti.error.InvalidArg)` для превышения размера или
  `error=org.niti.error.ServiceUnavailable` для тайм-аута/backpressure.
  До EOF commit не наступает; сервер не применяет частичный секрет. Это не
  отдельное событие «ошибка канала» и не повторный ответ `AuthorizeSecret`.
- **Журнал.** Диагностика (`Diagnostics.GetEntries`) — факт «канал открыт/
  закрыт/истёк» без секрета (§9.5, ADR 0005).

9.3. **`SaveProfile`/`ImportCredential` не принимают секрет в payload метода.**
Импорт PKCS#12 с паролем — через `Secret.AuthorizeSecret` + `operation_id`,
не аргументом `password` (текущая реализация `helper/PROTOCOL.md` передаёт
пароль OpenSSL через файловый дескриптор — то же свойство, здесь —
требование контракта).

9.4. Секрет не сохраняется в профиле значением. Профиль хранит ссылку на
`credential_id` (§3.2), не путь к закрытому ключу и не сам ключ (ADR 0003 §4,
ADR 0005).

9.5. **Журналы.** Диагностика (`Diagnostics.GetEntries`) возвращает
`{ts, level, message}` без секретов; сервер редактирует перед отдачей.
Правило журналирования — ADR 0005, текущее правило — `helper/PROTOCOL.md`.

## 10. Диаграмма контракта (Mermaid)

Один набор состояний и переходов с EVENTS.md §2 (расхождение — дефект,
правило 4 README раздела). Секреты и отмена показаны явно.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Disconnected
    Disconnected --> Validating : ConnectProfile/ConnectLink (operation_id)
    Validating --> PreparingCredentials : профиль и политики приняты
    Validating --> Disconnected : reason=cancelled|failed (одно событие ConnectionStateChanged, EVENTS §3)
    PreparingCredentials --> StartingProvider : разрешённые ключи/секреты через Secret.AuthorizeSecret
    PreparingCredentials --> Disconnected : reason=cancelled|failed (rollback; одно событие §3)
    StartingProvider --> Connecting : автозапуск движка по capabilities
    StartingProvider --> Disconnected : reason=cancelled|failed (rollback; одно событие §3)
    Connecting --> ApplyingNetworkPolicy : туннель/линк поднят
    Connecting --> Disconnected : reason=cancelled|failed (rollback; одно событие §3)
    ApplyingNetworkPolicy --> Connected : маршруты, DNS, проверка
    ApplyingNetworkPolicy --> Disconnected : reason=cancelled|failed (rollback; одно событие §3)
    Connected --> Disconnected : "DisconnectProfile/DisconnectLink (reason=requested|lost; одно событие §3)"
    Disconnected --> Disconnected : "CancelOperation на завершённой операции — accepted=false, события нет"
    note right of Disconnected : Каждый переход → ровно один ConnectionStateChanged (EVENTS §3). Disconnected/Cancelled/Failed — значения state/reason, не сигналы.

    note right of PreparingCredentials : Секрет не в методе, событии или журнале. Отказ канала даёт reason=failed и стабильное имя error в единственном событии.
    note right of ApplyingNetworkPolicy : Один факт — одно событие (EVENTS §3.2). Состояние — Connection.GetConnectionState (§6).
```

## 11. Приёмка контракта (проверяемо, не декларативно)

Контракт «пригоден для реализации и acceptance-тестов», когда:

1. XML-описание интерфейсов §2.2 публикуется на `/org/niti/v1` и объявляет
   версию (M1-приёмка в `roadmap/MILESTONES.md`); до M1 — нестабильно.
2. Каждый метод §4.2 имеет: сигнатуру (in/out), сторону авторизации (§8),
   идемпотентность (§7), отсутствие секретов в out (§9).
3. `GetCapabilities` различает `declared`/`implemented` (§5.2) — тест:
   вызов на провайдере без шага lifecycle возвращает `declared`, не `implemented`.
4. `CancelOperation(operation_id)` из каждого промежуточного состояния даёт
   ровно один `ConnectionStateChanged(state=Disconnected, reason=cancelled)`
   (EVENTS §3), метод `{accepted:true}`, не ошибка (§6.3); неизвестный/
   завершённый токен → `{accepted:false}` без события и без ошибки; тот же
   `operation_id` как токен новой операции → `org.niti.error.Conflict` (§6.3/§7.2).
5. повторный `ConnectProfile` того же `operation_id` не создаёт второй операции
   (§7.1) и возвращает существующую; конкурирующий с новым `operation_id` в
   переходном состоянии — `org.niti.error.Conflict` (§7.3); семантически
   идентичный connect после `Connected` — успех, не Conflict (§7.1).
6. `Diagnostics.GetEntries` и все сигналы не содержат секрета (§9) — тест:
   сканирование stdout/events/журнала на известные секретные значения.
7. discovery версии (§2.3) возвращает объявленную версию, не угадывание.

До выполнения пунктов — контракт целевой; выполняется без изменения
текущего `backend.py`/`niti-helper` (код не трогается этим разделом).