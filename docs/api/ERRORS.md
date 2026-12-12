# Ошибки (ERRORS) — целевое стабильное пространство имён, реализовано в объёме M1 (принято по локальным проверкам, ревью закрыто)

> **Статус: Целевое, нестабильно.** Стабильное пространство имён ошибок
> публичного D-Bus API и правила маппинга из действующих кодов. **M1 (текущее,
> принятое по локальным проверкам):** пространство реализовано в демоне — `NitiError`
> (`crates/niti-daemon/src/authorization.rs`, префикс `org.niti.error.`,
> zbus-DBusError) и `ApiError` (`crates/niti-core/src/error.rs`,
> `org.niti.error.NotInstalled`); M3+/secret/policy/diagnostics методы возвращают
> `NotInstalled`. Ревью M1 закрыто (финальный approve); M1 принят по локальным проверкам. `Отдельная разметка `[stable]` не применяется. Действующие коды
> M0-контура (`helper/PROTOCOL.md`, `{"error": ...}` диспетчера `backend.py`)
> остаются источником маппинга переходного контура. Вне объёма M1 (полный каталог
> §2 как приёмка, маппинг на границе провайдеров) — целевое.

## 0. Ссылки (не дублируются)

- Версионирование и стабильность (в т.ч. ошибок): **ADR 0002** [`../adr/0002-dbus-versioned-api-and-events.md`](../adr/0002-dbus-versioned-api-and-events.md).
- Контракты провайдеров версионированы так же, как публичная поверхность (ошибки не знают имён движка, изоляция): **ADR 0003** [`../adr/0003-versioned-provider-contracts.md`](../adr/0003-versioned-provider-contracts.md).
- Разделение credentials/секретов; запрет секретов в ошибках/журналах: **ADR 0005** [`../adr/0005-credential-and-secret-separation.md`](../adr/0005-credential-and-secret-separation.md).
- Разделение привилегий, polkit на границе API: **ADR 0004** [`../adr/0004-privilege-separation.md`](../adr/0004-privilege-separation.md).
- Действующие коды текущей реализации — единственный источник маппинга: [`../../helper/PROTOCOL.md`](../../helper/PROTOCOL.md), [CURRENT.md](CURRENT.md) §1.3.
- Целевые события, несущие ошибку: единственный сигнал `ConnectionStateChanged` с `reason=failed` и полем `error` (имя §2), не отдельный сигнал (EVENTS.md §3).

## 1. Пространство имён

1.1. Ошибки публичного API — имена в пространстве `org.niti.error.*`, часть
версионированного контракта (ADR 0002 §2). Имя стабильно независимо от
внутреннего кода движка/провайдера; внутренний код в имени ошибки не
передаётся.

1.2. Форма имени — `org.niti.error.<Name>` (PascalCase). Версия пространства —
часть версии интерфейса (PUBLIC_API.md §2); изменение имени/набора — минорное
(добавление) или ломающее (новая мажорная версия + период сосуществования).

1.3. До приёмки M1 (ревью M1 закрыто; M1 принят по локальным проверкам) все имена *нестабильно*; тесты приёмки
(§6) проверяют стабильность после фиксации. M1: имена реализованы в коде
(`AuthRequired`/`InvalidRequest`/`InvalidArg`/`NotFound`/`Conflict`/`NotInstalled`/
`ServiceUnavailable`/`Failed`; `Cancelled` — значение `reason`), маркер `milestone`
в `GetVersion` не делает их `[stable]`.

## 2. Каталог ошибок (целевой, нестабильно)

| Имя | Условие (публичное) | Секретов/деталей |
|:--|:--|:--|
| `org.niti.error.AuthRequired` | polkit отказал на чувствительной операции (PUBLIC_API §8) | нет — «операция требует авторизации», без почему/какой путь |
| `org.niti.error.InvalidRequest` | тело/вызов не является корректным запросом (не JSON / не метод) | нет |
| `org.niti.error.InvalidArg` | аргумент не прошёл контрактную валидацию (id, enum, обязательное поле) | нет — имя поля, не значение секрета |
| `org.niti.error.NotFound` | `profile_id`/`credential_id`/`link_name` не существует; для `SetTrust` нет ни проверенного источника, ни управляемого якоря (PUBLIC_API §4.3) | нет |
| `org.niti.error.Conflict` | (а) конкурентная операция с **новым** `operation_id` на том же объекте в переходном состоянии (PUBLIC_API §7.3); (б) тот же `operation_id` с другим запросом (другой метод или другой целевой объект/состояние) — токен принадлежит живой первой операции (PUBLIC_API §7.2) | нет — возвращает существующий `operation_id` (токен), не состояние и не содержимое профиля |
| `org.niti.error.NotInstalled` | Нет реализации операции или не установлен необходимый компонент. Сейчас это `Credential.ImportCredential`/`DeleteCredential`/`SetTrust`, `Secret.AuthorizeSecret`, `Policy.GetPolicy`/`SetPolicy` и `Diagnostics.GetEntries` (минимальная VPN-диагностика — M5). Временная недоступность источника не относится к этой ошибке | Нет — факт отсутствия, без пути к бинарнику |
| `org.niti.error.ServiceUnavailable` | служба/провайдер не запущен/недоступен | нет |
| `org.niti.error.Failed` | общий отказ без классифицируемой причины | нет — человекочитаемое сообщение, без деталей |
| `org.niti.error.Cancelled` | значение `reason=cancelled` единственного `ConnectionStateChanged` при отмене живой операции (PUBLIC_API §6.3, EVENTS §3/§4); не ошибка метода `CancelOperation` | нет — значение `reason`, не отдельное событие |

2.1. Полнота не обязательна: добавление имени — минорное (§1.2). Провайдер
отвечает именем из этого пространства, не внутренним кодом движка.
`reason`/`error` единственного сигнала `ConnectionStateChanged` (EVENTS §3.1)
принимают ровно: `reason` ∈ `requested`/`cancelled`/`failed`/`lost`,
`error` ∈ §2 (имя); `Cancelled`/`Failed`/`Disconnected` — значения
`reason`/`state`, а не имена сигналов или отдельные события.
Согласовано во всех файлах раздела (PUBLIC_API §6.2/§10, EVENTS §3/§5).

## 3. Маппинг из текущих кодов (правило, не копия каталога)

Действующий каталог кодов M0-контура (`helper/PROTOCOL.md`) — единый живой
источник переходного контура
([`helper/PROTOCOL.md`](../../helper/PROTOCOL.md); CURRENT.md §2 ссылку даёт,
коды здесь не повторяются; `denied` в действующей политике не встречается —
polkit-граница приходит из демона/`backend.py` как `auth_required`, строка
таблицы ниже). `backend.py` (`{"error": "Unknown command ..."}`,
`HELPER_CODE_MAP`: `denied`→`auth_required`) — внутренняя нормализация
переходного M0-диспетчера, не отдельный код helper, здесь лишь источник строки
маппинга. M1 (текущее): маппинг реализован на границе D-Bus API демоном —
`NitiError` (`crates/niti-daemon/src/authorization.rs`: `org.niti.error.*` +
детали для человека, без секретов), `StateManager`/`ApiError` ядра
(`crates/niti-core/src/error.rs`); правило ниже — контракт переходного контура
до замены на нативные Rust API (ADR 0006) и одновременно наименование в M1.

| Текущий код | Целевое имя | Примечание |
|:--|:--|:--|
| `auth_required` (диспетчер: `pkexec` отказ/returncode 126/127, `backend.py` `HELPER_CODE_MAP`) | `org.niti.error.AuthRequired` | polkit-граница действующей установки (`allow_active=yes` только у `*-read`); без деталей (какой операции, какой результат) |
| `invalid_request` | `org.niti.error.InvalidRequest` | тело не JSON/не объект |
| `invalid_arg` | `org.niti.error.InvalidArg` | id не по regex §3 PUBLIC_API; имя поля допустимо, значение — нет |
| `not_found` | `org.niti.error.NotFound` | id/линк не существует |
| `conflict` | `org.niti.error.Conflict` | новый `operation_id` для конфликтующей операции на том же объекте в переходном состоянии; тот же токен с другим запросом — тоже `Conflict` (токен занят живой операцией) |
| `not_installed` (helper и кэш `_helper_state`) | `org.niti.error.NotInstalled` | без пути к бинарнику |
| `service_unavailable` | `org.niti.error.ServiceUnavailable` | без внутреннего состояния службы |
| `failed` / `Unknown command ...` (диспетчер) | `org.niti.error.Failed` | общий; детали — только для человека, без секрета |
| отмена живой операции клиентом | `org.niti.error.Cancelled` | не ошибка метода; `reason=cancelled` единственного `ConnectionStateChanged` (EVENTS §3/§4); `{accepted:true}` (PUBLIC_API §6.3) |

3.1. Маппинг применяется на границе API (диспетчер/ядро), не в провайдере:
провайдер не знает имён клиентского пространства (ADR 0003, изоляция).

3.2. Текущий `_helper_state`-кэш `not_installed` (CURRENT §1.2) — деталь
переходной реализации, не контракт; целевое поведение — `NotInstalled` на
каждый запрос без кэша-предложения (кэширование — оптимизация, не часть API).

## 4. Запрет чувствительных деталей (нормативно)

4.1. Ошибка **не содержит**: секретов, паролей, PIN, закрытых ключей, путей к
закрытым ключам, содержимого профиля, серийных номеров ключей. Это свойство
текущей реализации (`helper/PROTOCOL.md`: секрет не в stdout/stderr/журнале;
`redact()` в `backend.py`) здесь — требование контракта (ADR 0005).

4.2. `detail`/сообщение для человека допустимо, но не как канал деталей:
`InvalidArg` — имя поля (`profile_id`), не его секретное значение;
`NotInstalled` — факт отсутствия, не путь к бинарнику; `Failed` — общее
сообщение, не вывод движка с путём ключа.

4.3. Диагностика (`Diagnostics.GetEntries`, PUBLIC_API §4.2) и сигнал
`ConnectionStateChanged` с `reason=failed` (EVENTS §3, §6) подчиняются тому же правилу:
сервер редактирует перед отдачей; тест — сканирование на известные секретные
значения (PUBLIC_API §9/приёмка п.6).

## 5. Отличие ошибки от события и от состояния

5.1. **Ошибка метода** — имя §2 в D-Bus error reply; не событие.
**Отказ операции** — не ошибка метода: после принятия вызова выполняется
rollback, затем публикуется `ConnectionStateChanged(state=Disconnected,
reason=failed, error=<имя из §2>)` без деталей. Клиент не получает отказ как
error reply вызова `Connect*`, если вызов уже принят и создал `operation_id`.

5.2. `Cancelled` — не ошибка метода (§2 строка `Cancelled`): это значение
`reason=cancelled` единственного `ConnectionStateChanged` (EVENTS §3),
публикуемого при отмене живой отменяемой операции соединения методом
`CancelOperation(operation_id)` (PUBLIC_API §6.2/§6.3). Неизвестный или
завершённый `operation_id`, а также токен `SetTrust` дают `{accepted:false}`
без события или ошибки. Повторная отмена того же
`operation_id` идемпотентна (PUBLIC_API §7.1): не создаёт второй операции, не
возвращает ошибку, не публикует второго события. Тот же `operation_id`,
поданный как токен новой операции (другой метод/целевой объект/состояние),
— `Conflict` (§2/§5.3), не отмена живой операции (отмена токены не создаёт).

5.3. `Conflict` не раскрывает чужое состояние: возвращает существующий
`operation_id` (токен), не содержимое профиля/секрет (§2 таблица). Случаи:
(а) новый `operation_id` для конфликтующей операции на объекте в переходном
состоянии (PUBLIC_API §7.3); (б) тот же `operation_id` с другим запросом —
токен принадлежит живой первой операции (PUBLIC_API §7.2). `CancelOperation`
не порождает конфликт: он не создаёт операцию и не переиспользует токен
(PUBLIC_API §6.3). Возвращается `operation_id` первой операции — этого
достаточно клиенту для reconciliation (запрос состояния, EVENTS §5);
состояние операции не раскрывается.

## 6. Приёмка (проверяемо)

Статусы: [M1 факт кода] — реализовано демоном (188/0 локально; ревью M1 закрыто,
финальный approve без открытых findings); без пометки — целевые проверки приёмки.

1. [M1] Каждый отказ классифицируется именем §2, не внутренним кодом движка —
   `NitiError` в `crates/niti-daemon/src/authorization.rs`
   (`org.niti.error.*`, человекочитаемая деталь без секретов); тест: DAO/агент
   ошибки приходят как `org.niti.error.*` (dbus_integration_tests).
   `NotInstalled` возвращается методами M3+/secret/policy/diagnostics.
2. [M1 частично] Маппинг §3 воспроизводим для M0-контура (коды helper →
   целевое имя; правило до замены ADR 0006) и реализован на границе API для
   M1 (`AuthRequired`/`InvalidArg`/`NotFound`/`Conflict`/`NotInstalled`/
   `ServiceUnavailable`/`Failed` как zbus-ошибки). Добавление кода без имени —
   минорное изменение, не тихая подмена (§1.2).
3. Ни одна ошибка §2 не содержит секрета/пути ключа (§4) — тест: отказ с
   известным секретом в профиле; сканирование error reply и единственного `ConnectionStateChanged(reason=failed)`
   на значение секрета (§4; EVENTS §3). M1: агент отклоняет секретные поля до
   обработчика; события не несут секретов.
4. [M1 факт кода] `InvalidArg` различает `profile_id`/`credential_id`
   (валидаторы `crates/niti-daemon/src/api.rs`: `parse_profile_id`/`CredentialId`;
   `cert_id`/`ca_id` из `Profile::validate` ядра) — имя поля, никогда значение/
   хэш-тело (§4.1); `sha256`-regex не валидирует `profile_id` и наоборот
   (отдельные тесты, правило «определено один раз», README §2).
   неверный `profile_id` (контрактный паттерн — PUBLIC_API §3.1, не повторяется
   здесь) и неверный `credential_id` (PUBLIC_API §3.2) — в обоих случаях
   возвращается имя поля (`profile_id` / `credential_id`), никогда значение/
   хэш-тело (§4.1). Паттерн одного id не валидирует другой; смешивать тесты
   нельзя: тест неверного `profile_id` (PUBLIC_API §3.1) и тест неверного
   `credential_id` (§3.2) — отдельные случаи; `sha256`-regex не валидирует `profile_id`, и наоборот.
5. Для отменяемой операции соединения `CancelOperation` даёт `{accepted:true}`
   и один `ConnectionStateChanged(state=Disconnected, reason=cancelled)`.
   Неизвестный, завершённый или относящийся к `SetTrust` токен даёт
   `{accepted:false}` без события (§5.2).
6. `Conflict` не раскрывает содержимого (§5.3): второй connect того же профиля с
   новым `operation_id` в переходном состоянии → `Conflict` с существующим
   `operation_id` (токен, не состояние); `CancelOperation` не порождает Conflict
   (§6.3 case 1/2).