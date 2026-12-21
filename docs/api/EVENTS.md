# События (EVENTS) — целевой контракт, версионированные события M1 реализованы

> **Статус: текущий контракт M1 и целевые расширения.** Сигналы D-Bus и жизненный цикл соединения
> целевой платформы. **M1 (текущее; принятое по локальным проверкам):** `EventPublisher`
> (`crates/niti-daemon/src/events.rs`) дренирует журнал `CommittedEvent`
> (SQLite, `crates/niti-core/src/state.rs`; монотонный `id`, `event_type`,
> `payload` без секретов, `operation_id`, `created_at`) и публикует сигналы
> `org.niti.v1.Connection` на `/org/niti/v1` — ровно один сигнал на переход
> (ConnectionStateChanged/ProfileChanged/CredentialChanged/PolicyChanged).
> После M1 `CapabilitiesChanged` с сигнатурой `a{sv}` публикуется отдельно
> из внутреннего реестра, без записи в SQLite (§3.4). `OwnershipChanged`
> отражает изменения снимка владения и не входит в журнал M1 (§3.5).
> `PolicyChanged` (MED-25 §3.6, PUBLIC_API §5.10) — только при зафиксированном
> изменении желаемого состояния; владение событие не определяет; подписка
> `watch_policy` один раз на область, включая новую область при первом
> `watch_policy`. Реализация и локальные проверки M1 завершены; независимое
> ревью M1 закрыто (финальный approve, open findings нет), `[stable]` не
> ставится. Клиенты M2
> подписываются на публикуемые сигналы; изолированные сценарии проходят,
> реальная активация службы не проверялась. Вне объёма M1
> (replay/reconciliation —
> поведение UI, события как сервис раздела 1
> TARGET) — целевое (M2/M3+/M10).

## 0. Ссылки (не дублируются)

- События как реактивный механизм; «событие — факт изменения, состояние — запрос к State Manager»; секреты не в событиях: [ADR 0002](https://linear.app/medusium/document/adr-0002-d-bus-versionirovannyj-api-i-sobytiya-ebce395522f9).
- Версионированные контракты провайдеров, единый lifecycle, capabilities: [ADR 0003](https://linear.app/medusium/document/adr-0003-versionirovannye-kontrakty-provajderov-9469931a774f).
- Секреты не в полезной нагрузке сигналов/журналов; путь секрета вне API: [ADR 0005](https://linear.app/medusium/document/adr-0005-razdelenie-uchyotnyh-dannyh-i-sekretov-9d37850c6000).
- Исключительное владение интерфейсом/состоянием (Event Dispatcher не второй источник правды): [ADR 0008](https://linear.app/medusium/document/adr-0008-isklyuchitelnoe-vladenie-interfejsom-6d2e8d775730).
- Целевая карта компонентов (Event Dispatcher, Connection Manager): [`../architecture/TARGET.md`](../architecture/TARGET.md).
- Действующие коды ошибок текущей реализации (не события) — [ERRORS.md](ERRORS.md), [`../../helper/PROTOCOL.md`](../../helper/PROTOCOL.md).

## 1. Природа события

1.1. **Событие — факт изменения**, публикуемый Event Dispatcher как сигнал
D-Bus. Оно не является авторитетным состоянием (ADR 0002, последствия).
Авторитетное состояние — запрос к State Manager (`GetConnectionState`,
`GetLink`, `GetProfile` — PUBLIC_API.md §4.2, §6). M1 (текущее): тот же принцип
в коде — `StateManager` (SQLite) единственный источник правды; `EventPublisher`
публикует факт (идентификаторы, без секретов); демон не восстанавливает
состояние из событий. События не накапливаются сервером как журнал для replay
(M1-журнал — внутренний дренаж, не публичный replay API).

1.2. Событие несёт **идентификаторы** (profile_id, link_name, operation_id,
credential_id — определены в PUBLIC_API.md §3), **не** секреты и не
содержимое профилей/ключей (ADR 0005; §6 этого файла).

1.3. События — реактивный механизм вместо постоянного опроса (ADR 0002 §3,
ADR 0001). Опрос — только запасной вариант для клиентов без D-Bus-событий и
только по явной причине (ADR 0002, «Рассмотренные альтернативы»); в целевом
контракте он не является основным путём. M1 (текущее): `EventPublisher`
публикует сигналы. Апплет и сетевой KCM подписываются на события
через `kcm/nitidbus.cpp` и запрашивают соответствующие снимки. Поведение проверено
на заглушках ([CURRENT.md](../architecture/CURRENT.md) §3.2).
Переходный `vpn_status` клиент опрашивает
по таймеру 30 с только пока апплет раскрыт или страница KCM видима.

## 2. Жизненный цикл соединения (состояния и порядок)

2.1. Единый lifecycle для всех провайдеров (ADR 0003 §3); провайдер не обязан
реализовать все шаги, но обязан объявить, какие реализует (capabilities,
PUBLIC_API.md §5). Состояния — значения `state` сигнала `ConnectionStateChanged`
и `GetConnectionState`; порядок обязателен:

```
Disconnected → Validating → PreparingCredentials → StartingProvider →
Connecting → ApplyingNetworkPolicy → Connected
```

2.2. Определение состояний (целевое, соответствует ADR 0003 §3 и карте [`../architecture/TARGET.md`](../architecture/TARGET.md)):

| Состояние | Смысл | Выход по событию |
|:--|:--|:--|
| `Disconnected` | нет соединения; исходное и конечное | `Validating` (connect); повторная отмена не создаёт переход |
| `Validating` | профиль и политики приняты к проверке | `PreparingCredentials` / `Disconnected` (отказ, rollback) |
| `PreparingCredentials` | проверка допуска по выбранному способу аутентификации (ADR 0004/0005/0016) | `StartingProvider` / `Disconnected` (отказ, rollback) |
| `StartingProvider` | автозапуск движка по capabilities | `Connecting` / `Disconnected` (отказ, rollback) |
| `Connecting` | туннель/линк поднимается | `ApplyingNetworkPolicy` / `Disconnected` (отказ, rollback) |
| `ApplyingNetworkPolicy` | маршруты, DNS, проверка | `Connected` / `Disconnected` (отказ, rollback) |
| `Connected` | желаемое состояние достигнуто | `Disconnected` (disconnect) |

2.3. **Из промежуточных состояний** (`Validating`, `PreparingCredentials`,
`StartingProvider`, `Connecting`, `ApplyingNetworkPolicy`) возможны
`cancel`, `error` и `rollback` изменений (ADR 0003 §3). Отмена завершается
**одним** событием `ConnectionStateChanged(state=Disconnected,
reason=cancelled)` (не ошибка, метод `CancelOperation` —
PUBLIC_API §6.2). При ошибке/отказе выполняется `rollback` уже применённых
изменений, затем публикуется тот же единственный сигнал
`ConnectionStateChanged(state=Disconnected, reason=failed,
error=<имя из ERRORS.md §2>)` без секретов (§6). Никакого второго события
(«`Cancelled`», «`Failed`») за тот же факт не существует §3.2.

2.4. **`Connected` не является промежуточным.** Отмена из `Connected` не
определена; применяется `DisconnectProfile`/`DisconnectLink` (PUBLIC_API.md §6.2),
результат — `Disconnected` (идемпотентно, §7.1).

<a id="vpn-external-key"></a>

2.5. **Отзыв допуска машинного IKEv2 с внешним ключом ([после 1.0](PUBLIC_API.md#vpn-external-key)).**
До `Connected` отказ обрабатывается по §2.3. После `Connected` отзыв
инициирует отключение. Когда завершение туннеля и откат его изменений
подтверждены, публикуется единственный переход в `Disconnected` с
`reason=failed` и [ошибкой операции](ERRORS.md#vpn-external-key).
Отзыв не является клиентской отменой. Повторная сверка не создаёт
второго перехода. Сигнал не подтверждает сам по себе отзыв прав у провайдера.

## 3. Сигналы

Интерфейс `org.niti.v1.Connection` (объект `/org/niti/v1`, PUBLIC_API.md §4.1).
**`ConnectionStateChanged` — единственный публикуемый сигнал изменения
состояния lifecycle.** Один факт изменения — ровно одно событие (ADR 0008):
переход состояния публикуется только этим сигналом; никакого второго сигнала
для того же перехода не существует.

| Сигнал | Полезная нагрузка (секретов нет) | Публикуется? |
|:--|:--|:--|
| `ConnectionStateChanged` | `{link_name, profile_id?, state, operation_id?, reason?, error?}` | **да** — единственный сигнал перехода состояния lifecycle; `state` ∈ §2.1; `reason` ∈ `requested`/`cancelled`/`failed`/`lost` (§5); `error` — стабильное имя из ERRORS.md §2, не деталь. Для Wi-Fi-линка (§9.6 `Wifi`) `link_name` — имя Wi-Fi-интерфейса, ключа `profile_id` в payload нет |
| `ProfileChanged` | `{profile_id, change, operation_id}` | да (save/delete применено) |
| `CredentialChanged` | `{credential_id, change, operation_id}` | да (import/delete/trust применено) |
| `PolicyChanged` | `{scope, operation_id}` | да — только при зафиксированном изменении желаемого состояния (MED-25 §3.6, PUBLIC_API §5.10); владелец (равный желаемому или неизвестный) публикацию не определяет; отказ авторизации, `InvalidArg`, `Conflict`, повтор и no-op (идентичное сохранённое желаемое) — без события; не об успехе `Ethernet.TransferOwnership`, `OwnershipChanged` не порождает |
| `CapabilitiesChanged` | `{provider_id, declared, implemented, change, available}` (§3.4) | после M1: изменения внутреннего реестра ([MED-16](https://linear.app/medusium/issue/MED-16), PUBLIC_API §5) |
| `OwnershipChanged` | `{link_name, change, provider_id?}` (§3.5) | да — изменение [подтверждённого владельца Ethernet](PUBLIC_API.md#ethernet-ownership) |
| `Validating` / `PreparingCredentials` / `StartingProvider` / `Connecting` / `ApplyingNetworkPolicy` / `Connected` / `Disconnected` | — | **нет** — не сигналы. `Disconnected` — значение `state`; `cancelled`/`failed` — значения `reason` у `ConnectionStateChanged`. Именованные **фильтры подписки** клиента на `ConnectionStateChanged` (значение `state`/`reason`), публикуются как события никогда (§3.1/§7.3). |

3.1. `state` в `ConnectionStateChanged` — одно из значений §2.1. `reason` —
одно из `requested`, `cancelled`, `failed`, `lost` (§5). `error` — стабильное
имя из ERRORS.md §2, не сообщение с деталями. `Disconnected`, `Cancelled`,
`Failed` не являются именами сигналов и никогда не публикуются: это значения
`state`/`reason` единственного сигнала §3. Публикация — только строки «да»
таблицы; строки «нет» не порождают событий.

3.2. Один факт — одно событие. Переход состояния порождает ровно один
`ConnectionStateChanged`; `Disconnected`, `Cancelled`, `Failed` — не
события и не отдельные сигналы (значения `state`/`reason` того же
payload). Именованные фильтры §3 не сигналы и не публикуются;
расхождение между «фильтром» и `ConnectionStateChanged` невозможно (один
и тот же payload, один раз). ADR 0008: Event Dispatcher не второй
источник правды. **`cleanup-pending` не является терминальным состоянием и
событием не публикуется**: пока точная очистка провайдера не разрешена
(§4.3), контур удерживает эксклюзивное «cleanup-pending» без публикации
`Disconnected`; терминальный переход публикуется только после
разрешённого rollback/очистки, и это ровно одно событие §3 на тот же факт.
Второй `ConnectionStateChanged` за тот же факт (в т.ч. после сбоя `Save`
после `Connected`, CURRENT §6.1/PUBLIC_API §9.6) не публикуется: сбой
персистентности не откатывает подключение и не создаёт нового перехода.

3.3. События входа в состояние (`Validating`…`Connected`) в смысле отдельных
сигналов удалены. Клиент, желающий «только вход в PreparingCredentials»,
подписывается на `ConnectionStateChanged` и фильтрует по `state ==
"PreparingCredentials"` (имя фильтра стабильно как строковое значение, §7.3).

3.4. **Изменение возможностей сетевого провайдера.** После
фиксации изменения видимой записи в [снимке провайдеров](PUBLIC_API.md#5-discovery-возможностей)
демон публикует один `CapabilitiesChanged` для её `provider_id` (`s`).
`change` (`s`) принимает `registered`, `updated` или `removed`.
При регистрации и обновлении `declared`, `implemented` и `available`
совпадают по типу и значению с полями новой записи. Потеря готовности —
`updated`, не удаление. При `removed` оба словаря пусты, `available=false`.
Отказ и обновление без изменения видимых данных события не создают.
`EventPublisher` читает изменения в порядке фиксации из очереди в памяти
демона. После перезапуска нет ни старых регистраций, ни повтора сигналов.

Сигнал не заменяет снимок. При его получении клиент инвалидирует старые
возможности и заново запрашивает `GetCapabilities` у текущего владельца
имени. При потере или смене владельца клиент немедленно отбрасывает и уже
принятый снимок. До успешного discovery у нового владельца операции
провайдера недоступны. Ответ, запрошенный до инвалидации или смены владельца,
не должен восстановить устаревшие возможности. После разрыва действует §5.

<a id="ethernet-ownership"></a>

3.5. **Изменение подтверждённого владельца Ethernet** — реализованное расширение
([MED-159](https://linear.app/medusium/issue/MED-159), ADR 0008 §6).
`OwnershipChanged` передаёт один словарь `a{sv}`. Обязательны `link_name`
и `change` (оба `s`). При `change=verified` обязателен непустой `provider_id`
(`s`) нового владельца. При `change=withdrawn` ключа `provider_id` нет:
прежнее подтверждение больше не действует, новый владелец неизвестен.

После фиксации каждого изменения [видимого снимка](PUBLIC_API.md#ethernet-ownership)
демон публикует в порядке фиксации по одному сигналу на изменившийся интерфейс.
Замена одного владельца другим за одну фиксацию даёт один `verified`.
Если интерфейс сначала исчез из снимка, а затем вернулся, это два изменения:
`withdrawn`, затем `verified`. Без изменения словаря сигнала нет. Ошибка
чтения не означает отзыв. Изменение только владения не порождает
`CapabilitiesChanged` или `ConnectionStateChanged`. Оно не сообщает об
успехе операции передачи владения.

Клиент подписывается до чтения снимка. При сигнале от текущего владельца
имени демона он сбрасывает снимок владения и перечитывает `GetCapabilities`.
При смене владельца имени или разрыве соединения действует §5. Ответы на
запросы, начатые до сброса, не восстанавливают прежний снимок.
`OwnershipChanged` не порождается `Policy.SetPolicy`; синтетических сигналов
при перезапуске нет — событие только от реального изменения подтверждённого
владельца или его отзыва (подписка владения — EVENTS §3.1/§5, отдельно от
подписки политики §3.6).

### 3.6. Политика Ethernet (MED-25): событие и сравнение (PUBLIC_API §5.10)

Событие — факт изменения желаемого состояния (§1.1), не состояние и не
квитанция `SetPolicy` (квитанция персистентна, §5.10 PUBLIC_API). Нагрузка
`{scope, operation_id}` — область (PUBLIC_API §3.6) и `operation_id`
операции, зафиксировавшей изменение; секретов нет (§6).

Публикация: ровно один сигнал на зафиксированное изменение желаемого
состояния (§3.2), даже если подтверждённый владелец равен желаемому или
неизвестен — событие определяет желаемое изменение, не совпадение с
фактическим владением (AUTHORIZATION §2). Без события: отказ авторизации,
`InvalidArg`, `Conflict`, повтор (PUBLIC_API §7.1), no-op — только идентичное
сохранённое желаемое (квитанция без изменения). Событие не об успехе
`Ethernet.TransferOwnership`, не порождает `OwnershipChanged` (§3.5) и
`CapabilitiesChanged` (§3.4).

Подписка один раз на область: `watch_policy` на один интерфейс заводится
при первом `watch_policy` для области (новая область в том числе — не только
при перезапуске), при старте и после перезапуска демона; не при каждом
уведомлении. Уведомления (событие владения, `configuration_changed`
вызывающего кода, освобождение резерва) будят сравнение; подписка не
переустанавливается; уведомления объединяются; интерфейс задан подпиской;
данные владельца читаются заново из State Manager, не из устаревшего снимка.
Неподтверждённое владение не инициирует запись, резервирование или передачу
владения (AUTHORIZATION §2) — движок не пишет; событие не подавляет.
Сравнение само по себе событие не публикует.

## 4. Отмена и операции

4.1. Отмена — метод `Connection.CancelOperation(operation_id)` (PUBLIC_API.md §6.2),
не сигнал и не создание операции. Это **управляющий запрос к одной уже
существующей операции**: `operation_id` должен указывать на отменяемую
операцию соединения;
сервер применяет отмену к той самой операции и публикует её результат как
**единственный** `ConnectionStateChanged(state=Disconnected,
reason=cancelled)` (§3), не ошибку метода. Из промежуточных состояний §2.3.

4.2. `operation_id` — клиентский токен (PUBLIC_API.md §3.4). Он не является
секретом (§3.5) и не создаёт новой операции. События операции несут его;
клиент сопоставляет события со своим вызовом по токену, не по порядку.

4.3. **Одна модель отмены (определена в PUBLIC_API.md §6.3; здесь ссылка).**
Сервер различает ровно три случая:
1. `operation_id` живой отменяемой операции соединения → управляющий запрос к ней; публикация
   одного `ConnectionStateChanged(state=Disconnected, reason=cancelled)`;
   метод возвращает `{accepted:true}`;
2. неизвестный, уже завершённый или отсутствующий `operation_id`, а также
   токен операции записи доверия (`SetTrust`) → `{accepted:false}`, без события,
   не ошибка;
3. тот же `operation_id` как токен **новой** (не отменяющей) операции (другой
   метод/целевой объект/состояние) → `org.niti.error.Conflict` (ERRORS.md §2,
   PUBLIC_API.md §7.2). Отмена чужой операции по совпадению токена
   невозможна: `CancelOperation` не создаёт токен и не переиспользует его.
Повторная отмена одного `operation_id` идемпотентна (PUBLIC_API.md §7.1):
не создаёт второй операции, не возвращает ошибку, не публикует второго
события. `{accepted:false}` не является конфликтом.

Для VPN при неподтверждённой очистке сохраняется промежуточное состояние
без события `Disconnected`. Принятие отмены не подменяет подтверждение
отката (PUBLIC_API §6.3). Запоздалый успех запуска не отменяет принятую
заявку и не разрешает публикацию `Connected`.

**Отмена — запрос, не немедленное терминальное состояние (рабочее дерево MED-130; внутренний контур сеанса `UserWifi1`, приватная шина с заглушками — результат, не формальная приёмка и не совместимость с реальными службами; публичная `CancelOperation`-модель §4.3 не меняется).**
`CancelOperation` — запрос к рабочему процессу операции, а не мгновенное
изменение терминального состояния. `{accepted:true}` возвращается только
победившей живой заявке; рабочий процесс завершает rollback и фиксирует
ровно один `Disconnected`/`reason=cancelled`. Повтор после фиксации —
`{accepted:false}`, без второго события. `Disconnected` не публикуется,
пока точная очистка провайдера не разрешена: контур удерживает
эксклюзивное «cleanup-pending» (внутренне `ServiceUnavailable`, не публичная
ошибка метода) и сверяется при доступности/изменении состояния провайдера.
`Cancelled`/`Unavailable` в ответе — типизированные причины, не молчаливое
подтверждение неразрешённой очистки. Публикация «после rollback» — шаг перед
событием §2.3/§5.0, а не отдельное событие: один факт → одно событие §3.2.
Отмена не откатывает уже отправленный вызов провайдера или начатую запись
(CURRENT §6.1); при неразрешённой очистке терминальное состояние не
фиксируется до её завершения.

## 5. Replay, reconciliation, потеря и переподключение

5.0. `reason` у `ConnectionStateChanged` — одно из: `requested`
(disconnect по вызову), `cancelled` (отмена живой операции), `failed`
(отказ/ошибка с `error` ∈ ERRORS.md §2), `lost` (потеря нижележащего
соединения/сервиса). Rollback — внутренний шаг перед событием с
`reason=failed`, а не отдельная публикуемая причина. Значения одинаковы во
всех файлах раздела (EVENTS §3.1, PUBLIC_API §6.2, ERRORS §2.1).

5.1. **Событие не replay само по себе.** Клиент после подписки или после
потери/reconnect запрашивает текущее состояние
(`Connection.GetConnectionState`, PUBLIC_API.md §6.1) и version/capabilities
discovery (`Connection.GetVersion()`/`GetCapabilities()`, PUBLIC_API.md §4.2/§5),
затем применяет новые события. События не накапливаются
сервером как журнал для replay (ADR 0002: событие — факт изменения;
авторитетное состояние — запрос).

5.2. **Reconciliation.** После reconnect клиент: (1) запрашивает текущее
состояние всех интересующих линков/профилей; (2) применяет события,
поступившие после запроса. Порядок между клиентами не гарантирован (D-Bus),
поэтому состояние — по запросу, не по порядку событий (PUBLIC_API.md §7.4); reconnect после потери D-Bus — §5.3.

5.3. **Потеря соединения с демоном.** `state=Disconnected` относится к
сети/VPN, не к D-Bus. При потере D-Bus (демон упал/сервис ушёл):

- клиент не трактует отсутствие сигнала как состояние сети;
- после восстановления сервиса клиент выполняет §5.2 reconciliation;
- промежуточное состояние сети во время потери неизвестно клиенту — это
  факт неопределённости, а не `Disconnected`/`Connected`. Событие
  `ConnectionStateChanged` после reconciliation сообщает реальное состояние; version/capabilities discovery — `Connection.GetVersion()`/`GetCapabilities()` (PUBLIC_API.md §4.2/§5), не угадывание по имени сигнала (§7.2).

5.4. **Повторная подписка** не воспроизводит пропущенные события. Подписчик
перечитывает состояние (§5.1). Один сигнал на зафиксированный переход — правило
публикации, не гарантия доставки ровно один раз через разрыв соединения.

## 6. Секреты в событиях (запрет)

6.1. Ни один сигнал §3 не несёт секрета: ни `PreparingCredentials` (только
факт, без значения секрета/ключа), ни `ProfileChanged`/`CredentialChanged`
(только `profile_id`/`credential_id` + вид изменения), ни диагностики.
Правило — ADR 0005, действующее свойство текущей реализации —
[`helper/PROTOCOL.md`](../../helper/PROTOCOL.md) (не печатать секрет в
stdout/stderr/журнале; здесь — контракт для событий).

6.2. `reason=failed` / `ConnectionStateChanged.error` — стабильное имя из
ERRORS.md §2, не деталь с путём ключа/паролем/серийным номером секрета
(ERRORS.md §4). Это то же единственное событие §3, не отдельный сигнал
`Failed`.

6.3. **Отказы секретного канала.** До возврата fd отказ `AuthorizeSecret`
является ответом метода `InvalidArg`/`AuthRequired`/`Conflict` (PUBLIC_API
§9.2), событие не публикуется. После возврата fd превышение размера или
тайм-аут обнаруживается сервером при чтении: клиент наблюдает закрытие fd или
`EPIPE`, а операция после rollback публикует ровно один
`ConnectionStateChanged(state=Disconnected, reason=failed, error=<имя из
ERRORS §2>)`. Отдельного события или имени «ошибка канала» нет; повторного
ответа метода также нет.

## 7. Версионирование событий

7.1. События версионированы вместе с интерфейсом (ADR 0002 §2): имя сигнала
и его сигнатура на интерфейсе `org.niti.v1.Connection` (D-Bus signature
фиксирована). M1 (текущее): сигналы публикуются на `org.niti.v1.Connection`
объекта `/org/niti/v1`; версия интерфейса — `v1` в имени, `GetVersion`
возвращает `api: "org.niti.v1"`, `milestone: "M1"`, `provider_contract:
"org.niti.provider.v1"` (маркер реализации, не `[stable]`).
**Добавление поля в сигнатуру совместимо только если поле — элемент
расширяемого `a{sv}` (свободный словарь в конце полезной нагрузки); добавление
поля в жёсткую сигнатуру (например `s`→`sa{sv}u`) ломает совместимость и
требует новой мажорной версии интерфейса (`org.niti.v2`) с периодом
сосуществования.** Изменение имени сигнала/типа существующего поля — только
мажорная версия. Снятие версии — отдельный ADR.

7.2. Клиент читает объявленную версию интерфейса (discovery, PUBLIC_API.md §2.3),
не угадывает наличие сигнала по его имени.

7.3. Совместимость опубликованных сигналов определяется версией интерфейса
и правилами [PUBLIC_API.md](PUBLIC_API.md) §1.3.
Именованные фильтры §3 (`Validating`…`Connected`) — стабильны как строковые
значения `state` (чтобы клиент фильтровал по имени), но не как имена сигналов:
никогда не публикуются, D-Bus-сигнатуры не имеют.

## 8. Диаграмма (согласована с PUBLIC_API.md §10)

Один набор состояний и переходов; расхождение — дефект. Единственный
сигнал `ConnectionStateChanged` на переход; `Disconnected`/`Cancelled`/`Failed`
— значения `state`/`reason`, не сигналы.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Disconnected
    Disconnected --> Validating : ConnectProfile/ConnectLink/ConnectWifi (operation_id)
    Validating --> PreparingCredentials : профиль и политики приняты
    Validating --> Disconnected : reason=cancelled или failed (одно событие §3)
    PreparingCredentials --> StartingProvider : проверен допуск по выбранному способу аутентификации
    PreparingCredentials --> Disconnected : reason=cancelled или failed (rollback; одно событие)
    StartingProvider --> Connecting : движок по capabilities
    StartingProvider --> Disconnected : reason=cancelled или failed (rollback; одно событие)
    Connecting --> ApplyingNetworkPolicy : туннель/линк поднят
    Connecting --> Disconnected : reason=cancelled или failed (rollback; одно событие)
    ApplyingNetworkPolicy --> Connected : маршруты, DNS, проверка
    ApplyingNetworkPolicy --> Disconnected : reason=cancelled или failed (rollback; одно событие)
    Connected --> Disconnected : "Отключение, потеря связи или отзыв допуска IKEv2 (requested, lost или failed)"
    Disconnected --> Disconnected : "CancelOperation на завершённой операции — accepted=false, события нет"

    note right of Disconnected : Каждый переход → ровно один ConnectionStateChanged (§3). Disconnected / Cancelled / Failed — значения `state`/`reason`, не сигналы.

    note right of PreparingCredentials : Секрет не в методе/событии/журнале (§6). Отказ канала Secret.AuthorizeSecret → reason=failed + error (ERRORS §2) на том же единственном событии (§9 PUBLIC_API).
```

## 9. Приёмка (проверяемо)

Статусы: M1-пункты — факт кода (`crates/niti-daemon/tests/{dbus_integration_tests,connect_regression,polkit_live}.rs` + `crates/niti-system-agent/tests/bus.rs`). Полный workspace-прогон `cargo test --workspace --locked` — **188/0** локально; тот же результат на чистом addable-снапшоте. Независимое ревью M1 закрыто — финальный approve без открытых findings; GitHub Actions и `makepkg` не запускались. Пункты без пометки — целевые (M2/M3+/M10).

1. [M1 факт кода] `ConnectionStateChanged` — единственный сигнал перехода (§3),
   публикуется при каждом переходе (EventPublisher: ровно один сигнал на
   переход; `connect_regression`/`dbus_integration_tests`), §2.1; именованные фильтры §3 и значения `Disconnected`/`Cancelled`/`Failed`
   не публикуются никогда проверкой отсутствия секрета в payload (§6); за переход ровно
   одно событие (§3.2). `Disconnected`/`Cancelled`/`Failed` не являются
   именами сигналов — подписка на шину не получает событий с этими именами.
2. Порядок: Validating→…→Connected без перескока; из каждого промежуточного
   состояния `CancelOperation` → один `ConnectionStateChanged(state=Disconnected,
   reason=cancelled)`, метод `{accepted:true}`, не ошибка (§4.3); неизвестный/
   завершённый токен → `{accepted:false}` без события.
3. [целевое, M2] Reconnect: клиент после потери сервиса получает состояние
   запросом, не из replay (§5.1/§5.2) — тест: демон перезапущен между событиями,
   клиент восстанавливает состояние через `GetConnectionState`. M1: журнал
   `CommittedEvent` + `latest_event_id` существуют. Клиент M2 сбрасывает снимки
   при смене владельца имени и перечитывает их; сценарий
   `absentServiceRecovery` проходит на приватной шине с заглушкой, реальная
   активация службы не проверялась.
4. Один факт — одно событие (§3.2): переход порождает ровно один
   `ConnectionStateChanged`; `reason` ∈ `requested`/`cancelled`/`failed`/`lost`;
   `error` — имя ERRORS.md §2.
5. Версия события — объявленная (§7.2): клиент не угадывает сигнал по имени.
