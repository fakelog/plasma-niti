# ADR 0015: Только самостоятельные профили машинного Wi-Fi в Niti 1.0

- **Статус:** Accepted
- **Дата:** 2026-12-18
- **Связано:** [ADR 0014](0014-machine-wifi-executor.md), [MED-126](https://linear.app/medusium/issue/MED-126), [контракт брокера](../api/CURRENT.md#med126-machine-wifi)

## Контекст

NetworkManager 1.58.1 может при активации порта запустить его контроллер,
а затем [запланировать активацию порта с тем же субъектом](https://github.com/NetworkManager/NetworkManager/blob/1.58.1/src/core/nm-manager.c#L5467-L5476).
`USER_REQUESTED` [указывает на субъект Unix-процесса](https://github.com/NetworkManager/NetworkManager/blob/1.58.1/src/core/nm-active-connection.c#L603-L609),
а не на конкретный вызов. В `GetSecrets` нет пути `ActiveConnection`.
Совпадение UID и UUID не отличает исходную активацию от зависимой.

## Решение

В 1.0 машинный контур допускает только существующий самостоятельный профиль
Wi-Fi PSK с `psk-flags=2` и административной привязкой из ADR 0014.
Брокер проверяет топологию при `Prepare` и при повторных проверках `Apply`.

- У `connection` должны отсутствовать `controller`, `master`, `port-type`
  и `slave-type`, включая пустые значения. Учитываются [оба поколения имён D-Bus](https://github.com/NetworkManager/NetworkManager/blob/1.58.1/src/libnm-core-impl/nm-setting-connection.c#L2313-L2448).
- `secondaries` отсутствует либо является пустым массивом строк (`as`).
  `autoconnect-ports` и `autoconnect-slaves` отсутствуют либо имеют согласованное
  значение `i`: `0` (выключено) или `-1` (по умолчанию). Самостоятельный
  `802-11-wireless` не является [типом контроллера](https://github.com/NetworkManager/NetworkManager/blob/1.58.1/src/libnm-core-impl/nm-setting.c#L141-L166).
  Обычный `connection.autoconnect` не означает наличие портов.
- Недопустимы секции контроллеров и портов `bridge`, `bond`, `team`, `vrf`,
  `ovs-bridge`, `bridge-port`, `bond-port`, `team-port`, `ovs-port`, `ovs-interface`.

Неподдерживаемая или неоднозначная топология даёт `UnsupportedProfile`
на соответствующем внутреннем интерфейсе. Профиль не исправляется, не
копируется и не подменяется. Перехода в пользовательский контур нет.

## Последствия

Принято ограничение профилей, **не** схема одноразовых UID. Даже для
самостоятельного профиля после потери ответа `ActivateConnection` запрос
может [ожидать авторизации](https://github.com/NetworkManager/NetworkManager/blob/1.58.1/src/core/nm-manager.c#L6674-L6683)
вне [перечня активных подключений](https://github.com/NetworkManager/NetworkManager/blob/1.58.1/src/core/nm-manager.c#L9121-L9132).
`Unregister` убирает агента, а не отменяет исходную активацию. Новый агент
[добавляется и к ожидающим запросам](https://github.com/NetworkManager/NetworkManager/blob/1.58.1/src/core/settings/nm-agent-manager.c#L394-L405).
Ни отсутствие объекта, ни таймаут не доказывают возможность вернуть UID.

## Рассмотренные альтернативы

`DynamicUser=` [использует общий диапазон 61184–65519 и возвращает UID в оборот](https://github.com/systemd/systemd/blob/v262/man/systemd.exec.xml#L748-L751).
Это не изоляция на весь срок жизни запросов NM. Если исключать из повторного
использования каждый неоднозначный UID, то даже при доступности всех 4336
номеров столько же неоднозначных завершений исчерпают пул. При строго
одноразовых UID достаточно 4336 операций без аварий. Увеличение пула
откладывает, но не устраняет отказ. Собственный распределитель учётных записей
и перезапуск NM как условие дальнейшей работы не принимаются.

## Связь с реализацией и roadmap

Проверки [машинного брокера](../development/TESTING.md#med126-acceptance)
не доказывают происхождение обратного вызова. Для завершения MED-126 нужен
проверяемый идентификатор активации в запросе провайдера либо подтверждение
завершения всех запросов прежней операции, включая ещё не опубликованные.
До этого передача PSK исполнителю запрещена. Пользовательский Wi-Fi не меняется.
