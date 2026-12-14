# niti-helper protocol

Действующий внутренний протокол привилегированного helper Plasma Niti. Это не
стабильный публичный API целевой платформы Niti. Архитектурные статусы и план
миграции определены в [нормативной документации](../docs/README.md).

Никакого демона: один процесс на один запрос, вызывается через `pkexec`.

```
pkexec /usr/lib/niti/niti-helper <group>
```

`<group>` — фиксированный набор, проверяется по списку. Любой другой аргумент —
ошибка. Тело запроса приходит в stdin, ответ уходит в stdout. Один запрос на
процесс, затем выход.

Переходные бинарные группы `cert`, `cert-read`, `trust`, `trust-read`
удалены из helper (MED-12): диспетчер `main.rs` маршрутизирует только
`vpn` и `vpn-read`; прочие группы дают `InvalidRequest`. Метаданные
сертификатов и якорей читает внутренний агентский маршрут демона
(`cert-read`/`trust-read` через `niti_helper`-обработчики библиотеки,
авторизация — UID демона, см. §«Группы и действия»), а не pkexec-группы.

**Изолированная проверка ADR 0013, не команда поставляемого helper.**
До `exec` непривилегированный процесс сеанса получает через stdin JSON-пару
`[unique_daemon_name, launch_id]`. UID демона из неё не принимается.
После подтверждённого `Arm` процесс заменяет stdin отдельным каналом
с `{"action":"trust_dispatch","payload":{"launch_id":"<UUIDv4>"}}`.
Имя владельца, UID, отпечаток, направление операции и токен клиента в этот
запрос не входят. В обычной сборке группы `trust` нет вовсе.
В сборке Arch (`--features trust-arch`) первый аргумент `trust-dispatch`
(группа argv1) принимает только действие `trust_dispatch`, не `add`,
`remove` или `list`. Требуются реальный и эффективный UID 0, ненулевой UID
инициатора из `PKEXEC_UID`, отдельная учётная запись `niti` и системная шина
по фиксированному адресу Arch. Через `niti_helper::managed_trust::dispatch`
клиент `Claim` открывает писателя только после ответа проверенного демона и
отправляет `Complete` с перечитанной терминальной квитанцией по тому же
соединению. Успех процесса подтверждает передачу квитанции, а не успешность
изменения. Это единственный писатель доверия в Arch-сборке; без
`--features trust-arch` писателя доверия нет. Действие polkit —
`org.kde.niti.trust` с `auth_admin` (аннотация `argv1`=`trust-dispatch`,
та же, что была у переходной группы `trust`). Отсутствующий журнал не
инициализируется запросом. Пакет эту сборку по-прежнему не выбирает.

В сборке `trust-arch` служебный режим `niti-helper --initialize-trust`
предназначен только для первичного развёртывания от root, вне `pkexec`
и JSON-протокола. Не принимает дополнительных аргументов, не читает stdin
и не меняет сертификаты. Требует отдельного пользователя и одноимённую
основную группу `niti-trust`. При наличии каталога состояния или рабочего
дерева Arch отказывает без переинициализации. Не используется при обновлении,
старте служб или восстановлении.

## Формат

Запрос:

```json
{"action": "<action>", "payload": { ... }}
```

Ответ при успехе:

```json
{"ok": true, "data": { ... }}
```

Ответ при ошибке:

```json
{"ok": false, "error": "<код>", "detail": "текст для человека"}
```

Коды ошибок самого helper: `invalid_request`, `invalid_arg`, `not_found`,
`conflict`, `not_installed`, `service_unavailable`, `failed`. Отказ polkit
происходит до запуска helper и обрабатывается `backend.py` как `auth_required`.
Коды `/usr/bin/pkexec` 126 и 127 дают `auth_required` независимо от stdout.
Успех требует кода выхода 0 и JSON-объекта. Для `trust_dispatch` ответ —
пустой объект при успехе (`{"ok":true,"data":{}}`); поля `id`/`added`/`removed`
переходной группы `trust` больше не применяются (группа снята). Неверное
подтверждение даёт `failed`. Поток stderr не служит источником
пользовательского `detail`. Успех с полями ошибки, ошибка с `data`,
неизвестный код и ошибка без строкового `detail` считаются некорректными
ответами: `failed` без передачи текста ответа и без кэширования.

Правила, которые helper обязан соблюдать:

- Ни один секрет не пишется в stdout, stderr, журнал или argv helper.
- `vpn save` не принимает секреты даже через stdin. Группы импорта PKCS#12
  и закрытых ключей сняты с поставки.
- Пути не принимаются от клиента: путь вычисляется из проверенного
  идентификатора по правилам `helper/src/paths.rs`.
- Идентификаторы профилей проверяются регуляркой
  `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; окончание `.secrets` зарезервировано,
  чтобы конфигурация не заменила прежний файл секретов. Идентификатор сертификата —
  `sha256:` плюс 64 hex-символа.

## Группы и действия

### `vpn` — IKEv2/IPsec через strongSwan

Группа `vpn-read` допускает только `list` и `status`; остальные действия
доступны через `vpn`.

| action | запись | payload | data |
|:--|:--|:--|:--|
| `list` | нет | — | `{"profiles": [Profile]}` |
| `status` | нет | — | `{"profiles": [...], "sas": [Sa], "service": Service}` |
| `save` | да | `Profile` | `{"id": "...", "profile": Profile, "reloaded": bool}` |
| `delete` | да | `{"id": "..."}` | `{"id": "..."}` |
| `connect` | да | `{"id": "..."}` | `{"id": "...", "initiated": bool}` |
| `disconnect` | да | `{"id": "..."}` | `{"id": "...", "terminated": bool}` |
| `diagnostics` | нет | `{"id": "...", "lines": 200}` | `{"entries": [{"ts":"...","level":"...","message":"..."}]}` |

Если в `/etc/swanctl/conf.d` осталась запись `niti-*.secrets.conf`, `save`,
`delete` и `connect` для любого профиля возвращают `conflict` до изменения
файлов и запуска `swanctl`: конфигурация общая. `disconnect` остаётся доступен.
После записи `reloaded: false` означает, что соединения не перезагружены;
это не автоматический откат. См. [переход M4](../docs/development/PACKAGING.md#secret-cutover).

`Service`:

```json
{"installed": true, "active": false, "state": "inactive",
 "vici": false, "version": "strongSwan 6.1.0"}
```

`Profile`:

```json
{
  "id": "corp-vpn",
  "name": "Corporate VPN",
  "enabled": true,
  "gateway": "vpn.example.com",
  "server_id": "vpn.example.com",
  "auth": "cert",
  "local_id": "user@example.com",
  "cert_id": "sha256:ab12...",
  "ca_id": "sha256:cd34...",
  "eap_id": "",
  "proposals_ike": "aes256-sha256-modp2048",
  "proposals_esp": "aes256-sha256",
  "mode": "full",
  "remote_ts": ["10.0.0.0/8"],
  "dns": [],
  "dpd_delay": "30s",
  "always_on": false
}
```

- `auth`: `cert` (клиентский сертификат) или `eap-tls`.
- `mode`: `full` (весь трафик через туннель) или `split` (только `remote_ts`).
- `server_id` обязателен: профиль без проверки идентификации сервера не
  сохраняется (`invalid_arg`).
- `ca_id` обязателен: проверка подлинности сервера не отключается.
- Поля `eap_secret`, `password`, `content_b64`, `private_key` и `key_pem`
  запрещены на любой глубине вне зависимости от регистра и значения.
  `save` возвращает `invalid_arg` до записи. Старые `niti-<id>.secrets.conf`
  не создаются и не удаляются, в том числе при удалении профиля.

`Sa`:

```json
{"id": "corp-vpn", "state": "ESTABLISHED", "ike": "niti-corp-vpn-1",
 "local_ip": "10.10.0.4", "remote_ip": "203.0.113.10",
 "uniqueid": "1", "children": []}
```

В текущей реализации `children` всегда пуст: статистика Child SA ещё не
собирается. Записи профилей дополнительно содержат `file` и `has_secrets`
(всегда `false`, не признак отсутствия старого файла на диске).

`cert_id` и `ca_id` ссылаются на идентификаторы из метаданных сертификатов
(читаются авторизованным агентским маршрутом `cert-read`, не переходной
группой helper); helper преобразует их в пути файлов strongSwan из своей
таблицы.

### `cert` / `trust` — переходные группы удалены (MED-12)

Бинарные группы `cert`, `cert-read`, `trust`, `trust-read` существовали как
переходный pkexec-путь (`backend.py` → `pkexec niti-helper`) для импорта,
удаления и листинга сертификатов и для `trust add`/`remove`/`list`. В MED-12
они удалены из диспетчера helper и из polkit-политики
(`org.kde.niti.{cert,cert.read,trust.read}` сняты); `backend.py` их больше не
вызывает. Обработчики чтения метаданных остались в библиотеке `niti_helper`
(`cert::handle_read`, `trust::handle_read`) и обслуживают авторизованный
агентский маршрут демона (UID демона, §«Права») — это не pkexec-группы и не
переходный контур. Подробности импорта PKCS#12 и якорей доверия — история
переходного пути; текущее состояние описано в
[модели угроз](../docs/security/THREAT_MODEL.md) и [KEY_MANAGEMENT.md](../docs/security/KEY_MANAGEMENT.md).

## Права

Один файл политики
`/usr/share/polkit-1/actions/org.kde.niti.helper.policy` с аннотацией
`org.freedesktop.policykit.exec.path=/usr/lib/niti/niti-helper` и
`org.freedesktop.policykit.exec.argv1`. Переходные действия
`org.kde.niti.{cert,cert.read,trust.read}` сняты вместе с группами argv1
(MED-12); остались `vpn`, `vpn-read` и писатель доверия `trust-dispatch`.

| argv1 | Разрешённые действия | `allow_active` | polkit-действие |
|:--|:--|:--|:--|
| `vpn-read` | `list`, `status` | `yes` | `org.kde.niti.vpn.read` |
| `vpn` | `save`, `delete`, `connect`, `disconnect`, `diagnostics` | `auth_admin_keep` | `org.kde.niti.vpn` |
| `trust-dispatch` | `trust_dispatch` | `auth_admin` | `org.kde.niti.trust` |

Polkit авторизует **группу argv1**, а не отдельный `action`: например, `save`,
`delete`, `connect`, `disconnect` и `diagnostics` разделяют действие
`org.kde.niti.vpn`; `trust_dispatch` — единственное действие
`org.kde.niti.trust`. Допустимые действия внутри группы проверяет Rust-код
(`main.rs`: `vpn`/`vpn-read` в обычной сборке, `trust-dispatch` — только при
`--features trust-arch`). Авторизация каждой операции отдельным polkit-действием
— целевое требование, не текущее поведение.

Для трёх действий `allow_any=no` и `allow_inactive=no`. Записывающая группа
`vpn` дополнительно принимает собственные read-действия при прямом вызове
(`list`/`status`) и тогда требует `auth_admin_keep`. Для `trust-dispatch`
подтверждение администратора не сохраняется между вызовами (`auth_admin`).
`backend.py` больше не вызывает снятые группы `cert`/`cert-read`/`trust`/
`trust-read`; метаданные сертификатов и якорей читает авторизованный агентский
маршрут демона (`cert-read`/`trust-read` через библиотеку `niti_helper`,
проверка UID демона), без pkexec и без polkit-группы argv1.

Отдельные правила `10-plasma-niti.rules` для сетевых D-Bus сервисов описаны в
[модели авторизации](../docs/security/AUTHORIZATION.md); они не изменяют права
оставшихся действий helper, перечисленных выше.
