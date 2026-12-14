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
Успех требует кода выхода 0 и JSON-объекта. Для `trust` при записи обязательны
совпадение `id` и `added: true` либо `removed: true` согласно действию.
Неверное подтверждение даёт `failed`. Поток stderr не служит источником
пользовательского `detail`. Успех с полями ошибки, ошибка с `data`,
неизвестный код и ошибка без строкового `detail` считаются некорректными
ответами: `failed` без передачи текста ответа и без кэширования.

Правила, которые helper обязан соблюдать:

- Ни один секрет не пишется в stdout, stderr, журнал или argv helper.
- Секрет приходит только в `payload` (stdin). Действующий backend передаёт
  файлы PKCS#12 и закрытые ключи в этом теле; ограничения их хранения описаны
  ниже и не должны выдаваться за полное отсутствие секретов на диске.
- Пути не принимаются от клиента: путь вычисляется из проверенного
  идентификатора по правилам `helper/src/paths.rs`.
- Идентификаторы профилей проверяются регуляркой
  `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; идентификатор сертификата —
  `sha256:` плюс 64 hex-символа.
- Файлы, содержащие ключи или пароли, создаются с правами `0600` через
  `O_CREAT|O_EXCL` под временным именем, затем переносятся `rename`.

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
- `eap_secret` допускается как дополнительное поле только в запросе `save`; в
  ответах отсутствует. Если `auth == "eap-tls"` и секрет передан, helper пишет
  его в `niti-<id>.secrets.conf` с правами `0600`.

`Sa`:

```json
{"id": "corp-vpn", "state": "ESTABLISHED", "ike": "niti-corp-vpn-1",
 "local_ip": "10.10.0.4", "remote_ip": "203.0.113.10",
 "uniqueid": "1", "children": []}
```

В текущей реализации `children` всегда пуст: статистика Child SA ещё не
собирается. Записи профилей дополнительно содержат `file` и `has_secrets`.

`cert_id` и `ca_id` ссылаются на идентификаторы из группы `cert`; helper
преобразует их в пути файлов strongSwan из своей таблицы.

### `cert` — сертификаты

Группа `cert-read` допускает только `list`; `import` и `delete` доступны только
через `cert`.

| action | запись | payload | data |
|:--|:--|:--|:--|
| `list` | нет | — | `{"personal": [Cert], "ca": [Cert]}` |
| `import` | да | `{"filename": "...", "content_b64": "...", "password": "..."}` | `{"imported": [Cert]}` |
| `delete` | да | `{"id": "sha256:..."}` | `{"id": "sha256:...", "deleted": true}` |

`Cert`:

```json
{
  "id": "sha256:ab12...",
  "file": "niti-corp.pem",
  "kind": "personal",
  "subject": "CN=user,OU=VPN,O=Example,C=US",
  "issuer": "CN=Example VPN CA,O=Example,C=US",
  "serial": "5EC3B7A6437FA4E0",
  "not_before": "Wed, 01 Jan 2025 00:00:00 +0000",
  "not_after": "Fri, 01 Jan 2027 00:00:00 +0000",
  "expired": false,
  "san": ["user@example.com"],
  "eku": ["TLS Web Client Authentication"],
  "has_private_key": true
}
```

- `id` — SHA-256 отпечаток сертификата в DER, в виде `sha256:` + hex без
  разделителей. Единственный публичный идентификатор.
- Поле `password` в `import` необязательно. `kind`, который добавляет
  `backend.py`, helper игнорирует.
- Формат определяет содержимое, не расширение `filename`. DER должен содержать
  ровно один сертификат X.509 без остатка. Для PKCS#12 (бинарного или одного
  блока `PKCS12`) проверяется структура PFX v3, затем контейнер разбирает
  OpenSSL. В PEM допустимы блоки `CERTIFICATE` и незашифрованные `PRIVATE KEY`
  (PKCS#8). До публикации каждого набора helper проверяет оболочку PKCS#8
  (версия 0 без поля `publicKey`, версия 1 с ним, RFC 5958 §2)
  и передаёт DER ключа через stdin в `openssl pkey -inform DER -check -noout`.
  Отказ проверки даёт `invalid_arg`, невозможность запустить OpenSSL —
  `failed`. Во всех случаях нужен хотя бы один сертификат.
- Зашифрованный PEM (`ENCRYPTED PRIVATE KEY` или заголовки шифрования
  традиционного PEM) в любой части набора даёт `invalid_arg` с пояснением
  «Зашифрованный PEM не поддерживается.» независимо от `password`. Отказ
  происходит до извлечения, записи файлов и вызова `swanctl`.
- Для PKCS#12 helper передаёт OpenSSL контейнер через анонимный `memfd`,
  пароль — через stdin (`-passin stdin`), не argv. Новый импорт не сохраняет
  контейнер и не меняет прежние файлы в `/etc/swanctl/pkcs12`. Извлечённые
  программные ключи по-прежнему хранятся в `/etc/swanctl/private` (`0600`).
- Запись начинается только после разбора всего набора. Файлы публикуются по
  одному без замены (`RENAME_NOREPLACE`); идентичный файл можно использовать
  повторно, несовместимое содержимое даёт `conflict`. При ошибке записи helper
  пытается убрать только созданные этой операцией записи. Ошибка очистки —
  `failed`. Общей атомарности при аварийной остановке нет. Перезагрузка
  `swanctl --load-creds --noprompt` выполняется после записи, её успех
  не входит в результат импорта.
- Поле `has_private_key` истинно только при подтверждённом соответствии: в
  `/etc/swanctl/private` есть ключ, публичная половина которого совпадает с
  `SubjectPublicKeyInfo` самого сертификата (SHA-256 от DER
  `SubjectPublicKeyInfo`; `openssl pkey -pubout -outform DER`). Отпечаток
  сертификата (`id`) в этом сравнении не участвует. Правило одинаково для
  личных и CA-сертификатов и для `list`, и для `import`; в `import` значение
  вычисляется после завершения всех записей этого импорта. При перечислении
  OpenSSL не запрашивает пароль у пользователя (`-passin stdin`, пустой stdin).
  Нечитаемый ключ и иная DER-кодировка того же публичного ключа могут дать
  `false`. Совпадение не доказывает пригодность закрытого ключа для подписи.
  Helper получает от OpenSSL только публичную часть.
- Импорт никогда не делает сертификат доверенным. Доверие — отдельная группа.

### `trust` — системное доверие p11-kit

Группа `trust-read` допускает только `list`; `add` и `remove` доступны только
через `trust`.

| action | запись | payload | data |
|:--|:--|:--|:--|
| `list` | нет | — | `{"anchors": [{"id": "pkcs11:...", "uri": "pkcs11:...", "label": "..."}]}` |
| `add` | да | `{"id": "sha256:..."}` | `{"id": "...", "added": true}` |
| `remove` | да | `{"id": "sha256:..."}` | `{"id": "...", "removed": true}` |

`list` возвращает все системные якоря p11-kit: его `id` и `uri` содержат один
PKCS#11 URI. Для `add` и `remove` используется другое пространство
идентификаторов — `sha256:` из каталога `cert`. Эти операции управляют только
якорями с именем `niti-<hex>.pem`, созданными Niti, а не произвольными
системными якорями из `list`.

Для `add` и `remove` в `payload` допустим только `id`. Лишние поля дают
`invalid_arg`. После проверки аргументов, до обращения к файлам, helper
проверяет эффективный UID: прямой вызов без root даёт `failed`.

`add` читает только `niti-<hex>.pem` из `X509CA` strongSwan, не из личного
каталога `X509`. Каталоги и файл должны принадлежать root, без ссылок
и записи для группы или остальных. Допустим один PEM-сертификат
с `Basic Constraints: CA=TRUE` и отпечатком DER, совпадающим с запрошенным ID.
При наличии Key Usage требуется `keyCertSign`; это не препятствует удалению
ранее добавленного CA.
Некорректный объект даёт `invalid_arg` до записи. В
`/etc/ca-certificates/trust-source/anchors` записывается заново сформированный
PEM сертификата, затем выполняется `/usr/bin/update-ca-trust extract`
с очищенным окружением и `PATH=/usr/bin`.

`add` и `remove` удерживают общую блокировку каталога якорей до завершения
обновления или отката. Конкурирующая запись получает `service_unavailable`.
Ссылка, файл с несколькими именами или сертификат, не соответствующий ID
управляемого CA, дают `conflict` без изменения файла. При ошибке обновления
helper восстанавливает прежние байты якоря или удаляет впервые добавленный
файл. Если во время обновления обнаружена посторонняя замена, helper не
затирает её. Конфликт при откате или ошибка восстановления дают
`service_unavailable`. Откат файла не
гарантирует восстановления уже изменённых выходов системного хранилища.

## Права

Один файл политики
`/usr/share/polkit-1/actions/org.kde.niti.helper.policy` с аннотацией
`org.freedesktop.policykit.exec.path=/usr/lib/niti/niti-helper` и
`org.freedesktop.policykit.exec.argv1`.

| argv1 | Разрешённые действия | `allow_active` |
|:--|:--|:--|
| `vpn-read` | `list`, `status` | `yes` |
| `vpn` | `save`, `delete`, `connect`, `disconnect`, `diagnostics` | `auth_admin_keep` |
| `cert-read` | `list` | `yes` |
| `cert` | `import`, `delete` | `auth_admin_keep` |
| `trust-read` | `list` | `yes` |
| `trust` | `add`, `remove` | `auth_admin` |

Polkit авторизует **группу argv1**, а не отдельный `action`: например, `save`,
`delete`, `connect`, `disconnect` и `diagnostics` разделяют действие
`org.kde.niti.vpn`. Допустимые действия внутри группы проверяет Rust-код.
Авторизация каждой операции отдельным polkit-действием — целевое требование,
не текущее поведение.

Для всех шести действий `allow_any=no` и `allow_inactive=no`. Записывающие
группы дополнительно принимают чтение: `vpn` — `list` и `status`, `cert` и
`trust` — `list`. При прямом вызове действует политика соответствующей группы.
Для `trust` подтверждение администратора не сохраняется между вызовами.
`backend.py` использует отдельные группы `*-read`, доступные активной сессии
без запроса пароля. Закрытые ключи командами чтения не возвращаются.

Отдельные правила `10-plasma-niti.rules` для сетевых D-Bus сервисов описаны в
[модели авторизации](../docs/security/AUTHORIZATION.md); они не изменяют права
шести действий helper, перечисленных выше.
