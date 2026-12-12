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
  `O_CREAT|O_EXCL` во временном каталоге, затем переносятся `rename`.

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
- Формат определяется по содержимому, а не расширению. Поддерживаются PKCS#12
  и PEM. Ветка DER существует, но текущий `detect()` относит типичный DER
  X.509 с префиксом `30 82`/`30 83` к PKCS#12, поэтому надёжный импорт DER не
  подтверждён. Это открытый дефект реализации, а не поддерживаемая гарантия.
- Внутри PKCS#12 helper извлекает ключ и цепочку через OpenSSL; пароль
  передаётся OpenSSL через stdin, не через argv. Исходный контейнер сохраняется
  в `/etc/swanctl/pkcs12/<stem>.p12` с правами `0600` и после успешного импорта
  остаётся на диске. Автоматической очистки после успеха нет.
- Поле `has_private_key` достоверно проверяется только для личных
  сертификатов. В списке CA оно всегда `true` независимо от наличия ключа —
  открытое ограничение текущего ответа.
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

`add` принимает из хранилища strongSwan только одиночный PEM-сертификат
с `Basic Constraints: CA=TRUE` и отпечатком DER, совпадающим с запрошенным ID.
Некорректный объект даёт `invalid_arg` до записи. В
`/etc/ca-certificates/trust-source/anchors` записывается заново сформированный
PEM сертификата, затем выполняется `update-ca-trust extract`.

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
| `trust` | `add`, `remove` | `auth_admin_keep` |

Polkit авторизует **группу argv1**, а не отдельный `action`: например, `save`,
`delete`, `connect`, `disconnect` и `diagnostics` разделяют действие
`org.kde.niti.vpn`. Допустимые действия внутри группы проверяет Rust-код.
Авторизация каждой операции отдельным polkit-действием — целевое требование,
не текущее поведение.

Для всех шести действий `allow_any=no` и `allow_inactive=no`. Записывающие
группы дополнительно принимают чтение: `vpn` — `list` и `status`, `cert` и
`trust` — `list`. При прямом вызове такие запросы требуют `auth_admin_keep`;
`backend.py` использует отдельные группы `*-read`, доступные активной сессии
без запроса пароля. Закрытые ключи командами чтения не возвращаются.

Отдельные правила `10-plasma-niti.rules` для сетевых D-Bus сервисов описаны в
[модели авторизации](../docs/security/AUTHORIZATION.md); они не изменяют права
шести действий helper, перечисленных выше.
