# niti-helper protocol

Привилегированный helper Plasma Niti. Никакого демона: один процесс на один
запрос, вызывается через `pkexec`.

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

Коды ошибок: `denied`, `invalid_request`, `invalid_arg`, `not_found`, `conflict`,
`not_installed`, `service_unavailable`, `failed`.

Правила, которые helper обязан соблюдать:

- Ни один секрет не пишется в stdout, stderr, журнал или argv.
- Секрет приходит только в `payload` (stdin) и только в памяти процесса.
- Пути не принимаются от клиента: путь вычисляется из проверенного
  идентификатора по правилам `paths.py`.
- Идентификаторы проверяются регуляркой `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`.
- Файлы, содержащие ключи или пароли, создаются с правами `0600` через
  `O_CREAT|O_EXCL` во временном каталоге, затем переносятся `rename`.

## Группы и действия

### `vpn` — IKEv2/IPsec через strongSwan

| action | запись | payload | data |
|:--|:--|:--|:--|
| `list` | нет | — | `{"profiles": [Profile]}` |
| `status` | нет | `{"id": "..."}` (опционально) | `{"profiles": [...], "sas": [Sa], "service": Service}` |
| `save` | да | `Profile` | `{"id": "...", "reloaded": bool}` |
| `delete` | да | `{"id": "..."}` | `{"id": "..."}` |
| `connect` | да | `{"id": "..."}` | `{"id": "...", "initiated": bool}` |
| `disconnect` | да | `{"id": "..."}` | `{"id": "...", "terminated": bool}` |
| `diagnostics` | нет | `{"id": "...", "lines": 200}` | `{"entries": [{"ts":"...","level":"...","message":"..."}]}` |

`Service`:

```json
{"installed": true, "active": false, "state": "inactive",
 "vici": false, "version": "6.1.0", "error": "описание, если есть"}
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
{"id": "corp-vpn", "state": "ESTABLISHED", "ike": "corp-vpn",
 "local_ip": "10.10.0.4", "remote_ip": "203.0.113.10",
 "children": [{"name": "corp-vpn", "state": "INSTALLED",
               "in_bytes": 1234, "out_bytes": 5678}]}
```

`cert_id` и `ca_id` ссылаются на идентификаторы из группы `cert`; helper
преобразует их в пути файлов strongSwan из своей таблицы.

### `cert` — сертификаты

| action | запись | payload | data |
|:--|:--|:--|:--|
| `list` | нет | — | `{"personal": [Cert], "ca": [Cert]}` |
| `import` | да | `{"filename": "...", "content_b64": "...", "password": "...", "kind": "auto"}` | `{"imported": [Cert]}` |
| `delete` | да | `{"id": "sha256:..."}` | `{"deleted": true}` |

`Cert`:

```json
{
  "id": "sha256:ab12...",
  "file": "niti-corp.pem",
  "kind": "personal",
  "subject": "CN=user,OU=VPN,O=Example,C=US",
  "issuer": "CN=Example VPN CA,O=Example,C=US",
  "serial": "5EC3B7A6437FA4E0",
  "not_before": "2025-01-01T00:00:00Z",
  "not_after": "2027-01-01T00:00:00Z",
  "expired": false,
  "san": ["user@example.com"],
  "eku": ["TLS Web Client Authentication"],
  "has_private_key": true
}
```

- `id` — SHA-256 отпечаток сертификата в DER, в виде `sha256:` + hex без
  разделителей. Единственный публичный идентификатор.
- `import` принимает PKCS#12 (`.p12`, `.pfx`), PEM и DER. Метод определяется по
  содержимому, а не по имени файла. Внутри PKCS#12 helper извлекает ключ и
  цепочку через OpenSSL; пароль передаётся OpenSSL через файловый дескриптор, не
  через argv.
- Импорт никогда не делает сертификат доверенным. Доверие — отдельная группа.

### `trust` — системное доверие p11-kit

| action | запись | payload | data |
|:--|:--|:--|:--|
| `list` | нет | — | `{"anchors": [{"id": "sha256:...", "label": "..."}]}` |
| `add` | да | `{"id": "sha256:..."}` | `{"id": "...", "added": true}` |
| `remove` | да | `{"id": "sha256:..."}` | `{"id": "...", "removed": true}` |

`add` копирует сертификат из хранилища strongSwan в
`/etc/ca-certificates/trust-source/anchors` и выполняет `update-ca-trust extract`.

## Права

Один файл политики
`/usr/share/polkit-1/actions/org.kde.niti.helper.policy` с аннотацией
`org.freedesktop.policykit.exec.path=/usr/lib/niti/niti-helper` и
`org.freedesktop.policykit.exec.argv1`.

| argv1 | чтение | запись |
|:--|:--|:--|
| `vpn` | `auth_admin` | `auth_admin_keep` |
| `cert` | `auth_admin` | `auth_admin_keep` |
| `trust` | `auth_admin` | `auth_admin_keep` |

Чтение закрытых ключей и профилей требует административных прав, потому что
каталоги `/etc/swanctl/x509` и `/etc/swanctl/private` недоступны пользователю.
Разделение по `argv1` оставлено, чтобы будущие операции чтения можно было открыть
без пароля, не переделывая бинарник.
