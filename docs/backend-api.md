# backend.py — клиентский интерфейс

`backend.py` — единственная точка входа для апплета и KCM. Он не выполняет
привилегированных операций сам, а вызывает `niti-helper` через `pkexec`
(протокол — `helper/PROTOCOL.md`).

```
python3 backend.py <command> [args]
```

Каждый вызов печатает в stdout один JSON-объект. Код возврата 0 при `ok`, 1 при
ошибке; текст ошибки всегда есть в JSON, а не только в stderr.

## Передача секретов

Секреты **никогда** не передаются аргументами командной строки: `/proc/<pid>/cmdline`
читается любым пользователем. Пароль передаётся переменной окружения
`NITI_SECRET_B64` (base64, чтобы исключить влияние кавычек и метасимволов shell)
и далее попадает в системную службу только через stdin или D-Bus.

Апплет формирует вызов так:

```
NITI_SECRET_B64='cGFzc3dvcmQ=' python3 backend.py wifi_connect 'SSID'
```

Backend обязан игнорировать `NITI_SECRET_B64` для команд, которые его не
принимают, и никогда не включать его значение в вывод, журнал или текст ошибки.

## Команды

### Сеть (существующие, сохранены без изменений)

| команда | аргументы | результат |
|:--|:--|:--|
| `status` | — | `{backend, online, active_link, links[], wifi{}, vpn{}}` |
| `wifi_scan` | — | `{success, networks[]}` |
| `wifi_connect` | `SSID` (`NITI_SECRET_B64`) | `{success, message}` |
| `wifi_disconnect` | `[IFACE]` | `{success, message}` |
| `wifi_radio` | `on` \| `off` | `{success, radio, message}` |
| `link_action` | `ACTION LINK` | `{success, action, link}` |
| `flush_dns` | — | `{success, output}` |
| `open_settings` | `[KCM_ID]` | `{success}` |

В `status` добавлен ключ `vpn` со значением команды `vpn_status` без `profiles`,
чтобы апплет показывал туннель одним опросом:

```json
"vpn": {"installed": true, "active": false, "established": 0,
        "connected": [{"id": "corp-vpn", "name": "Corporate VPN"}]}
```

#### `wifi_radio`

Включает и выключает Wi-Fi-радио. Аргумент проверяется строго: допустимы только
`on` и `off`, всё остальное — `{"success": false, "error": "..."}` без вызова
внешних команд.

```
python3 backend.py wifi_radio off
```

```json
{"success": true, "radio": "off", "message": ""}
```

```json
{"success": false, "radio": "on", "message": "Error: ..."}
```

Поддерживается только бэкендом NetworkManager (`nmcli radio wifi on|off`,
root не требуется). На systemd-networkd/iwd команда ничего не меняет и
возвращает:

```json
{"success": false,
 "error": "Переключение радио поддерживается только через NetworkManager"}
```

Обходной путь (`rfkill`, перезапуск `iwd.service`) команда намеренно не
использует: на хостах с iwd и wpa_supplicant это меняет состояние чужих служб.

Под systemd-networkd переключатель остаётся видимым, если в системе есть
Wi-Fi-адаптер (апплет видит его через `wifi.interfaces`): нажатие возвращает
отказ выше, и апплет показывает его в баннере ошибки. Положение переключателя
определяется только `status` (`wifi.available`), поэтому оно не меняется, пока
бэкенд не сообщит новое состояние.

### VPN

| команда | аргументы | результат |
|:--|:--|:--|
| `vpn_status` | — | `{service, profiles[], sas[]}` |
| `vpn_save` | JSON в stdin | `{ok, id}` |
| `vpn_delete` | `ID` | `{ok, id}` |
| `vpn_connect` | `ID` | `{ok, id, initiated}` |
| `vpn_disconnect` | `ID` | `{ok, id, terminated}` |
| `vpn_diagnostics` | `ID` | `{entries[]}` |

`vpn_save` принимает тело запроса в stdin, потому что профиль содержит
необязательный `eap_secret`:

```json
{"name": "Corporate VPN", "gateway": "vpn.example.com",
 "server_id": "vpn.example.com", "auth": "cert",
 "cert_id": "sha256:...", "ca_id": "sha256:...",
 "mode": "full", "remote_ts": [], "eap_secret": "..."}
```

Если `NITI_SECRET_B64` задан, его значение перекрывает `eap_secret` из тела.

### Сертификаты и доверие

| команда | аргументы | результат |
|:--|:--|:--|
| `certs_list` | — | `{personal[], ca[]}` |
| `cert_import` | JSON в stdin | `{ok, imported[]}` |
| `cert_delete` | `ID` | `{ok, id}` |
| `trust_list` | — | `{anchors[]}` |
| `trust_add` | `ID` | `{ok, id}` |
| `trust_remove` | `ID` | `{ok, id}` |

Тело `cert_import`:

```json
{"filename": "corp.p12", "content_b64": "...", "kind": "auto"}
```

Пароль PKCS#12 передаётся только через `NITI_SECRET_B64`.

## Ошибки

```json
{"ok": false, "error": "auth_required",
 "detail": "Для изменения VPN нужны права администратора."}
```

| код | когда | что делает интерфейс |
|:--|:--|:--|
| `auth_required` | pkexec отклонён или отменён | предлагает повторить с авторизацией |
| `not_installed` | нет strongSwan | показывает пакет, который нужно установить |
| `service_unavailable` | нет VICI-сокета | предлагает включить `strongswan.service` |
| `invalid_arg` | профиль неполон | подсвечивает поле в форме |
| `not_found` | нет профиля или сертификата | обновляет список |
| `failed` | прочее | показывает `detail` как есть |

Тексты `detail` предназначены человеку и объясняют, какое действие требуется.
