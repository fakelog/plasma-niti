# M4 — WPA-Enterprise/EAP-TLS через iwd

Проектное решение для M4 без NetworkManager. Код в этом документе не меняется;
всё ниже проверено по установленным на хосте man-страницам и файлам пакета
`iwd 3.12-2.1`.

## 1. Что подтверждено на хосте

| Факт | Источник |
|:--|:--|
| `iwd 3.12-2.1`, `/usr/lib/iwd/iwd` (root:root 755) | `pacman -Q iwd`, `pacman -Ql iwd` |
| `/etc/iwd` отсутствует → `main.conf` нет, действуют значения по умолчанию | `ls /etc/iwd`, `man 5 iwd.config` |
| Профили: `/var/lib/iwd`, каталог `root:root 700` | `StateDirectory=iwd`, `StateDirectoryMode=0700` в `/usr/lib/systemd/system/iwd.service` |
| `iwd.service` — `Type=dbus`, `disabled`/`inactive`; D-Bus-активация через `net.connman.iwd.service` (`Exec=/bin/false`, `SystemdService=iwd.service`) | systemd-юниты пакета |
| D-Bus-политика: `send_destination` разрешён только `root` и группам `wheel`, `network`; для остальных `deny` | `/usr/share/dbus-1/system.d/iwd-dbus.conf` |
| Сейчас `wlan0` в состоянии `connected` с профилем `Midgard`, ведёт NetworkManager | `nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status` |
| В системе есть `nmcli`, `busctl`, `gdbus` | `command -v` |

Документированного D-Bus API в пакете нет: `man 7 iwd.dbus` не установлен,
`/usr/share/doc/iwd` содержит только сборочный `README`. Имена интерфейсов,
методов и свойств ниже взяты из строк самого бинарника `iwd` и `iwctl`;
формального описания сигнатур на диске нет.

## 2. Формат профиля EAP-TLS

Файл: `/var/lib/iwd/<ssid>.8021x`. Имя — SSID дословно, если он состоит только
из букв, цифр, пробелов, `_` и `-`; иначе имя целиком кодируется как `=` +
нижний hex всего SSID (`man 5 iwd.network`, раздел NAMING: «encoded as an equal
sign followed by the lower-case hex encoding of the name»). Каталог —
`$STATE_DIRECTORY`, по умолчанию `/var/lib/iwd`; iwd следит за каталогом и
подхватывает изменения без перезапуска («iwd monitors the directory for
changes», раздел DESCRIPTION).

Синтаксис — keyfile в стиле GNOME: группы `[Settings]`, `[Security]`, `[Network]`,
`[IPv4]`, `[IPv6]`; строки `Ключ=Значение`; `#` — комментарий; экранируются
пробел в начале значения, `\t`, `\r`, `\n`, `\`.

Минимальный EAP-TLS профиль (состав ключей — по примеру «TLS» из
`man 5 iwd.network`, пути — по решению раздела 5):

```ini
[Settings]
AutoConnect=false

[Security]
EAP-Method=TLS
EAP-Identity=user@example.com
EAP-TLS-ClientCert=/etc/iwd/niti/certs/<sha256>.pem
EAP-TLS-ClientKey=/etc/iwd/niti/private/<sha256>.key
EAP-TLS-CACert=/etc/iwd/niti/certs/<sha256>.pem
EAP-TLS-ServerDomainMask=*.example.com
```

| Поле | Тип по man | Обязательность |
|:--|:--|:--|
| `EAP-Method` | `AKA`, `AKA'`, `MSCHAPV2`, `PEAP`, `PWD`, `SIM`, `TLS`, `TTLS` | обязательно; `TLS` для EAP-TLS |
| `EAP-Identity` | string, открытым текстом | для TLS-методов «might still require … depending on the RADIUS server configuration» |
| `EAP-TLS-CACert` (также `EAP-TTLS-CACert`, `EAP-PEAP-CACert`) | **absolute file path** или embedded PEM | если опущено, цепочка сервера **не проверяется** («not recommended») |
| `EAP-TLS-ClientCert` | absolute file path или embedded PEM | клиентский сертификат или цепочка |
| `EAP-TLS-ClientKey` | absolute file path или embedded PEM; рекомендован PKCS#8 PEM | ключ к `EAP-TLS-ClientCert` |
| `EAP-TLS-ClientKeyBundle` | **только absolute file path**, рекомендован PKCS#12 | альтернатива паре ClientCert+ClientKey |
| `EAP-TLS-ClientKeyPassphrase` | string | если ключ зашифрован; иначе iwd спросит агента при подключении |
| `EAP-TLS-ServerDomainMask` | string, маски через `;`, `*` — целый сегмент | проверка DNS SAN/CN сервера |
| `EAP-TLS-FastReauthentication` | `true`/`false` | кэш TLS-сессий; отключать при кривых NAS |
| `EAP-Password` / `EAP-Password-Hash` | string / hex | только для GTC, MD5, MSCHAPV2, PWD — для TLS не нужны |

PEAP и TTLS поддерживаются тем же файлом (разделы EXAMPLES «TTLS + PAP»,
«PEAP + MSCHAPv2»): для внешнего метода задаются `EAP-PEAP-CACert` /
`EAP-PEAP-ServerDomainMask`, внутренний — через префикс
`EAP-PEAP-Phase2-*` (ключ `EAP-PEAP-Phase2-Method=MSCHAPV2`) или
`EAP-TTLS-Phase2-*` (`Tunneled-PAP`, `Tunneled-CHAP`, `Tunneled-MSCHAP`,
`Tunneled-MSCHAPv2` либо любой EAP-метод). То есть одна и та же схема профиля
покрывает TLS, PEAP и TTLS; отдельного кода под каждый метод не требуется.

Про embed: PEM можно вложить в тот же файл группой `[@pem@<имя>]` и сослаться
как `EAP-TLS-CACert=embed:my_ca_cert` (раздел «Embedded PEMs»). Для Niti этот
вариант отклоняется: приватный ключ попал бы в профиль, а профиль iwd при
соединении дописывается самим iwd.

Про шифрование: `[Security]` может быть зашифрован через `SystemdEncrypt`
(`man 5 iwd.config`); после шифрования профиль нельзя править вручную и нельзя
расшифровать средствами самого iwd — только `iwd-decrypt-profile` при известном
секрете. Значит, helper должен **отказываться** писать в профиль, где `[Security]`
содержит только `EncryptedSalt`/`EncryptedSecurity`: man прямо предупреждает, что
изменение таких значений ломает подключение.

## 3. Права, которые ждёт iwd

`iwd.service` работает от root с `ProtectSystem=strict`, `ProtectHome=yes`,
`NoNewPrivileges=true`, `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
CAP_NET_BIND_SERVICE`, `DevicePolicy=closed` и `DeviceAllow=/dev/rfkill rw`.
`ConfigurationDirectory=iwd` (`/etc/iwd`) и `StateDirectory=iwd`
(`/var/lib/iwd`, режим 0700) объявлены в юните, поэтому оба каталога доступны
демону на запись при `ProtectSystem=strict`.

Следствия для путей сертификатов:

- `/var/lib/iwd` — `0700 root:root`: файлы внутри недоступны ни пользователю, ни
  helper'у под обычным пользователем. Класть туда сертификаты можно, но тогда их
  нельзя показать в KCM без root.
- `/etc/iwd` — `ConfigurationDirectory`, каталог в зоне записи демона; годится
  для файлов, которые helper пишет от root, а iwd только читает.
- `/etc/swanctl/{x509,x509ca,private}` уже существуют (`755/755/750 root:root`) и
  используются группой `cert`. Приватный ключ там — `0600`.

Права iwd на чтение ключа man-страницы не задают; требование выводится из юнита
(демон = root, читает любой путь, разрешённый песочницей) и из минимальной
практики. Документируем как правило проекта, а не как цитату из man:
каталог ключей `0700 root:root`, ключ `0600 root:root`, сертификаты `0644`.

## 4. D-Bus против файлов

Что реально есть в API (по строкам бинарников, интерфейсы под
`/net/connman/iwd`):

- `net.connman.iwd.AgentManager.RegisterAgent/UnregisterAgent` (`iwd`, `iwctl`) и
  интерфейс `net.connman.iwd.Agent` с методами `RequestUserNameAndPassword`,
  `RequestUserPassword`, `RequestPrivateKeyPassphrase`, `RequestPassphrase`
  (+ `Cancel`, `Release`).
- `net.connman.iwd.Station`: `Disconnect`, `ConnectHiddenNetwork`,
  `GetNetworks`, `GetOrderedNetworks`, `GetDiagnostics`; свойства `State`,
  `Scanning`, `ConnectedNetwork`, `AutoConnect`.
- `net.connman.iwd.KnownNetwork`: `Forget`, `LastConnectedTime`.
- Общего «provision network with settings» метода нет; `Settings` в бинарнике —
  это имя группы в файле профиля, а не D-Bus-метод.

Оговорка: ни `man 7 iwd.dbus`, ни описания API в `/usr/share/doc/iwd` в пакете
нет, а строки `Connect` и `Scan` не встречаются отдельными токенами — компоновщик
слил их в `ConnectHiddenNetwork`/`ConnectedNetwork`, поэтому сигнатуры методов с
диска не восстанавливаются. Из этого следует практический вывод: собственный
D-Bus-клиент был бы догадкой, а документированный и уже используемый в проекте
путь — CLI `iwctl` (`man 1 iwctl`: `iwctl station DEVICE connect SSID`;
`package/contents/scripts/backend.py:513` уже вызывает
`iwctl station IFACE show`).

Отсюда главный вывод: **EAP-TLS нельзя полностью провизионировать через D-Bus
без root.** Через агент можно передать только те секреты, которые iwd спросит в
момент подключения (идентичность, пароль, парольную фразу к ключу) — но не
`EAP-TLS-ClientCert`, `EAP-TLS-ClientKey`, `CACert` и `ServerDomainMask`: это
исключительно поля файла профиля. Вдобавок D-Bus-политика пакета пускает к
`send_destination=net.connman.iwd` только `root`, `wheel` и `network`, а у
обычного пользователя нужных прав нет.

**Решение: файл профиля пишет helper, действия идут через `iwctl`.** Helper от
root создаёт `/var/lib/iwd/<ssid>.8021x` с правами `0600`; iwd сам замечает файл
и обновляет состояние (man: «iwd monitors the directory for changes»), поэтому
`reload`/`restart` iwd не нужен — это и снимает необходимость запускать или
перезапускать службу. Подключение инициируется
`iwctl station <dev> connect <ssid>`, состояние читается
`iwctl station <dev> show`; секреты не передаются ни в argv, ни в D-Bus.

Почему не агент: агент потребовал бы держать долгоживущий процесс на шине
(нарушает «никаких своих демонов») и всё равно не умеет задавать пути к
сертификатам.

Почему не полагаться на автоподключение: профиль с `AutoConnect=true` iwd
поднимет сам, но для Niti это скрытое действие без обратной связи; helper пишет
`AutoConnect=false`, подключение делает явная команда.

## 5. Где хранить сертификаты

Рекомендация: **отдельный каталог под контролем helper'а, файлы — копии из
хранилища `cert`.**

```
/etc/iwd/niti/certs/   0755 root:root   публичные сертификаты и CA (0644)
/etc/iwd/niti/private/ 0700 root:root   приватные ключи (0600)
```

Обоснование:

- Переиспользование `/etc/swanctl/x509*` и `/etc/swanctl/private` напрямую
  означало бы, что профиль Wi-Fi ссылается на файлы другой подсистемы: удаление
  сертификата в KCM «Сертификаты» молча ломает Wi-Fi, а `swanctl --load-creds`
  и iwd читают одни и те же объекты с разными ожиданиями (strongSwan ждёт
  `x509/`, iwd — произвольный путь). Это скрытая связность.
- Отдельный каталог оставляет единственный источник правды по сертификатам —
  хранилище `cert` (идентификатор `sha256:…`), а helper материализует из него
  файлы в `/etc/iwd/niti/` при `save` и удаляет при `delete`. Так же уже
  устроен `trust add`: копия из хранилища в системный каталог.
- `/etc/iwd` уже объявлен в юните как `ConfigurationDirectory`, поэтому это
  штатное место для конфигурации iwd, а не самодельный путь.
- `/var/lib/iwd` не годится: `0700`, и пользователь не увидит, что там лежит.

Пути в профиле — абсолютные (man требует «absolute file path»), например
`EAP-TLS-ClientKey=/etc/iwd/niti/private/<sha256>.key`. Идентификатор
сертификата берётся из `cert list`; отдельного «wifi-хранилища» сертификатов не
заводим — иначе в системе будет два списка одних и тех же файлов.

Имя файла — `<hex-отпечаток>.pem` / `.key`, без пользовательских строк: SSID в
имени сертификата не участвует, поэтому один и тот же сертификат
переиспользуется несколькими профилями, а имя файла не зависит от того, что
ввёл пользователь.

## 6. Защита от NetworkManager

На хосте конфликт уже случался: `iwd` D-Bus-активируется по обращению к
`net.connman.iwd` и забирает `wlan0` у NetworkManager. Поэтому guard стоит
**первым** в каждой команде `wifi_enterprise_*`, включая `status` (он читает
состояние станции у iwd). Единственное исключение — `wifi_enterprise_list`: он
читает только файлы в `/var/lib/iwd` и iwd не касается, поэтому профили можно
показать даже при конфликте (с `conflict != null` в ответе).

Важно: guard проверяет владельца, он ничего не отключает. `nmcli device set
<iface> managed no` в Niti не выполняется — это перенастройка чужой подсистемы
и решение пользователя, а не автоматическое действие.

Порядок проверок (guard), до любого обращения к iwd:

1. `systemctl is-active NetworkManager` — если не `active`, iwd-путь свободен,
   проверяем только наличие `iwctl` (`shutil.which`, как в
   `package/contents/scripts/backend.py:513`).
2. Если NM активен: `nmcli -t -f DEVICE,TYPE device status` и наличие
   беспроводного устройства в выводе. Есть wifi-устройство → `conflict`,
   iwd не трогаем. Нет wifi-устройств (NM ведёт только проводные/иные линки) —
   операция разрешена.
3. `STATE` устройства в `nmcli -t -f DEVICE,STATE device status`: `connected` и
   `disconnected` одинаково означают, что устройство принадлежит NM. Признак
   чужого владения — само присутствие устройства в списке NM, а не его состояние.

Сообщение для человека (не менять на «не удалось подключиться»):

```
Wi-Fi управляет NetworkManager. Enterprise-подключение через iwd невозможно,
пока NetworkManager владеет интерфейсом. Отключите Wi-Fi в NetworkManager или
переключите бэкенд Wi-Fi на iwd (NetworkManager.conf: [device] wifi.backend=iwd).
```

Проверка только читает состояние (`systemctl is-active`, `nmcli -t -f DEVICE,TYPE
device status`) — она не запускает и не останавливает службы. Отдельно
фиксируем: обращение к `net.connman.iwd` (через `busctl`, `gdbus` или `iwctl`)
само по себе активирует iwd по D-Bus (`net.connman.iwd.service` →
`SystemdService=iwd.service`), поэтому guard обязан стоять **до** первого такого
вызова — включая `iwctl station <dev> show` в `status`.

Замечание по политике: `10-plasma-niti.rules` уже содержит
`org.freedesktop.iwd.` в списке разрешённых префиксов. Проверено: пакет `iwd`
не устанавливает ни одного файла в `/usr/share/polkit-1/` (`pacman -Ql iwd`), а
доступ к шине задан группами в `iwd-dbus.conf`. То есть это правило для iwd
бесполезно, а вреда не добавляет: барьер — D-Bus-политика пакета, где не-root
допускаются лишь `wheel` и `network`. Проверка владельца интерфейса всё равно
остаётся обязательной и от конфликта с NetworkManager не освобождает.

## 7. Группа `wifi` в helper'е

Новая группа в `niti-helper` по образцу `vpn`/`cert`/`trust`:

- `pkexec /usr/lib/niti/niti-helper wifi` — `argv1=wifi`.
- Действие polkit `org.kde.niti.wifi` (файл
  `polkit/org.kde.niti.helper.policy`): `allow_active=auth_admin_keep`,
  `allow_any=no`, `allow_inactive=no`, аннотации `exec.path` и `exec.argv1`.
- `10-plasma-niti.rules` трогать не требуется (см. замечание в разделе 6):
  профили пишет helper, рабочие вызовы идут через `pkexec ... wifi`, а
  D-Bus-политика пакета пускает `wheel` к шине и без этого правила.
- `backend.py`: `HELPER_GROUPS` дополнить `"wifi"`, `HELPER_DETAILS` — текстами
  для `wifi` (по образцу существующих).
- Все записи — от root: каталог `/var/lib/iwd` уже `0700 root:root`, профиль
  `0600`, ключи `0600`, каталог ключей `0700`. Создание файлов — во временном
  каталоге с `O_CREAT|O_EXCL`, затем `rename` (как в `helper/src/cert.rs`,
  `write_file`).

Файлы, которыми владеет helper:

| Путь | Владелец | Права |
|:--|:--|:--|
| `/var/lib/iwd/<ssid>.8021x` | root:root | 0600 |
| `/etc/iwd/niti/certs/<id>.pem` | root:root | 0644 |
| `/etc/iwd/niti/private/<id>.key` | root:root | 0600 |
| `/etc/iwd/niti/private/` | root:root | 0700 |

Источник правды — файл профиля, как у `vpn`: `list` читает `/var/lib/iwd/*.8021x`
и разбирает их обратно в JSON. Отличие от `vpn` в том, что имя файла задаёт iwd
(SSID + `.8021x`), а не helper, поэтому внутренний `id` профиля — это SSID,
закодированный по правилу NAMING. Человекочитаемое `name` — сам SSID.

Проблема владения: iwd сам создаёт `.8021x` для сетей, к которым подключались
вручную (man: «iwd will also modify these files in the course of network
connections or as a result of D-Bus API invocations»). Helper обязан отличать
свои профили от чужих и никогда не удалять чужие. Произвольный ключ в
`[Settings]` для этого не годится — iwd его молча проигнорирует, но полагаться на
недокументированное поведение нельзя. Практичное решение: реестр управляемых
SSID в `/var/lib/niti/wifi.json`, рядом с существующим `state.json`
(`package/contents/scripts/niti/paths.py`, `NITI_STATE_DIR`). Профиль вне
реестра показывается в списке как `managed: false` без секретов и не удаляется
(`invalid_arg`).

## 8. Команды backend'а

Именование и форма — как у `vpn_*` (`docs/backend-api.md`, `helper/PROTOCOL.md`):
один JSON-объект в stdout, `pkexec` на запрос, секрет только через stdin.

| команда | аргументы | helper | запись |
|:--|:--|:--|:--|
| `wifi_enterprise_list` | — | `wifi/list` | нет |
| `wifi_enterprise_save` | JSON в stdin | `wifi/save` | да |
| `wifi_enterprise_delete` | `ID` | `wifi/delete` | да |
| `wifi_enterprise_connect` | `ID` | `wifi/connect` | да |
| `wifi_enterprise_disconnect` | — | `wifi/disconnect` | да |
| `wifi_enterprise_status` | — | `wifi/status` | нет |

Секрет нужен только `save` (`NITI_SECRET_B64` → `eap_password`): к моменту
`connect` пароль уже лежит в профиле, и повторная передача была бы лишней
копией в памяти процесса. `disconnect` не принимает `ID`, потому что
отключается устройство, а не профиль.

`wifi_enterprise_save`, тело запроса (в ответах `eap_password` отсутствует):

```json
{
  "name": "Corp",
  "ssid": "Corp",
  "method": "tls",
  "eap_identity": "user@example.com",
  "cert_id": "sha256:ab12…",
  "ca_id": "sha256:cd34…",
  "server_domain_mask": "*.example.com",
  "phase2": "",
  "eap_password": "…",
  "hidden": false,
  "autoconnect": false
}
```

- `ssid` — обязателен и **является идентификатором**: имя файла профиля
  `<ssid>.8021x` задаёт iwd, отдельного `id` нет. В ответах `id` — это
  закодированный по NAMING стем имени файла; `delete`/`connect`/`disconnect`
  принимают именно его, чтобы backend не кодировал SSID повторно.
  Валидатору `paths::check_id` (`helper/src/paths.rs`) SSID не подчиняется: по
  NAMING допустимы пробелы и `=` + hex. Нужен отдельный валидатор для `id` этой
  группы: только `[A-Za-z0-9 _.-]` и `=` + hex, длина ≤ 32 байта (предел SSID);
  `/`, `\0` и `..` запрещены — иначе имя файла выйдет за `/var/lib/iwd`.
- `method`: `tls` | `peap` | `ttls`; отображается в `EAP-Method` как
  `TLS` | `PEAP` | `TTLS`.
- `phase2` — только для `peap`/`ttls` (`MSCHAPV2` → `EAP-PEAP-Phase2-Method`,
  `Tunneled-PAP` → `EAP-TTLS-Phase2-Method`).
- `cert_id` и `ca_id` ссылаются на хранилище `cert`; helper превращает их в
  абсолютные пути под `/etc/iwd/niti/` (раздел 5). Для `peap`/`ttls` `cert_id`
  не нужен: внутренний метод аутентифицируется паролем.
- `server_domain_mask` обязателен: профиль без проверки имени сервера не
  сохраняется (`invalid_arg`) — та же политика, что `ca_id`/`server_id` у VPN.
- `eap_password` допустим только в запросе `save`; для `tls` игнорируется. Если
  задан `NITI_SECRET_B64`, он перекрывает значение из тела — та же схема, что у
  `vpn_save`.
- `autoconnect` по умолчанию `false` (раздел 4).

Куда попадает пароль PEAP/TTLS. В профиль, открытым текстом:
`EAP-PEAP-Phase2-Password=…` / `EAP-TTLS-Phase2-Password=…`, файл `0600
root:root`. Это осознанное отступление от `package/contents/scripts/niti/secrets.py`,
где пользовательские секреты лежат в Secret Service: iwd берёт пароль только из
профиля или у агента, а агент Niti не реализует (раздел 4). Вариант «не писать
пароль, спрашивать при каждом подключении» требовал бы собственного агента на
шине, то есть демона. Компромисс фиксируем явно: пароль лежит рядом с ключами в
`/var/lib/iwd` (каталог `0700`), а не в пользовательском хранилище, и в ответах
helper'а его нет (`has_password: true/false`). Для `tls` этот путь не
задействован вообще.

Профиль в ответе (`Profile`):

```json
{
  "id": "Corp",
  "name": "Corp",
  "ssid": "Corp",
  "method": "tls",
  "eap_identity": "user@example.com",
  "cert_id": "sha256:ab12…",
  "ca_id": "sha256:cd34…",
  "server_domain_mask": "*.example.com",
  "phase2": "",
  "has_password": false,
  "hidden": false,
  "autoconnect": false,
  "managed": true,
  "file": "/var/lib/iwd/Corp.8021x"
}
```

`wifi_enterprise_status` — реальное состояние из iwd, без имитации:

```json
{
  "backend": "iwd",
  "iwd": {"installed": true, "active": true, "version": "3.12"},
  "conflict": null,
  "station": {"device": "wlan0", "state": "connected",
              "connected_network": "Corp", "scanning": false},
  "profiles": [Profile]
}
```

`conflict` — `null` либо объект `{"owner": "NetworkManager", "device": "wlan0",
"detail": "…"}` (раздел 6). При `conflict != null` поля `iwd` и `station`
равны `null` — их нечем заполнить, не активировав iwd, — а `profiles` остаётся
списком из файлов (профили читаются с диска без обращения к службе).

Ошибки — существующие коды (`denied`, `invalid_request`, `invalid_arg`,
`not_found`, `conflict`, `not_installed`, `service_unavailable`, `failed`).
`conflict` уже есть в `HELPER_CODE_MAP` `backend.py`, новых кодов не требуется.

## 9. Известные ограничения и что не проверено

- `EAP-TLS-ClientKeyPassphrase` в профиле — это секрет в файле. Ключ без
  пароля проще: хранить ключ `0600` и не писать парольную фразу в профиль.
  Если ключ зашифрован, iwd спросит агента при подключении, а агент у Niti не
  реализуется (раздел 4) — такой профиль helper отклоняет с `invalid_arg` и
  просит импортировать незашифрованный ключ.
- `iwd-decrypt-profile`, который упоминает `man 5 iwd.config`, в пакете
  отсутствует (`pacman -Ql iwd` его не содержит), поэтому профили с
  `SystemdEncrypt` Niti не поддерживает.
- Всё выше — по man-страницам и файлам пакета. Сигнатуры D-Bus, поведение
  подключения без зарегистрированного агента и фактическое чтение ключей
  демоном **не проверены**: на хосте NetworkManager владеет `wlan0`, и запуск
  iwd запрещён условиями задачи.

## 10. Вне области M4

- Запуск, остановка, перезапуск `iwd.service` и любая D-Bus-активация iwd в
  рамках проверки.
- Любое живое подключение к Wi-Fi, сканирование эфира, работа с
  `mac80211_hwsim`.
- Отключение или перенастройка NetworkManager, правка `/etc/NetworkManager/`.
- Собственный агент `net.connman.iwd.Agent` и собственный демон.
- Шифрование профилей через systemd-credentials.
- WPA3-Enterprise (192-битный режим) — man его не описывает отдельно от
  `[Security]`.

## 11. Прочитанные man-страницы

- `man 5 iwd.network` — формат профиля, NAMING, `[Security]`, embedded PEM,
  EXAMPLES (TLS/TTLS/PEAP).
- `man 5 iwd.config` — `$CONFIGURATION_DIRECTORY`, `[General]`
  `EnableNetworkConfiguration`, `NameResolvingService`, `SystemdEncrypt`.
- `man 8 iwd` — `$STATE_DIRECTORY`, `$CONFIGURATION_DIRECTORY`.
- `man 5 iwd.ap` — просмотрено, к клиентскому EAP-TLS не относится.
- `man 7 iwd.debug` — только переменные отладки, API не документирует.
- `man 1 iwctl` — только `--passphrase`, `--username`, `--password`; состава
  D-Bus API не описывает.

Дополнительно прочитаны: `/usr/lib/systemd/system/iwd.service`,
`/usr/share/dbus-1/system.d/iwd-dbus.conf`,
`/usr/share/dbus-1/system-services/net.connman.iwd.service`,
`/usr/lib/systemd/network/80-iwd.link`, `/usr/share/doc/iwd/README`,
`strings /usr/lib/iwd/iwd`, `strings /usr/bin/iwctl`.
