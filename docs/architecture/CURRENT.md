# Текущее устройство (подтверждено исходным кодом)

Статус: **Текущее** — каждый пункт этого документа подтверждён файлами
действующего репозитория `plasma-niti`. Это не описание цели и не обещание
будущего. Целевое устройство — в [TARGET.md](TARGET.md); временные конструкции
перехода — в [TRANSITION.md](TRANSITION.md).

## 1. Что это сегодня

`plasma-niti` — лёгкая drop-in замена `plasma-nm` для KDE Plasma 6: сетевое,
VPN- и сертификатовое управление поверх `systemd-networkd`/`iwd`/`wpa_supplicant`
с сохранением полной совместимости с `NetworkManager`, если он присутствует.
Распространяется под GPL-3.0-or-later; форк `plasma-nm-networkd` (lumexren).

Подтверждено: `README.md`, `package/metadata.json`, `kcm/kcm_networkmanagement.desktop`,
`kcm_certificates/kcm_certificates.desktop`, `polkit/org.kde.niti.helper.policy`,
`helper/`, `package/contents/scripts/backend.py`.

## 2. Границы текущего процесса (диаграмма)

```mermaid
flowchart TD
  subgraph U["Пользовательский уровень (непривилегированный)"]
    A["Plasmoid org.kde.plasma.networkmanagement<br/>package/contents/ui/*.qml"]
    B["System Settings KCM<br/>kcm/kcm.cpp · kcm_networkmanagement.so"]
    C["Certificates & Trust KCM<br/>kcm_certificates/kcm_certificates.cpp"]
  end
  subgraph P["Один процесс на запрос (pkexec, без демона)"]
    D["backend.py<br/>package/contents/scripts/backend.py"]
    E["niti-helper (Rust)<br/>helper/src/*.rs → /usr/lib/niti/niti-helper"]
  end
  subgraph S["Системный уровень"]
    F["systemd-networkd / NetworkManager<br/>networkctl · nmcli · resolvectl · ip"]
    G["iwd / wpa_supplicant<br/>iwctl · wpa_cli · iw"]
    H["strongSwan (swanctl/vici)<br/>/etc/swanctl/{x509,private}"]
    I["p11-kit trust / etc/ca-certificates"]
  end

  A -->|"QML: CompactRepresentation/FullRepresentation, статус, скан, Wi-Fi, VPN"| D
  B -->|"KQuickConfigModule: backendData, vpn*, wifi*, certs Q_PROPERTIES"| D
  C -->|"KQuickConfigModule: personal/ca/trust Q_PROPERTIES"| D
  D -->|"pkexec /usr/lib/niti/niti-helper <group> · stdin JSON · stdout JSON"| E
  D -->|"сеть: nmcli/networkctl/resolvectl/ip/iwctl/wpa_cli"| F
  D -->|"Wi-Fi: iwctl/wpa_cli, чтение /sys/class/net"| G
  E -->|"swanctl --initiate/--terminate/--load-conns/--list-sas"| H
  E -->|"p11-kit / update-ca-trust extract"| I
```

Никакого долгоживущего процесса Niti нет: `backend.py` и `niti-helper`
запускаются по запросу и завершаются после одного ответа. Постоянного D-Bus
сервиса, демона состояния или event-канала в текущем коде нет.

## 3. Клиенты

### 3.1. Plasmoid (трей-апплет)

- Идентификатор Plasma: **`org.kde.plasma.networkmanagement`** — это
  **идентификатор совместимости** (drop-in замена `plasma-nm`), а не
  доказательство публичного Niti API. Подтверждено `package/metadata.json`
  (`"Id": "org.kde.plasma.networkmanagement"`) и `README.md`.
- QML: `package/contents/ui/main.qml`, `CompactRepresentation.qml`,
  `FullRepresentation.qml`, `ConnectionItem.qml`, `Toolbar.qml`.
- Вызывает `backend.py` через `Qt.resolvedUrl("../scripts/backend.py")`
  (`main.qml:180`); секрет передаётся только через переменную окружения
  `NITI_SECRET_B64` (`main.qml:290`, base64 от UTF-8 секрета).

### 3.2. Network & VPN KCM (C++ Qt6/KF6)

- `kcm/kcm.h` / `kcm/kcm.cpp`, класс `KCMNetworkmanagement : public KQuickConfigModule`.
- Q_PROPERTY: `backendData`, `wifiNetworks`, `isScanning`, `bannerMessage`,
  `vpnSummary`, `vpnService`, `vpnProfiles`, `vpnSas`, `vpnDiagnostics`,
  `personalCerts`, `caCerts`, `vpnError`, `vpnBusy`, `certificatesLoaded` и др.
- Инвокации: `refreshStatus`, `scanWifi`, `connectWifi`, `disconnectWifi`,
  `executeLinkAction`, `flushDns`, `refreshVpn`, `refreshCertificates`,
  `saveVpnProfile`, `deleteVpnProfile`, `connectVpn`, `disconnectVpn`,
  `loadVpnDiagnostics`, `clearVpnError`.
- Ищет скрипт по трём путям: XDG `plasma/plasmoids/org.kde.plasma.networkmanagement/contents/scripts/backend.py`,
  dev-путь `~/Projects/plasma-niti/package/contents/scripts/backend.py`
  (только для разработки), системный `/usr/share/plasma/plasmoids/.../backend.py`.
- Секрет попадает в `backend.py` **только через окружение** QProcess
  (`kcm.cpp:111` комментарий: «argv is world readable»); тело запроса — через
  stdin, `backend.py` блокирует чтение до закрытия stdin.
- KCM зарегистрирован как `kcm_networkmanagement` (`X-KDE-AliasFor=systemsettings`).

### 3.3. Certificates & Trust KCM (C++ Qt6/KF6)

- `kcm_certificates/kcm_certificates.h` / `.cpp`, класс `KCMCertificates`.
- Q_PROPERTY: `personalCertificates`, `caCertificates`, `trustAnchors`, `busy`,
  `statusMessage`, `statusIsError`.
- Вызывает тот же `backend.py` (`certs_list`, `cert_import`, `cert_delete`,
  `trust_list`, `trust_add`, `trust_remove`); импортированный сертификат **не**
  становится доверенным — доверие отдельная операция (подтверждено
  `kcm_certificates.cpp:220-221`, `backend.py` `cert_import`).

## 4. Backend: `package/contents/scripts/backend.py`

Один скрипт, `#!/usr/bin/env python3`, **одна команда на процесс** (argv[1]),
ответ — JSON в stdout. Никакого демона: `main()` завершается после ответа.

Подтверждённые команды (ветви `main()`):

| Команда | Поведение |
|:--|:--|
| `status` / `get_status` (или без argv) | `nm_get_status()` или `netd_get_status()` по `detect_backend()`; добавляет `vpn_summary()` |
| `wifi_scan [iface]` | `nm_wifi_scan` / `netd_wifi_scan` |
| `wifi_connect ssid` | секрет из `NITI_SECRET_B64`/`niti_secrets`, не из argv; `nmcli ... passwd-file` или `iwctl station connect` (stdin, не `-P`) |
| `wifi_disconnect [iface]` | `nmcli device disconnect` / `iwctl station disconnect` |
| `wifi_radio on\|off` | только NetworkManager (`nmcli radio wifi`); для networkd — отказ |
| `link_action <up\|down\|reconfigure\|renew> <link>` | `nmcli device` / `networkctl up\|down\|reconfigure\|renew` + `ip link` |
| `service_action <start\|stop\|restart\|reload\|enable\|disable>` | `systemctl systemd-networkd` / `networkctl reload` |
| `vpn_status` | `run_helper("vpn-read","status")` → service/profiles/sas |
| `vpn_save` (stdin JSON) | секрет из `NITI_SECRET_B64` → `eap_secret` в payload helper |
| `vpn_delete\|vpn_connect\|vpn_disconnect\|vpn_diagnostics <id>` | валидация id через `paths.check_id`, затем helper группа `vpn` |
| `certs_list` | helper группа `cert-read` action `list` |
| `cert_import` (stdin: filename/content_b64/kind) | `NITI_SECRET_B64` → `password` helper; PKCS#12/PEM; DER-ветка существует, но типичный DER ошибочно классифицируется как PKCS#12 |
| `cert_delete <sha256:...>` | regex `^sha256:[0-9a-fA-F]{64}$`, helper группа `cert` |
| `trust_list` / `trust_add` / `trust_remove` | helper группы `trust-read`/`trust` |
| `open_settings [kcm_id]` | `systemsettings kcm_networkmanagement` или `kcmshell6` |
| `flush_dns` | `resolvectl flush-caches` / `systemd-resolve --flush-caches` |

Сетевой драйвер выбирается `detect_backend()`: `systemctl is-active
NetworkManager` → `systemctl is-active systemd-networkd` → наличие `nmcli` →
fallback `systemd-networkd`. Выбор выполняется заново для каждого вызова: per-call selection only, no
ownership state. Код не хранит владение интерфейсом и не запрещает
NetworkManager и systemd-networkd одновременно изменять один интерфейс;
исключительное владение интерфейсом — целевое требование ADR 0008
(per-interface ownership state, не текущий per-call выбор).

Правила секретов в `backend.py` (подтверждено кодом):
- `NITI_SECRET_B64` удаляется из окружения дочернего `pkexec`-процесса
  (`run_helper`: `env = {k:v for ... if k != "NITI_SECRET_B64"}`).
- Пароль Wi-Fi не попадает в argv: `nmcli connection up ... passwd-file <temp>`
  с `0600` temp-файлом (`_nm_wifi_connect_with_secret`); `iwctl ... connect`
  читает passphrase из stdin (`input_data`), не `-P`.
- `redact()` заменяет известные секреты на `***` в сообщениях об ошибках.

Состояние между вызовами минимально и в памяти процесса: `_helper_state["skip"]`
кэширует «helper не установлен», чтобы не порождать `pkexec` на каждый poll.

## 5. Привилегированный helper: `helper/` (Rust)

Один процесс на запрос, вызывается **только** из `backend.py` через
`pkexec /usr/lib/niti/niti-helper <group>`. Тело — stdin JSON, ответ — stdout
JSON. Никакого демона, никакого D-Bus, никакого собственного polkit-совета:
единственная политика —
`/usr/share/polkit-1/actions/org.kde.niti.helper.policy` (аннотации
`org.freedesktop.policykit.exec.path` и `exec.argv1`).

Полный контракт (группы `vpn`, `vpn-read`, `cert`, `cert-read`, `trust`,
`trust-read`; действия; форматы `Profile`/`Cert`/`Sa`/`Service`; коды ошибок;
правила секретов — «ни один секрет не пишется в stdout/stderr/журнал/argv»,
«пути не принимаются от клиента», id-regex `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`,
`0600`+`O_CREAT|O_EXCL`+`rename`) — **источник `helper/PROTOCOL.md`**. Этот
документ ссылается на него и не дублирует схемы.

Подтверждено кодом `helper/src/main.rs`:

- `main()` читает `argv[1]` как группу, stdin — как JSON-тело, печатает ответ,
  выходит. Группы: `vpn`, `vpn-read`, `cert`, `cert-read`, `trust`, `trust-read`;
  любая другая группа — `InvalidRequest`.
- `dispatch` → `vpn::handle` / `vpn::handle_read` / `cert::handle` /
  `cert::handle_read` / `trust::handle` / `trust::handle_read`.
- `niti-helper` — Cargo-бинар `niti-helper` (`helper/Cargo.toml`, edition 2021,
  зависимости: serde, serde_json, x509-parser 0.18.1, sha2, base64).

Подтверждено `helper/src/vpn.rs`:

- Профили — файлы `niti-<id>.conf` в каталоге `paths::CONF_D` (профили из
  конфигов strongSwan); нечитабельный/непарсящийся файл остаётся в списке с
  `id`, `name`, `file` и `has_secrets`, но без настроек профиля.
- `save`: пишет `niti-<id>.conf` (0644), `eap_secret` — в
  `niti-<id>.secrets.conf` (0600), затем `swanctl --load-conns` (и
  `--load-creds --noprompt` при наличии секрета).
- `connect`/`disconnect`: `swanctl --initiate|--terminate --ike niti-<id>`.
- `diagnostics`: `journalctl -u strongswan.service -n <lines> -o json`.
- `list`/`status` доступны и в режиме чтения (`vpn-read`); запись — только `vpn`.

Граница привилегий сегодня: pkexec-гранулярность по **группе** (`argv1`).
Группы чтения `vpn-read`, `cert-read`, `trust-read` имеют `allow_active=yes`
(доступны активной сессии без пароля); записывающие группы `vpn`, `cert`,
`trust` требуют `auth_admin_keep`. Полный список — в
[`helper/PROTOCOL.md`](../../helper/PROTOCOL.md) и
[модели авторизации](../security/AUTHORIZATION.md). Это текущая, а не целевая
модель авторизации.

## 6. Polkit (текущий)

- Один файл политики `polkit/org.kde.niti.helper.policy` →
  `/usr/share/polkit-1/actions/org.kde.niti.helper.policy`.
- `10-plasma-niti.rules` даёт группам `wheel`/`sudo` беспарольный доступ ко
  всем действиям с префиксами `org.freedesktop.network1.`,
  `org.freedesktop.resolve1.`, `org.freedesktop.iwd.` и
  `org.freedesktop.NetworkManager.`, а также к `manage-units` для пяти
  юнитов: `systemd-networkd.service`, `systemd-resolved.service`,
  `iwd.service`, `NetworkManager.service`, `strongswan.service`. Это шире
  link-state/DHCP/DNS; точная модель — в
  [AUTHORIZATION.md](../security/AUTHORIZATION.md).
- VPN/cert/trust операции идут через `pkexec`: чтение групп `*-read` —
  `allow_active=yes` (без пароля в активной сессии), запись групп `vpn`/`cert`/`trust` —
  `auth_admin_keep`.

## 7. Чего в текущем устройстве НЕТ (важно для разделения статусов)

Эти пункты подтверждены **отсутствием** соответствующих файлов/кода и
фиксируются здесь, чтобы целевые документы не ссылались на них как на готовые:

- **Нет демона** Niti, нет D-Bus сервиса, нет event-канала/событий. Любой
  «реактивный» UI сегодня — это poll `backend.py` из QML/C++ (QTimer
  `m_pollTimer` в `kcm.h`).
- **Нет версионированного публичного API**, нет контрактов провайдеров, нет
  Provider Registry / Lifecycle Manager / Policy Engine / Event Dispatcher.
- **Нет Secret Framework**: есть только `niti_secrets` (Secret Service; на
  KDE обычно `ksecretd`) для Wi-Fi PSK в
  `package/contents/scripts/niti/secrets.py` и
  `NITI_SECRET_B64` как канал одноразового секрета. Системного контура секретов
  (systemd credentials/TPM) нет.
- **Нет Credential Framework**: сертификаты — файлы strongSwan (`/etc/swanctl`),
  доверие — p11-kit anchors; нет System/User/Trust/Hardware Stores, нет
  Certificate Discovery/Enrollment/Renewal/Revocation как сервиса.
- **Нет Routing/DNS Framework** как отдельных компонентов: DNS — только
  `resolvectl flush-caches` и чтение `resolvectl status --json=short`.
- **`org.kde.plasma.networkmanagement` — идентификатор совместимости**, а не
  публичный Niti API. Публичного Niti API в текущем коде нет вообще.
- **Нет Rust runtime-демона**: Rust только в одноразовом `niti-helper`.

## 8. Диаграмма: один запрос от начала до конца (типичный VPN connect)

```mermaid
sequenceDiagram
  autonumber
  actor U as Пользователь (Plasma UI)
  participant Q as QML/KCM (KQuickConfigModule)
  participant B as backend.py (один процесс)
  participant H as niti-helper (pkexec, один процесс)
  participant S as strongSwan (swanctl/vici)

  U->>Q: connectVpn("corp-vpn")
  Q->>B: QProcess exec backend.py vpn_connect corp-vpn (секрет в env NITI_SECRET_B64)
  B->>B: valid_profile_id (paths.check_id, regex)
  B->>H: pkexec /usr/lib/niti/niti-helper vpn · stdin {"action":"connect","payload":{"id":"corp-vpn"}}
  Note over H: polkit: auth_admin_keep (argv1=vpn, запись)
  H->>S: swanctl --initiate --ike niti-corp-vpn
  S-->>H: результат инициации
  H-->>B: stdout {"ok":true,"data":{"id":"corp-vpn","initiated":true}}
  B-->>Q: stdout JSON
  Q-->>U: обновление vpnSas / vpnSummary (poll по QTimer)
```

Тот же паттерн для `cert_import` (секрет из `NITI_SECRET_B64` → `password`
payload), `trust_add` (без секрета), `wifi_connect` (секрет через passwd-file
или stdin `iwctl`, helper не участвует).

## 9. Источники (файлы, подтверждающие этот документ)

- `README.md` — назначение, drop-in, dual backend, polkit-правила.
- `package/metadata.json` — Plasma id `org.kde.plasma.networkmanagement`.
- `package/contents/ui/*.qml`, `kcm/kcm.h|cpp`, `kcm_certificates/*.h|cpp` —
  клиенты и их Q_PROPERTY/инвокации.
- `package/contents/scripts/backend.py` (1524 строки) — команды, драйверы,
  мост к helper, правила секретов.
- `package/contents/scripts/niti/{paths,secrets}.py` — id-валидация, Secret
  Service для Wi-Fi PSK.
- `helper/{Cargo.toml,src/*.rs}` — одноразовый Rust helper, группы/действия.
- `helper/PROTOCOL.md` — нормативный протокол helper (ссылка, не копия).
- `polkit/org.kde.niti.helper.policy`, `10-plasma-niti.rules` — polkit-грань.
