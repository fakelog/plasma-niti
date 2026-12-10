# Текущие интерфейсы (CURRENT)

> **Статус: Текущее.** Внутренний контракт текущей реализации, нестабильный как публичный API (нестабильно до milestone версионирования M1, ADR 0002). Только то, что подтверждено кодом
> репозитория: `package/contents/scripts/backend.py` (CLI/JSON-dispatcher) и
> `helper/PROTOCOL.md` (протокол привилегированного процесса). Никаких D-Bus-файлов, XML-описаний интерфейсов или стабильных
> контрактов в репозитории нет; раздел не изобретает их задним числом.

## 0. Граница: что здесь есть и чего нет

Есть:

- однократный JSON/CLI-диспетчер `backend.py` — CLI для QML-клиентов
  (апплет, KCM), один процесс на команду, stdout — печатный JSON;
- внутренний протокол `niti-helper` поверх `pkexec` — один процесс на один
  запрос, тело в stdin, ответ в stdout
  ([`helper/PROTOCOL.md`](../../helper/PROTOCOL.md)). Единственный источник
  его полной схемы (группы `vpn`/`cert`/`trust`, `Profile`/`Sa`/`Cert`,
  коды ошибок, права polkit). Этот раздел границу описывает, схемы **не**
  дублирует.

Нет (явно, чтобы не переобъявить желаемое существующим):

- **нет** публичного D-Bus API, системного имени, объектов и интерфейсов;
- **нет** сигналов/событий на шине; реактивность UI сегодня —
  повторный вызов CLI по таймеру, а не подписка;
- **нет** стабильной совместимости: ни версионирования, ни периода
  сосуществования форм; имена команд и коды ошибок меняются вместе с кодом;
- **нет** контракта провайдера и capabilities-обнаружения в публичном виде
  (целевое — ADR 0003, `architecture/PROVIDER_CONTRACTS.md`);
- секреты не появляются в stdout/stderr/argv/журнале helper, но закрытые ключи
  и PKCS#12-контейнеры сохраняются в `/etc/swanctl` (правила и ограничения —
  `helper/PROTOCOL.md`) — это свойство текущей реализации, а не заявление о
  целевом API.

## 1. CLI `backend.py` — диспетчер команд

Вызывается с аргументами; одна команда на процесс; результат — JSON на stdout.
Команды диспетчеризуются по `sys.argv[1]`. Поведение подтверждено кодом
(`main()`, `package/contents/scripts/backend.py`).

### 1.1. Команды (текущий набор)

| Команда | Аргументы | Что делает | Источник |
|:--|:--|:--|:--|
| `status` / `get_status` / без аргумента | — | статус бэкенда + `vpn_summary` | `main()` |
| `wifi_scan` | `[iface]` | скан сетей текущего бэкенда | `nm_wifi_scan`/`netd_wifi_scan` |
| `wifi_connect` | `ssid` | подключение; секрет приходит от фронтенда в `NITI_SECRET_B64` (env текущего процесса backend), иначе читается из Secret Service; stdin и argv команды секрет не содержат | `nm_wifi_connect`/`netd_wifi_connect` |
| `wifi_disconnect` | `[iface]` | отключение | `nm_wifi_disconnect`/`netd_wifi_disconnect` |
| `wifi_radio` | `on|off` | радио Wi-Fi (только NetworkManager; иначе отказ) | `wifi_radio` |
| `link_action` | `action link` | up/down/reconfigure/renew | `nm_link_action`/`netd_link_action` |
| `service_action` | `start|stop|...` | `systemctl`/`networkctl reload` для `systemd-networkd` | `service_action` |
| `vpn_status` | — | `vpn_status` (profiles/sas/service) | `vpn_status` |
| `vpn_save` | stdin JSON | `run_helper("vpn","save")` | `vpn_save` |
| `vpn_delete` | `profile_id` | удаление профиля | `vpn_delete` |
| `vpn_connect` | `profile_id` | запуск соединения | `vpn_connect` |
| `vpn_disconnect` | `profile_id` | завершение соединения | `vpn_disconnect` |
| `vpn_diagnostics` | `profile_id` | последние записи журнала | `vpn_diagnostics` |
| `certs_list` | — | `cert-read list` | `certs_list` |
| `cert_import` | stdin JSON | импорт PKCS#12/PEM; типичный DER ошибочно направляется в PKCS#12 — открытое ограничение | `cert_import` |
| `cert_delete` | `cert_id` | удаление по `sha256:...` | `cert_delete` |
| `trust_list` | — | `trust-read list` | `trust_list` |
| `trust_add` / `trust_remove` | `cert_id` | доверие p11-kit | `trust_add`/`trust_remove` |
| `open_settings` | `[kcm_id]` | запускает `systemsettings`/`kcmshell6` | `open_settings` |
| `flush_dns` | — | `resolvectl flush-caches` / `systemd-resolve` | `flush_dns` |

Всё остальное — `{"error": "Unknown command ..."}` (ветка `else` в `main()`).

### 1.2. Границы диспетчера (факты из кода)

- **Однократность.** Один вызов — одна команда — один JSON-ответ. Нет
  сессии, подписки, потока событий. Реактивность UI на стороне клиента.
- **Секреты — два разных уровня, не путать.**
  (1) *Фронтенд→backend* (`backend.py` как per-user процесс): секрет приходит
  в env `NITI_SECRET_B64` текущего процесса `backend.py` (в transient shell /
  argv вызова CLI его быть не должно — QML дополнительно оставляет секрет в
  transient argv `/bin/sh -c` до `exec`, что является переходным риском);
  stdin JSON используется для `vpn_save` и `cert_import`, но не `wifi_connect`;
  `backend.py` не помещает секрет в собственные argv.
  (2) *Backend→helper*: единственный путь — stdin payload JSON запроса
  (`run_helper`), при порождении процесса env фильтруется от `NITI_SECRET_B64`
  (`backend.py`); helper не печатает секрет в stdout/stderr/argv. Одно и то же
  правило — журналирование: секрет не в stdout/stderr/журнале
  (`helper/PROTOCOL.md`, то же свойство текущей реализации).
- **Идентификаторы.** Текущие правила валидации кода — `valid_profile_id`
  (`valid_profile_id` → `paths.check_id`) и `_CERT_ID_RE`; контрактные имена (`profile_id`,
  `credential_id`, `link_name`, `operation_id`) и их определения — один раз
  в [PUBLIC_API.md](PUBLIC_API.md) §3, на них ссылка из §5.3, не повторяются.
- **Бэкенд-детекция.** `detect_backend()`: `systemctl is-active
  NetworkManager` → `systemd-networkd` → наличие `nmcli`. Выбирается один
  бэкенд на вызов; код не хранит владение интерфейсом и не исключает запись
  того же интерфейса двумя системными службами (целевое — ADR 0008).
- **Авторизация — вне процесса.** helper вызывается только через `pkexec`;
  действие выбирается по `argv1` из шести действующих polkit-действий
  (`org.kde.niti.{vpn,vpn-read,cert,cert-read,trust,trust-read}`), каждое с
  `exec.path` и `exec.argv1`. Чтения (`vpn-read`/`cert-read`/`trust-read`) —
  `allow_active=yes` (любая активная сессия, без пароля), записи —
  `auth_admin_keep`; `allow_any`/`allow_inactive=no` везде. Чтение закрытых
  ключей и профилей в действующей установке доступно root-процессу helper
  (каталоги `/etc/swanctl/x509`, `/etc/swanctl/private` недоступны
  пользователю): листинги возвращают метаданные, не материал ключей, и
  доступны активной сессии без пароля (`allow_active=yes`) — свойство текущей установки, не
  целевая модель авторизации (целевое — polkit на каждой чувствительной
  операции, ADR 0004; явное per-operation решение для чтений — ADR 0002 §5,
  переходное исключение A-3 в `security/AUTHORIZATION.md`).
- **Кэш отказа.** `not_installed` от helper кэшируется в `_helper_state`
  и дальше отвечается из кэша без порождения `pkexec` на каждый poll —
  деталь текущей реализации, не обещание поведения.

### 1.3. Форма ответа (текущая)

```json
{"success": true, ...}        // команды сети
{"ok": true, "data": {...}}   // путь helper (vpn/cert/trust)
{"ok": false, "error": "...", "detail": "..."}   // ошибка (см. ERRORS.md-маппинг)
{"error": "Unknown command ..."}                 // диспетчер
```

Форма не стабильна: это форма текущего кода, не контракт. Целевая форма —
в [PUBLIC_API.md](PUBLIC_API.md) (D-Bus) и [ERRORS.md](ERRORS.md) (имена).

## 2. Внутренний протокол `niti-helper`

Не дублируется. Действующий каталог кодов ошибок — единый источник —
[`helper/PROTOCOL.md`](../../helper/PROTOCOL.md) (коды и правила: секрет
только в stdin payload'е, пути из проверенного идентификатора, файлы ключей
`0600` через `O_CREAT|O_EXCL`+`rename`); действующие права шести polkit-
действий — [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md) (живой источник;
ссылка, не копия). Этот раздел фиксирует только то, как диспетчер вызывает
helper (§2.1), и правила маппинга его кодов в целевое пространство —
[ERRORS.md](ERRORS.md) §3;
сами коды здесь не повторяются.

```text
pkexec /usr/lib/niti/niti-helper <group>   # один процесс на запрос
stdin  = {"action": "...", "payload": {...}}
stdout = {"ok": true, "data": {...}} | {"ok": false, "error": "...", "detail": "..."}
```

Группа выбирается из фиксированного набора `HELPER_GROUPS`
(`vpn`, `vpn-read`, `cert`, `cert-read`, `trust`, `trust-read`); неизвестная
группа — `ValueError` до вызова. Действующие права шести действий
(`allow_active=yes` у `*-read`, `auth_admin_keep` у записей) —
`security/AUTHORIZATION.md` §1.2; живой источник таблицы — `helper/PROTOCOL.md`
(ссылка, не копия). Закрытые ключи командами чтения не возвращаются. Целевая модель авторизации —
polkit на каждой чувствительной операции границы API (ADR 0004), не свойство
текущей установки.

## 3. Что не является текущим публичным API (явно)

- CLI `backend.py` — **не** публичный API Niti. Это переходный клиентский
  транспорт текущей реализации (до M6/ADR 0006). Целевой принцип —
  «API-first вместо запуска CLI из UI» (ADR 0002, раздел «Рассмотренные
  альтернативы»).
- `niti-helper` — внутренний контракт текущей реализации, не стабильный
  публичный API. Заменяется версионированным D-Bus API по мере реализации
  (ADR 0002, ADR 0006).
- Набор команд, форм ответов и кодов ошибок выше — снимок кода на дату
  раздела, не обещание совместимости.

## 4. Связь с целевыми контрактами

| Текущее (этот файл) | Целевое | Где определено |
|:--|:--|:--|
| команды `vpn_*`/`cert_*`/`trust_*` | методы версионированных D-Bus-интерфейсов | [PUBLIC_API.md](PUBLIC_API.md) |
| `status`/`wifi_scan`/`link_action` | методы + query-состояние State Manager | [PUBLIC_API.md](PUBLIC_API.md) |
| отсутствие событий | сигналы `org.niti.v1.Connection`, replay/reconciliation | [EVENTS.md](EVENTS.md) |
| действующие коды `helper` (каталог — только [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md)) | стабильное пространство `org.niti.error.*`, маппинг — правило §3, не копия каталога | [ERRORS.md](ERRORS.md) §3 |
| секрет в `NITI_SECRET_B64`+stdin | контролируемый канал, не в ответах/событиях/журналах | [PUBLIC_API.md](PUBLIC_API.md), ADR 0005 |
| `detect_backend()` (один бэкенд) | Provider Registry + capabilities, «объявлено vs реализовано» | ADR 0003 |

Переходное устройство (CLI + helper до переноса на Rust) — не предмет этого
раздела; условия замены/вывода фиксирует `architecture/TRANSITION.md`.

## 5. Правила согласованности

1. Каждая строка этого файла проверяема по коду или `helper/PROTOCOL.md`.
   Целевое здесь не утверждается (для него — PUBLIC_API/EVENTS/ERRORS).
2. Схемы `Profile`/`Sa`/`Cert` не повторяются — только ссылка на
   [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md).
3. Текущие правила валидации идентификаторов — в коде (`valid_profile_id`,
   `_CERT_ID_RE`, §1.2) и [`helper/PROTOCOL.md`](../../helper/PROTOCOL.md);
   контрактные определения имён (`profile_id`, `credential_id`,
   `link_name`, `operation_id`) — в [PUBLIC_API.md](PUBLIC_API.md) §3,
   который их определяет один раз для раздела; здесь они не переопределяются.