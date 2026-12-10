# Тестирование Niti

Документ строго разделяет **текущее состояние тестов** (что есть и чего нет в
репозитории сегодня, подтверждено кодом) и **целевую стратегию
тестирования** из [целевой архитектуры](../architecture/TARGET.md), которая
требует реализации по roadmap. Целевые уровни не объявляются существующими. Словарь статусов —
в [DEVELOPMENT.md](DEVELOPMENT.md#0-статусы-этого-документа).

## 1. Текущее состояние (подтверждено кодом; прогон — только локальный)

Статусы: M0 — переходный UI-контур; M1 — текущий, принятый по локальным проверкам (ревью M1 закрыто — финальный approve, open findings нет; GitHub Actions/`makepkg` не запускались):
реализация и локальные проверки завершены, ревью M1 закрыто (финальный approve, open findings нет), `[stable]` не
ставится). Словарь — [DEVELOPMENT.md](DEVELOPMENT.md#0-статусы-этого-документа).### 1.1 Что реально есть в дереве

Два контура тестов (оба локальные; GitHub Actions и makepkg не запускались):

**M0-базис** — модульные `#[cfg(test)]` внутри `helper/src/`
(`cargo test --locked --manifest-path helper/Cargo.toml`, 37 passed / 0 failed):

| Файл | Что покрывает |
|---|---|
| `helper/src/cert.rs` | обнаружение CA по `is_ca`, наличие SAN у клиентского сертификата, выбор ветки PKCS#12/PEM/DER по начальным байтам и PEM-заголовку, санитизация опасных файловых stem-имён (`../../etc/passwd.p12` → `passwd`), round-trip PEM-блоков. Не доказывает корректность классификации DER и encrypted PEM: известные дефекты — [KEY_MANAGEMENT.md](../security/KEY_MANAGEMENT.md) §2.4 |
| `helper/src/profile.rs` | full-tunnel рендерит `remote_ts = 0.0.0.0/0,::/0`, split-tunnel перечисляет только заданные подсети и требует хотя бы одну, обязательность `vips = 0.0.0.0, ::`, обязательность `server_id` и `ca_id`, `eap-tls` — отдельный secrets-файл, `cert`-режим не пишет secrets-файл |
| `helper/src/swanctl.rs` | разбор вложенных блоков `swanctl.conf` по имени, комментарии не проглатывают значения/скобки, значения в кавычках сохраняют `#`, незакрытые блоки читают внешние секции |
| `helper/src/trust.rs` | якоря доверия p11-kit спариваются со своими `label` (два якоря в одном потоке), пустой `trust-store` даёт пустой список |
| `helper/src/vpn.rs` | `service_block` без падения, journal-записи сплющиваются и декодируют byte-array `MESSAGE`, `connection_name` снимает `niti-`, полный рендер профиля читается обратно со всеми полями (включая `has_secrets`), некорректный/нечитаемый/отсутствующий каталог даёт `id`-only/пустой список, рукописный `niti-sample.conf` (копируется во время теста) — со всеми настройками (`remote_ts`/`dns`/`dpd_delay`/`proposals_*`) |

`helper/src/main.rs` маршрутизирует группы `vpn`, `vpn-read`, `cert`,
`cert-read`, `trust`, `trust-read` и отклоняет прочие `argv1`
(`helper/PROTOCOL.md`). Фикстуры — `helper/tests/fixtures/{ca,client}.pem` и
`helper/tests/fixtures/niti-sample.conf` (§1.2.1). M1: `helper` дополнительно
lib `niti_helper` (база `niti-system-agent`); 39 lib + 39 bin тестов.

**M1-контур** (`cargo test --workspace --locked` — 188 passed / 0 failed локально,
включая live-polkit sandbox; тот же результат на чистом добавляемом снапшоте рабочего
дерева; live-polkit 1 — отдельно, пропуск без
`bwrap`/`dbus-daemon`/`busctl`/`polkitd`):

| Файл | Что покрывает |
|---|---|
| `crates/niti-core/src/*` (lib) | 49: типы, `DaemonApi` (CRUD профилей, connect/disconnect/cancel/advance, reconcile), `StateManager` (SQLite `/var/lib/niti/state/state.sqlite3`, `schema_migrations` v1, журнал `CommittedEvent`, реестр операций), `ApiError::NotInstalled`, секретные поля вне ответов |
| `crates/niti-daemon/tests/integration_tests.rs` | 16: демон на session/temporary bus — version/capabilities, CRUD профиля, lifecycle, cancel, disconnect no-op, конфликт, компенсация save/delete |
| `crates/niti-daemon/tests/dbus_integration_tests.rs` | 9: D-Bus-контракт `org.niti.v1` на `/org/niti/v1` (интерфейсы/сигналы/коды, polkit-отказ) |
| `crates/niti-daemon/tests/connect_regression.rs` | 5: отмена из промежуточных состояний → один `ConnectionStateChanged(state=Disconnected, reason=cancelled)`, повторная отмена идемпотентна, неизвестный/завершённый токен `{accepted:false}` без события |
| `crates/niti-daemon/tests/polkit_live.rs` | 1 live (пропуск без песочницы): ровно 12 действий `polkit/org.niti.v1.policy` зарегистрированы и fail-closed для неизвестного действия |
| `crates/niti-system-agent/src/lib.rs` | 14: UID-авторизация (свой/чужой UID отказ, read-группы), `run()` маршрутизация (unknown group, read-only группа + write action), отклонение секретных полей до обработчика, коды ошибок helper round-trip |
| `crates/niti-system-agent/tests/bus.rs` | 16: живой agent на приватной session bus — только UID демона, отказ `cert`/`trust` записи даже для UID демона (M3), `vpn save` неполного профиля → `invalid_arg`, `cert-read`/`trust-read` доходят до helper |
| `helper` lib + bin | 39 + 39: M0-базис, обработчики переиспользуются агентом |

Известные дефекты helper (DER/encrypted PEM, постоянный PKCS#12) остаются
открытыми в `helper/src/cert.rs` (границы в
[KEY_MANAGEMENT.md](../security/KEY_MANAGEMENT.md) §2.3–2.4), не скрыты
базисом. M1-пробелы: автоматический слой проверки утечки секретов отсутствует
(есть единичные assert'ы), e2e/QEMU/namespace стендов нет, migrations/rollback
нет (M10) — §1.2/§2.### 1.2 Регрессионный базис M0 (восстановлен, прогон локальный) и остающиеся пробелы

1. **Фикстуры восстановлены.** Два вида:
   - **compile-time**: `helper/src/cert.rs:496,497` использует
     `include_str!("../tests/fixtures/ca.pem")` и `../tests/fixtures/client.pem`;
   - **runtime**: `helper/src/vpn.rs:433` копирует
     `tests/fixtures/niti-sample.conf` через `fs::copy` во время выполнения
     теста (`a_handwritten_config_is_read_with_every_setting`).
   Все три файла присутствуют в дереве и совпадают байт-в-байт с исходными из
   коммита `82fceb8` (до удаления артефактов в
   `chore: remove development artifacts`); тесты ради сокрытия разрыва не
   менялись, `#[cfg(test)]`-модули на месте.
   `cargo test --locked --manifest-path helper/Cargo.toml` **собирается и проходит
   локально: 37 passed / 0 failed**. Это результат локального прогона, а не
   отчёт GitHub Actions: `.github/workflows/test.yml` (push, `pull_request`,
   `workflow_dispatch`) добавлен, но **фактически ни разу не запускался**, и
   `release.yml`/`staging-release.yml` по-прежнему `cargo test` не вызывают.
   Утверждение «тесты проходят в CI» не подтверждено и не утверждается.
2. **M1 интеграционные тесты существуют** (`crates/niti-daemon/tests/*`,
   30): `integration_tests` (API: version/capabilities, CRUD профиля, lifecycle,
   cancel, disconnect no-op, конфликт, компенсация save/delete), `dbus_integration`
   (D-Bus-контракт `org.niti.v1` на `/org/niti/v1`: интерфейсы/сигналы/коды,
   polkit-отказ), `connect_regression` (5: отмена из промежуточных состояний —
   один сигнал, идемпотентность, неизвестный токен), `polkit_live` (1 live: 12
   действий `org.niti.v1.policy`, fail-closed; пропуск без песочницы).
   M0-пробелы остаются: `swanctl`-обёртка (не API), `backend.py` (Python M0-путь),
   связка `cert`↔`paths`↔`swanctl` на реальных файлах — не покрыты.
3. **D-Bus/CLI контрактные тесты — M1**: см. §2.3 (контракт поверхности M1
   покрыт `dbus_integration_tests`+`connect_regression`+`polkit_live`; до M2 UI
   на шине — полная приёмка контракта: `MILESTONES.md` §2 M1, независимое ревью закрыто — финальный approve без открытых findings).
4. **Нет e2e/стендовых тестов** — QEMU, изолированные сетевые namespace'ы, стенд
   strongSwan отсутствуют. M1-проверки — юнит/интеграция на session/system bus
   (без реального strongSwan), не «целевой M1–M3 e2e».
5. **Нет тестов KCM/Plasmoid** (QML, `plasmapkg`, `*.desktop`) — M2.
6. **Нет автоматического слоя утечки секретов** — M1-агент отклоняет секретные
   поля до обработчика и события не несут секретов (единичные assert'ы:
   `niti-system-agent` «secret fields are refused before the handler», helper
   `PROTOCOL.md`); систематическое сканирование argv/stdout/журнала — §2.6 цель.
7. **polkit-авторизация — M1 частично**: live-тест регистрирует 12 действий и
   fail-closed (§1.1, §2.5); `10-plasma-niti.rules` и M0-политика
   `org.kde.niti.helper.policy` автоматически не проверяются.
8. **Персистентность: SQLite M1 есть** (`StateManager`, `state.sqlite3`,
   `schema_migrations` v1, восстановление после перезапуска — B3 reconciliation в
   `niti-core/src/state.rs`); версионированные миграции с откатом (M10) —
   §2.7 цель, тестов миграций нет.

### 1.3 Что можно проверить сегодня вручную (не «прошло в CI», а «как»)

- helper M0-базис: `cargo test --locked --manifest-path helper/Cargo.toml` —
  37 passed / 0 failed локально; фикстуры восстановлены (§1.2.1).
- M1: `cargo test --workspace --locked` — 188 passed / 0 failed локально
  (live-polkit 12 отдельно, `polkit_live.rs`, пропуск без песочницы); тот же
  результат на чистом добавляемом снапшоте; GitHub Actions (jobs `helper`,
  `workspace` в `.github/workflows/test.yml`) и `makepkg` не запускались.
- KCM: `kcm/build-kcm.sh` + `kcm_certificates/build-kcm.sh` (артефакты `.so`
  уже лежат в дереве, но это сборка, не тест).
- Plasmoid: `./install.sh`, перезапуск `plasmashell --replace`.
- Пакет: `./install-system.sh` → `makepkg -f --nodeps` → `pacman -U`.

Кроме команды helper (локально пройдена), это процедуры воспроизведения, а не
зафиксированные успешные прогоны.

## 2. Целевая стратегия тестирования (требует реализации; не существует)

[Целевая архитектура](../architecture/TARGET.md) (`Cargo test / QEMU /
изолированные сетевые стенды`) и целевая карта репозитория
(`tests/{unit,integration,compatibility,e2e}/`) определяют направление. Ничто
ниже не утверждает наличия.

### 2.1 Уровни

| Уровень | Что проверяет | Статус |
|---|---|---|
| Unit (`tests/unit/`) | чистые функции helper (`cert`, `profile`, `swanctl`, `trust`, `vpn`, `paths`, `errors`), парсинг `swanctl.conf`, валидация профилей, `check_id`/`check_cert_id` | M0 частично существует в `helper/src/*` (37), не вынесено в `tests/unit/`; M1-unit: `crates/niti-core/src/*` (49) + `niti-system-agent/src/lib.rs` (14), `helper` lib (39)/bin (39) — `cargo test --workspace --locked` 188/0 локально (§1.1) |
| Integration (`tests/integration/`) | связки `cert`↔`paths`↔`swanctl`, рендер+`swanctl --load-conn`, сохранение→чтение профиля, импорт PKCS#12→появление в `cert list` | M1 интеграционные тесты есть в `crates/niti-daemon/tests/*` (integration/dbus/connect-regression/polkit-live = 31), не в `tests/integration/` (целевой каталог отсутствует); связки `swanctl`/файловые — нет |
| Compatibility (`tests/compatibility/`) | поведение на разных версиях strongSwan/VICI, `systemd-networkd` vs `NetworkManager` backend в Plasmoid, версии p11-kit; **не** требует сети хоста | нет |
| E2E (`tests/e2e/`) | полный цикл «импорт сертификата → создать профиль → connect → статус → disconnect → delete» через публичный D-Bus API целевого демона | нет (демон `org.niti.v1` существует M1 — цикл через strongSwan/e2e-стенд не автоматизирован; `NotInstalled` для import) |

### 2.2 Изоляция: сетевые namespace'ы и QEMU

- **Изолированные network namespace'ы** (целевое, не реализовано): каждый e2e- и
  compatibility-прогон создаёт собственный `ip netns` с собственными veth/TUN,
  чтобы connect/disconnect и маршрутизация не трогали сеть хоста и другие
  прогоны. Провайдеры (`networkmanager`, `networkd`, `iwd`) поднимаются только
  внутри namespace; никакой прогон не должен менять состояние реального
  интерфейса.
- **QEMU-стенды** (целевое, не реализовано): образ Arch с `niti-daemon`
  (M1 бинарник существует; стенда нет), `strongswan`, `systemd-resolved`, одним
  veth; прогон установки пакета,
  включения юнитов, connect/disconnect и rollback внутри гостя, без доступа к
  хосту. `PKGBUILD` не должен собирать тесты в QEMU — только поставлять их в
  `tests/`.

### 2.3 D-Bus контрактные тесты

`helper` (M0-контур) **не имеет D-Bus** (вызов через `pkexec`, stdin/stdout,
`PROTOCOL.md`). Контрактные тесты целевого публичного D-Bus API
([`docs/api/PUBLIC_API.md`](../api/PUBLIC_API.md)) для `niti-daemon` — в объёме
M1 **существуют** (ревью M1 закрыто — финальный approve без открытых findings):

- `crates/niti-daemon/tests/dbus_integration_tests.rs` (9): интерфейсы
  `org.niti.v1.*` на `/org/niti/v1`, методы/сигналы/коды ошибок, polkit-отказ;
- `connect_regression.rs` (5): отмена из промежуточных состояний — ровно один
  сигнал на переход, без ошибки метода, неизвестный/завершённый токен
  `{accepted:false}` без события (EVENTS §4, ERRORS §5);
- `polkit_live.rs` (1 live): 12 действий `org.niti.v1.policy` зарегистрированы,
  неизвестное действие fail-closed.
- контракты поверхности, оставшейся целевым объёмом: M2 UI-подписка на события
  (ровно один раз на переход — приёмка EVENTS §9), полная матрица §2/§4/§6
  ERRORS (в т.ч. утечки секретов в ошибках) и `NotInstalled` для M3+/secret/
  policy/diagnostics — целевые проверки приёмки, в §1.1 единичными assert'ами
  частично, слоем — нет.

До M2 UI на шине нет; для M0 helper аналог — JSON «запрос→ответ» пары по
`PROTOCOL.md` (см. §2.6).

### 2.4 Provider lifecycle / cancel / rollback

Целевой контракт провайдера
([`docs/architecture/PROVIDER_CONTRACTS.md`](../architecture/PROVIDER_CONTRACTS.md) —
документ существует как целевая спецификация; автомат состояний, реализация
провайдеров и сами тесты отсутствуют):

- переходы `Disconnected → Validating → Preparing credentials → Starting
  provider → Connecting → Applying network policy → Connected`;
- из любого промежуточного состояния: `cancel` останавливает движок и не
  оставляет частичного профиля; `error` возвращает в `Disconnected` с
  диагностикой; `rollback` откатывает **маршруты, DNS, правила XFRM и
  записанные на диск профили/секреты** к предшествующему состоянию;
- тест: прерванный connect не оставляет `niti-*.conf`, `*.secrets.conf`,
  маршрутов и записей в `state/`.

M0 helper реализует отдельные действия (`connect`/`disconnect`/`save`/
`delete`) без общего автомата и rollback — это не провал тестов, а отсутствие
функции (переходный M0-контур, `TRANSITION.md` звено 8; снятие — M5).
M1 (текущее, принятое по локальным проверкам): общий lifecycle автомата реализован в `niti-daemon`
для профильных ссылок — `Validating → PreparingCredentials → StartingProvider →
Connecting → ApplyingNetworkPolicy → Connected`, cancel/rollback на шагах
(`disconnect(reason=Failed)` + агент `vpn disconnect`), ровно одно событие на
переход (`connect_regression`), disconnect no-op на `Disconnected`; провайдеры
по контракту (движки strongSwan/VICI и пр., Lifecycle Manager) — целевые M5,
тестов провайдерского автомата нет (§2.4 остаётся целевым для провайдеров).

### 2.5 Polkit-авторизация

Текущее M1 (факт кода, проверяемо): каждый чувствительный метод `niti-daemon`
проверяет своё polkit-действие — 12 действий `org.niti.v1.*`
(`polkit/org.niti.v1.policy`), записи `auth_admin_keep`, чтения без polkit,
`owner` `unix-user:niti`; live-тест `polkit_live.rs` доказывает регистрацию 12
действий и fail-closed для неизвестного действия. `niti-system-agent` —
UID-авторизация (только UID демона), не polkit; read-группы и отказ
`cert`/`trust`-записи — unit + `bus.rs` (§1.1).

Целевые тесты (не существуют как слой): полная матрица «без авторизации метод
возвращает отказ, а не пустой успех» для всех 12 действий на живой шине,
`10-plasma-niti.rules` (только сетевые префиксы и 5 юнитов — не общий
`manage-units`; не-сетевой юнит не получает `YES`), снятие M0-политики
`org.kde.niti.helper.policy` (ворота M5), автоматическое сканирование утечки
секретов в ошибках (§2.6). JS-правило для read-действий не требуется:
`allow_active=yes` задан политикой (M0: `vpn-read`/`cert-read`/`trust-read`;
M1: чтения демона без polkit).

### 2.6 Проверки на утечку секретов

Целевое (не существует как слой): для каждой операции с `eap_secret`,
`password`, `content_b64` (PKCS#12), закрытым ключом — ни один байт секрета не
появляется в argv (`/proc/<pid>/cmdline`), stdout/stderr helper, сообщениях
journald, `swanctl.conf`, `*.secrets.conf`, логах `backend.py`. M0 helper
обязуется в `PROTOCOL.md` (пароль PKCS#12 — файловым дескриптором OpenSSL, не
argv; `eap_secret` в ответах отсутствует, `skip_serializing_if`); автоматически
не проверяется.

M1 (факт кода, не слой проверки): агент `niti-system-agent` отклоняет секретные
поля **до** обработчика (`secret_field`), демон не переносит секрет в агент
(структурные команды без секретов); события (`CommittedEvent` payload) несут
идентификаторы без секретов (единичные assert'ы в `niti-system-agent`/
`niti-daemon`). Систематическое сканирование argv/stdout/stderr/journal на
известные секретные значения как автоматический слой — целевое.

### 2.7 Персистентность / миграции / rollback

M1 (текущее, принятое по локальным проверкам): SQLite-состояние существует —
`StateManager`/`/var/lib/niti/state/state.sqlite3` (WAL, `schema_migrations`
v1), профили (ссылки `cert_id`/`ca_id`), журнал `CommittedEvent` для событий и
восстановление после перезапуска (B3: `reconcile_running_operations` + демона
`recover_running_operations` → `vpn disconnect` для прерванных профилей). Тест:
`integration_tests` (recovery) — локальный прогон, не стенд.

Целевое (M10, не существует): версионированные миграции `/var/lib/niti/migrations/`
с откатом; каждая применяется и откатывается на копии БД без потери профиля;
прерванная миграция оставляет БД консистентной; идентификаторы `sha256:`
стабильны после миграции (`MILESTONES.md` §2 M10, `PACKAGING.md` §5). У M0 helper
миграций нет — файловая запись `swanctl.conf` через temp+rename (`write_file`,
`O_CREAT|O_EXCL` затем `rename`), проверяется лишь косвенно (`vpn.rs` чтения).

### 2.8 Plasma-совместимость

Целевое (не существует): Plasmoid и KCM работают на заявленной версии Plasma 6
(`README.md`: «KDE Plasma 6», Breeze 1:1), показываются в System Tray
(`shownItems`/`extraItems`/`knownItems` правит `install.sh`) и в System Settings
через `kcmdesktopfilegenerator`. Совместимость не должна ломаться при смене
`systemd-networkd`↔`NetworkManager` (`README.md`: «Dual Backend Engine»),
провайдер не должен выбираться одновременно для одного интерфейса (§6 цели).

## 3. Известные пробелы реализации / блокеры выпуска (не в этом документе)

Открытая работа в коде, не утверждения документации:

- **CI-прогон не выполнялся; ревью M1 закрыто (финальный approve, open findings нет).** `.github/workflows/test.yml`
  содержит jobs `helper` (`cargo test --locked --manifest-path helper/Cargo.toml`)
  и `workspace` (`cargo test --locked --workspace`) на push/pull_request/
  `workflow_dispatch`, но GitHub Actions ещё не выполнял ни одного run —
  «тесты проходят в CI» не утверждается (§1.2.1). `makepkg` не запускался —
  «пакет собирается» не утверждается (`PACKAGING.md` §1.4/§3). Локальные
  результаты: helper 37/0 (M0-базис), workspace 188/0 + live-polkit 12 отдельно,
  тот же 188/0 на чистом добавляемом снапшоте; ревью M1: approve + non-blocking
  disconnect no-op fix в работе — M1 принят по локальным проверкам, `[stable]` не ставится
  (`../api/PUBLIC_API.md` §4.4–4.6).
- M1-контур (`crates/niti-daemon/tests/*`, `crates/niti-system-agent/tests/bus.rs`,
  `niti-core` lib) — реализован и локально проверен, не вынесен в целевые каталоги
  `tests/{unit,integration,compatibility,e2e}/` (структура цели, M2+/M10/review).
- Вынесение существующих `#[cfg(test)]` helper в `tests/unit/` — целевая структура,
  решение вне этого документа.
