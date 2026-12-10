# Тестирование Niti

Документ строго разделяет **текущее состояние тестов** (что есть и чего нет в
репозитории сегодня, подтверждено кодом) и **целевую стратегию
тестирования** из [целевой архитектуры](../architecture/TARGET.md), которая
требует реализации по roadmap. Целевые уровни не объявляются существующими. Словарь статусов —
в [DEVELOPMENT.md](DEVELOPMENT.md#0-статусы-этого-документа).

## 1. Текущее состояние (подтверждено кодом; прогон — только локальный)

### 1.1 Что реально есть в дереве

Единственные тесты в репозитории — **модульные `#[cfg(test)]` внутри
`helper/src/`** (Rust, `cargo test --locked --manifest-path helper/Cargo.toml`):

| Файл | Что покрывает |
|---|---|
| `helper/src/cert.rs` | обнаружение CA по `is_ca`, наличие SAN у клиентского сертификата, выбор ветки PKCS#12/PEM/DER по начальным байтам и PEM-заголовку, санитизация опасных файловых stem-имён (`../../etc/passwd.p12` → `passwd`), round-trip PEM-блоков. Тест не доказывает корректность классификации DER и encrypted PEM: известные дефекты описаны в [KEY_MANAGEMENT.md](../security/KEY_MANAGEMENT.md) §2.4 |
| `helper/src/profile.rs` | full-tunnel рендерит `remote_ts = 0.0.0.0/0,::/0`, split-tunnel перечисляет только заданные подсети и требует хотя бы одну, обязательность `vips = 0.0.0.0, ::`, обязательность `server_id` и `ca_id`, `eap-tls` использует отдельный secrets-файл, `cert`-режим не пишет secrets-файл |
| `helper/src/swanctl.rs` | разбор вложенных блоков `swanctl.conf` по имени, комментарии не проглатывают значения/скобки, значения в кавычках сохраняют `#`, незакрытые блоки всё равно читают внешние секции |
| `helper/src/trust.rs` | якоря доверия p11-kit спариваются со своими `label` (два якоря в одном потоке), пустой `trust-store` даёт пустой список якорей |
| `helper/src/vpn.rs` | `service_block` сообщает `installed`/`vici` без падения, journal-записи сплющиваются и декодируют byte-array `MESSAGE`, `connection_name` снимает префикс `niti-`, полный рендер профиля читается обратно со всеми полями (включая `has_secrets`), некорректный конфиг (`connections {{{`) даёт запись только с `id`, запись с нечитаемым каталогом (`niti-ghost.conf` как каталог) даёт `id`-only запись, отсутствующий каталог даёт пустой список, рукописный `niti-sample.conf` (копируется во время теста) читается со всеми настройками, включая `remote_ts`/`dns`/`dpd_delay`/`proposals_*` |

`helper/src/main.rs` маршрутизирует группы `vpn`, `vpn-read`, `cert`,
`cert-read`, `trust`, `trust-read` и отклоняет прочие `argv1` (см.
`helper/PROTOCOL.md`). Фикстуры этих тестов —
`helper/tests/fixtures/{ca,client}.pem` и
`helper/tests/fixtures/niti-sample.conf` (§1.2.1).

Известные дефекты классификации DER/encrypted PEM и постоянного PKCS#12-файла
остаются открытыми в `helper/src/cert.rs`; их границы и этап исправления
зафиксированы в [KEY_MANAGEMENT.md](../security/KEY_MANAGEMENT.md) §2.3–2.4,
а не скрыты этим регрессионным базисом.

### 1.2 Регрессионный базис M0 (восстановлен, прогон локальный) и остающиеся пробелы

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
2. **Нет интеграционных тестов** — ни для `swanctl`-обёртки, ни для
   `backend.py` (Python-движок Plasmoid), ни для связки
   `cert`↔`paths`↔`swanctl` на реальных файлах.
3. **Нет D-Bus/CLI контрактных тестов** — у helper нет D-Bus (он вызывается
   через `pkexec` одним процессом на запрос, stdin/stdout), поэтому «контрактные
   тесты» пока означали бы проверку пар «запрос-ответ» JSON по `PROTOCOL.md`, а
   не по шине.
4. **Нет e2e/стендовых тестов** — нет QEMU, нет изолированных сетевых
   namespace'ов, нет стенда strongSwan. Ничего из целевого M1–M3 не проверяется
   автоматически.
5. **Нет тестов KCM/Plasmoid** — ни QML-тестов, ни `plasmapkg`-проверок
   метаданных, ни проверок `*.desktop`.
6. **Нет проверок на утечку секретов** (argv/stdout/журнал) как тестов — только
   текстовые требования в `PROTOCOL.md`.
7. **Нет тестов polkit-авторизации** — `10-plasma-niti.rules` и
   `org.kde.niti.helper.policy` не проверяются автоматически.
8. **Нет тестов персистентности/миграций/rollback** — у helper вообще нет
   схемы БД и миграций (метаданные — файлы `swanctl.conf`).

### 1.3 Что можно проверить сегодня вручную (не «прошло в CI», а «как»)

- helper: `cargo test --locked --manifest-path helper/Cargo.toml` — фикстуры
  `helper/tests/fixtures/{ca,client}.pem` и
  `helper/tests/fixtures/niti-sample.conf` восстановлены, команда собрана и
  прошла локально (37 passed / 0 failed, §1.2.1); прогон в GitHub Actions
  пока не выполнялся.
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
| Unit (`tests/unit/`) | чистые функции helper (`cert`, `profile`, `swanctl`, `trust`, `vpn`, `paths`, `errors`), парсинг `swanctl.conf`, валидация профилей, `check_id`/`check_cert_id` | частично существует в `helper/src/*` (см. §1.1), не вынесено в `tests/unit/`; текущий прогон — `cargo test --locked --manifest-path helper/Cargo.toml`, 37 passed локально (§1.2.1) |
| Integration (`tests/integration/`) | связки `cert`↔`paths`↔`swanctl`, рендер+`swanctl --load-conn`, сохранение→чтение профиля, импорт PKCS#12→появление в `cert list` | нет |
| Compatibility (`tests/compatibility/`) | поведение на разных версиях strongSwan/VICI, `systemd-networkd` vs `NetworkManager` backend в Plasmoid, версии p11-kit; **не** требует сети хоста | нет |
| E2E (`tests/e2e/`) | полный цикл «импорт сертификата → создать профиль → connect → статус → disconnect → delete» через публичный D-Bus API целевого демона | нет (демона нет) |

### 2.2 Изоляция: сетевые namespace'ы и QEMU

- **Изолированные network namespace'ы** (целевое, не реализовано): каждый e2e- и
  compatibility-прогон создаёт собственный `ip netns` с собственными veth/TUN,
  чтобы connect/disconnect и маршрутизация не трогали сеть хоста и другие
  прогоны. Провайдеры (`networkmanager`, `networkd`, `iwd`) поднимаются только
  внутри namespace; никакой прогон не должен менять состояние реального
  интерфейса.
- **QEMU-стенды** (целевое, не реализовано): образ Arch с `niti-daemon`,
  `strongswan`, `systemd-resolved`, одним veth; прогон установки пакета,
  включения юнитов, connect/disconnect и rollback внутри гостя, без доступа к
  хосту. `PKGBUILD` не должен собирать тесты в QEMU — только поставлять их в
  `tests/`.

### 2.3 D-Bus контрактные тесты

`helper` сегодня **не имеет D-Bus** (вызов через `pkexec`, stdin/stdout,
`PROTOCOL.md`). Контрактные тесты относятся к **целевому** `niti-daemon`
публичному D-Bus API ([`docs/api/PUBLIC_API.md`](../api/PUBLIC_API.md) —
документ существует как целевая спецификация; реализация демона и самих тестов
отсутствует):

- каждый метод/сигнал из `docs/api/PUBLIC_API.md` имеет парный тест
  «вызвал → получил задокументированный ответ/событие», включая коды ошибок из
  [`docs/api/ERRORS.md`](../api/ERRORS.md);
- unknown method/плохой аргумент → документированный `org.freedesktop.DBus.Error`;
- события ([`docs/api/EVENTS.md`](../api/EVENTS.md)) доставляются подписчику
  ровно один раз на переход состояния;
- polkit: без авторизации метод возвращает отказ, а не пустой успех.

До появления `niti-daemon` эти тесты не могут существовать; для текущего helper
аналог — JSON «запрос→ответ» пары по `PROTOCOL.md` (см. §2.6).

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

Текущий helper реализует отдельные действия (`connect`/`disconnect`/`save`/
`delete`) без общего автомата состояний и без rollback-фазы — это не провал
тестов, а отсутствие функции.

### 2.5 Polkit-авторизация

Целевые тесты (не существуют): каждый чувствительный метод `niti-daemon`
проверяет polkit-действие (`docs/security/AUTHORIZATION.md`); `allow_active=yes`
только для read-действий (`vpn-read`, `cert-read`, `trust-read` в
`helper/PROTOCOL.md` и `polkit/org.kde.niti.helper.policy`); write-действия
(`vpn`, `cert`, `trust`) требуют `auth_admin_keep`. Правила
`10-plasma-niti.rules` открывают **только** сетевые действия `network1`/`resolve1`/`iwd`/
`NetworkManager` и управление **только** юнитами
`systemd-networkd.service|systemd-resolved.service|iwd.service|NetworkManager.service|strongswan.service`
— не общий `manage-units` (иначе равно root). Тест должен доказывать, что
не-сетевой юнит не получает `YES`. Отдельного JS-правила для read-действий не
требуется: их `allow_active=yes` уже задан политикой.

### 2.6 Проверки на утечку секретов

Целевые тесты (не существуют): для каждой операции с `eap_secret`,
`password`, `content_b64` (PKCS#12), закрытым ключом — ни один байт секрета не
появляется в argv (`/proc/<pid>/cmdline`), stdout/stderr helper, сообщениях
journald, `swanctl.conf`, `*.secrets.conf`, логах `backend.py`. Текущий helper
обязуется этому в `PROTOCOL.md` («Ни один секрет не пишется в stdout, stderr,
журнал или argv»; пароль PKCS#12 передаётся OpenSSL через файловый дескриптор,
не argv; `eap_secret` в ответах отсутствует, `skip_serializing_if`), но это не
проверяется автоматически.

### 2.7 Персистентность / миграции / rollback

Целевое (не существует): SQLite-метаданные и `/var/lib/niti/migrations/`
появляются только в целевом демоне (§9 цели). Тесты: каждая миграция
применяется и откатывается на копии БД без потери профиля; прерванная миграция
оставляет БД консистентной; идентификаторы `sha256:` стабильны после миграции.
У текущего helper миграций нет — только файловая запись `swanctl.conf` через
temp+rename (`write_file`, `O_CREAT|O_EXCL` затем `rename`), что тестируется
лишь косвенно (см. `vpn.rs` чтения конфигов).

### 2.8 Plasma-совместимость

Целевое (не существует): Plasmoid и KCM работают на заявленной версии Plasma 6
(`README.md`: «KDE Plasma 6», Breeze 1:1), показываются в System Tray
(`shownItems`/`extraItems`/`knownItems` правит `install.sh`) и в System Settings
через `kcmdesktopfilegenerator`. Совместимость не должна ломаться при смене
`systemd-networkd`↔`NetworkManager` (`README.md`: «Dual Backend Engine»),
провайдер не должен выбираться одновременно для одного интерфейса (§6 цели).

## 3. Известные пробелы реализации / блокеры выпуска (не в этом документе)

Открытая работа в коде, не утверждения документации:

- **Дождаться фактического прогона CI.** `.github/workflows/test.yml` содержит
  шаг `cargo test --locked --manifest-path helper/Cargo.toml` (push, `pull_request`,
  `workflow_dispatch`), но GitHub Actions ещё не запускался; до первого
  выполненного run'а «тесты проходят в CI» не утверждается (§1.2.1).
- Вынесение существующих `#[cfg(test)]` в `tests/unit/` — целевая структура,
  решение вне этого документа.
