# Тестирование Niti

Документ строго разделяет **текущее состояние тестов** (что есть и чего нет в
репозитории сегодня, подтверждено кодом) и **целевую стратегию
тестирования** из [целевой архитектуры](../architecture/TARGET.md), которая
требует реализации по roadmap. Целевые уровни не объявляются существующими. Словарь статусов —
в [DEVELOPMENT.md](DEVELOPMENT.md#0-статусы-этого-документа).

Для Niti и Sfera действуют [границы работы в AGENTS.md](../../AGENTS.md):
интеграция сверяется с документированными API библиотек и публичными
контрактами. Разрешены статические и изолированные контрактные проверки;
установка проекта, реальные службы, пользовательские сессии и сеть не
используются даже на выделенном стенде.

## 1. Текущее состояние (подтверждено кодом)

Статусы: M0 — переходный UI-контур; M1 — текущий, принятый по локальным
проверкам (ревью M1 закрыто — финальный approve, open findings нет),
`[stable]` не ставится. Словарь —
[DEVELOPMENT.md](DEVELOPMENT.md#0-статусы-этого-документа).

Числа прогонов M0/M1 (helper 37/0, workspace 188/0, live-polkit 12 отдельно) —
**историческая запись** о выполненных локально прогонах, а не текущее
утверждение о дереве: этот документ их не перепроверяет.

Запуск CI `.github/workflows/test.yml` — закоммиченный workflow на origin/main
`d5c5195`, run [49022235296](https://github.com/fakelog/plasma-niti/actions/runs/49022235296),
задания `helper`, `workspace` и `sfera` успешны (результаты —
[MED-73](https://linear.app/medusium/issue/MED-73)); он не относится к локальной
рабочей копии. В прогоне нет `machine-client-test`, Rust-каталога, независимой
копии Sfera и проверки KCM/пакета; `makepkg` не запускался. Выполненное и
пропущенное по устройству разделяются:

- **выполнено:** тесты на временной/приватной шине
  (`crates/niti-daemon/tests/{integration_tests,dbus_integration_tests,connect_regression}.rs`)
  с заглушкой авторизации `Authorizer::mock(true|false)`
  (`crates/niti-daemon/src/authorization.rs`) — заглушка выдаёт решение, решение
  `polkitd` при этом не запрашивается; это исторический прогон M1 (§1.1).
  Изолированные проверки управляемого доверия этой ревизии (§1.5) — покрытие в
  коде, в этот прогон не входят;
- **пропущено по устройству:** `crates/niti-daemon/tests/polkit_live.rs` помечен
  `#[ignore]` («starts real polkitd; live-service runs are outside project
  verification»); в обычном прогоне он не запускается, а при явном запуске
  пропускается без `bwrap`/`dbus-daemon`/`busctl`/`polkitd`. Настоящий `polkitd`
  в штатных проверках не участвует;
- **добавлено после базиса:** проверка ответа `Connection.GetVersion` и полных
  имён ошибок на шине (§2.3). Для этой ревизии прогон в ВМ и CI не подтверждён.

### 1.1 Что реально есть в дереве

Исторические локальные прогоны M0 и M1:

**M0-базис** — модульные `#[cfg(test)]` внутри `helper/src/`
(`cargo test --locked --manifest-path helper/Cargo.toml`, 37 passed / 0 failed):

| Файл | Что покрывает |
|---|---|
| `helper/src/cert.rs` | CA по Basic Constraints, SAN клиентского сертификата, безопасный stem имени и round-trip PEM. Исторический тест префиксов заменён проверками импорта; изменения после базиса перечислены ниже |
| `helper/src/profile.rs` | full-tunnel рендерит `remote_ts = 0.0.0.0/0,::/0`, split-tunnel перечисляет только заданные подсети и требует хотя бы одну, обязательность `vips = 0.0.0.0, ::`, обязательность `server_id` и `ca_id`, `eap-tls` — отдельный secrets-файл, `cert`-режим не пишет secrets-файл |
| `helper/src/swanctl.rs` | разбор вложенных блоков `swanctl.conf` по имени, комментарии не проглатывают значения/скобки, значения в кавычках сохраняют `#`, незакрытые блоки читают внешние секции |
| `helper/src/trust.rs` | якоря доверия p11-kit спариваются со своими `label` (два якоря в одном потоке), пустой `trust-store` даёт пустой список |
| `helper/src/vpn.rs` | `service_block` без падения, journal-записи сплющиваются и декодируют byte-array `MESSAGE`, `connection_name` снимает `niti-`, полный рендер профиля читается обратно со всеми полями (включая `has_secrets`), некорректный/нечитаемый/отсутствующий каталог даёт `id`-only/пустой список, рукописный `niti-sample.conf` (копируется во время теста) — со всеми настройками (`remote_ts`/`dns`/`dpd_delay`/`proposals_*`) |

`helper/src/main.rs` маршрутизирует группы `vpn`, `vpn-read`, `cert`,
`cert-read`, `trust`, `trust-read` и отклоняет прочие `argv1`
(`helper/PROTOCOL.md`). Фикстуры — `helper/tests/fixtures/{ca,client}.pem` и
`helper/tests/fixtures/niti-sample.conf` (§1.2.1). M1: `helper` дополнительно
lib `niti_helper` (база `niti-system-agent`); 39 lib + 39 bin тестов.

**Исторический прогон M1** (`cargo test --workspace --locked` — 188 passed / 0 failed локально;
тот же результат на чистом добавляемом снапшоте рабочего дерева; live-polkit 1 —
отдельно и в этот прогон не входит: тест `#[ignore]`, пропуск без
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

**После базиса M0/M1** в `helper/src/cert.rs` добавлены проверки совпадения
`has_private_key` в `list` и `import` для личного сертификата и CA (MED-13).
Вместо ключей используются заранее известные SHA-256 DER SubjectPublicKeyInfo;
чужой ключ и отпечаток сертификата не подтверждают соответствие. Сценарии
импорта в `helper/src/cert/tests/` используют временные каталоги и заглушку
извлечения PKCS#12. Тест некорректного PKCS#8 требует `openssl pkey`
и передаёт ему только синтетический некорректный объект. Сценарии не входят
в исторические числа и не подтверждают извлечение PKCS#12 через OpenSSL
или работу `swanctl`. Границы —
[KEY_MANAGEMENT.md](../security/KEY_MANAGEMENT.md) §2.2–2.4.

Изолированные проверки [управляемого доверия](../api/PUBLIC_API.md) описаны
в §1.5, проверки авторизации и аудита — в §2.5.

### 1.2 Регрессионный базис M0 и границы локального прогона

1. **Фикстуры восстановлены.** Два вида:
   - **compile-time**: `CA_PEM` и `CLIENT_PEM` в `helper/src/cert.rs` используют
     `include_str!("../tests/fixtures/ca.pem")` и `../tests/fixtures/client.pem`;
   - **runtime**: `helper/src/vpn.rs:433` копирует
     `tests/fixtures/niti-sample.conf` через `fs::copy` во время выполнения
     теста (`a_handwritten_config_is_read_with_every_setting`).
   Все три файла присутствуют в дереве и совпадают байт-в-байт с исходными из
   коммита `82fceb8` (до удаления артефактов в
   `chore: remove development artifacts`); тесты ради сокрытия разрыва не
   менялись, `#[cfg(test)]`-модули на месте.
   `cargo test --locked --manifest-path helper/Cargo.toml` **собирается и проходит
   локально: 37 passed / 0 failed** — историческая запись локального прогона, а не
   отчёт CI (запуск `test.yml` и его исключения — §1). `release.yml`/`staging-release.yml`
   по-прежнему `cargo test` не вызывают; «тесты проходят в CI» для рабочей копии
   не утверждается.
2. **M1 интеграционные тесты существуют** (`crates/niti-daemon/tests/*`,
   30): `integration_tests` (API: version/capabilities, CRUD профиля, lifecycle,
   cancel, disconnect no-op, конфликт, компенсация save/delete), `dbus_integration`
   (D-Bus-контракт `org.niti.v1` на `/org/niti/v1`: интерфейсы/сигналы/коды,
   отказ авторизации через `Authorizer::mock(false)` — решение `polkitd` не
   запрашивается), `connect_regression` (5: отмена из промежуточных состояний —
   один сигнал, идемпотентность, неизвестный токен), `polkit_live` (1 live: 12
   действий `org.niti.v1.policy`, fail-closed; пропуск без песочницы).
   Этот прогон не охватывает обёртку `swanctl`, переходный путь `backend.py`
   и связку `cert`↔`paths`↔`swanctl` на реальных файлах.
   Отдельная проверка для ВМ из корня репозитория:
   `python3 -B -m unittest discover -s tests -p test_backend_helper.py`.
   Она входит в задание `workspace` и проверяет маршруты `backend.py`, ответы
   helper и отказ авторизации на заглушке процесса, без запуска `pkexec`.
   В наборе `cargo test --offline --locked --manifest-path helper/Cargo.toml`
   тесты `cert::tests::storage` связывают импорт открытых сертификатов во
   временное дерево с проверкой ID профиля и разбором `certs`/`cacerts`.
   Отдельно проверяются отказ до рендера и откат новых файлов при конфликте.
   Извлечение из PKCS#12 в этой связке подменено, `swanctl` не запускается.
   Для текущей ревизии результаты этих проверок не подтверждены.
3. **D-Bus/CLI контрактные тесты — M1**: см. §2.3 (контракт поверхности M1
   покрыт `dbus_integration_tests`, `connect_regression` и `polkit_live`;
   изолированные проверки этой ревизии — §1.5). Проверки клиентов M2 перечислены в §2.8.
4. **Нет e2e/стендовых тестов** — QEMU, изолированные сетевые namespace'ы, стенд
   strongSwan отсутствуют. M1-проверки — юнит/интеграция на session/system bus
   (без реального strongSwan), не «целевой M1–M3 e2e».
5. **KCM и Plasmoid** проверяются изолированно по §2.8.
6. **Нет автоматического слоя утечки секретов** — M1-агент отклоняет секретные
   поля до обработчика и события не несут секретов (единичные assert'ы:
   `niti-system-agent` «secret fields are refused before the handler», helper
   `PROTOCOL.md`); систематическое сканирование argv/stdout/журнала — §2.6 цель.
7. **polkit-авторизация — M1 частично**: live-тест регистрирует 12 действий и
   fail-closed (§1.1, §2.5), но помечен `#[ignore]` и в обычном прогоне не
   выполняется. Проверки политик и приватной шины — §1.5, §2.5.
8. **Персистентность: SQLite M1 есть** (`StateManager`, `state.sqlite3`,
   `schema_migrations` v1, восстановление после перезапуска — B3 reconciliation в
   `niti-core/src/state.rs`); версионированные миграции с откатом (M10) —
   §2.7 цель, тестов миграций нет.

### 1.3 Что можно проверить локально без установки

- helper M0-базис: `cargo test --locked --manifest-path helper/Cargo.toml` —
  37 passed / 0 failed локально; фикстуры восстановлены (§1.2.1).
- M1: `cargo test --workspace --locked`. Результат 188 passed / 0 failed
  относится к историческому прогону. Тесты с настоящим `polkitd`, данными
  хоста (`swanctl`, сертификаты, NSS) и командами провайдеров исключены из
  стандартного прогона и не запускаются вручную.
  Запуск CI `test.yml` и его исключения — §1; `makepkg` не запускался.
- KCM: `kcm/build-kcm.sh` + `kcm_certificates/build-kcm.sh` (артефакты `.so`
  уже лежат в дереве, но это сборка, не тест).

### 1.4 Первый срез Sfera

`sfera/tests/e2e/run-e2e.sh` собирает брокер и запускает
[контрактные проверки](../../sfera/tests/e2e/README.md) на отдельной D-Bus-шине с
зашифрованной заглушкой Secret Service и заглушкой polkit. Проверяются импорт
PKCS#12, подпись RSA и ECDSA, чтение и подпись после перезапуска брокера, отказ
без авторизации и отмена. Перезапуск брокера не перезапускает хранилище.
Для Sfera источником требований к интеграции служат документированные API
библиотек и публичные D-Bus-контракты. Проверки с реальными Secret Service,
polkit, установленным клиентом или личными ключами не проводятся.
Прогон с заглушками не подтверждает совместимость с конкретным хранилищем
или сохранность ключей после выхода из пользовательской сессии.

В `.github/workflows/test.yml` задание `sfera` предусматривает сборку KCM
и сервисов из отдельной копии `sfera/`, изолированные проверки и
[сверку артефактов в `DESTDIR`](PACKAGING.md#14-ci-не-собирает-и-не-тестирует-пакет).
Декларации пакета и отдельная проверка с двумя UID описаны в
[`CATALOG_ACCESS.md`](../../sfera/tests/CATALOG_ACCESS.md). В обычном CI
нет второй учётной записи для сценария `crossUidCatalogAccess`; пропуск
этого сценария не подтверждает изоляцию.
Результат для ревизии из §1 на изменённое задание не распространяется.

Клиент системного доверия проверяется в выделенной ВМ из корня репозитория:

```sh
make -C sfera build/trust-client-test
python3 -B sfera/tests/run-machine-service-test.py --trust sfera/build/trust-client-test
```

Флаг `--trust` направляет клиент на приватную шину с заглушкой Niti.
Тест различает пустой список, ошибку и неверную сигнатуру ответа,
проверяет пустые и повторяющиеся метки. KCM и службы Niti не запускаются.
Проверки разбора ответа агента на стороне демона
выбираются командой `cargo test --offline --locked -p niti-daemon --lib other::tests`.

Цели `build/public-certificate-test` и `build/machine-catalog-test` в
`sfera/Makefile` собирают тесты разбора PEM/DER и машинного хранилища.
Они используют публичные фикстуры из `sfera/tests/fixtures` и могут
выполняться из отдельной копии `sfera/` без исходников Niti. Тесты каталога
проверяют повторное открытие SQLite, пагинацию, обработку отсутствующего
или повреждённого DER и восстановление импорта из файла без записи в
индексе. Они не проверяют потерю питания или пакетные права и не требуют
доступа к шине.

```sh
make -C sfera build/machine-service-test
python3 -B sfera/tests/run-machine-service-test.py sfera/build/machine-service-test
```

В процессе теста работают машинный сервис с временным каталогом и вкладка
Qt в режиме offscreen. Шина приватная, без активации служб, polkit заменён
заглушкой. Проверяются сигнатуры, авторизация до доступа к каталогу,
одна запись аудита на операцию и импорт без изменения смещения дескриптора.
Отмена диалога не должна отправлять запрос, отказ `Denied` — менять каталог.
Без флагов runner с помощью OpenSSL создаёт одноразовый ключ и PKCS#12
в приватном временном каталоге. При их передаче по дескриптору ожидается
`InvalidCertificate`. Вызов `Sign` должен вернуть `UnknownMethod` без
авторизации и аудита. Установленная служба и плагин KCM не запускаются.

`migrationRehearsalSyntheticCopies` работает на копиях открытых фикстур.
Пока для личной записи не выбран отдельный путь замены, перенос не начинается.
При отказе второго импорта проверяется удаление только новой записи через
тот же API. Два прохода сверяют ID и DER, а затем содержимое исходных копий.
Выбор повторного личного импорта моделируется, а не выполняется: тест не
переносит ключи и не переключает писателей.

Для изолированной проверки вкладки машинных сертификатов (только заглушка):

```sh
make -C sfera build/machine-client-test
python3 -B sfera/tests/run-machine-service-test.py --client sfera/build/machine-client-test
```

Флаг `--client` — тот же пусковой сценарий без openssl CLI: служба, каталог и
одноразовые ключ/P12 не создаются, временный каталог и шину задаёт runner.
Вкладка offscreen обращается к заглушке `MachineCertificates1` на приватной
шине: записанные `ImportCertificate`/`ListCertificates`/`DeleteCertificate`,
ответы по сценарию; отмена до отправки не создаёт вызова, смена владельца и
неизвестный итог записи проверяются, `Denied` возвращает заглушка; KCM,
другие вкладки, polkit, машинный сервис и хранилище не проверяются.

Для проверки личной вкладки в выделенной ВМ:

```sh
make -C sfera build/sfera-broker build/personal-capabilities-test build/personal-client-test
python3 -B sfera/tests/run-personal-client-test.py \
    sfera/build/personal-capabilities-test sfera/build/personal-client-test sfera/build/sfera-broker
```

В режиме `offscreen` сначала проверяется выбор действий по возможностям
заглушки брокера. Затем на приватной шине с брокером Sfera и заглушками
Secret Service и polkit проверяются список, импорт, удаление, отмена и отказ
в доступе. Подпись проверяется независимо от брокера открытым ключом фикстуры.

**Rust-каталог, opt-in** ([MED-84](https://linear.app/medusium/issue/MED-84),
[условия замены](../architecture/CURRENT.md#transition), звено 12).
Задание `sfera` собирает оба варианта, для поставки по умолчанию остаётся
C++. Для отдельной проверки из корня репозитория нужна выделенная ВМ с Rust
от 1.89, Cargo, зависимостями `sfera/catalog/Cargo.lock`, системной SQLite
и зависимостями тестов Qt. Служебный бинарник только собирается:
не устанавливать и не запускать его. KCM не требуется.

```sh
make -C sfera build/machine-catalog-test build/sfera-machine-certificates-rust \
    build/machine-catalog-rust-test build/machine-catalog-compat-test \
    build/machine-service-rust-test
sfera/build/machine-catalog-test
sfera/build/machine-catalog-rust-test
sfera/build/machine-catalog-compat-test
python3 -B sfera/tests/run-machine-service-test.py sfera/build/machine-service-rust-test
```

Первые два теста применяют один набор Qt-сценариев к C++ и Rust.
`machine-catalog-compat-test` поочерёдно открывает один временный каталог
обеими реализациями, начиная по очереди с каждой. Проверяется и путь отката:
после завершения записи через Rust каталог должен читаться и изменяться
через C++ без конвертации SQLite v1 и DER. `machine-service-rust-test` — тот же `machine_service_test.cpp`, собранный
с `-DSFERA_RUST_CATALOG` (цель `machine-service-rust-test` в `sfera/Makefile`):
та же служба в процессе с временным Rust-каталогом, та же заглушка polkit и
тот же пусковой сценарий без флага (одноразовые ключ и P12 от openssl CLI
отклоняются по дескриптору, `Sign` → `org.freedesktop.DBus.Error.UnknownMethod`
без аудита), тот же аудит каждого вызова. Фикстуры не подтверждают поведение
при потере питания, права установленного пакета или приёмку [M3](../README.md#linear).

Будущая изолированная проверка Sfera в чистом checkout — §2.9.

### 1.5 Изолированные проверки доверия и авторизации Niti

Команды для выделенной ВМ, из корня репозитория. Для этой ревизии их
результаты не подтверждены. Системная шина и установленный `polkitd` не нужны.

```sh
python3 -B -m unittest discover -s tests -p test_polkit.py
node --test tests/polkit.test.mjs
cargo test --offline --locked -p niti-helper --lib managed_trust
cargo test --offline --locked -p niti-daemon --test dbus_integration_tests
cargo test --offline --locked -p niti-daemon --test managed_trust_bus
cargo test --offline --locked -p niti-core --lib state::tests::trust_journal
cargo test --offline --locked -p niti-core --lib trust_store
cargo test --offline --locked -p niti-system-agent --bin niti-trust-store
```

Первые две команды входят в задание `workspace` в `.github/workflows/test.yml`.
Python сверяет действия, значения по умолчанию и аннотации обеих XML-политик.
Node.js исполняет `10-plasma-niti.rules` с синтетическими ролями. Из проверенных
разрешений для `wheel` и `sudo` обязателен только `manage-units` для
`systemd-networkd.service`. Остальные переходные разрешения можно сузить.

Helper проверяет источник CA и сохранность якорей во временном дереве.
`niti-core` проверяет журнал SQLite, привязку повтора к UID и параметрам
операции и разбор квитанций. Сценарии демона на приватной шине проверяют
`SetTrust`, чтение снимка, события и аудит (§2.5).

В `crates/niti-system-agent/src/test_trust_store.rs` демон обращается по D-Bus
к тестовому `TrustStore1`. Транзакции helper работают в памяти. После потери
ответа демон читает итог без повторной записи; для неотправленного запроса
только `ResolveTrust` фиксирует `NotApplied`. Несовпадение UID моделируется
настройкой фикстуры, а не вторым пользователем ОС. Поставляемый
`niti-trust-store` по-прежнему работает только на чтение.

## 2. Целевая стратегия тестирования (требует реализации; не существует)

[Целевая архитектура](../architecture/TARGET.md) (`Cargo test / QEMU /
изолированные сетевые стенды`) описывает цели. В рамках действующих
ограничений проверки в `tests/{unit,integration,compatibility,e2e}/` не
запускают реальные провайдеры. Ничто ниже не утверждает наличия.

### 2.1 Уровни

| Уровень | Что проверяет | Статус |
|---|---|---|
| Unit (`tests/unit/`) | чистые функции helper (`cert`, `profile`, `swanctl`, `trust`, `vpn`, `paths`, `errors`), парсинг `swanctl.conf`, валидация профилей, `check_id`/`check_cert_id` | M0 частично существует в `helper/src/*` (37), не вынесено в `tests/unit/`; M1-unit: `crates/niti-core/src/*` (49) + `niti-system-agent/src/lib.rs` (14), `helper` lib (39)/bin (39) — `cargo test --workspace --locked` 188/0 в историческом локальном прогоне (§1.1) |
| Integration (`tests/integration/`) | проверка рендера конфигурации и контракта VICI на заглушке, сохранение→чтение профиля, импорт PKCS#12→появление в списке на фикстурах | M1 интеграционные тесты есть в `crates/niti-daemon/tests/*`, не в целевом каталоге; заглушки VICI пока нет |
| Compatibility (`tests/compatibility/`) | обработка документированных версий контрактов strongSwan/VICI, systemd-networkd, NetworkManager и p11-kit на фикстурах | нет |
| E2E (`tests/e2e/`) | полный цикл «импорт сертификата → создать профиль → connect → статус → disconnect → delete» через публичный D-Bus API целевого демона с заглушками провайдеров | нет (в M1 импорт возвращает `NotInstalled`) |

### 2.2 Изоляция сетевых сценариев

Целевые проверки connect/disconnect, маршрутизации и rollback используют
тестовые ответы API провайдеров и фикстуры, а не запускают
NetworkManager, systemd-networkd, iwd или strongSwan. Для пакетирования
проверяется содержимое артефакта без установки и включения юнитов; будущие
сценарии на подготовленном дереве — §2.9 и `PACKAGING.md` §9.

### 2.3 D-Bus контрактные тесты

`helper` (M0-контур) **не имеет D-Bus** (вызов через `pkexec`, stdin/stdout,
`PROTOCOL.md`). Контрактные тесты целевого публичного D-Bus API
([`docs/api/PUBLIC_API.md`](../api/PUBLIC_API.md)) для `niti-daemon` — в объёме
M1 **существуют** (ревью M1 закрыто — финальный approve без открытых findings):

- `crates/niti-daemon/tests/dbus_integration_tests.rs` (9): интерфейсы
  `org.niti.v1.*` на `/org/niti/v1`, методы/сигналы/коды ошибок, отказ
  авторизации (`Authorizer::mock(false)`) — заглушка, не `polkitd`;
- `connect_regression.rs` (5): отмена из промежуточных состояний — ровно один
  сигнал на переход, без ошибки метода, неизвестный/завершённый токен
  `{accepted:false}` без события (EVENTS §4, ERRORS §5);
- `polkit_live.rs` (1 live): 12 действий `org.niti.v1.policy` зарегистрированы,
  неизвестное действие fail-closed; тест помечен `#[ignore]`, в обычном прогоне
  не выполняется и работает только при наличии `bwrap`/`dbus-daemon`/`busctl`/
  `polkitd`. Настоящий `polkitd` в штатных проверках не участвует.
- **После базиса M1** в `dbus_integration_tests.rs` проверка локального JSON
  заменена вызовом `Connection.GetVersion` на приватной шине (MED-78).
  Сверяются строковые значения `api`, `milestone` и `provider_contract` по
  [PUBLIC_API §4.2](../api/PUBLIC_API.md#4-объекты-и-интерфейсы). Дополнительные
  поля допустимы. При отказе `SaveProfile` ожидается `org.niti.error.AuthRequired`,
  при вызове неизвестного метода — `org.freedesktop.DBus.Error.UnknownMethod`.
  Прогон в выделенной ВМ не подтверждён (§1.5).
- контракты поверхности, оставшейся целевым объёмом: M2 UI-подписка на события
  (ровно один раз на переход — приёмка EVENTS §9), полная матрица §2/§4/§6
  ERRORS (в т.ч. утечки секретов в ошибках) и `NotInstalled` для M3+/secret/
  policy/diagnostics — целевые проверки приёмки, в §1.1 единичными assert'ами
  частично, слоем — нет.

Для M0 helper аналог — JSON «запрос→ответ» по `PROTOCOL.md` (§2.6).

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
функции (переходный M0-контур, [звено 8](../architecture/CURRENT.md#transition); снятие — M5).
M1 (текущее, принятое по локальным проверкам): общий lifecycle автомата реализован в `niti-daemon`
для профильных ссылок — `Validating → PreparingCredentials → StartingProvider →
Connecting → ApplyingNetworkPolicy → Connected`, cancel/rollback на шагах
(`disconnect(reason=Failed)` + агент `vpn disconnect`), ровно одно событие на
переход (`connect_regression`), disconnect no-op на `Disconnected`; провайдеры
по контракту (движки strongSwan/VICI и пр., Lifecycle Manager) — целевые M5,
тестов провайдерского автомата нет (§2.4 остаётся целевым для провайдеров).

### 2.5 Polkit-авторизация

В отличие от `Authorizer::mock`, в отказных сценариях
`crates/niti-daemon/tests/managed_trust_bus/audit.rs` используется
`Authorizer::system` с заглушкой `org.freedesktop.PolicyKit1` на приватной
шине. Для каждого из 12 действий проверяются единственный запрос от демона,
имя исходного клиента в `system-bus-name` и одна запись аудита на попытку.
Отказ и сбой службы дают публичный `org.niti.error.AuthRequired`, но в аудите
различаются как `Denied` и `AuthorizationFailed`. Тест `polkit_live.rs`
помечен `#[ignore]`; применение правил настоящим `polkitd` не проверяется.

`niti-system-agent` сверяет UID демона, а не вызывает polkit. Чтения M1 не
требуют polkit; для read-действий helper M0 задано `allow_active=yes`.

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
стабильны после миграции ([приёмка M10](../README.md#linear), `PACKAGING.md` §5). У M0 helper
миграций нет — файловая запись `swanctl.conf` через temp+rename (`write_file`,
`O_CREAT|O_EXCL` затем `rename`), проверяется лишь косвенно (`vpn.rs` чтения).
Откат БД (этот раздел) отделён от переноса legacy-профилей и handoff M5 — §2.9.

### 2.8 Plasma-совместимость

Текущие проверки [M2](../README.md#linear) запускаются
из корня репозитория. Нужны Python с dbus-python и PyGObject (`python-dbus`,
`python-gobject`), Qt 6 (Core, DBus, Test, QML, Quick Test), модули
Plasma/Kirigami, g++ и pkg-config.

```bash
bash tests/run-m2.sh
```

Сценарий создаёт отдельное окружение в `/tmp`, отключает доступ к обычным
шинам для тестовых процессов и запускает Qt в offscreen. На закоммиченном
дереве проверяются метаданные пакета, KCM и апплета, списки трея, ответы
заглушек NetworkManager, networkd и iwd, готовность линка по `AddressState`,
таймаут ожидания, переподключение, смену владельца, события и запоздалые
ответы. `AdministrativeState=failed` даёт `ip_configuration_failed`.
Отдельных кодов DHCP и проверки `DHCPv4Client.State` закоммиченный код
не содержит.

Таблица ниже — **запись локального экспериментального снапшота, а не покрытие
коммита**. Подстановка `DHCPv4Client.State` и коды `dhcp_timeout`/
`dhcp_status_unavailable` существуют только в незакоммиченных правках
`package/contents/scripts/niti/network.py`, `package/plugin/niticlient.cpp` и
`tests/test_network.py`. В закоммиченном `connect` готовность определяется по
`AddressState`/`ready()`, а отдельного результата DHCP нет;
поэтому `bash tests/run-m2.sh` на закоммиченном дереве этих сценариев не
выполняет. Интерпретация снапшота:

| Наблюдение | Код снапшота | Что считается |
|---|---|---|
| прежняя аренда `bound`/`renewing`/`rebinding` до переподключения | базовая линия до запроса `Connect` | не подтверждение: нужен переход состояния после подключения, обновление старой аренды без него — не новая аренда |
| `requesting`/`selecting` → `bound`/`renewing`/`rebinding` после подключения и `IPv4AddressState=routable` | `lease_confirmed` | эксперимент считает сценарий успешным; проверка станции не доказывает происхождение аренды |
| `AdministrativeState=failed` | `ip_configuration_failed` | отказ настройки IP, отдельно от DHCP |
| состояние клиента не получено ни разу | `dhcp_status_unavailable` | данные недоступны (`DHCPv4Client`/`State` отсутствуют — `UnknownInterface`/`UnknownProperty`) |
| обмен наблюдается, аренды нет | `dhcp_timeout` | таймаут DHCP |
| аренда наблюдается, адрес не `routable` | `ip_configuration_timeout` | таймаут настройки IP, не DHCP |

Это проверка на заглушках: настоящие networkd, iwd и DHCP-сервер не
запускаются, а значения `DHCPv4Client.State` в фикстурах подставлены тестом.
Публичное описание свойства в документированном API networkd не задаёт значения
состояний и не связывает результат DHCP с конкретной Wi-Fi-ассоциацией.
При повторном подключении к той же сети `Station.ConnectedNetwork` может
указывать на тот же объект. Даже при неизменных владельцах D-Bus и пути линка
это не отличает новую аренду от завершения старого обмена. Отсутствие статуса,
таймаут и `AdministrativeState=failed` не доказывают явный отказ DHCPNAK.

`PKGBUILD` не задаёт версии iwd и systemd для такой проверки. В материалах
проекта не подтверждена пара версий API с гарантией, что результат DHCPv4
относится к конкретной ассоциации. До приёмки нужно указать версии, публичный
источник этой гарантии и признак явного отказа. Для критерия 6 M2 нужен
[документированный контракт](https://linear.app/medusium/issue/MED-8)
и [проверка на заглушках](https://linear.app/medusium/issue/MED-10) (§2.9).

Тесты QML проверяют чистые презентационные компоненты (`NetworkPresentation`,
`VpnProfileJob`), `LinkToggle` и логику сохранения апплета, а также
компиляцию страниц `kcm/ui/main.qml` и `package/contents/ui/main.qml`
без запуска Plasma.

Дополнительная проверка транспорта `bash tests/run-m2.sh --private-bus`
запускает сценарии `absentServiceRecovery` и `subscriptions`, каждый на своей
временной шине с отдельным сокетом и процессом. Служебные каталоги не
подключаются, поэтому настоящие службы не активируются. Создание сокета в `/tmp`
требует разрешения ОС; при отказе эти сценарии остаются непроверенными.

История проверок M2 от 12 декабря 2026 года приведена в
[стратегии тестирования Niti](https://linear.app/medusium/document/strategiya-testirovaniya-niti-901188945ca6).
Прогон с дополнительными DHCPv4-фикстурами относится к экспериментальному
незакоммиченному снимку и не подтверждает состояние текущей ревизии.

### 2.9 Изолированные проверки по этапам

Ниже перечислены критерии приёмки, а не результаты прогонов.
Общие правила для всех: работа только в
рабочей копии или `/tmp`, фикстуры/заглушки/отдельная шина, пакетные проверки
работают с подготовленным деревом (`$pkgdir`), а не с установленной системой.
Установка, реальные службы и провайдеры, пользовательская сессия, сеть и
`makepkg` не используются; результат на заглушках не объявляется совместимостью
с реальными службами.

- **M2 — связь результата DHCP с ассоциацией.** Сценарий на заглушках для
  документированного способа связать результат DHCP с текущим подключением:
  прежняя аренда до подключения не засчитывается, новая аренда после
  переподключения засчитывается, отказ отличается от таймаута и от
  недоступности статуса (§2.8, критерий 6 M2).
- **Sfera отдельно, чистый checkout.** В чистом клоне без Niti-служб Sfera
  собирается, раскладывается в подготовленное дерево пакета и поднимает свой
  брокер на приватной шине с собственными фикстурами (PKCS#12, ключи),
  зашифрованной заглушкой Secret Service и заглушкой API Niti (системное
  доверие): Sfera обязана работать без запущенных Niti-служб, вызовы к заглушке
  API видны и проверяемы. Реальное хранилище и сессия не проверяются
  ([§1.4](#14-первый-срез-sfera), [приёмка M3](../README.md#linear)).
- **M3 — переключение доверия и идентичность пакета.** (а) Смена доверия через
  D-Bus при одном писателе: ровно одна запись в trust store, legacy-путь KCM
  писателем не является; (б) отказ авторизации не меняет store; (в) прерывание
  между записью и подтверждением возвращает прежнее состояние (recovery);
  (г) упакованная идентичность и права — ADR 0009 п. 7: проверяются фактические
  UID/группа владельца исполнителя и права его выходов, а не предположение.
  `User=niti` в `systemd/niti-daemon.service` — идентичность демона, а не
  исполнителя Trust Store; исполнитель сверяет UID отправителя с UID демона,
  поэтому проверка «демон = `niti`» не заменяет проверку прав исполнителя
  ([приёмка M3](../README.md#linear),
  [ADR 0009](../adr/0009-system-trust-store-provider.md)).
- **M4 — перенос секретов и машинная подпись.** (а) После переноса или
  согласованного повторного ввода прежний прямой `vpn_save` не может
  записать `*.secrets.conf`. Поддерживаемые профили продолжают работать из
  нового контура; старые файлы не используются при подключении и откате.
  `NITI_SECRET_B64` больше не принимается; (б)
  разрешённая подпись машинного `cert_id` без пользовательской сессии
  проверяется верификацией подписи
  открытым сертификатом, полученным из сервиса, а не доверием коду ответа;
  (в) отказ проверяется через другую идентичность (не тот клиент/UID/сессия),
  а не только через отсутствие авторизации, и секрет не появляется в argv,
  env и журнале ([приёмка M4](../README.md#linear)).
- **M5 — legacy-профили VPN и диагностика.** (а) Непрерывность: мигрированные
  профили читаются после перехода, повторная миграция идемпотентна, а
  `*.secrets.conf` не переиспользуется — секрет приходит из контура M4;
  (б) конфликт двух источников профиля решается сменой владельца,
  не «второй записал»; (в) прерывание на шагах lifecycle оставляет прежнее
  состояние; (г) откат возвращает прежние профили, при этом новые
  конфигурационные побочные эффекты и терминальная история операций — разные
  наблюдаемые объекты: откат конфигурации не переписывает журнал; (д)
  минимальная редактированная авторизованная диагностика VPN заменяет
  legacy-канал и не несёт секретов
  ([приёмка M5](../README.md#linear), §2.4, §2.6).
- **M6 — handoff без двух писателей.** Успешный и неуспешный перенос владельца
  интерфейса. Допустим короткий интервал без писателя, но ни в один момент
  писателей не два; при неуспехе прежний владелец восстановлен (rollback),
  изменения второго откатываются, и событие об успешной смене не публикуется
  ([приёмка M6](../README.md#linear), ADR 0002).
- **M7/M8 — конкурирующие префиксы на разных интерфейсах.** Два провайдера с
  пересекающимися префиксами на непересекающихся интерфейсах: проверяется
  эффективный маршрут по заданной политике или явный отказ при конфликте.
  Сбой применения возвращает прежний эффективный маршрут. Владельцы
  разных интерфейсов при этом не обязаны меняться
  ([приёмка M8](../README.md#linear)).
- **M9 — независимая сборка примера на клиентском SDK.** Пример собирается вне
  дерева Niti, используя только SDK и документированный API; проверяются
  версия/возможности и покрытие кодов ошибок (неизвестный метод →
  документированная ошибка), без реальных служб
  ([приёмка M9](../README.md#linear)).
- **M10 — подготовленное дерево и откат БД.** (а) Симуляция
  update/uninstall/восстановления владения на подготовленном дереве с
  заглушками, без установки в систему; (б) миграции БД на копии:
  применение/откат/прерывание и стабильность `sha256:` id. Откат БД здесь
  отделён от переноса профилей M5: M5 отвечает за профили и handoff, M10 — за
  схему БД и процедуры пакета (§2.7,
  [приёмка M10](../README.md#linear),
  [PACKAGING.md](PACKAGING.md#9-проверки-пакетирования-по-этапам-будущие-изолированные)).

## 3. Учёт результатов и пробелов покрытия

Для задач в [Niti](https://linear.app/medusium/project/niti-e18ea9163a95) и
[Sfera](https://linear.app/medusium/project/sfera-645abf03c7d9) используйте метку
`Testing`. В карточке укажите проверенную ревизию, условия, результат и пропущенные
проверки. Различайте [результаты CI](https://linear.app/medusium/issue/MED-73)
и исторические локальные прогоны (§1). Проверка `Connection.GetVersion` и
имён ошибок на шине — [MED-78](https://linear.app/medusium/issue/MED-78) (§2.3);
проверки доверия, аудита и политик — §1.5.

- M1-контур (`crates/niti-daemon/tests/*`, `crates/niti-system-agent/tests/bus.rs`,
  `niti-core` lib) — реализован и локально проверен, не вынесен в целевые каталоги
  `tests/{unit,integration,compatibility,e2e}/` (структура цели, M2+/M10/review).
- Вынесение существующих `#[cfg(test)]` helper в `tests/unit/` — целевая структура,
  решение вне этого документа.
