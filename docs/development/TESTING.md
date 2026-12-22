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

В [прогоне CI 49148863196](https://github.com/fakelog/plasma-niti/actions/runs/49148863196)
для `7e9f548` успешно завершились задания `helper`, `workspace` и `sfera`.
В отличие от [предыдущего прогона](https://linear.app/medusium/issue/MED-73),
задание `sfera` включало независимую сборку, `machine-client-test`,
Rust-каталог, KCM и проверку `DESTDIR` ([MED-63](https://linear.app/medusium/issue/MED-63)).
Это не запуск `makepkg` и не проверка последующих изменений.

Границы исторического локального прогона M1:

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

`helper/src/main.rs` маршрутизирует JSON-группы `vpn`, `vpn-read` и при
`trust-arch` — `trust-dispatch`. Проверяется отказ для прежних групп
`cert`, `cert-read`, `trust`, `trust-read`
(`helper/PROTOCOL.md`). Фикстуры — `helper/tests/fixtures/{ca,client}.pem` и
`helper/tests/fixtures/niti-sample.conf` (§1.2.1). Бинарник использует
обработчики библиотеки `niti_helper`, поэтому тесты модулей выполняются
один раз, а не повторяются в `bin`. Группы собранного бинарника проверяет
`helper/tests/policy_groups.rs`. Тесты записи доверия проверяют отказ до
обращения к файлам, изоляцию `X509CA` и удаление старого CA без `keyCertSign`.

**Исторический прогон M1** (`cargo test --workspace --locked` — 188 passed / 0 failed локально;
тот же результат на чистом добавляемом снапшоте рабочего дерева; live-polkit 1 —
отдельно и в этот прогон не входит: тест `#[ignore]`, пропуск без
`bwrap`/`dbus-daemon`/`busctl`/`polkitd`):

| Файл | Что покрывает |
|---|---|
| `crates/niti-core/src/*` (lib) | Типы, `DaemonApi` (CRUD профилей, connect/disconnect/cancel/advance, reconcile), `StateManager` (SQLite `/var/lib/niti/state/state.sqlite3`, `schema_migrations` v6, журнал `CommittedEvent`, реестр операций и резервирование VPN-контуров, `network_transfer_decisions` миграции 5 — ADR 0023, `ethernet_policies` миграции 6 — сохраняемый желаемый провайдер Ethernet отдельно от наблюдаемого владения), `ApiError::NotInstalled`, секретные поля вне ответов |
| `crates/niti-daemon/tests/integration_tests.rs` | 16: демон на session/temporary bus — version/capabilities, CRUD профиля, lifecycle, cancel, disconnect no-op, конфликт, компенсация save/delete |
| `crates/niti-daemon/tests/dbus_integration_tests.rs` | 11: D-Bus-контракт `org.niti.v1` на `/org/niti/v1` (интерфейсы/сигналы/коды, отказ авторизации, наблюдение VPN) |
| `crates/niti-daemon/tests/connect_regression.rs` | 5: отмена из промежуточных состояний → один `ConnectionStateChanged(state=Disconnected, reason=cancelled)`, повторная отмена идемпотентна, неизвестный/завершённый токен `{accepted:false}` без события |
| `crates/niti-daemon/tests/polkit_live.rs` | 1 live (пропуск без песочницы): проверка регистрации 15 действий `polkit/org.niti.v1.policy` и fail-closed для неизвестного действия |
| `crates/niti-system-agent/src/lib.rs` | 14: UID-авторизация (свой/чужой UID отказ, read-группы), `run()` маршрутизация (unknown group, read-only группа + write action), отклонение секретных полей до обработчика, коды ошибок helper round-trip |
| `crates/niti-system-agent/tests/bus.rs` | 16: живой agent на приватной session bus — только UID демона, отказ `cert`/`trust` записи даже для UID демона (M3), `vpn save` неполного профиля → `invalid_arg`, `cert-read`/`trust-read` доходят до helper |
| `helper` lib + bin | 39 + 39: M0-базис, обработчики переиспользуются агентом |

**После базиса M0/M1** в `helper/src/cert.rs` добавлены проверки совпадения
`has_private_key` в `list` и `import` для личного сертификата и CA (MED-13).
Вместо ключей используются заранее известные SHA-256 DER SubjectPublicKeyInfo;
чужой ключ и отпечаток сертификата не подтверждают соответствие. В
`helper/src/cert/tests/formats.rs` OpenSSL создаёт PKCS#12 без ключа с MAC
и без него; заглушка проверяет байты на входе извлечения. Отдельный тест
`storage.rs` создаёт одноразовую пару P-256, извлекает её через
`openssl pkcs12` и проверяет состав временного хранилища после успеха
и отказа. Тест некорректного PKCS#8 передаёт `openssl pkey` синтетический
некорректный объект. Сценарии не входят в исторические числа и не проверяют
работу `swanctl`. Границы —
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
   отчёт CI (запуск `test.yml` и его исключения — §1). Для stable и staging
   вызов `test.yml` обязателен [перед публикацией](PACKAGING.md#14-проверки-перед-выпуском).
   Это не результат CI для рабочей копии.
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
   Отдельная проверка для ВМ из корня репозитория (проверки совместимости
   текущего контура, `tests/test_backend_helper.py`):
   `python3 -B -m unittest discover -s tests -p test_backend_helper.py`.
   Она входит в задание `workspace` и проверяет маршруты `backend.py`, ответы
   helper и отказ авторизации на заглушке процесса, без запуска `pkexec`.
   Коды 126/127 имеют приоритет над успешным stdout; для записи доверия
   проверяются также код выхода, идентификатор и признак нужного действия.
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
   `niti-system-agent` `every_documented_secret_field_is_refused_before_the_handler`, helper
   `PROTOCOL.md`); систематическое сканирование argv/stdout/журнала — §2.6 цель.
7. **polkit-авторизация — M1 частично**: live-тест регистрирует 15 действий и
   fail-closed (§1.1, §2.5), но помечен `#[ignore]` и в обычном прогоне не
   выполняется. Проверки политик и приватной шины — §1.5, §2.5.
8. **Персистентность: SQLite M1 есть** (`StateManager`, `state.sqlite3`,
   `schema_migrations` v6 (`ethernet_policies` миграции 6 — сохраняемый желаемый провайдер отдельно от наблюдаемого владения; `network_transfer_decisions` миграции 5 — ADR 0023), восстановление после перезапуска — B3 reconciliation в
   `niti-core/src/state.rs`); миграции с откатом (M10) — цель §2.7.

### 1.3 Что можно проверить локально без установки

- helper M0-базис: `cargo test --locked --manifest-path helper/Cargo.toml` —
  37 passed / 0 failed локально; фикстуры восстановлены (§1.2.1).
- M1: `cargo test --workspace --locked`. Результат 188 passed / 0 failed
  относится к историческому прогону. Тесты с настоящим `polkitd`, данными
  хоста (`swanctl`, сертификаты, NSS) и командами провайдеров исключены из
  стандартного прогона и не запускаются вручную.
  Запуск CI `test.yml` и его исключения — §1; `makepkg` не запускался.
- KCM сети: `kcm/build-kcm.sh` (сборка, не тест). Переходный
  `kcm_certificates` исключён из рецепта пакета.

**Проверки упаковки в задании `workspace`.** В выделенной ВМ из корня
репозитория выполните:

```sh
python3 -B -m unittest discover -s tests -p test_trust_package.py
python3 -B -m unittest discover -s tests -p test_machine_package.py
```

`test_trust_package.py` вызывает `_build_niti` с подменённой командой
`cargo` и проверяет результат `_package_niti` во временном каталоге
`tempfile`. `test_machine_package.py` проверяет `package()` целиком
на фикстурах и запускает приватную шину D-Bus. Для этой проверки
нужно свободное место в `/tmp` независимо от `TMPDIR`. Установка
пакета в систему не требуется.

Перед запуском Rust-тестов в ВМ задайте короткий приватный каталог:
путь сокета `dbus-daemon` должен помещаться в `sockaddr_un.sun_path`.
Если квота `/tmp` исчерпана, используйте вместо него короткий путь
в рабочем каталоге ВМ.

```sh
tmpdir=$(mktemp -d /tmp/niti-tmp.XXXXXXXXX) || exit 1
export TMPDIR="$tmpdir"
cargo test --offline --locked --workspace
```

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
или сохранность ключей после выхода из пользовательской сессии. До выхода беты
замена прежней личной записи опциональна ([MED-64](https://linear.app/medusium/issue/MED-64),
[контракт](../api/SFERA.md)): проверки не сверяют автоматический перенос ключей и
не гарантируют совместимость со старыми записями; согласованный путь — ручной
повторный импорт по необходимости, не блокирующий обновление.

В `.github/workflows/test.yml` задание `sfera` предусматривает сборку KCM
и сервисов из отдельной копии `sfera/`, изолированные проверки и
[сверку артефактов в `DESTDIR`](PACKAGING.md#14-проверки-перед-выпуском).
Декларации пакета и отдельная проверка с двумя UID описаны в
[`CATALOG_ACCESS.md`](../../sfera/tests/CATALOG_ACCESS.md). В обычном CI
нет второй учётной записи для сценария `crossUidCatalogAccess`; пропуск
этого сценария не подтверждает изоляцию.
Сценарий с двумя UID проверен отдельно в KVM для C++ и Rust
([MED-60](https://linear.app/medusium/issue/MED-60)).

Клиент системного доверия проверяется в выделенной ВМ из корня репозитория:

```sh
make -C sfera build/trust-client-test build/trust-panel-test
python3 -B sfera/tests/run-machine-service-test.py --trust sfera/build/trust-client-test
python3 -B sfera/tests/run-machine-service-test.py --trust sfera/build/trust-panel-test
```

Флаг `--trust` направляет клиент на приватную шину с заглушкой Niti.
Тест различает пустой список, ошибку и неверную сигнатуру ответа,
проверяет пустые и повторяющиеся метки, привязку `SetTrust` к снимку
и проверку токена ответа. KCM и службы Niti не запускаются.
Отдельный `trust-panel-test` (MED-65) проверяет виджет offscreen: оба
списка после смены владельца, отказ, недоступность, пустой ответ и
сохранение предупреждения до успешного ручного обновления. Итог операции
передаётся прямо обработчику виджета, без вызова `SetTrust`.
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
`InvalidCertificate`. Вызов `Sign` на `MachineCertificates1` должен вернуть `UnknownMethod` без
авторизации и аудита. Установленная служба и плагин KCM не запускаются.

Отдельный [MachineKeys1](../api/SFERA_MACHINE_CERTIFICATES.md#machine-keys-v1)
проверяется на той же приватной шине с временным провайдером OpenSSL.
Для совместной проверки из корня репозитория в ВМ (каталог сборки Cargo
указывается через `CARGO_TARGET_DIR`, клиент использует libcrypto OpenSSL 3):

```sh
cargo test --offline --locked -p niti-daemon --test machine_keys
cargo build --offline --locked -p niti-daemon --example machine_key_check
make -C sfera build/machine-service-test
python3 -B sfera/tests/run-machine-service-test.py --joint sfera/build/machine-service-test \
    "$CARGO_TARGET_DIR/debug/examples/machine_key_check"
```

Режим `--joint` не создаёт PKCS#12. Фикстура генерирует ключи в памяти,
а клиент Niti получает DER, проверяет `cert_id` и независимо верифицирует
RSA и ECDSA. Реальный провайдер и постоянные привязки этим не проверяются.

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
заглушки брокера. При смене владельца имени после отправки `FinishImport`
без ответа вкладка не должна повторять импорт. Новый владелец возвращает
открытый сертификат фикстуры. Предупреждение о неизвестном результате
сохраняется после автоматического чтения и неудачного ручного обновления
и снимается только после успешного чтения по кнопке «Обновить». Это
проверка клиента, а не подтверждение переноса ключа.

Затем на приватной шине с брокером Sfera и заглушками Secret Service и polkit
проверяются список, импорт, удаление, отмена и отказ в доступе. Подпись
проверяется независимо от брокера открытым ключом фикстуры.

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
отклоняются по дескриптору, `Sign` на объекте каталога → `org.freedesktop.DBus.Error.UnknownMethod`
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
cargo test --offline --locked -p niti-system-agent --features trust-arch --bin niti-trust-store
cargo test --offline --locked -p niti-daemon --features trust-arch --test managed_trust_bus
```

Первые две команды входят в задание `workspace` в `.github/workflows/test.yml`.
Python сверяет действия, значения по умолчанию и аннотации обеих XML-политик.
Node.js исполняет `10-plasma-niti.rules` с синтетическими ролями, проверяет
разрешённые действия и `NOT_HANDLED` для посторонних действий, юнитов и
операций. Для `manage-units` Python сверяет юнит и операции из общей фикстуры
с командами `service_action` на заглушке. Это не проверка доступности
деталей запроса в установленной версии systemd.

Для [MED-168](https://linear.app/medusium/issue/MED-168) в выделенной KVM
от непривилегированного пользователя с `bubblewrap`, `dbus-broker`, `dbus-daemon`,
`systemd-socket-activate`, `python-dbus`, `dbus-test-tool` и `gdbus`:

```sh
export TMPDIR=$(mktemp -d /tmp/niti-bus.XXXXXXXX)
mkdir "$TMPDIR/journal"
bwrap --unshare-all --die-with-parent --ro-bind / / --proc /proc --dev /dev \
  --tmpfs /run --bind "$TMPDIR" "$TMPDIR" --bind "$TMPDIR/journal" /run/systemd/journal \
  python3 -B -m unittest discover -s tests -p test_session_bus_policy.py
```

Приватные `dbus-broker` и `dbus-daemon` загружают копии политик
`TrustLauncher1` и `UserSecret1` по отдельности и вместе. Для `dbus-broker`
используется тестовый сокет журнала. На обеих шинах до и после
`ReloadConfig` проверяются вызовы драйвера, посторонней службы и точные методы
на уникальных именах получателей, включая `UserWifi1.Discard`. Перед перечитыванием роль `niti` переносится
с UID теста на другую учётную запись или наоборот; допуск должен измениться
на уже открытом соединении. Это не проверка системных служб или сеансов.

Helper проверяет источник CA и сохранность якорей во временном дереве.
Для [MED-7](https://linear.app/medusium/issue/MED-7) файловая фикстура
моделирует два производных файла одного якоря. После удаления первого
и отказа записи во второй каталог проверяются перезапуск, блокировка новых
операций и восстановление обоих файлов. Повторное удаление с новым токеном
не затрагивает независимую копию CA, ссылку на неё и чужую битую ссылку.
Отдельный процесс с дескриптором временного дерева завершается без `Drop`
после публикации, до или после фиксации квитанции. Родитель заново открывает
журнал и проверяет освобождение блокировок, откат обоих выходов до фиксации
и отсутствие повторного обновления после неё. Это не проверка потери питания
или публикации в системные каталоги Arch.
`niti-core` проверяет журнал SQLite, привязку повтора к UID и параметрам
операции и разбор квитанций. Сценарии демона на приватной шине проверяют
`SetTrust`, чтение снимка, события и аудит (§2.5). При запуске координатора
с тестовым исполнителем для открытого резерва один раз запрашивается
сохранённый результат. Даже если клиент не получил назначенный сервером
токен, точная квитанция позволяет завершить операцию без новой записи
в Trust Store. Пока подтверждения нет, снимки и новые изменения заблокированы.
При запуске `ResolveTrust` не вызывается. Сценарий отката проверяет два
перезапуска: квитанция с неверным направлением оставляет блокировку, а
совпадающая квитанция снимает её ещё до повтора клиентом. Старый токен
возвращает `Failed` без события и новой записи, новый запрос разрешён.

В `crates/niti-system-agent/src/test_trust_store.rs` демон обращается по D-Bus
к тестовому `TrustStore1`. Транзакции helper работают в памяти. После потери
ответа демон читает итог без повторной записи; для неотправленного запроса
только `ResolveTrust` фиксирует `NotApplied`. Несовпадение UID моделируется
настройкой фикстуры, а не вторым пользователем ОС. Отдельный тест загружает
копию `dbus/org.niti.TrustStore1.conf` в приватную шину, сопоставляя роль
демона то с UID клиента, то с другой учётной записью без смены UID процесса.
Сама заглушка принимает UID клиента. Шина разрешает роли демона только
`ListManagedTrustCandidates`, `IsReady` и `GetTrustOutcome`, а клиенту без этой роли запрещает
все пять вызовов. Это проверка отправки сообщений, не владения именем,
системных учётных записей или прав записи в файловую систему. Поставляемый
`niti-trust-store` по-прежнему работает только на чтение.

### 1.6 Наблюдение VPN на фикстурах

В выделенной ВМ с изоляцией §1.3 из корня репозитория:

```sh
cargo test --offline --locked -p niti-core --lib client::tests
cargo test --offline --locked -p niti-system-agent --lib vici::tests
```

Для [MED-37](https://linear.app/medusium/issue/MED-37) проверяются отказ от
неизвестного ответа и отсутствие перехода на `Execute`, кадры VICI 6.0.5,
подписки, неоднозначные и неполные результаты, потеря ответа, подмена
конфигурации, права на пути и UID собеседника. `vici::tests::bus` использует
приватную шину без активации служб, тестовое решение `Authorizer::mock`,
агент с корнем во временном каталоге и UNIX-сокет фикстуры. Вместо root
используется UID тестового процесса. Это не проверка установленной
политики, реального strongSwan, управления туннелем или приёмка M5.

### 1.7 Резервирование VPN-контура

В выделенной ВМ с изоляцией §1.3 из корня репозитория:

```sh
cargo test --offline --locked -p niti-core --lib vpn_domain_claims
cargo test --offline --locked -p niti-daemon --test connect_regression domain
```

Фикстура задаёт соответствие профилей контурам при открытии временной БД.
На приватной шине проверяется, что запрос второго профиля того же контура
не доходит до агента, в том числе после отмены, потери ответа и повторного
открытия БД. Доказанный отказ до запуска отличается от неизвестного исхода.
Проверки не устанавливают идентичность реального netns и не подтверждают
очистку XFRM или восстановление после вмешательства администратора.

<a id="vpn-rollback"></a>

### 1.7.1 Независимая проверка отката VPN (MED-33)

Целевые сценарии [MED-33](https://linear.app/medusium/issue/MED-33) после 1.0
для [контракта отката](../architecture/PROVIDER_CONTRACTS.md#vpn-rollback).
Изолированные фикстуры по §1.3 моделируют доказательства, но не подтверждают
совместимость с реальными службами или приёмку M5.

| Фаза | Условия фикстуры | Ожидаемый результат |
|:--|:--|:--|
| `VerifyBeforeStart` | Закреплён netns, подтверждены исходная сеть, защита и отсутствие остатков | `Verified` только для текущей попытки |
| `VerifyBeforeStart` | Сокет наблюдения относится к другому netns или его принадлежность неизвестна | `Unverified`, запуск запрещён |
| `VerifyAfterStop` | Доказано завершение исходной активации, XFRM чист, сеть восстановлена, защита непрерывна | `Verified`, штатный откат и снятие резерва |
| `VerifyAfterStop` | По отдельности: осталась SA, ненулевой любой из шести счётчиков политик, внешний держатель сокета, доказанный обход защиты DNS | `Residual` в каждом случае |
| `VerifyAfterStop` | По отдельности: ответ XFRM неполон, неизвестно закрытие сокетов, отсутствуют доказательства непрерывной защиты DNS при совпадении снимков | `Unverified` в каждом случае |
| `VerifyRecovery` | После вмешательства администратора непрерывность сохранена, полная проверка пройдена | `Verified`, перед следующим запуском повторить исходную проверку |
| `VerifyRecovery` | Непрерывность утрачена, по прежнему пути создан новый netns, уничтожение старого не доказано | `Unverified`, старый инцидент открыт |
| `VerifyRecovery` | Независимо доказаны уничтожение исходного поколения и отсутствие внешних последствий | `Retired`, старое поколение навсегда исключено, штатный `Disconnected` не публикуется |

После возможной отправки при `Residual`, `Unverified` или потере ответа
повторно открыть БД. Проверить сохранение `cleanup_pending`, блокировку
второго профиля того же контура и отказ принять запоздалый `Verified`
от прежней попытки. Отдельно проверить, что остановка администратором
снимает индикацию активности, но сама по себе не снимает блокировку.

<a id="med23-ethernet"></a>

### 1.8 Владение Ethernet (MED-23, MED-159, MED-22, MED-21)

Для [MED-162](https://linear.app/medusium/issue/MED-162) все команды этого
раздела выполняются **только в изолированной QEMU/KVM VM**. Используйте
одноразовую копию образа без сетевых устройств (`-nic none`), без общей
системной шины, перенаправления сокетов и доступа к каталогам хоста на
запись. В госте нужны непривилегированный пользователь, исходники проверяемой
ревизии, Rust, офлайн-кэш зависимостей по `Cargo.lock`, инструменты сборки,
`dbus-daemon`, `systemd-detect-virt` и Python. Из корня рабочей копии
в госте выполните `bash tests/ownership_vm.sh`. Каталог прогона сохраняется
в гостевой `/tmp`; запишите путь и ревизию. Сценарий не загружает образ,
не устанавливает пакеты и не настраивает сеть. Реальные службы не участвуют.

Адресные проверки текущего кода из корня рабочей копии в изолированной ВМ:

```sh
cargo test --offline --locked -p niti-core --lib network_ownership
cargo test --offline --locked -p niti-core --lib client::tests
cargo test --offline --locked -p niti-system-agent --lib service::tests
cargo test --offline --locked -p niti-system-agent --lib ownership::
cargo test --offline --locked -p niti-daemon --test network_ownership
cargo test --offline --locked -p niti-daemon --lib network::startup_reconciles
cargo test --offline --locked -p niti-daemon --bin niti-network
cargo test --offline --locked -p niti-system-agent --lib ethernet::tests
cargo test --offline --locked -p niti-daemon --test managed_trust_bus
cargo test --offline --locked -p niti-daemon --test network_cli
python3 -B -m unittest discover -s tests -p test_polkit.py
```

`--bin niti-network` — Rust-заглушки владельца (MED-23); `--test network_cli` —
отклонения CLI нативной команды `niti-network` (legacy-канал `NITI_SECRET_B64`
и позиционные пароли отклоняются до обнаружения, секрет только stdin `--stdin`).
`niti-core` проверяет во временной SQLite поколения наблюдения, смену
экземпляра провайдера, конкурирующие запросы и запоздалое освобождение
после повторного использования идентификатора. `niti-daemon` использует
приватную шину `dbus-daemon`, заглушки NetworkManager и systemd-networkd,
временные каталоги конфигурации и фикстуры `sysfs`. Сценарии включают
смену владельцев имён при запуске, блокировку допуска до ответа второго
провайдера, замену соединения службы, посторонний сигнал, смену `Managed`,
изменение состояния и удаление соседнего устройства во время чтения,
отклонение конфигурации и отказ авторизации.
В том же наборе [MED-159](https://linear.app/medusium/issue/MED-159)
проверяет `GetCapabilities` и `OwnershipChanged` на приватной шине:
пустой и заполненный снимки, отзыв на время перепроверки, повторное
подтверждение, замену экземпляра, перезапуск и сохранность `ListLinks`
и `GetLink` при совпадении имён с Wi-Fi и VPN.
Для [MED-22](https://linear.app/medusium/issue/MED-22) проверяются
`Ethernet.Reconfigure`, допуск только одного владельца, смена поколения
и политики, неопределённый исход записи, подтверждение того же владельца
при `configuring`, действия polkit и аудит отказа. Системный агент и
демон проверяются на приватной шине с заглушками обоих провайдеров.
Проверки охватывают пересечение запросов во время авторизации, смену
владельца до доставки сигнала, независимость соседнего интерфейса и
вызов только `Device.Reapply` либо `Link.Reconfigure` на нужном объекте.
Команды набора [MED-25](https://linear.app/medusium/issue/MED-25) (это команды запуска, не
отчёт о прогоне; приватная шина и тестовый драйвер не подтверждают совместимость с реальными
службами или приёмку M6; нормативный контракт —
[`../api/PUBLIC_API.md#med-25`](../api/PUBLIC_API.md#med-25)):

```
cargo test --offline --locked -p niti-core --lib state::tests::policy
cargo test --offline --locked -p niti-core --lib network_ownership::blocked_policy_wakes_when_a_competing_claim_is_released
cargo test --offline --locked -p niti-daemon --test network_ownership
```

`state::tests::policy` — транзакционная квитанция `set_ethernet_policy` (pruned/занятая
операция, точный повтор без события, конфликт желаемого из доверенного `network.json`,
wake после commit, `PolicyChanged` только при `changed`, откат журнала атомарно),
`ethernet_policies` миграции 6; `network_ownership` daemon — event-driven сверка без
расхода публичных `OwnershipChanged`, отказ авторизации без записей, повторная проверка
staged-цели и побудка при освобождении конкурирующей заявки.
Для [Ethernet.TransferOwnership](../api/PUBLIC_API.md#ethernet-transfer)
отдельный тестовый драйвер проверяет откат конфигурации без публикации
нового владельца при сбое; отдельно проверяются `transfer` через заглушку
агента, устойчивое решение SQLite, разрыв до и после фиксации, блокировка
неподтверждённого отката, восстановление журнала и защита от повторного
запуска старого запроса, а также штатный маршрут `transfer`.
Сверяйте результаты каждого набора, включая число запущенных тестов: отсутствие
выбранных тестов не является приёмкой.
Регрессия [MED-172](https://linear.app/medusium/issue/MED-172) в `ownership::`
моделирует расхождение после записи селектора и повторное открытие журнала.
Модель проверяет запрет восстановления при дрейфе и порядок компенсации.
Общая фикстура двух интерфейсов записывает адресата до выполнения каждого
вызова. При передаче и восстановлении вызовы должны касаться только первого
интерфейса, а владелец второго не должен меняться. Это не проверка
установленного networkd.

Для [MED-173](https://linear.app/medusium/issue/MED-173) набор `ownership::policy::`
проверяет отказ в новой передаче даже при старом родителе отсутствующего
каталога, неизменный каталог при изменении родителя и отказ при признаках
удаления загруженных правил. Это фикстуры временного дерева, а не изменение
гостевого `/run`. Условие подготовки реальных провайдеров описано в
[ADR 0025](https://linear.app/medusium/document/adr-0025-katalog-vremennyh-pravil-networkd-do-nachala-peredachi-a9d876d298df).
Эти проверки не подтверждают физическую запись, передачу владения, решение
реального polkit или совместимость с установленными службами.

### 1.9 Изолированные проверки моделей M7

В подготовленной ВМ с Rust, офлайн-кешем по `Cargo.lock` и приватной шиной
для `machine_keys` и `integration_tests` выполните из корня рабочей копии:

```sh
cargo test --offline --locked -p niti-core --lib state::tests::vpn_user_session::
cargo test --offline --locked -p niti-core --lib vpn_route_policy::
cargo test --offline --locked -p niti-daemon --lib policy::network_trust::
cargo test --offline --locked -p niti-daemon --lib policy::enterprise::
cargo test --offline --locked -p niti-daemon --test machine_keys catalog_admission_
cargo test --offline --locked -p niti-daemon --test integration_tests provider_snapshot_never_combines_routes_or_revives_stale_capabilities
```

Для каждой команды проверьте, что отобраны и выполнены тесты. Наборы
проверяют отзыв допуска Device Tunnel до и после отметки отправки, откат
маршрута, смену доверия к сети, применение корпоративного профиля и отказ
каталога до резервирования. В `catalog_admission_rejects_profile_changed_during_lookup`
фикстура меняет шлюз во время чтения каталога, не меняя сертификат.
Сверка профиля в транзакции резервирования должна вернуть `Conflict`
без создания операции и резерва. Эти тесты не подтверждают отправку команды движку,
публикацию сигнала доверия на D-Bus или фактический выход трафика.

В последнем тесте фикстура сообщает реестру о потере готовности провайдера.
На приватной шине проверяется порядок `CapabilitiesChanged(updated)` и
`ProviderHealthLost`, включая повтор сбоя, восстановление и замену экземпляра.
Обнаружение сбоя реального адаптера этот тест не проверяет.

## 2. Целевая стратегия тестирования (требует реализации; не существует)

[Целевая архитектура](../architecture/TARGET.md) (`Cargo test / QEMU /
изолированные сетевые стенды`) описывает цели. В рамках действующих
ограничений проверки в `tests/{unit,integration,compatibility,e2e}/` не
запускают реальные провайдеры. Ничто ниже не утверждает наличия.

### 2.1 Уровни

| Уровень | Что проверяет | Статус |
|---|---|---|
| Unit (`tests/unit/`) | чистые функции helper (`cert`, `profile`, `swanctl`, `trust`, `vpn`, `paths`, `errors`), парсинг `swanctl.conf`, валидация профилей, `check_id`/`check_cert_id` | M0 частично существует в `helper/src/*` (37), не вынесено в `tests/unit/`; M1-unit: `crates/niti-core/src/*` (49) + `niti-system-agent/src/lib.rs` (14), `helper` lib (39)/bin (39) — `cargo test --workspace --locked` 188/0 в историческом локальном прогоне (§1.1) |
| Integration (`tests/integration/`) | проверка рендера конфигурации и контракта VICI на заглушке, сохранение→чтение профиля, импорт PKCS#12→появление в списке на фикстурах | M1 интеграционные тесты есть в `crates/niti-daemon/tests/*`, не в целевом каталоге; заглушка наблюдения VICI — §1.6 |
| Compatibility (`tests/compatibility/`) | обработка документированных версий контрактов strongSwan/VICI, systemd-networkd, NetworkManager и p11-kit на фикстурах | отдельного набора в целевом каталоге нет; VICI 6.0.5 — только срез §1.6. Проверки совместимости текущего контура — `tests/test_backend_helper.py` (`python3 -B -m unittest discover -s tests -p test_backend_helper.py`, входит в задание `workspace`, §1.2) |
| E2E (`tests/e2e/`) | полный цикл «импорт сертификата → создать профиль → connect → статус → disconnect → delete» через публичный D-Bus API целевого демона с заглушками провайдеров | нет (в M1 импорт возвращает `NotInstalled`) |

### 2.2 Изоляция сетевых сценариев

Целевые проверки connect/disconnect, маршрутизации и rollback используют
тестовые ответы API провайдеров и фикстуры, а не запускают
NetworkManager, systemd-networkd, iwd или strongSwan. Для пакетирования
проверяется содержимое артефакта без установки и включения юнитов; будущие
сценарии на подготовленном дереве — §2.9 и `PACKAGING.md` §9.

**[MED-27](https://linear.app/medusium/issue/MED-27), целевые проверки смены сети.**
На фикстурах отдельно считать изменения решения политики и события для
подписчика. Наблюдать выход трафика и DNS-запросов на каждом шаге перехода,
не только после его завершения.

- **Trusted Networks.** Подставить другую сеть с тем же SSID и подходящим
  локальным профилем. Без независимого подтверждения текущей сети демоном
  защита сохраняется. Для положительной проверки на фикстуре задать
  подтверждение для текущего подключения и явное совпадение с доверенным
  списком. На каждый переход между доверенной и недоверенной сетью приходится
  одно изменение решения и один [NetworkTrustChanged](../api/EVENTS.md#network-trust), на повтор входных
  данных — ни одного. Проверить отсутствие `PolicyChanged`: сохранённая
  политика не меняется ([TARGET §7](../architecture/TARGET.md#trusted-networks)).
  Подписаться до первого `GetLink`. Задержать ответ с `network_trusted=true`,
  сменить сеть и после сигнала повторно запросить `GetLink` для указанного
  интерфейса. Получить `false`, затем доставить старый ответ. Проверить,
  что клиент не восстановил доверие. Отдельно после прежнего `true` проверить
  ответ старого демона без поля и ошибку чтения: в обоих случаях решение
  недоступно, защита сохраняется. После смены владельца имени проверить
  повторную подписку до чтения нового снимка.
  Потеря связи, смена провайдера, перезапуск и неоднозначность подтверждения
  исключают сохранение доверия. Запоздалое подтверждение прежнего подключения
  не снимает защиту нового. Пока источник и срок действия подтверждения
  не определены, положительная фикстура не доказывает безопасность допуска.
  Для предложенных условий MED-27 при неизменном SSID проверить ответ
  о другой сети и ответ от заменённого источника. Повторить уже принятый
  ответ и доставить ответ на предыдущий запрос после начала продления.
  Ни один из них не должен продлить доверие. Задержать доставку за локальный
  предел от начала запроса, затем отдельно за более ранний срок источника.
  В обоих случаях исключить допуск. Потерять источник до истечения срока,
  вернуть его и предъявить старый ответ: до новой проверки защита сохраняется.
  Проверить истечение без чтений и оба порядка обработки чтения и уведомления
  на границе срока. На одну потерю доверия должно приходиться одно событие.
  После сна за пределами срока, нарушения монотонности часов или разрыва
  наблюдения проверить отсутствие прежнего `true` до новой проверки.
- **Split Tunnel и Split DNS.** С активным туннелем проверить адреса внутри
  и вне `remote_ts`, исключение из защищённого диапазона и два имени
  по разные стороны границы DNS-зоны. Изменить политику по событию без
  перезапуска и ручной очистки кеша. Проверить фактический выход каждого
  пакета и получателя запроса. При недоступном туннельном резолвере
  защищённое имя не передаётся системному.
- **Kill Switch.** При потере туннеля и при явном отключении запрет для
  защищённого трафика остаётся непрерывным. Неудачная попытка подключения
  и повтор уведомления его не снимают. После подтверждения нового туннеля
  и его маршрутов снять временную блокировку ровно один раз. Проверить,
  что на каждом шаге за защиту отвечает один исполнитель.

**MED-29, целевая проверка [отказа наблюдателя](../api/EVENTS.md#policy-watcher-failed).**
На приватной шине подписаться до запуска двух наблюдателей разных областей.
Аварийно завершить один из них и дважды доставить движку уведомление об этом
завершении. К моменту сигнала старое предложение должно быть снято. Проверить
единственный сигнал только с областью, отсутствие текста паники в журнале,
сохранность соседнего предложения и отсутствие записей провайдерам.
После замены доставить позднее завершение прежнего экземпляра: новое
предложение сохраняется, сигнала нет. Авария замены даёт один новый сигнал.
Отдельно проверить штатную остановку, закрытие канала и ошибку сравнения
без аварийного завершения: сигналов нет.

**[MED-29](https://linear.app/medusium/issue/MED-29), целевые проверки конфликтов VPN.**
На фикстурах проверять фактический выбор маршрута для контрольного адреса,
а не только успешный ответ исполнителя:

- Два запроса на один интерфейс не дают двум провайдерам право записи.
  Без поддержанной и авторизованной передачи M6 второй запрос отклоняется
  до записи. Назначение провайдера само по себе не разрешает передачу.
- На разных интерфейсах задать один префикс назначения в одной таблице
  одного сетевого пространства. При уже действующем маршруте A отклонить
  конкурирующий запрос B до записи. Проверить прежний выход через A,
  отсутствие изменений у B и тот же результат при повторе запроса.
  Встречный сценарий начинает с действующего B. Регистрация в другом
  порядке не должна менять решение.
- Отдельно от отказа до записи смоделировать сбой после частичного
  применения допустимого изменения. Сверить прежний эффективный маршрут,
  правила выбора таблицы и владельца с исходным снимком. При недоступной
  сверке не подтверждать откат и не разрешать следующую запись. Отказ
  до записи не засчитывается как проверка компенсации.

### 2.3 D-Bus контрактные тесты

`helper` (M0-контур) **не имеет D-Bus** (вызов через `pkexec`, stdin/stdout,
`PROTOCOL.md`). Контрактные тесты целевого публичного D-Bus API
([`docs/api/PUBLIC_API.md`](../api/PUBLIC_API.md)) для `niti-daemon` — в объёме
M1 **существуют** (ревью M1 закрыто — финальный approve без открытых findings):

- `crates/niti-daemon/tests/dbus_integration_tests.rs` (11): интерфейсы
  `org.niti.v1.*` на `/org/niti/v1`, методы/сигналы/коды ошибок, отказ
  авторизации (`Authorizer::mock(false)`) — заглушка, не `polkitd`.
  Для `Profile.ObserveVpn` отказ исключает вызов агента, а ответ `Installed`
  не добавляет события в журнал. Проверка не подтверждает запуск туннеля;
- `connect_regression.rs` (5): отмена из промежуточных состояний — ровно один
  сигнал на переход, без ошибки метода, неизвестный/завершённый токен
  `{accepted:false}` без события (EVENTS §4, ERRORS §5);
- `polkit_live.rs` (1 live): проверка регистрации 15 действий `org.niti.v1.policy`,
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
функции (переходный M0-контур, [звено 8](../architecture/CURRENT.md#transition); снятие — после 1.0).
M1 (текущее, принятое по локальным проверкам): общий lifecycle автомата реализован в `niti-daemon`
для профильных ссылок — `Validating → PreparingCredentials → StartingProvider →
Connecting → ApplyingNetworkPolicy → Connected`, cancel/rollback на шагах
(`disconnect(reason=Failed)` + агент `vpn disconnect`), ровно одно событие на
переход (`connect_regression`), disconnect no-op на `Disconnected`; провайдеры
по контракту (управление выделенным strongSwan через VICI, Lifecycle Manager) — после 1.0,
тестов провайдерского автомата нет (§2.4 остаётся целевым для провайдеров).

### 2.5 Polkit-авторизация

В отличие от `Authorizer::mock`, в отказных сценариях
`crates/niti-daemon/tests/managed_trust_bus/audit.rs` используется
`Authorizer::system` с заглушкой `org.freedesktop.PolicyKit1` на приватной
шине. Для каждого из 15 действий проверяются единственный запрос от демона,
имя исходного клиента в `system-bus-name` и одна запись аудита на попытку.
Отказ и сбой службы дают публичный `org.niti.error.AuthRequired`, но в аудите
различаются как `Denied` и `AuthorizationFailed`. Тест `polkit_live.rs`
помечен `#[ignore]`; применение правил настоящим `polkitd` не проверяется.

`niti-system-agent` сверяет UID демона, а не вызывает polkit. Чтения M1 не
требуют polkit; для read-действий helper M0 задано `allow_active=yes`.

### 2.6 Проверки на утечку секретов

Текущее покрытие [MED-17](https://linear.app/medusium/issue/MED-17):
`cargo test --offline --locked -p niti-daemon --test secret_dispatch`
запускает изолированный дочерний процесс с приватной шиной и двумя
заглушками брокера. Синтетический маркер поступает через stdin. Проверяются
выдача fd, ошибка назначения и отказ другому клиенту. Для каждого сочетания
контура и назначения (`wifi_psk`, Wi-Fi EAP, VPN EAP) проверяются успех
и сбой получателя после EOF, а также отмена до EOF без вызова получателя.
Проверка охватывает argv и окружение тестового процесса, захваченные
stdout/stderr, аудит, журнал событий, SQLite и дерево фикстуры. Это не
проверка реального journald или внешних процессов провайдера.

Тот же `secret_dispatch` на приватной шине проверяет машинный допуск:
неверный UID, другое соединение, подмена операции, повтор, отзыв и потеря
имени демона (в том числе с возвратом тому же соединению) не дают секрета.
Вызов `MachineSecret1.Apply` проходит через D-Bus; обработчик берёт
отправителя из заголовка. Машинную политику и провайдер заменяют фикстуры.

Для пользовательского канала `secret_dispatch` проверяет UID, активность
локального сеанса клиента и брокера при открытии и перед применением.
Разрыв соединения, смена сессии, потеря активности с последующим возвратом
и перезапуск `login1` не разрешают передать секрет получателю. Вместо
`login1` и получателя используются заглушки.
Через `UserSecret1.Open` тест проверяет одноразовую выдачу fd владельцу
`org.niti.v1`, отказ для другого соединения и другой операции, отзыв до
выдачи и потерю имени после неё. Допуск создаёт тестовая политика.

`cargo test --offline --locked -p niti-daemon --features secret-service --test secret_dispatch`
добавляет проверку регистрации `SecretAgent` у заглушки NetworkManager,
одноразовой выдачи PSK, отказа чужому соединению, отзыва и истечения срока
до первого `GetSecrets` на управляемых часах, отмены во время проверки
сессии и завершения агента. Подключение не подтверждается, записи в хранилище нет.

`cargo test --offline --locked -p niti-secrets --features secret-service --test secret_service`
запускает клиент `libsecret-1` на приватной шине с
[заглушкой Sfera](../../sfera/tests/e2e/harness/secret_service_double.py).
Проверяются шифрованная сессия, запись и замена PSK из пользовательского
канала после подтверждения подключения, чтение только по нужной ссылке,
отказ до `CreateItem` при поддержке только `plain` и отказ при недоступности
хранилища. Ошибка провайдера, отмена и потеря активности сессии не должны
заменять прежнюю запись. Для `SecretAgent` заглушка NetworkManager
подтверждает активацию выбранного профиля на выбранном устройстве.
Проверяются переход из `ACTIVATING` в `ACTIVATED`, отключение и отмена
во время ожидания. Подмена пути, UUID или устройства и потеря
подключения при повторной проверке `login1` не заменяют PSK. `login1`
и результат подключения имитируются. Сквозной сценарий передаёт PSK через
дескриптор `UserSecret1.Open` одноразовому агенту, затем сверяет сохранённую
запись. Проверяются отказ политики до регистрации, адресат и аргументы
`ActivateConnection`, отзыв до открытия и во время вызова, отказ провайдера.
На заглушках networkd и iwd проверяются отказ при конкурирующем владельце
Wi-Fi, допустимость networkd на другом интерфейсе и отзыв при изменении
`AdministrativeState` во время активации.

Реализованный внутренний протокол вызывается так: `UserWifi1.Prepare(s operation_id, s initiator, s uuid, s ssid, o device, s nm_owner, o profile, s interface, t deadline_ms) → t slot` (полный выбранный демоном целевой объект; `ssid` остаётся `s`, не `ay`; последний аргумент — абсолютный монотонный ms-срок CLOCK_MONOTONIC `deadline_ms`, не TTL: брокер выводит оставшийся TTL и не продлевает/не перезапускает его), `Run(t slot, s operation_id) → o active` (квитанция — точный путь активации из ответа этой операции, подпись `o`), `Save(t slot, s operation_id, o active) → ()` (потребление стейджа один раз после зафиксированного `Connected`) и `Cancel(t slot, s operation_id) → ()` (очистка рабочим процессом с точной квитанцией, доступна авторизованному демону и после потери сеанса инициатора) — через отдельное соединение владельца имени демона (брокер `org.niti.UserWifi1` регистрируется в процессе теста `wifi_session::register` на приватной шине в роли системной; рабочее дерево — `Connection::system()` под well-known именем `org.niti.UserSecret1.u<uid>`). Проверяются: чужой отправитель, занятый агент, неверный идентификатор (каталог `UserWifi1.Error.InvalidArg` без раскрытия: пустой `uuid`/`ssid`, NUL в `ssid`, устройство `/`, `deadline_ms` 0, недопустимое имя `initiator`, неверные `nm_owner`/`profile`/`interface` — существующий каталог ошибок внутреннего интерфейса, не новые публичные методы/сигналы/ошибки), повтор слота, отмена и успешное сохранение PSK через `libsecret` после подтверждения активации; одноразовая выдача fd через `UserSecret1.Open`, отказ политики до регистрации, адресат и аргументы `ActivateConnection` (сигнатура `Prepare` `ssssosost`), отзыв до открытия и во время вызова, отказ провайдера; на networkd/iwd — конкурирующий владелец Wi-Fi, допустимость networkd на другом интерфейсе, отзыв при изменении `AdministrativeState`. Проверка утечки в `secret_service` — standalone: один финальный проход маркера по argv/env тестового процесса и файлам каталога фикстуры (рекурсивный обход); обработка дочернего stdout читает только строку запуска, захваченные stdout/stderr standalone-контур не сканирует. Широкие проверки утечек (argv/env, захваченные stdout/stderr, аудит, D-Bus-события, SQLite/WAL, обход дерева фикстуры для каждого исхода) — отдельно в `wifi_session_e2e`/`med130` (§2.11). Процессы сеанса и демона отдельными исполняемыми файлами не запускаются; соединения имеют один тестовый UID. Требуются `pkg-config`, заголовки `libsecret-1`, `dbus-daemon`, Python с `dbus.mainloop.glib`, GLib и libcrypto. Это не проверка реального KWallet или GNOME Keyring.

`cargo test --offline --locked -p niti-helper --test policy_groups`
проверяет `vpn save` отдельным процессом без повышения привилегий. Перед
передачей маркера через stdin тест сверяет argv и окружение через `/proc`.
Для каждого запрещённого поля он проверяет причину отказа, stdout/stderr
и отсутствие новых файлов в рабочем каталоге фикстуры.

`cargo test --offline --locked -p niti-secrets --test channel` проверяет
приём в брокере: последний писатель закрывает канал, 4096 байт допустимы,
лишний байт отклоняется без ожидания EOF. Отзыв и истечение срока до
приёма исключают передачу данных провайдеру. Тест не запускает службу.

`cargo test --offline --locked -p niti-secrets --test machine` проверяет
чтение машинных секретов из закрытого каталога фикстуры: выбор назначения
и ссылки, отзыв допуска, отказ для ссылок, неверных прав и размера файла.
Тест не проверяет выдачу полномочий, запуск unit или расшифровку systemd.
Интерфейс `org.niti.MachineWifi1` (`Prepare`/`Cancel`), объект `/org/niti/MachineWifi1`,
загрузчик привязок `Bindings` и фиксированный получатель `wifi-psk`/NetworkManager
реализованы в библиотеке (`crates/niti-secrets/src/machine/wifi.rs`,
`machine/bindings.rs`, `Broker::register_wifi`). Проверки парсера и файловых
фикстур (`machine_bindings`) и обработчиков на приватной шине (`machine_wifi`),
а также границы этих проверок — [§2.10](#med126-acceptance).

`cargo test --offline --locked -p niti-daemon --test connect_regression credentials`
проверяет `ConnectProfile` на приватной шине с тестовой политикой:
в пользовательском контуре провайдер получает вызов только после успешного EOF, а отмена и превышение
лимита завершают подготовку без вызова провайдера. Повторный запрос той же
операции не меняет допуск. В машинном сценарии тестовая политика не выдаёт
клиенту fd. Только получатель внутри `MachineSecret1.Apply` подтверждает
подготовку после сверки маркера из отдельного каталога фикстуры. В демон
передаётся только результат. Получатель и VPN-провайдер заменены заглушками.
Для каждого исхода проверяются отсутствие маркера
в сигналах смены состояния, запросах агента, журнале событий и файлах
каталога состояния (включая SQLite и его WAL при наличии), а также наличие
события самой операции в журнале. Это не проверка штатного хранилища.

`cargo test --offline --locked -p niti-system-agent --lib secret_field`
проверяет отказ агента до обработчика и отсутствие маркера в полном ответе
для каждого запрещённого поля [протокола helper](../../helper/PROTOCOL.md).
Группы импорта PKCS#12 и закрытых ключей удалены из поставки helper.

Целевое полное покрытие: для каждой поддерживаемой операции с секретом
проверять отсутствие утечек в argv, окружении, stdout/stderr, сообщениях
journald, `swanctl.conf`, `*.secrets.conf`, логах `backend.py`, событиях,
SQLite и открытых каталогах.

### 2.7 Персистентность / миграции / rollback

`StateManager` хранит профили (ссылки `cert_id`/`ca_id`), журнал `CommittedEvent`
и резервирования VPN-контуров, а также состояние владения интерфейсами
в `/var/lib/niti/state/state.sqlite3` (WAL, `schema_migrations` v6, желаемый провайдер Ethernet — таблица `ethernet_policies` миграции 6).
После перезапуска `reconcile_running_operations`
сохраняет неопределённый исход без отключения по имени. Проверки на копиях
и временных БД не подтверждают сетевой откат.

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
`python-gobject`) — это потребности самих тестов M2, не пакета: после MED-23
`PKGBUILD` `python-dbus`/`python-gobject` не требует (проверки владения
выполняет нативная команда `niti-network`); тесты Plasma по-прежнему могут их
использовать. Также Qt 6 (Core, DBus, Test, QML, Quick Test), модули
Plasma/Kirigami, g++ и pkg-config.

```bash
bash tests/run-m2.sh
```

Сценарий создаёт отдельное окружение в `/tmp`, отключает доступ к обычным
шинам для тестовых процессов и запускает Qt в offscreen. `M2_KEEP_WORK=1`
сохраняет рабочий каталог для осмотра (по умолчанию удаляется при выходе).
`bash tests/run-m2.sh --private-bus` дополнительно запускает `absentServiceRecovery`
и `subscriptions`, каждый на своей временной шине без каталогов активации
служб. Если ОС запрещает создание сокета в `/tmp`, транспорт не проверен.

На фикстурах проверяются метаданные пакета, KCM и апплета, списки трея
(`shownItems`, `extraItems`, `knownItems`), в том числе создание отсутствующей
группы `General` в существующем контейнере. `injectedContract` проверяет
обработку событий без опроса M1, отказ без повтора через helper и смену
владельца. `staleRecreatedProfileState` задерживает `ListLinks` при повторном
использовании ID профиля. `wifiAssociationErrors` различает сообщения об
ошибке настройки IP, таймауте IPv4 и неподтверждённом или недоступном DHCPv4.

Заглушки NetworkManager, networkd и iwd проверяют выбор владельца на интерфейс,
запрет конфликтующих операций, сканирование, ассоциацию, отключение при
остаточном адресе и повторное подключение. При неподтверждённой аренде
проверяются [ответ `wifi_connect`](../api/CURRENT.md#11-команды-текущий-набор)
и отсутствие записи пароля. Строки `DHCPv4Client.State` в фикстурах — входные
данные, а не спецификация состояний.

**Ограничение критерия 6.** При повторной ассоциации с той же сетью
`Station.ConnectedNetwork`, владельцы D-Bus и путь линка могут остаться
прежними. Даже `requesting` → `bound` и готовый IPv4 не отличают завершение
старого обмена от получения аренды текущей ассоциацией. Отсутствие статуса,
таймаут и `AdministrativeState=failed` не доказывают DHCPNAK.
В материалах проекта нет версии публичного контракта iwd и networkd с нужной
гарантией. Для приёмки нужны версии и источник гарантии привязки результата,
а также семантика явного отказа, если он предусмотрен
([MED-8](https://linear.app/medusium/issue/MED-8)), затем проверка на заглушках
([MED-10](https://linear.app/medusium/issue/MED-10), §2.9).
[Предложение 1.0](../api/ASSOCIATION_DHCPV4.md) описывает недостающие
гарантии и сценарии приёмки, но не заменяет спецификации производителей.
В 1.0 явный отказ определён: для этого контракта проверка `rejected`
в §2.9 обязательна.

Тесты QML проверяют чистые презентационные компоненты (`NetworkPresentation`,
`VpnProfileJob`), `LinkToggle` и логику сохранения апплета, а также
компиляцию страниц `kcm/ui/main.qml` и `package/contents/ui/main.qml`
без запуска Plasma.

Исторический [эксперимент с переходами DHCPv4](https://linear.app/medusium/document/strategiya-testirovaniya-niti-901188945ca6)
не подтверждает текущую реализацию или прохождение критерия 6.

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
  переподключения засчитывается. Явный отказ, определённый публичным
  контрактом, отличается от таймаута, ошибки IP и недоступности статуса
  (§2.8, критерий 6 M2). Без гарантии привязки результата к ассоциации
  критерий не пройден.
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
  [ADR 0009](https://linear.app/medusium/document/adr-0009-provajder-sistemnogo-hranilisha-doveriya-eb16c0c1e2d0)).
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
  [Проверка `MachineKeys1`](../api/SFERA_MACHINE_CERTIFICATES.md#machine-keys-v1)
  сохраняется независимо от M5. Её результат не подтверждает право движка
  на внешний ключ или его использование в VPN.
- **[M5 для 1.0](https://linear.app/medusium/issue/MED-158).** Проверить
  авторизованное наблюдение VICI без изменений в движке, отсутствие
  автоматического перехода на helper и сохранность явного VPN-маршрута.
  Каталог Sfera проверять независимо: чтение DER без подписи, отказ,
  удаление и повторный импорт.
- **После 1.0 — [управление готовым движком](https://linear.app/medusium/document/adr-0018-upravlenie-vpn-otdelno-ot-polnomochij-na-klyuch-1bc1b43fb532).**
  На приватной шине с фикстурой VICI проверить авторизацию, выбор цели,
  запуск, состояние, отмену и отключение через штатный API. Отдельно
  проверить чужую SA, неоднозначность, разрыв, замену конфигурации, reauth,
  повтор ID, потерю ответа, откат и запрет обхода. Одного наблюдения
  недостаточно для приёмки управления.
- **После 1.0 — индивидуальный доступ по [ADR 0016](https://linear.app/medusium/document/adr-0016-sfera-i-shtatnyj-dostup-vpn-dvizhka-k-vneshnemu-klyuchu-4cc3bde13254).**
  Для документированной связки движка, модуля и провайдера
  в [MED-54](https://linear.app/medusium/issue/MED-54) на приватной шине
  с фикстурами проверить следующие сценарии.
  - При каждом новом подключении без сеанса и GUI Niti авторизует инициатора
    и сверяет сертификат с каталогом Sfera. По отдельной политике провайдера
    только назначенный движок использует конкретный неэкспортируемый ключ
    для этой аутентификации. Проверить соответствие объекта сертификату
    и подпись над данными операции без вызова подписи Sfera, экспорта ключа
    или передачи PIN через Niti.
  - Недоступный каталог, подмена, несколько объектов, чужой исполнитель,
    неверное назначение или только разрешение `MachineKeys1` приводят к отказу
    без перехода к брокеру, файлу, другому ключу или личному контуру.
    Миграция профиля по совпадению `cert_id` не включает новый способ доступа.
  - Проверить гонку с отзывом, замену привязки, удаление и повторный импорт
    того же DER при сохранившемся объекте токена. Прежнее разрешение не
    восстанавливается. Потеря ответа с неопределённым результатом блокирует
    новый допуск до сверки. Для открытого туннеля проверить завершение
    и откат только его сетевых изменений.
  - Если доступ охватывает весь токен либо нельзя подтвердить ограничение
    прав, отзыв и аудит, возможность не объявляется и критерий остаётся
    открытым. Заглушки не подтверждают совместимость с реальным движком.
- **M5 — legacy-профили VPN и диагностика.** (а) Непрерывность: мигрированные
  профили читаются после перехода, повторная миграция идемпотентна, а
  `*.secrets.conf` не переиспользуется, доступ к ключам обеспечивает движок;
  (б) конфликт двух источников профиля решается сменой владельца,
  не «второй записал»; (в) прерывание на шагах lifecycle оставляет прежнее
  состояние; (г) откат возвращает прежние профили, при этом новые
  конфигурационные побочные эффекты и терминальная история операций — разные
  наблюдаемые объекты: откат конфигурации не переписывает журнал; (д)
  минимальная редактированная авторизованная диагностика VPN заменяет
  legacy-канал и не несёт секретов (§2.4, §2.6). В 1.0 миграция проверяется
  на копиях; передача управления и вывод старого маршрута — после выпуска
  ([ADR 0022](https://linear.app/medusium/document/adr-0022-upravlenie-vydelennym-strongswan-posle-10-177afef84342)).
- **M6 — handoff без двух писателей.** Успешный и неуспешный перенос владельца
  интерфейса. Допустим короткий интервал без писателя, но ни в один момент
  писателей не два; при неуспехе прежний владелец восстановлен (rollback),
  изменения второго откатываются, и событие об успешной смене не публикуется
  ([приёмка M6](../README.md#linear), ADR 0002).
- **MED-26 — ручное отключение и повторный запуск Always On на фикстуре.**
  Два профиля привязать к одному административному контуру, третий — к
  независимому. Принять ручную отмену до отправки автозапуска первого
  профиля. После освобождения резерва заменить ссылку на отменённую
  операцию в состоянии линка независимой операцией без нового разрешения
  для первого контура. Очистить историю и проверить статус `pruned` у
  отменённой операции. Завершить независимую операцию и перезапустить
  демон с той же БД. На свободном интерфейсе при подтверждённой готовности
  и действующих допусках подать новый автоматический запрос через второй
  профиль с новым токеном. Исполнитель не должен получить команду для
  первого контура. Контрольный запуск в независимом контуре должен пройти.
  Повтор прежнего токена и поздний ответ не снимают запрет.
  Отдельно вместо ручной отмены подтвердить внешнюю остановку активного
  туннеля и повторить проверки после перезапуска без требования записи
  об отмене. В обоих случаях после нового явного разрешения пользователя
  при неподтверждённой готовности запуска нет. После подтверждения
  готовности через второй профиль проходит ровно один запуск.
  Подмена сохранённого решения входным параметром модели не подтверждает
  восстановление после перезапуска.
- **M7 — политика сертификатов и повторная аутентификация.**
  В [MED-28](https://linear.app/medusium/issue/MED-28) и
  [MED-26](https://linear.app/medusium/issue/MED-26) проверить на фикстурах
  Always On и Device Tunnel для поддерживаемых конфигураций на доступной
  до входа сети. Проверить сетевой допуск после рестарта и владение при
  повторной аутентификации движка. После подтверждённой замены SA 10 на 20
  предъявить двух преемников 30 и 31. До однозначной сверки исключить
  `Active` и остановку по старому допуску. Подтвердить замену 20 на 30,
  повторить устаревший ответ и заново проверить активность. Только отзыв
  допуска SA 30 должен дать решение об остановке этой SA.
  Это не подтверждает реализацию Device
  Tunnel или индивидуальный отзыв права подписи по ADR 0016. Для User
  Tunnel потеря сеанса не разрешает переход в машинный контур.
  Для [возобновления автоподключения после 1.0](../api/PUBLIC_API.md#vpn-coordination)
  проверить отказ без отдельного права, при подмене подтверждения клиентом,
  повторе ответа от другого вызова, отзыве права или новой отмене во время
  ожидания подтверждения. Исключить возобновление при незавершённой очистке,
  неизвестном состоянии и смене привязки с тем же поколением. После отмены
  через другой профиль контура запоздалое разрешение отклоняется, а повтор
  принятого до отмены запроса после рестарта возвращает прежнюю квитанцию
  без снятия запрета. Новое разрешение меняет поколение один раз и уведомляет
  читателей обоих профилей без запуска туннеля. `ConnectProfile` и
  `SaveProfile` не подменяют разрешение.
  Для выбора сертификата из Sfera проверить актуальную ссылку `cert_id`,
  затем отдельно отсутствие ссылки, отзыв и недоступность каталога.
  В каждом отрицательном случае исключить запуск и смену источника.
  Для независимой конфигурации проверить точное соответствие профиля
  разрешённой администратором привязке без обращений к каталогу. Удалить
  разрешение или подменить привязку — ожидать отказ. Отсутствие `cert_id`
  само по себе не выбирает независимый режим. Ни один сценарий не должен
  передавать Niti ключ, путь к нему или полномочия на подпись.
  Для [предложенной сверки MED-28](../architecture/PROVIDER_CONTRACTS.md#31-управление-готовой-конфигурацией-vpn)
  опубликовать A, разрешить её, затем заменить на B и снова на A.
  Повторить с удалением и перезапуском перед восстановлением A. Старая
  выдача не должна подходить к новой редакции. Отозвать актуальное
  разрешение, предъявить запоздалую выдачу со старым поколением и проверить
  отказ. После явной повторной выдачи запоздалый отзыв должен дать
  `Conflict` и запись о конфликте в аудите, не меняя новую выдачу.
  Перечитать состояние и подтвердить отзыв текущего поколения. Проверить
  `Denied`. Аналогично отклонить запоздалую публикацию и удаление.
  Провести сверку до и после конкурирующего отзыва: допустим только
  целостный снимок в порядке сериализации, после завершения отзыва
  совпадение исключено. Прервать запись между изменением записи и счётчика:
  после восстановления допустима только целая транзакция или её полный
  откат. При неподтверждённом результате ожидать `Denied` без обращения
  к каталогу. Восстановить копию до отзыва, не откатывая независимое
  подтверждение. Проверить `Denied` при расхождении и при недоступности
  подтверждения. На фикстуре прервать отзыв после сохранения нового снимка
  до замены контрольной записи и отдельно после замены до ответа автору.
  После подтверждения исхода в первом случае должна действовать прежняя
  выдача, во втором — отзыв. До выяснения исхода ожидать `Denied`.
  Повторить запоздалую замену с прежней контрольной записью и убедиться,
  что отзыв сохранился. Удалить подтверждённый снимок, оставив предыдущий:
  ожидать `Denied` без восстановления контрольной записи из старой копии.
  Для каждого счётчика отдельно достичь максимума, проверить
  сообщение о блокировке, отказ сверки и невозможность новой выдачи после
  перезапуска. Это целевые проверки, а не результат прогона.
- **M7 — корпоративный профиль (MED-28).** На фикстуре с двумя изменяемыми
  параметрами зафиксировать исходный снимок. Одно событие применения должно
  за один проход привести оба параметра к желаемым значениям. Сверить их
  с фактическим снимком, а не с квитанцией. Повтор не вызывает новых
  записей или событий изменения. Из исходного состояния воспроизвести
  отказ второго шага после записи первого: проверить восстановление обоих
  параметров и отсутствие события об успехе. При невозможности подтвердить
  восстановление не считать профиль применённым или откат завершённым.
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
- **M10 — аудит внешнего ключа ([MED-52](https://linear.app/medusium/issue/MED-52)).**
  Проверить связь записей одной операции в Sfera (каталог), Niti (решение
  и итог), у движка и провайдера (фактическое использование ключа или отказ).
  Решение Niti и успешное подключение по отдельности и вместе не доказывают
  использование назначенного ключа. Проверить отсутствие PIN, материала
  ключа, локаторов, подписываемых данных и подписи в аудите и диагностике.
- **M10 — подготовленное дерево и откат БД.** (а) Симуляция
  update/uninstall/восстановления владения на подготовленном дереве с
  заглушками, без установки в систему; (б) миграции БД на копии:
  применение/откат/прерывание и стабильность `sha256:` id. Обновление и
  откат не меняют способ доступа к ключу, не расширяют права и не
  восстанавливают отозванные разрешения. Откат БД здесь
  отделён от переноса профилей M5: M5 отвечает за профили и handoff, M10 — за
  схему БД и процедуры пакета (§2.7,
  [приёмка M10](../README.md#linear),
  [PACKAGING.md](PACKAGING.md#9-проверки-пакетирования-по-этапам-будущие-изолированные)).

<a id="med126-acceptance"></a>

### 2.10 Машинный Wi-Fi-контур MED-126: приёмка на приватной шине (библиотека — результат; точка входа/упаковка/Phase 2 — критерии)

Библиотечная часть контура реализована и проверена. В `crates/niti-secrets/src/machine.rs`,
`machine/bindings.rs`, `machine/service.rs`, `machine/wifi.rs` реализованы строгий
парсер/загрузчик привязок `Bindings` для `/etc/niti/machine-wifi.conf`,
`Broker::register_wifi`, D-Bus-объект `/org/niti/MachineWifi1` (интерфейс
`org.niti.MachineWifi1`, `Prepare`/`Cancel`) и существующий `/org/niti/MachineSecret1`
(`Apply`), фиксированное назначение `wifi-psk`/NetworkManager через регистрацию. Библиотечные положительные пути — приватные фикстуры на приватной шине (не production, не раздельные исполняемые файлы). Передача машинного Wi-Fi PSK через системный брокер в 1.0 не поставляется (post-1.0, [ADR 0017](https://linear.app/medusium/document/adr-0017-mashinnyj-wi-fi-psk-cherez-sistemnyj-broker-posle-10-cb8a5bbf29fa)); production `machine_main` (MED-134) регистрирует только общий `Broker::register` — `MachineWifi1` не регистрируется (ранний отказ M4 в production). M6: Python-проверки — только после эквивалентного покрытия; M7: Device Tunnel на существующей prelogin-сети (например Ethernet); M10: ограничение/пакет/миграция/откат.

**Проверки библиотеки** (`cargo test --offline --locked -p niti-secrets`):

- `machine_wifi.rs` — [самостоятельные профили](https://linear.app/medusium/document/adr-0015-tolko-samostoyatelnye-profili-mashinnogo-wi-fi-v-niti-10-fc34c4ceb405):
  принимать штатные значения без зависимостей, проверять устаревшие имена
  D-Bus и типы значений. При неподдерживаемой топологии — `UnsupportedProfile`
  без слота на `Prepare`; при её обнаружении в начале `Apply` — без чтения
  credential и без вызова получателя, повтор слота даёт `Denied`.
- `crates/niti-secrets/tests/machine_bindings.rs` — парсер и файловые фикстуры
  без шины: точные байты SSID без NUL, граница 64 KiB (включая завершающий LF), отклонение владельца
  не `root:root` публичными загрузчиками. Для проверок прав и типов файлов
  без root приватный тестовый адаптер задаёт UID/GID фикстуры.
- `crates/niti-secrets/tests/machine_wifi.rs` — отдельная **разрешающая**
  шина без активации и заглушка NetworkManager. Проверяются ограничения самих
  обработчиков: UID, владение именем, независимость инициаторов, отзыв во время
  `Prepare`/`Apply`, одноразовость, повторная проверка каталога, изменение
  профиля и отказ для EAP/VPN. Чтение проверяется inotify `IN_ACCESS` в `machine_wifi.rs` и
  отменой уже поставленного в очередь чтения (проверка отзыва до чтения и передачи значения
  провайдеру). atime/монтирование не требуется (наблюдение — inotify `IN_ACCESS`, не atime).
  В ответах и ошибках проверяется отсутствие маркера и fd. Это не проверка
  всех каналов утечки или загруженной политики deny-by-default.

**Критерии приёмки ниже — не отчёт о выполнении всей матрицы.**

`tests/test_machine_package.py` — фикстурная статическая проверка состава кандидата и deny-by-default политики ([PACKAGING.md §1.2](PACKAGING.md#12-артефакты-которые-ставит-package)); утверждения теста, не отчёт о прогоне и не объявление покрытия.
Запуск: `python3 -B -m unittest discover -s tests -p test_machine_package.py` — staged `_package_niti`+`package()` §7 в свежий tree (фикстуры сборки), приватный `dbus-daemon` с uid-подстановкой — единственное занятие single-UID role mapping (владение только `niti-secret`; вызовы только `unix-user:niti`); режимы не перечисляются для чужих плагинов.
Staged `package()` — это не реальный демон/NM/systemd: юнит без `Environment`/credential-import, не запускается и не включается пакетом (activation-stub `Exec=/bin/false`); каталог привязок фиксирован `/etc/niti` (брокер открывает сам), `CREDENTIALS_DIRECTORY` даёт супервизор (openat2 `RESOLVE_NO_SYMLINKS`, дескриптор в `Store::new`); пакет не поставляет привязки и credentials.
Матрица приёмки (пустая/отсутствующая таблица, ENOENT, отзывы, TTL, утечки), runtime NM/systemd/реальная шина — будущие, не результаты (не объявлять пройденными/покрытыми).
Приватная шина и deny-by-default. Отдельный `dbus-daemon` без каталогов
активации, политика — копия предложения
([PACKAGING.md §2.2](PACKAGING.md#22-d-bus)): брокеру — владение
`org.niti.MachineSecret1`; `Prepare`/`Cancel` (`/org/niti/MachineWifi1`,
`org.niti.MachineWifi1`) и `Apply` (`/org/niti/MachineSecret1`) — только от
тестового соединения владельца `org.niti.v1` с UID демона; все прочие
отправители, методы и имена — отказ (включая `allow_any`/`allow_inactive` —
их нет). Проверяется: чужой отправитель (`Denied` без слота), параллельный
владелец имени (занял имя после выдачи допуска — отказ), отсутствие
`allow_any` в загруженной политике (проверка загруженного набора правил, не
файла).

Уникальный проверенный инициатор/владелец. Брокер сверяет отправителя из
заголовка, UID и непрерывное владение `org.niti.v1` (та же привязка, что у
существующего `Apply`, §2.6): неверный UID, другое соединение, подмена
`operation_id`, повтор слота, отзыв и потеря имени демона (в том числе с
возвратом тому же соединению) не дают слота/применения и не расходуют чужой
допуск. Истечение `ttl_ms` во время `Prepare` или ожидающего `Apply` —
`Denied` без продления. Пока первый `Prepare` проверяет провайдера или
допуск активен, второй `Prepare` того же инициатора получает `Busy`;
другой инициатор независим. `initiator` — проверенное на шине уникальное
имя клиента. `Prepare` не принимает слот. Чужие `Cancel` и `Apply` с
номером слота не дают полномочий и не расходуют допуск.

Одноразовое применение. `Apply` потребляет слот: повтор, отсутствие,
отзыв, истечение → `Denied` (включая вызов после отмены/истечения); ошибка
чтения credentials или применения → `Unavailable`; потерянный ответ не
разрешает повтор. Несовпадение отправителя/операции не расходует чужой
допуск. Ответ не содержит значения и данных провайдера.

Отзыв/истечение/отмена вокруг ожидающего Apply. `Cancel(slot, operation_id)`
отзывает допуск до чтения credentials: проверка отзыва выполняется до
чтения файла и передачи значения провайдеру — отозванный и истёкший допуск
дают `Denied` без чтения и без выдачи значения. `Cancel` не откатывает уже
отправленный вызов провайдера или начатое чтение; повторный `Cancel` с
номером отозванного допуска — `Denied`. Допуск проверяется внутри
`Store::prepare` перед чтением и повторно перед передачей получателю.

NM-подтверждение (фиксированный получатель). Только получатель внутри
`Apply` подтверждает подготовку после сверки маркера из отдельного каталога
фикстуры (как в §2.6 для машинного допуска). Заглушка NetworkManager
подтверждает активацию выбранного профиля на устройстве из привязки: путь
профиля и UUID совпадают с допуском, `Device.Interface` совпадает с
интерфейсом привязки; SSID сверяется байтами (hex из таблицы), не
человекочитаемым именем; получатель не выбирается по операции. До
подтверждения проверяются владение именем и UID, непрерывность владения и
отсутствие отзыва. Изменение состояния после последней проверки не
отменяет начатую выдачу атомарно — это фиксируется как ограничение, а не
гарантия.

Отсутствие утечки. Для каждого исхода (успех, `Denied`, `Unavailable`,
отмена, истечение, потеря владельца) проверяется отсутствие маркера в
argv/env тестового процесса, захваченных stdout/stderr, аудите, событиях,
SQLite (включая WAL при наличии) и дереве фикстуры; значение не проходит
через демон — демон получает только результат; никакого `login1`, проверки
сеанса, пользовательского запаса, fd клиента в контуре нет (контур сеанса
§2.6 — единственный с сеансовой обвязкой).

Отсутствующие credentials и неверные права. `Store` на фикстуре каталога:
отсутствующий файл, пустой/переполненный (вне 1..4096), не `0400`, nlink≠1,
симлинк/хардлинк/каталог, неверный владелец/режим каталога, неверная ссылка
(64 hex по назначению) — `ServiceUnavailable`→`Unavailable` без выдачи
значения провайдеру (существующее поведение библиотеки, §2.6, переносится в
контур как критерий). Пустая/отсутствующая таблица привязок, синтаксическая
ошибка, дубликат ключа `(uuid, ssid_hex, interface)` — `Prepare` без слота
и без раскрытия значения; частичные привязки не используются.

Без VPN EAP. Назначение `wifi-psk` — единственный входящий в поставляемый
контракт; `wifi-eap`/`vpn-eap` в нём нет: любая попытка назначения кроме
`wifi-psk` не создаёт слот и не читает credentials, пока для EAP нет
безопасного контракта.

Приёмка контура не запускает `niti-machine-secret`, NetworkManager,
systemd, `login1`, шину с реальной активацией или пользовательскую сессию;
заглушки и приватная шина не объявляют совместимость с установленными
службами. Библиотечные прогоны не входят в исторические числа M0/M1 (§1).

<a id="med130-acceptance"></a>

### 2.11 Пользовательский Wi-Fi-контур MED-130: библиотека (`secret_service`) и в-процессная связка демона+брокера (`wifi_session_e2e`/`med130`) на приватной шине — результат; двухстадийная активация + раздельный `Save` + cleanup-pending; формальная приёмка, раздельные production-исполняемые файлы, реальный NM/KWallet, systemd/упаковка — критерии

**Уже выполнено (private-bus, заглушки; результат, не совместимость с реальными службами и не формальная приёмка).** Библиотечный контур `secret_service` (§2.6) на приватной шине **в роли системной** (рабочее дерево регистрирует брокера на `Connection::system()` под well-known именем `org.niti.UserSecret1.u<uid>`; `med130`-e2e — приватная шина `DBUS_SYSTEM_BUS_ADDRESS` в роли системной) с заглушкой NetworkManager и заглушкой Secret Service регистрирует брокера `org.niti.UserWifi1` в процессе теста (`wifi_session::register`) и вызывает реализованный внутренний протокол — `UserWifi1.Prepare(s operation_id, s initiator, s uuid, s ssid, o device, s nm_owner, o profile, s interface, t deadline_ms) → t slot` (последний аргумент — абсолютный монотонный ms-срок CLOCK_MONOTONIC; брокер выводит оставшийся TTL и не продлевает/не перезапускает его), `Run(t slot, s operation_id) → o active` (квитанция: точный путь активации из ответа этой операции, подпись `o`), `Save(t slot, s operation_id, o active) → ()` и `Cancel(t slot, s operation_id) → ()` — через отдельное соединение владельца имени демона. Проверяет: чужой отправитель, занятый агент, неверный идентификатор (каталог `UserWifi1.Error.InvalidArg` без раскрытия состояния: пустой `uuid`/`ssid`, NUL в `ssid`, устройство `/`, `deadline_ms` 0, недопустимое имя `initiator`, неверные `nm_owner`/`profile`/`interface` — это существующий каталог ошибок внутреннего интерфейса, не новые публичные методы/сигналы/ошибки), повтор слота, отмена и успешное сохранение PSK через `libsecret` после подтверждения активации; одноразовую выдачу fd через `UserSecret1.Open`, отказ политики до регистрации, адресат и аргументы `ActivateConnection` (сигнатура `Prepare` `ssssosost` — полный выбранный демоном целевой объект), отзыв до открытия и во время вызова, отказ провайдера; на заглушках networkd и iwd — отказ при конкурирующем владельце Wi-Fi, допустимость networkd на другом интерфейсе, отзыв при изменении `AdministrativeState` во время активации. Проверка утечки в `secret_service` ограничена процессом теста и каталогом фикстуры: маркер ищется в argv/env тестового процесса, захваченных stdout/stderr и рекурсивным обходом дерева фикстуры для каждого исхода. Аудит, D-Bus-события, SQLite и WAL для пользовательского контура `secret_service` систематически **не** проверяет — эти проверки principally в `wifi_session_e2e`/`med130` ниже (тот же синтетический маркер в argv/env/stdout/stderr тестового процесса и его captured-выводе, проверка runner «provider detail leaked to audit», события контрольной плоскости фикстуры — маркер не на контрольной плоскости и не в `ConnectionStateChanged` — и чтение `state.sqlite3` через read-only URI; WAL-файлы, когда есть, попадают в рекурсивный обход дерева фикстуры). Процессы сеанса и демона отдельными исполняемыми файлами не запускаются: `wifi_session_e2e` (`crates/niti-daemon/tests/wifi_session_e2e.rs` + `med130/`) регистрирует производственные компоненты демона (`org.niti.v1`, `org.niti.v1.Wifi` через `register_interfaces_with_wifi`) и брокера (`org.niti.UserWifi1`/`org.niti.UserSecret1.u<uid>`, `wifi_session::register`) в одном тестовом процессе на отдельных соединениях приватной шины с заглушками NM/Secret Service/networkd/iwd/wpa_supplicant/ModemManager; раздельные production-исполняемые файлы демона и `niti-user-session`, реальный NetworkManager/KWallet/GNOME Keyring/systemd, шина с реальной активацией, user-сессия, systemd-юниты и упаковка не проверяются. Соединения имеют один тестовый UID; `login1` и результат подключения имитируются. Это не проверка реального KWallet/GNOME Keyring/NetworkManager/systemd/шины. Требуются `pkg-config`, заголовки `libsecret-1`, `dbus-daemon`, Python с `dbus.mainloop.glib`, GLib и libcrypto.

**Статус MED-130.** Демон регистрирует Wi-Fi через `register_interfaces_with_wifi`,
а `niti-user-session` — сеансовый брокер. В `crates/niti-secrets/src/user/wifi_session.rs`
`Prepare` связывает операцию с целью, `Run` возвращает квитанцию активации,
`Save` выполняется однократно. Демон ждёт `AwaitInput` перед `Run` и разрешает
`Save` только после `Connected`. Для отката нужна точная квитанция; без
доказательства очистки сохраняется `cleanup_pending` (MED-132).

**Целевые критерии MED-130 для выделенной ВМ (planned; не выполнялись — не объявлять пройденными).** Сценарии из корня репозитория, только на приватной шине с заглушками (NetworkManager, Secret Service, networkd, iwd, wpa_supplicant, ModemManager), без реальных служб, установки и сессии:

- полная привязка `Prepare(s operation_id, s initiator, s uuid, s ssid, o device, s nm_owner, o profile, s interface, t deadline_ms) → t slot`: `ssid` остаётся `s` (не `ay`); последний аргумент — абсолютный монотонный ms-срок CLOCK_MONOTONIC `deadline_ms` (не TTL: брокер выводит оставшийся срок и не продлевает/не перезапускает его); `nm_owner`/`profile`/`interface` сверяются с владением NM, путём профиля/UUID и `Device.Interface`; пустые/неверные аргументы — `InvalidArg` без раскрытия (пустой `uuid`/`ssid`, NUL в `ssid`, устройство `/`, `deadline_ms` 0, недопустимое имя `initiator`, неверные `nm_owner`/`profile`/`interface` — каталог `UserWifi1.Error.InvalidArg`, без раскрытия состояния); занятый контур — `Busy`; одна операция за раз;
- на daemon-пути демон ждёт `AwaitInput` перед dispatch; `Run` не вызывается до барьера `AwaitInput` (коммит `possibly_dispatched` в SQLite), «Open/Run в любом порядке» к daemon-пути не относится; `Run → o active` возвращает только точный путь объекта активной активации NM из ответа этой операции (не из UI/поиска по SSID), не подтверждение хранения; активации нет до EOF/валидации (`Validating → PreparingCredentials`);
- раздельный одноразовый `Save(t slot, s operation_id, o active) → ()` только после зафиксированного демоном `Connected` (не до): повторная проверка сессии/допуска/владения/квитанции/срока, потребление стейджа один раз; `Save`-отказ после `Connected` не отменяет подключение, стирает стейдж, записывает санитизированный сбой персистентности, сохраняет фактический `Connected`, не публикует второго события, без повтора и без чтения/восстановления прежнего пароля; `write-and-restore` до `Connected` отсутствует; недоказанный no-receipt `cleanup_pending` остаётся заблокированным (MED-132) — без молчаливого успеха и без второго события, сверка при доступности/изменении состояния провайдера;
- демон фиксирует `Connected` только после независимой проверки квитанции и непрерывного владения (сигнал не авторитет), только если операция жива/не отменена/не истекла; запись сессии не снимается раньше сброса публичного допуска (`Registration::drop` не вызывает `Cancel`);
- `Cancel` — запрос к рабочему процессу: `{accepted:true}` только победившей живой заявке, ровно один `Disconnected`/`reason=cancelled` после разрешённого rollback; повтор после фиксации `{accepted:false}` без второго события; неразрешённая очистка провайдера — эксклюзивное cleanup-pending (внутренний `ServiceUnavailable`), без молчаливого успеха и без публикации `Disconnected`, сверка при доступности/изменении состояния провайдера; брокер не отключает чужое device-wide активное подключение; запоздалая квитанция — только очистка;
- резерв отключения (SQLite): атомарно зарезервировать → выполнить → завершить; тот же токен/запрос — существующий результат/no-op; другой метод/линк/SSID/причина конфликтует с исходным токеном; новый токен против живой операции конфликтует с выполняемым токеном; запасного caller-token нет; `Disconnected` no-op сохраняет запрошенный токен; disconnect подключённого вставляет резерв до действия провайдера; только победитель вызывает провайдера; finish compare-and-set; отказ провайдера освобождает резерв и сохраняет `Connected`; неоднозначный финальный коммит требует сверки; `CancelOperation` не отменяет disconnect-резерв;
- срок: абсолютный монотонный ms-срок (последний аргумент `Prepare` — `deadline_ms`, CLOCK_MONOTONIC) удерживается через допуск/`Run`/подтверждение/продвижение состояния/`Save`; брокер выводит оставшийся TTL и не продлевает/не перезапускает его; принудительно внутри state-транзакции/блокирующего рабочего процесса перед мутацией, без продления; внешний таймаут не отменяет уже отправленную замену — фиксируется неопределённость и сериализация без ложного успеха;
- watch-множество и неатомарные внешние эффекты — PROVIDER_CONTRACTS.md §2.2: смена владельцев имён, `Updated`/`Removed`, `AdministrativeState`, состав устройств iwd/ModemManager отзывают незавершённую выдачу; некорректный/отсутствующий/недоступный снимок — fail-closed; провайдеры не автозапускаются; реальная совместимость не объявляется.

**Два отдельных процесса (проверено в KVM).** На приватных шинах
`niti-daemon` и `niti-user-session` работают под разными UID и PID.
Проверены передача FD, EOF, независимое подтверждение подключения до
`Save`, аудит и отсутствие маркера в argv, окружении, выводе и SQLite/WAL.
Тест запускается отдельно от Cargo. Для MED-135 проверены два расположения:
исходники и `CARGO_TARGET_DIR` в разных каталогах под `/tmp` и оба вне
`/tmp`. Во втором прогоне использованы копии тех же бинарников.
До подмены `/tmp` тест привязывает оба бинарника и клиент и копирует только
необходимые скрипты фикстуры. Задайте `TMPDIR` для временного каталога теста.

```sh
cargo build --offline --locked -p niti-daemon --bin niti-daemon
cargo build --offline --locked -p niti-secrets --features secret-service --bin niti-user-session
python3 -B crates/niti-daemon/tests/med130/test_processes.py -v
```

Фича `secret-service` нужна только сеансовому брокеру `niti-user-session`
(включается как `niti-secrets/secret-service`), демону она не нужна: вместо
`--features secret-service` для `niti-daemon` собирается обычный workspace-вызов
(PACKAGING.md §1.2). `wifi_session_e2e` — `cargo test --offline --locked -p niti-daemon --features secret-service --test wifi_session_e2e`.

Это успешный сценарий с заглушками, не проверка установленных служб.
Отказы и откат проверяет `wifi_session_e2e` на отдельных соединениях
в одном процессе. Проверка регистрации системного брокера (§2.10)
не запускает `niti-machine-secret` как третий процесс.

**Критерии MED-130 для 1.0.** Границы проверки указаны выше.

- `cancel_operation_inner` принимает Wi-Fi `Cancel` (`accepted:true`) только после acknowledged `RevokeInput` (закрытие входного канала подтверждено) и повторной проверки **демоном** владельца well-known имени сеансового брокера (`org.niti.UserSecret1.u<uid>`, `check_owner`) — не брокером и не по `org.niti.v1`; `accepted` — отзыв ввода, не очистка провайдера; до обоих условий — эксклюзивное cleanup-pending с типизированной ошибкой (не `Denied` как успех), сверка при доступности/изменении состояния провайдера;
- брокерский `Cancel` — отдельная операция (не `RevokeInput`), может выполнять rollback провайдерского dispatch; per-slot drain ёмкостью 1 (активный вызов и не более одного отложенного ответа), избыток отклоняется сразу `org.niti.UserWifi1.Error.Unavailable` (retryable `ServiceUnavailable`), не `Ok`, без потребления ответа; ошибка очистки не делает `cleanup_pending` постоянным — последующая точная квитанция/состояние провайдера разрешает сверку;
- неоднозначная, возможно отправленная активация без точной квитанции и без подтверждённой очистки брокером остаётся `cleanup_pending`, даже если соответствующая активация появляется и исчезает, включая перезапуск; авторизация отключения и ложный успех не допускаются;
- `NotDispatched` и точное восстановление сохраняются в 1.0;
- завершённое Wi-Fi-подключение, независимо доказанное потерянным на исходной идентичности (устройство down, точная квитанция terminal/gone) → единственный бестокенный `Disconnected`/`lost`, исключая выполняющиеся резервирования; вывод из отказа `Save` и dispatch отключения не используются;
- MED-132 автоматическое получение утраченных свидетельств — после 1.0, вне критериев 1.0;
- приёмка, реальные службы (NetworkManager/systemd/установленный пакет), раздельные production-исполняемые файлы и прохождение KVM не объявляются пройденными.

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
