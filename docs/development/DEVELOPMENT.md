# Разработка Niti

Документ описывает, **как устроена текущая разработка в этом репозитории в
действительности**, и отдельно — что из целевого процесса ещё не существует.
Целевое не объявляется реализованным. Рядом — [TESTING.md](TESTING.md)
(текущее состояние тестов и целевые уровни) и [PACKAGING.md](PACKAGING.md)
(текущее пакетирование и целевая раскладка).

## 0. Статусы этого документа

Общие статусы определены в [docs/README.md](../README.md). Ниже — только
уточнения для процедурных документов `docs/development/`: «отсутствует»
описывает пробел в текущем дереве, «не утверждается» — запрет выдавать его за
выполненную работу; эти пометки не заменяют статусы «Переходное» и
«Предложенное».

- **Текущее (подтверждено)** — поведение/файл/команда существуют в этом
  репозитории сейчас и проверены по коду, конфигурации или скрипту. «Работает»
  означает «воспроизводимо выполняется в этом репозитории», а не «задекларировано».
  Слой M0 (Plasmoid/KCM + `backend.py` + одноразовый `niti-helper`) и слой M1
  (Rust workspace: `niti-daemon` `org.niti.v1`/`/org/niti/v1`, версионированные
  события, polkit по операции, `niti-system-agent`, SQLite-состояние, systemd/dbus
  юниты и polkit `org.niti.v1.policy`) помечаются «текущее M0»/«текущее M1»; M1
  — принятое по локальным проверкам (независимое ревью M1 закрыто: финальный approve, open findings нет; отдельная разметка `[stable]` не применяется).
- **Отсутствует** — в дереве нет (проверено `git ls-files`/`find`), команда не
  запускается, файл не поставляется. Не путать с «целевым». M2+ (UI на D-Bus,
  реестры/контракты провайдеров, Policy Engine, Secret/Credential контуры,
  целевые каталоги данных, e2e/QEMU) отсутствует, даже если объявлено на API
  (`NotInstalled`).
- **Целевое (требует реализации)** — направление из
  `docs/architecture/TARGET.md` и согласованной цели, принятое по roadmap.
  Не существует как код и не может цитироваться как работающее. M1 не «целевое»:
  реализовано и принято по локальным проверкам; ревью M1 закрыто (финальный approve, open findings нет).
- **Не утверждается** — явно перечисленное, что НЕ заявляется о текущем
  репозитории (часто: «целевой пакет существует», «CI собирает», «тесты
  проходят», «M1 принят», «пакет собран `makepkg`»).

Проверяемое правило: если команда/файл не перечислены как «текущее» в §1.3 —
они относятся к целевой стратегии, а не к рабочему процессу.

## 1. Текущее устройство работы (подтверждено исходниками)

### 1.1 Что это за репозиторий сегодня

`plasma-niti` — форк `plasma-nm-networkd` (upstream, SHA-1, зеркалируется в
gitignored `.upstream/`). Это Plasmoid + два C++ KCM для Plasma 6, работающие
поверх `systemd-networkd` и `NetworkManager`, плюс привилегированный helper на
Rust для IKEv2 VPN, сертификатов и системного доверия.

В M2 общий модуль `org.niti.qml` нужен и апплету, и Network & VPN KCM.
Он собирается через `package/plugin/build-plugin.sh` и поставляется пакетом.
Переходные операции описаны в [текущей архитектуре](../architecture/CURRENT.md).
Для изолированных проверок см. [TESTING.md](TESTING.md#28-plasma-совместимость).

M1-слой (текущий; принятый по локальным проверкам — ревью M1 закрыто, финальный approve, open findings нет; отдельная разметка `[stable]` не применяется):
Rust workspace — корневой `Cargo.toml` (`helper` lib `niti_helper` + bin,
`crates/niti-core` с SQLite-состоянием, `crates/niti-daemon`, `crates/niti-system-agent`);
`niti-daemon` обслуживает версионированный D-Bus API `org.niti.v1` на `/org/niti/v1`
(события, polkit по операции — 15 действий `org.niti.v1.*`; состав и уровни
прав — в [AUTHORIZATION.md](../security/AUTHORIZATION.md#12-действующая-polkit-политика-api),
`ObserveVpn` отдельно требует поставляемое администратором `org.niti.v1.profile.observe`
(не входит в 15 поставляемых));
`niti-system-agent` (`org.niti.SystemAgent1`, UID-авторизация, группы
`vpn`/`vpn-read`/`cert-read`/`trust-read`; запись `cert`/`trust` и секретные
поля отклоняются); systemd-юниты, D-Bus conf/services, `polkit/org.niti.v1.policy`
(+ переходная `polkit/org.kde.niti.helper.policy`), `PKGBUILD` собирает workspace и
ставит `/usr/lib/niti/{niti-daemon,niti-system-agent}`, юниты, dbus, обе политики,
`depends+=polkit`. Детали и ссылки на код — `../architecture/CURRENT.md` §2.1.

Целевой Niti framework за пределами M1 (M2 UI на D-Bus, Provider Registry/
Lifecycle Manager/Policy Engine/Diagnostics как компоненты, M3+ Credential/Secret
Frameworks, целевые каталоги `/etc/niti`, `/var/lib/niti/{profiles,credentials,
migrations}`, `/run/niti/providers`, `/usr/share/niti`, `tests/{unit,integration,
compatibility,e2e}/`, QEMU) — направление, не текущая реализация (`CURRENT.md` §7.2).

### 1.2 Сборка текущего проекта

| Компонент | Команда | Артефакт |
|---|---|---|
| Переводы (только `tr`) | `./build-translations.sh` (`msgfmt po/tr.po`) | только `package/contents/locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.networkmanagement.mo` + alias `…networkd.mo` (alias перевода, не ID); домашние `~/.local/share/locale/tr/LC_MESSAGES/`-копии обеих `.mo` ставит `install.sh` при наличии `msgfmt` |
| KCM Networkmanagement | `kcm/build-kcm.sh` | `kcm/kcm_networkmanagement.so`, `kcm_networkmanagement.desktop` (генерируется `kcmdesktopfilegenerator` из `*.json`) |
| KCM Certificates | `kcm_certificates/build-kcm.sh` | `kcm_certificates.so`, `kcm_certificates.desktop` |
| Привилегированный helper (M0 бинарник + M1 библиотека) | `cargo build --release --locked --manifest-path helper/Cargo.toml` | `helper/target/release/niti-helper`; `helper/target/release/libniti_helper*.rlib` |
| niti-daemon (M1) | `cargo build --release --locked --workspace` (PKGBUILD `build()`) | `crates/niti-daemon/target/.../niti-daemon` → `/usr/lib/niti/niti-daemon` |
| niti-system-agent (M1) | `cargo build --release --locked --workspace` | `/usr/lib/niti/niti-system-agent`; сервис `org.niti.SystemAgent1` |
| `niti-network` (MED-23) | `cargo build --release --locked --workspace` (bin из `crates/niti-daemon/src/bin/niti-network/main.rs`) | `/usr/lib/niti/niti-network`; проверки на заглушках владельцев и проверка CLI — `cargo test --offline --locked -p niti-daemon --bin niti-network --test network_cli` |
| Workspace-тесты (M1) | `cargo test --workspace --locked` | Исторически 188/0; тест с настоящим polkit помечен `#[ignore]` ([TESTING.md](TESTING.md)) |
| Весь пакет | `makepkg -f` (см. `install-system.sh`) | `plasma-niti-*.pkg.tar.zst` — **не запускался** |

Локальный `./install.sh` требует уже установленный модуль `org.niti.qml`.
Системный KCM он не собирает и не заменяет. Условия обновления и снятия
пользовательской копии приведены в [правилах установки](PACKAGING.md#13-скрипты-установки).

Зависимости задаёт `PKGBUILD`. Пакеты, поставляющие инструменты сборки,
перечислены в [описании пакета](PACKAGING.md#15-зависимости-текущие-из-pkgbuild).

Условия, которые фактически требуются для сборки:

- `kcm/build-kcm.sh` и `kcm_certificates/build-kcm.sh` вызывают системные
  `/usr/lib/qt6/moc`, `/usr/lib/qt6/rcc`, `/usr/lib/kf6/kcmdesktopfilegenerator`
  и `g++` с флагами KF6/Qt6. Это **не** переносимый CMake/qmake проект: скрипты
  рассчитаны на Arch-окружение с установленными пакетами из `makedepends`.
- Сборка M1: `cargo build --release --locked --workspace` (PKGBUILD `build()`,
  `--target-dir "${srcdir}/target"`); helper собирается и как бинарник, и как
  библиотека `niti_helper` (`helper/Cargo.toml` `[lib]`) для `niti-system-agent`.
- Корневой `Cargo.toml` workspace есть (§4). `PREFIX`/`DESTDIR` в скриптах сборки
  KCM нет — пути жёстко `/usr`.
- Исторические локальные проверки не подтверждают сборку `makepkg`
  или результат GitHub Actions для текущей ревизии.

### 1.3 Текущий цикл изменения кода

Процесс разработки и выпуска описан в [Linear](../README.md#linear).
Команды сборки приведены в §1.2. Для локальной проверки используйте
[изолированные тесты](TESTING.md) и подготовленное дерево пакета без установки.

Тесты Rust:
- M0-базис: `cargo test --locked --manifest-path helper/Cargo.toml` — 37 passed /
  0 failed локально; фикстуры `helper/tests/fixtures/{ca,client}.pem` и
  `helper/tests/fixtures/niti-sample.conf` восстановлены байт-в-байт из `82fceb8`
  (`TESTING.md` §1.2.1).
- M1: `cargo test --workspace --locked`. История прогона и текущее покрытие
  на приватной шине различаются; см. [TESTING.md](TESTING.md).

CI: `.github/workflows/test.yml` запускает `helper`, `workspace` и `session-policy`
на `push`, `pull_request`, `workflow_dispatch` и по вызову из workflow выпуска.
Результат конкретной ревизии — [MED-73](https://linear.app/medusium/issue/MED-73).
Stable и staging по умолчанию только проверяют выпуск. Для публикации нужен
явный `publish=true` и успешные [проверки релиза](PACKAGING.md#14-проверки-перед-выпуском).

### 1.4 Синхронизация с upstream

`bash scripts/upstream-sync.sh --dry-run` обновляет отдельное зеркало SHA-1
в `.upstream/mirror`, переносит два дерева в формат SHA-256 форка и сохраняет
разницу upstream в `.upstream/patches` для просмотра. Проверка использует
трёхстороннее слияние с явной базой (`git merge-tree --write-tree --merge-base`),
а не поиск похожего контекста в файлах. Нужны Git с поддержкой деревьев в этой
команде, Bash и `flock`. Подмодули не переносятся. Ветка форка, индекс
и отметка синхронизации не меняются.
Источник по умолчанию — `lumexren/plasma-nm-networkd` на GitHub, цель —
его `HEAD`. Для локального зеркала задайте `UPSTREAM_REPO` абсолютным путём.

До первого запуска проверьте, что исходная версия форка соответствует
`UPSTREAM_BASE_REF` (по умолчанию `v6.8.3`). Дальше база берётся из
`.upstream/SYNCED_UPSTREAM`: одна строка `SHA1_UPSTREAM SHA256_FORK`.
Первый успешный запуск без `--dry-run` записывает пару даже при пустой
разнице. Обе истории должны продолжать отмеченные коммиты. Если старая
отметка содержит только SHA-1, сначала сверьте его с историей форка и
добавьте через пробел полный SHA-256 коммита, в котором перенос уже завершён.

После просмотра патча выполните `bash scripts/upstream-sync.sh --target REF`
на чистой ветке форка SHA-256, не в состоянии detached HEAD.
Чтобы применить именно проверенную версию, укажите полный
SHA-1 цели из имени патча. Изменения между деревьями, включая результаты
слияний, переносятся одним локальным коммитом без push. Пустая разница
не создаёт коммит. Повторный запуск на той же цели ничего не применяет.

При конфликте с локальными правками проверка останавливается до применения.
Сопоставьте сохранённый патч с локальными коммитами, отдельно подготовьте
и закоммитьте совместимую правку, затем повторите синхронизацию. При отказе
`git commit` результат слияния остаётся в индексе, отметка не продвигается.
Не перезапускайте перенос, пока не проверите индекс и базу.

Проверка [MED-69](https://linear.app/medusium/issue/MED-69) в выделенной ВМ
без сети: `python3 -B -m unittest discover -s tests -p test_upstream_sync.py`.

### 1.5 Документация

`docs/README.md` фиксирует статусы (Текущее / Переходное / Целевое /
Предложенное) и правило: источник истины — код и действующие конфигурации, а не
целевые документы. Целевые границы — `architecture/TARGET.md` и принятые ADR;
этот документ живёт в `docs/development/` и не создаёт конкурирующей версии.

## 2. Различие «текущее» и «целевое» в рабочем процессе

### 2.1 Работает сейчас (воспроизводимо в этом репозитории)

- M0-переходный UI-путь: сборка helper `cargo build --release --locked
  --manifest-path helper/Cargo.toml`, артефакт `niti-helper`, протокол
  `helper/PROTOCOL.md` (группы `vpn`, `vpn-read`, `cert`, `cert-read`, `trust`,
  `trust-read`); `backend.py` вызывает read-группы для чтений
  (`backend.py:1184,1276,1318`).
- M1 (текущее; принятое по локальным проверкам): `cargo build --release --locked --workspace`
  (PKGBUILD `build()`) → `niti-daemon`/`niti-system-agent`/`niti-helper`/`niti-network`;
  `cargo test --workspace --locked` — команда для изолированных проверок
  [TESTING.md](TESTING.md), не свидетельство нового прогона.
- Сборка двух KCM и переводов; локальный overlay через `install.sh` (только
  пользовательские пути, без `sudo`; `networkd` — alias перевода, не ID
  установки или удаления; манифест `~/.local/state/plasma-niti/overlay-v1.json`).
- Пакет `plasma-niti` через `makepkg`: polkit-файлы `polkit/*.policy`
  (M0 `org.kde.niti.helper.policy` 6 действий argv1 + M1 `org.niti.v1.policy`
  15 действий по операции) и systemd/dbus-юниты (`systemd/`, `dbus/`).
  `makepkg` получает коммит из `source`, а не локальные изменения. Для сборки
  выпуска используйте `plasma-niti-v${VERSION}.tar.gz` из вложений релиза
  или стабильный AUR-пакет, а не checkout тега ([проверка ревизии](PACKAGING.md) §1.4).
- `helper/PROTOCOL.md` — действующий внутренний контракт переходного M0-контура
  (stdin/stdout, один процесс на запрос, `pkexec`), база `niti-system-agent`
  (M1: обработчики как библиотека `niti_helper`; группы агента
  `vpn`/`vpn-read`/`cert-read`/`trust-read`). Не стабильный публичный API Niti
  (ADR 0002, 0006).

### 2.2 Целевое (требует реализации по roadmap, сейчас отсутствует)

- **Целевое, а не факт реализации:** завершение приёмки DHCPv4 M2 и снятие
  оставшихся переходных операций по [дорожной карте](../README.md#linear), Provider
  Registry/Lifecycle Manager/Policy Engine/Diagnostics как компоненты (сохраняемое желаемое
  провайдера Ethernet и `GetPolicy`/`SetPolicy` области `ethernet:<interface>` реализованы —
  миграция 6 `ethernet_policies`, `crates/niti-core/src/state/policy.rs`,
  `crates/niti-daemon/src/policy.rs`, контур поднимается `start_policies` при старте демона —
  полный Policy Engine как компонент и автоматическая передача остаются целевыми; `GetPolicy`
  контур владения не использует и всегда читает сохранённое желаемое (`NotFound` при отсутствии);
  любая область кроме `ethernet:<допустимое имя>` — `InvalidArg` в обоих методах (не `NotInstalled`);
  `NotInstalled` — только `SetPolicy` без контура владения (legacy harness); контракты провайдеров (методы Policy/Diagnostics/Secret/Credential import-trust →
  `/usr/share/niti`, `tests/{unit,integration,compatibility,e2e}/` как целевая
  карта (есть `crates/*/tests/*`), QEMU/namespace-стенды, clippy/fmt/матрицы CI
  (`cargo clippy`/`cargo fmt --check` не настроены), polkit-авторизация как
  полный контракт (15 действий сформулированы в политике M1; остальное целевое),
  проверки утечки секретов как автоматический слой, persistence/migrations/
  rollback (M10). Критерии — `TESTING.md` §2 как целевые требования, не отчёты.

Никакая часть целевого процесса не должна цитироваться как «работает». Если
команда не перечислена в §2.1, она относится к целевой стратегии.

## 3. Кодирование и документация: действующие правила

- **Источник истины.** Фактическое поведение подтверждается кодом и
  конфигурациями. Целевое направление фиксируется в `architecture/TARGET.md`
  и принятых ADR; предложенное, но ещё не принятое решение требует нового ADR.
- **Изменение решения** — новый ADR, не переписывание старого.
- **Helper протокол (M0-контур, переходный; база M1-агента).** Изменение
  групп/действий/формата `helper/PROTOCOL.md` требует одновременного обновления:
  `helper/src/*`, `helper/PROTOCOL.md`, `polkit/org.kde.niti.helper.policy`
  (argv1 и уровень прав), вызовов в `package/contents/scripts/backend.py` и, при
  изменении путей/прав, `PKGBUILD`. В `main.rs` группа вне фиксированного списка
  даёт ошибку и ненулевой код выхода. M1 не меняет этот контракт: агент
  (`crates/niti-system-agent/src/service.rs`) переиспользует обработчики как
  библиотеку `niti_helper` и допускает только `vpn`/`vpn-read`/`cert-read`/
  `trust-read` (запись `cert`/`trust` и секретные поля отвергаются до
  обработчика). `ReconfigureEthernet` не относится к группам helper.
  Изменение интерфейса агента или действий polkit требует согласования
  `crates/niti-{daemon,system-agent}/src`, `crates/niti-core/src/client.rs`
  (прокси `ReconfigureEthernet`), `polkit/org.niti.v1.policy`,
  `dbus/org.niti.v1.conf`, `systemd/niti-daemon.service` и тестов.
- **Секреты.** Запрещено писать секреты в stdout/stderr/argv/журналы; путь не
  принимается от клиента, а вычисляется из проверенного идентификатора
  (`helper/src/paths.rs`). Любой PR, нарушающий это, не принимается.
- **Идентификаторы.** Профиль: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; сертификат:
  `sha256:` + 64 hex. Это проверяется и в `paths.rs`, и в `profile.rs`.
- **Права polkit.** Для API демона см.
  [AUTHORIZATION.md](../security/AUTHORIZATION.md#12-действующая-polkit-политика-api)
  (15 действий, `credential.trust`, `connection.reconfigure`,
  `connection.transfer-ownership` и `diagnostics.read` —
  `auth_admin` на каждый вызов, `allow_any`/`allow_inactive` = `no`,
  `owner` `unix-user:niti`). Проверка — в `crates/niti-daemon/src/authorization.rs`;
  `polkit_live.rs` не входит в обычный прогон. M0-контур (переходный):
  группы `vpn-read`, `cert-read`, `trust-read` — `allow_active=yes`; `trust` —
  `auth_admin`, `vpn` и `cert` — `auth_admin_keep`; список — `helper/PROTOCOL.md` и
  `polkit/org.kde.niti.helper.policy`.
- Отдельное JS-правило `10-plasma-niti.rules` для read-действий не
  требуется (их `allow_active` уже задан политиками); JS-правило охватывает
  только отдельные сетевые действия systemd и NetworkManager. Управление
  юнитами ограничено операциями `start`, `stop`, `restart` для
  `systemd-networkd.service`. Действия helper и демона не разрешаются этим правилом.

## 4. Rust workspace: текущее состояние (M1)

Корневой `Cargo.toml` workspace объявлен: `members = ["helper", "crates/niti-core",
"crates/niti-daemon", "crates/niti-secrets", "crates/niti-system-agent"]`, resolver 2, edition 2021,
rust-version 1.89, GPL-3.0-or-later; `workspace.dependencies` (serde, serde_json,
tokio 1.53, zbus 6.6). `Cargo.lock` версионируется в корне (M0: `helper/Cargo.lock`).

- `helper` (edition 2021): `[lib] name="niti_helper" path="src/lib.rs"` (база
  `niti-system-agent`) + `[[bin]] name="niti-helper" path="src/main.rs"`; 39 lib /
  39 bin тестов, 115 исходных файлов фикстуры.
- `crates/niti-core`: типы, `DaemonApi`, `AgentClient`/`SystemAgentClient`,
  `StateManager` (SQLite `/var/lib/niti/state/state.sqlite3`, WAL, `schema_migrations` v6,
  журнал `CommittedEvent`, долговечное одиночное решение передачи Ethernet
  `network_transfer_decisions` миграции 5 — ADR 0023, сохраняемый желаемый провайдер
  `ethernet_policies` миграции 6 — отдельно от наблюдаемого владения), `ApiError::NotInstalled`;
  ядро политики Ethernet [MED-25](https://linear.app/medusium/issue/MED-25)
  (`state/policy.rs`: транзакционная квитанция `set_ethernet_policy` — одна транзакция
  `Immediate`, pruned/занятая операция → `Conflict`, точный повтор завершённой операции
  `policy` — идемпотентный commit без события, желаемое из доверенного `network.json` должно
  совпасть с целью, upsert `ethernet_policies` только при изменении, `PolicyChanged`
  (`ethernet:<interface>`) в той же транзакции только при `changed`; `ethernet_policy` читает
  сохранённое желаемое, `NotFound` при отсутствии; `ethernet/policy.rs`: `PolicyRuntime`,
  `compare_proposal` — сохранённая политика, при `NotFound` резервное `config.desired`,
  `transfer_candidate` — read-only сверка без потребления предложения (сохранённое намерение source/target
  и свежий живой владелец должны совпасть, `Conflict` иначе; привилегий не даёт — передача требует
  отдельного решения авторизации на вызов и свежий `transfer_checked`),
  `start_policies` поднимает задачи из сохранённых политик) — демон подключает его
  (`crates/niti-daemon/src/policy.rs`: `GetPolicy`/`SetPolicy` для области `ethernet:<interface>`;
  `parse_scope` принимает только `ethernet:<допустимое имя>` — любая другая область `InvalidArg` в
  обоих методах, не `NotInstalled`; `GetPolicy` не зависит от контура владения и всегда читает
  сохранённое желаемое (`NotFound` при отсутствии); `SetPolicy` проверяет `org.niti.v1.policy.set`
  до валидации (повтор тоже) и требует контур владения — без него (legacy harness) `NotInstalled`;
  канонический `{"provider": ...}`, после фиксации — `publisher.publish_new()`; `start_policies`
  при старте), нормативный контракт — [`../api/PUBLIC_API.md#med-25`](../api/PUBLIC_API.md#med-25);
- `crates/niti-daemon`: `niti-daemon` (непривилегированный, `org.niti.v1` на
  `/org/niti/v1`, systemd-юнит `Type=dbus`/`User=niti`); интерфейсы
  `org.niti.v1.{Connection,Profile,Credential,Secret,Policy,Diagnostics}`;
  `GetVersion` (`api: "org.niti.v1"`, `milestone: "M1"`,
  `provider_contract: "org.niti.provider.v1"`), события `EventPublisher` (журнал →
  сигналы), polkit по операции (`crates/niti-daemon/src/authorization.rs`, 15
  действий `polkit/org.niti.v1.policy`), `MockAuthorization` для тестов, cancel/
  disconnect no-op/компенсация/lifecycle/восстановление после перезапуска (B3).
  Та же crate даёт нативную команду `niti-network`
  (`crates/niti-daemon/src/bin/niti-network/main.rs`, подкоманды `network_status`,
  `link_action`, `wifi_scan`, `wifi_connect`, `wifi_disconnect`, `wifi_radio`,
  `flush_dns`, `service_action`). Это непривилегированный клиент API владельцев
  и демона Niti, а не новый публичный API. См. [маршрутизацию](../api/CURRENT.md).
- `crates/niti-system-agent`: `niti-system-agent` (`org.niti.SystemAgent1` на
  `/org/niti/SystemAgent`, системная шина, `NITI_SESSION_BUS=0`), авторизация UID
  демона, группы `vpn`/`vpn-read`/`cert-read`/`trust-read` (запись `cert`/`trust`
  и секретные поля отклоняются до обработчика).
- `crates/niti-secrets`: `niti-user-session` (`[[bin]]`, включается фичей
  `niti-secrets/secret-service` — фича нужна только сеансовому брокеру
  `niti-user-session`, не демону; `_build_niti` собирает workspace с
  `--features trust-arch,niti-secrets/secret-service`) — непривилегированный
  получатель сеанса (`org.niti.UserSecret1`, `org.niti.UserWifi1`).

Практические следствия для разработки сегодня:

- Сборка: `cargo build --release --locked --workspace` (PKGBUILD `build()`,
  `--target-dir "${srcdir}/target"`); тесты: `cargo test --workspace --locked`.
  Проверка с реальным `polkitd` исключена из разрешённого прогона.
- `--locked` фиксирует корневой `Cargo.lock`; workspace не должен собираться без
  него (проверки M1 — `cargo test --workspace --locked`).
- «Не создавайте корневой Cargo.toml/workspace в рамках этой документации» —
  снято: workspace создан кодом M1 (не документацией); §4 описывает устройство,
  не предписывает. Целевая карта (не crate на подсистему раньше функциональности)
  не отменяется: M1-компоненты уже реально существуют; дальнейшие crates — по мере
  функциональности (TARGET.md §10).

## 5. Plasma-совместимость: действующие ограничения

Подтверждено кодом/пакетом:

- Plasma 6, Qt6/KF6 (KCM собираются с `-I/usr/include/qt6`, `KF6/KCMUtils*`,
  `libplasma`, `kcmutils`, `kirigami`, `kirigami-addons`).
- Plasmoid регистрируется как `org.kde.plasma.networkmanagement`; копия `.mo`
  под именем `plasma_applet_org.kde.plasma.networkd.mo` — только alias перевода,
  не отдельный ID: `install.sh`/`uninstall.sh` работают с одним ID
  `org.kde.plasma.networkmanagement` ([MED-68](https://linear.app/medusium/issue/MED-68)).
- `conflicts=('plasma-nm')`, `provides=('plasma-nm' 'plasma-nm-networkd')`,
  `replaces=('plasma-nm-networkd')`: пакет — drop-in замена `plasma-nm`.
- Plasma кэширует QML аплета в памяти: после установки нужен
  `plasmashell --replace &` (README + `plasma-niti.install`).
- `install.sh` правит `~/.config/plasma-org.kde.plasma.desktop-appletsrc`
  (секции `extraItems`/`knownItems`/`shownItems`) и записывает изменения списков
  трея в `~/.local/state/plasma-niti/overlay-v1.json`; `uninstall.sh` откатывает
  только записанные изменения списков (прочие правки трея сохраняются), т.е.
  поведение зависит от наличия этого файла Plasma 6.
- Апплет и Network & VPN KCM используют D-Bus для операций демона.
  `backend.py` остаётся для переходных операций до проверки их замены.
- Никаких ограничений по версиям Plasma/Qt в коде не закодировано (нет
  проверок минимальной версии); совместимость обеспечивается только набором
  зависимостей пакета. Целевые требования (контракт версии D-Bus, матрица
  Plasma) — в `TESTING.md`, раздел «Целевые слои», и не существуют как код.

## 6. Сопровождение

Работы по [синхронизации с upstream](https://linear.app/medusium/issue/MED-69),
[проверкам перед выпуском](https://linear.app/medusium/issue/MED-75) и
[пакетированию](PACKAGING.md#7-сопровождение-пакета) ведём в Linear.
Порядок регистрации ошибок описан в [регламенте](../README.md#разделы).

Старое «расхождение polkit» M0-контура закрыто: `helper/PROTOCOL.md`,
`polkit/org.kde.niti.helper.policy` и `helper/src/main.rs::dispatch`
согласованы на шести действиях argv1-групп (`vpn`/`vpn-read`/`cert`/`cert-read`/
`trust`/`trust-read`), read-группы с `allow_active=yes`; `backend.py` вызывает
`vpn-read`/`cert-read`/`trust-read` для чтения. Отдельное JS-правило
`10-plasma-niti.rules` для read-действий не требуется и не должно добавляться —
их `allow_active` уже задан политикой. Путь helper (`/usr/lib/niti/niti-helper`)
совпадает в `PROTOCOL.md`, политике и `PKGBUILD` шаге 3 — расхождения нет.
M1 добавляет вторую, не переходную границу: `polkit/org.niti.v1.policy` (12
действий `org.niti.v1.*` по операции, чтения M1 без polkit, `owner`
`unix-user:niti`). Агент переиспользует helper как библиотеку, без `pkexec`.
Вывод переходных прав привязан к отдельным операциям
([условия перехода](../architecture/CURRENT.md#transition)).
