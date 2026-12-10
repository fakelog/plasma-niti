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

M0-слой (текущий для UI, переходный): Plasmoid/KCM → `backend.py` →
`pkexec niti-helper` (группы argv1), `NITI_SECRET_B64`, poll `m_pollTimer`
(`../architecture/TRANSITION.md` §2).

M1-слой (текущий; принятый по локальным проверкам — ревью M1 закрыто, финальный approve, open findings нет; отдельная разметка `[stable]` не применяется):
Rust workspace — корневой `Cargo.toml` (`helper` lib `niti_helper` + bin,
`crates/niti-core` с SQLite-состоянием, `crates/niti-daemon`, `crates/niti-system-agent`);
`niti-daemon` обслуживает версионированный D-Bus API `org.niti.v1` на `/org/niti/v1`
(события, polkit по операции — 12 действий `org.niti.v1.*`, чтения без polkit);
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
| Переводы (только `tr`) | `./build-translations.sh` (`msgfmt po/tr.po`) | `package/contents/locale/tr/LC_MESSAGES/*.mo` + копия для `networkd` ID + `~/.local/share/locale/tr/...` |
| KCM Networkmanagement | `kcm/build-kcm.sh` | `kcm/kcm_networkmanagement.so`, `kcm_networkmanagement.desktop` (генерируется `kcmdesktopfilegenerator` из `*.json`) |
| KCM Certificates | `kcm_certificates/build-kcm.sh` | `kcm_certificates.so`, `kcm_certificates.desktop` |
| Привилегированный helper (M0 бинарник + M1 библиотека) | `cargo build --release --locked --manifest-path helper/Cargo.toml` | `helper/target/release/niti-helper`; `helper/target/release/libniti_helper*.rlib` |
| niti-daemon (M1) | `cargo build --release --locked --workspace` (PKGBUILD `build()`) | `crates/niti-daemon/target/.../niti-daemon` → `/usr/lib/niti/niti-daemon` |
| niti-system-agent (M1) | `cargo build --release --locked --workspace` | `/usr/lib/niti/niti-system-agent`; сервис `org.niti.SystemAgent1` |
| Workspace-тесты (M1) | `cargo test --workspace --locked` | 188 passed / 0 failed локально (включая live-polkit sandbox); live-polkit 12 действий — отдельный `crates/niti-daemon/tests/polkit_live.rs` (пропуск без `bwrap`/`dbus-daemon`/`busctl`/`polkitd`) |
| Весь пакет (M0+M1 файлы) | `makepkg -f --nodeps` (см. `install-system.sh`) | `plasma-niti-*.pkg.tar.zst` — **не запускался** |

Минимальная локальная установка без пакета: `./install.sh` (пользовательский
plasmoid в `~/.local/share/plasma/plasmoids/org.kde.plasma.networkmanagement`,
KCM — в домашний `applications`; при доступном беспарольном sudo KCM ставится
системно в `/usr/lib/qt6/plugins/plasma/kcms/systemsettings/`).

Зависимости сборки (из `PKGBUILD` `makedepends`): `git`, `cargo`,
`qt6-base`, `kcmutils`, `kcoreaddons`, `ki18n`, `gettext`. Runtime `depends`:
`libplasma`, `kcmutils`, `kirigami`, `kirigami-addons`, `python`, `p11-kit`,
`openssl`. Опционально: `strongswan`, `networkmanager`, `systemd`, `iwd`,
`wpa_supplicant`.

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
- `makepkg` локально не запускался (§1.4, §6.3) — «пакет собирается» не
  утверждается; GitHub Actions (jobs `helper` и `workspace` в
  `.github/workflows/test.yml`) тоже не выполнялись.

### 1.3 Текущий цикл изменения кода

1. Изменить исходник (`helper/src/*.rs`, `kcm/*.cpp`, `package/contents/**`).
2. Пересобрать затронутый артефакт (helper: `cargo build --release --locked
   --manifest-path helper/Cargo.toml`; KCM: соответствующий `build-kcm.sh`).
3. Пересобрать переводы при изменении строк: `./build-translations.sh`.
4. Проверить локально через `./install.sh` или собрать пакет `./install-system.sh`
   и `sudo pacman -U plasma-niti-*.pkg.tar.zst`.
5. Обновить `PKGBUILD` `pkgver`/`pkgrel` и `.SRCINFO` при выпуске.

Тесты Rust:
- M0-базис: `cargo test --locked --manifest-path helper/Cargo.toml` — 37 passed /
  0 failed локально; фикстуры `helper/tests/fixtures/{ca,client}.pem` и
  `helper/tests/fixtures/niti-sample.conf` восстановлены байт-в-байт из `82fceb8`
  (`TESTING.md` §1.2.1).
- M1: `cargo test --workspace --locked` — 188 passed / 0 failed локально
  (unit+integration: `crates/niti-core` 49, `crates/niti-daemon` 5 connect
  regression + 9 dbus-integration + 16 integration + 1 polkit-live, `niti-helper`
  39 lib + 39 bin, `niti-system-agent` 14 lib + 16 bus; `niti-daemon` lib — 0).
  Live-polkit тест (`crates/niti-daemon/tests/polkit_live.rs`, 1) подтверждает
  12 действий `org.niti.v1.policy` в песочнице `bwrap` и пропускается без
  `bwrap`/`dbus-daemon`/`busctl`/`polkitd` — из 188 суммарно он исключён: 188.
  Тот же результат 188/0 получен на чистом добавляемом снапшоте рабочего дерева
  (`git add -A`, без незакоммиченных правок). **Оговорка:** GitHub Actions и
  `makepkg` не запускались — результаты локальные, не CI-прогон.

CI: `.github/workflows/test.yml` содержит jobs `helper`
(`cargo test --locked --manifest-path helper/Cargo.toml`) и `workspace`
(`cargo test --locked --workspace`) на `push`, `pull_request` и
`workflow_dispatch`, но GitHub Actions их **ещё ни разу не запускал** —
выполненного run нет. Оба прежних workflow (`release.yml`, `staging-release.yml`)
по-прежнему запускаются только вручную (`workflow_dispatch`) и выполняют лишь
сборку тарбола, тег и публикацию GitHub Release/AUR; ни `cargo build --release
--locked --workspace`, ни `makepkg` с проверкой зависимостей, ни сборки KCM в
них нет (см. `TESTING.md` §1.2). В `release.yml`/`staging-release.yml` публикация
AUR — шаг CI; корректность AUR-пакета тестами репозитория не проверяется.

### 1.4 Синхронизация с upstream

Отдельный gitignored `.upstream/mirror` (SHA-1) + `.upstream/patches` описаны в
`README.md` §Development, но **скрипт `scripts/upstream-sync.sh` в текущем
дереве отсутствует** (каталога `scripts/` нет; `git log` показывает удаление
артефактов разработки в `chore: remove development artifacts`). Команда
`./scripts/upstream-sync.sh` **недоступна** — это не рабочая команда; прежняя
автоматическая синхронизация невозможна, пока скрипт не восстановлен.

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
  (PKGBUILD `build()`) → `niti-daemon`/`niti-system-agent`/`niti-helper`;
  `cargo test --workspace --locked` — 188 passed / 0 failed локально
  (live-polkit 12 отдельно, `polkit_live.rs`); тот же результат на чистом
  добавляемом снапшоте рабочего дерева; `makepkg` и GitHub Actions не
  запускались — «тесты проходят в CI» и «пакет собирается» не утверждаются.
- Сборка двух KCM и переводов, локальная установка через `install.sh`.
- Пакет `plasma-niti` через `makepkg`: polkit-файлы `polkit/*.policy`
  (M0 `org.kde.niti.helper.policy` 6 действий argv1 + M1 `org.niti.v1.policy`
  12 действий по операции) и systemd/dbus-юниты (`systemd/`, `dbus/`).
  **Ограничение `source`:** `PKGBUILD` `source=("git+https://github.com/fakelog/plasma-niti.git#branch=main")` —
  `makepkg` клонирует **удалённую ветку `main`**, а не правки рабочего дерева;
  локальные незакоммиченные/не запушенные изменения в пакет не попадают
  (подробнее `PACKAGING.md` §7.5). `makepkg` не запускался — воспроизводимый
  выпуск требует тега/коммита в origin.
- `helper/PROTOCOL.md` — действующий внутренний контракт переходного M0-контура
  (stdin/stdout, один процесс на запрос, `pkexec`), база `niti-system-agent`
  (M1: обработчики как библиотека `niti_helper`; группы агента
  `vpn`/`vpn-read`/`cert-read`/`trust-read`). Не стабильный публичный API Niti
  (ADR 0002, 0006).

### 2.2 Целевое (требует реализации по roadmap, сейчас отсутствует)

- **M1 реализован и принят по локальным проверкам** (ревью закрыто, финальный approve, open findings нет; отдельная разметка `[stable]` не применяется): `niti-daemon` (D-Bus API `org.niti.v1` на
  `/org/niti/v1`, события, polkit 12 действий), `niti-system-agent`,
  `crates/niti-core` (SQLite), `crates/{niti-daemon,niti-system-agent}`, `helper`
  lib+bin, `systemd/`, `dbus/`, `polkit/org.niti.v1.policy`, workspace-тесты 188/0
  (live-polkit 12 отдельно), `.github/workflows/test.yml` (jobs `helper`+
  `workspace`). Не «цель» — текущее (ревью M1 закрыто (финальный approve, open findings нет)).
- **M2/M3+/M5/M6/M7/M9/M10 целевое (отсутствует как код):** UI на D-Bus
  (Plasmoid/KCM не делают `QProcess backend.py`, звенья 1/2/3/10/11), Provider
  Registry/Lifecycle Manager/Policy Engine/Diagnostics как компоненты, контракты
  провайдеров (методы Policy/Diagnostics/Secret/Credential import-trust →
  `NotInstalled`), Credential/Secret/Routing/DNS Frameworks, `/etc/niti`,
  `/var/lib/niti/{profiles,credentials,migrations}`, `/run/niti/providers`,
  `/usr/share/niti`, `tests/{unit,integration,compatibility,e2e}/` как целевая
  карта (есть `crates/*/tests/*`), QEMU/namespace-стенды, clippy/fmt/матрицы CI
  (`cargo clippy`/`cargo fmt --check` не настроены), polkit-авторизация как
  полный контракт (12 действий M1 — live-проверяемый факт; остальное целевое),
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
  обработчика); граница API M1 — `polkit/org.niti.v1.policy` (12 действий по
  операции, чтения без polkit, live-проверка `polkit_live.rs`). Изменение
  интерфейса агента/двенадцати действий требует синхронного обновления
  `crates/niti-{daemon,system-agent}/src`, `polkit/org.niti.v1.policy`,
  `dbus/org.niti.v1.conf`, `systemd/niti-daemon.service` и тестов.
- **Секреты.** Запрещено писать секреты в stdout/stderr/argv/журналы; путь не
  принимается от клиента, а вычисляется из проверенного идентификатора
  (`helper/src/paths.rs`). Любой PR, нарушающий это, не принимается.
- **Идентификаторы.** Профиль: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; сертификат:
  `sha256:` + 64 hex. Это проверяется и в `paths.rs`, и в `profile.rs`.
- **Права polkit.** M0-контур (переходный): группы `vpn-read`, `cert-read`,
  `trust-read` — `allow_active=yes`; записывающие группы `vpn`, `cert`, `trust` —
  `auth_admin_keep`; список — `helper/PROTOCOL.md` и
  `polkit/org.kde.niti.helper.policy`. M1 (текущий слой для API): 12 действий
  `polkit/org.niti.v1.policy` по операции (`org.niti.v1.{connection.{connect,
  disconnect,cancel},profile.{save,delete,connect,disconnect},credential.{import,
  delete,trust},secret.authorize,policy.set}`), записи `auth_admin_keep`, чтения
  без polkit, `owner`-аннотация `unix-user:niti`; проверка
  `crates/niti-daemon/src/authorization.rs` + live `polkit_live.rs` (12 действий,
  fail-closed). Отдельное JS-правило `10-plasma-niti.rules` для read-действий не
  требуется (их `allow_active` уже задан политиками); JS-правило открывает только
  сетевые действия systemd/NetworkManager/iwd и управление 5 сетевыми юнитами —
  не действия helper/демона.

## 4. Rust workspace: текущее состояние (M1)

Корневой `Cargo.toml` workspace объявлен: `members = ["helper", "crates/niti-core",
"crates/niti-daemon", "crates/niti-system-agent"]`, resolver 2, edition 2021,
rust-version 1.89, GPL-3.0-or-later; `workspace.dependencies` (serde, serde_json,
tokio 1.53, zbus 6.6). `Cargo.lock` версионируется в корне (M0: `helper/Cargo.lock`).

- `helper` (edition 2021): `[lib] name="niti_helper" path="src/lib.rs"` (база
  `niti-system-agent`) + `[[bin]] name="niti-helper" path="src/main.rs"`; 39 lib /
  39 bin тестов, 115 исходных файлов фикстуры.
- `crates/niti-core`: типы, `DaemonApi`, `AgentClient`/`SystemAgentClient`,
  `StateManager` (SQLite `/var/lib/niti/state/state.sqlite3`, WAL,
  `schema_migrations` v1, журнал `CommittedEvent`), `ApiError::NotInstalled`;
  зависимости rusqlite 0.43 bundled, zbus, zbus_polkit 7.1, uuid v4, thiserror 2,
  async-trait; dev tempfile.
- `crates/niti-daemon`: `niti-daemon` (непривилегированный, `org.niti.v1` на
  `/org/niti/v1`, systemd-юнит `Type=dbus`/`User=niti`); интерфейсы
  `org.niti.v1.{Connection,Profile,Credential,Secret,Policy,Diagnostics}`;
  `GetVersion` (`api: "org.niti.v1"`, `milestone: "M1"`,
  `provider_contract: "org.niti.provider.v1"`), события `EventPublisher` (журнал →
  сигналы), polkit по операции (`crates/niti-daemon/src/authorization.rs`, 12
  действий `polkit/org.niti.v1.policy`), `MockAuthorization` для тестов, cancel/
  disconnect no-op/компенсация/lifecycle/восстановление после перезапуска (B3).
- `crates/niti-system-agent`: `niti-system-agent` (`org.niti.SystemAgent1` на
  `/org/niti/SystemAgent`, системная шина, `NITI_SESSION_BUS=0`), авторизация UID
  демона, группы `vpn`/`vpn-read`/`cert-read`/`trust-read` (запись `cert`/`trust`
  и секретные поля отклоняются до обработчика).

Практические следствия для разработки сегодня:

- Сборка: `cargo build --release --locked --workspace` (PKGBUILD `build()`,
  `--target-dir "${srcdir}/target"`); тесты: `cargo test --workspace --locked`
  (188/0 локально; live-polkit `polkit_live.rs` — отдельно, пропуск без
  bwrap/dbus-daemon/busctl/polkitd).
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
- Plasmoid регистрируется как `org.kde.plasma.networkmanagement` и его alias
  `org.kde.plasma.networkd` (копия `.mo`; `uninstall.sh` работает с `networkd`
  ID и восстанавливает `networkmanagement` в конфиге трея).
- `conflicts=('plasma-nm')`, `provides=('plasma-nm' 'plasma-nm-networkd')`,
  `replaces=('plasma-nm-networkd')`: пакет — drop-in замена `plasma-nm`.
- Plasma кэширует QML аплета в памяти: после установки нужен
  `plasmashell --replace &` (README + `plasma-niti.install`).
- `install.sh` правит `~/.config/plasma-org.kde.plasma.desktop-appletsrc`
  (секции `extraItems`/`knownItems`/`shownItems`), т.е. поведение зависит от
  наличия этого файла Plasma 6.
- Бэкенд аплета `backend.py` — Python (sys-dep `python`); M0-путь UI (переходный).
  M1: `niti-daemon` — Rust (не демон M0: отдельный долгоживущий процесс
  `org.niti.v1`/`/org/niti/v1`, `User=niti`); UI остаётся на `backend.py` до M2.
- Никаких ограничений по версиям Plasma/Qt в коде не закодировано (нет
  проверок минимальной версии); совместимость обеспечивается только набором
  зависимостей пакета. Целевые требования (контракт версии D-Bus, матрица
  Plasma) — в `TESTING.md`, раздел «Целевые слои», и не существуют как код.

## 6. Известные пробелы реализации / блокеры выпуска

Это открытая работа в коде, а не выполненные изменения документации:

1. **CI-прогон не выполнялся; ревью M1 закрыто (финальный approve, open findings нет).** `.github/workflows/test.yml`
   (jobs `helper` = `cargo test --locked --manifest-path helper/Cargo.toml` и
   `workspace` = `cargo test --locked --workspace`) существует, но GitHub Actions
   его ещё ни разу не запускал — «тесты проходят в CI» не утверждается. Локальные
   результаты: helper 37/0 (M0-базис); workspace 188/0 (включая live-polkit sandbox; live-polkit
   12 действий отдельно), тот же результат на чистом добавляемом снапшоте.
   Ревью M1: approve + non-blocking disconnect no-op fix в работе — M1 принят по локальным проверкам,
   `[stable]` не ставится (`../api/PUBLIC_API.md` §4.4/§4.5).
2. **`scripts/upstream-sync.sh` не существует** — автоматическая
   синхронизация с upstream недоступна (см. §1.4). Восстановить скрипт для
   описанного зеркального рабочего процесса.
3. **Workflow выпуска не собирают и не тестируют пакет.** `release.yml` и
   `staging-release.yml` запускаются только вручную и не вызывают ни сборку
   KCM/helper, ни `makepkg` с проверкой зависимостей, ни `cargo test` (см.
   `TESTING.md` §1.2.1). Если «текущий workflow» должен быть воспроизводимым,
   добавить job сборки — это изменение `.github/workflows`, вне
   `docs/development/`.
4. **`uninstall.sh` жёстко зашита на `org.kde.plasma.networkd`**, тогда как
   `install.sh`/`PKGBUILD` ставят `org.kde.plasma.networkmanagement`. При
   установке из пакета деинсталлятор по этому пути ничего не найдёт.
   Согласовать ID в `uninstall.sh` с фактическим ID установки.
5. **`PKGBUILD` `makedepends` не полон для фактической сборки**: `g++`,
   `moc`/`rcc`/`kcmdesktopfilegenerator` (из `qt6-tools`/`kcmutils`), `msgfmt`
   (`gettext`) требуются скриптами `build-kcm.sh`/`build-translations.sh`, но
   часть присутствует неявно. Перечислить явно, иначе `makepkg` без них упадёт
   (в `install-system.sh` стоит `--nodeps`, что маскирует проблему).
6. **`makepkg` и GitHub Actions не запускались (M1-статус проверок).**
   `PKGBUILD` `source=("git+https://github.com/fakelog/plasma-niti.git#branch=main")`
   означает: `makepkg` клонирует **удалённую ветку `main`**, а не произвольные
   правки рабочего дерева; локальные незакоммиченные/не запушенные изменения в
   сборку не попадают, для воспроизводимого выпуска нужен тег/коммит в origin
   (или правка `source` на локальный путь). `makepkg` не выполнялся ни разу
   (M1-проверки: `cargo test --workspace --locked` 188/0 локально — включая тот
   же результат на чистом добавляемом снапшоте; live-polkit 12 действий отдельно;
   GitHub Actions jobs `helper`/`workspace` добавлены, но не запускались).
   «Пакет собирается»/«CI проходит» не утверждается (`PACKAGING.md` §1.4/§3).
   Ограничение пакетирования, не дефект кода; здесь документировано, `PKGBUILD`
   не меняется.

Старое «расхождение polkit» M0-контура закрыто: `helper/PROTOCOL.md`,
`polkit/org.kde.niti.helper.policy` и `helper/src/main.rs::dispatch`
согласованы на шести действиях argv1-групп (`vpn`/`vpn-read`/`cert`/`cert-read`/
`trust`/`trust-read`), read-группы с `allow_active=yes`; `backend.py` вызывает
`vpn-read`/`cert-read`/`trust-read` для чтения. Отдельное JS-правило
`10-plasma-niti.rules` для read-действий не требуется и не должно добавляться —
их `allow_active` уже задан политикой. Путь helper (`/usr/lib/niti/niti-helper`)
совпадает в `PROTOCOL.md`, политике и `PKGBUILD` шаге 3 — расхождения нет.
M1 добавляет вторую, не переходную границу: `polkit/org.niti.v1.policy` (12
действий `org.niti.v1.*` по операции, чтения без polkit, `owner`
`unix-user:niti`, live-проверка `crates/niti-daemon/tests/polkit_live.rs`);
pkexec-граница M0 остаётся для UI-пути и helper-контура агента до M5. Снятие —
ворота этапов (`../architecture/TRANSITION.md` §3), не это изменение.
