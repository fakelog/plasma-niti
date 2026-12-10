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
- **Отсутствует** — в дереве нет (проверено `git ls-files`/`find`), команда не
  запускается, файл не поставляется. Не путать с «целевым».
- **Целевое (требует реализации)** — направление из
  `docs/architecture/TARGET.md` и согласованной цели, принятое по roadmap.
  Не существует как код и не может цитироваться как работающее.
- **Не утверждается** — явно перечисленное, что НЕ заявляется о текущем
  репозитории (часто: «целевой пакет существует», «CI собирает», «тесты
  проходят»).

Проверяемое правило: если команда/файл не перечислены как «текущее» в §1.3 —
они относятся к целевой стратегии, а не к рабочему процессу.

## 1. Текущее устройство работы (подтверждено исходниками)

### 1.1 Что это за репозиторий сегодня

`plasma-niti` — форк `plasma-nm-networkd` (upstream, SHA-1, зеркалируется в
gitignored `.upstream/`). Это Plasmoid + два C++ KCM для Plasma 6, работающие
поверх `systemd-networkd` и `NetworkManager`, плюс привилегированный helper на
Rust для IKEv2 VPN, сертификатов и системного доверия. Целевой Niti framework
(демон, D-Bus API, провайдеры, systemd) — направление, а не текущая реализация.

### 1.2 Сборка текущего проекта

| Компонент | Команда | Артефакт |
|---|---|---|
| Переводы (только `tr`) | `./build-translations.sh` (`msgfmt po/tr.po`) | `package/contents/locale/tr/LC_MESSAGES/*.mo` + копия для `networkd` ID + `~/.local/share/locale/tr/...` |
| KCM Networkmanagement | `kcm/build-kcm.sh` | `kcm/kcm_networkmanagement.so`, `kcm_networkmanagement.desktop` (генерируется `kcmdesktopfilegenerator` из `*.json`) |
| KCM Certificates | `kcm_certificates/build-kcm.sh` | `kcm_certificates.so`, `kcm_certificates.desktop` |
| Привилегированный helper | `cargo build --release --locked --manifest-path helper/Cargo.toml` | `helper/target/release/niti-helper` |
| Весь пакет | `makepkg -f --nodeps` (см. `install-system.sh`) | `plasma-niti-*.pkg.tar.zst` |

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
- Сборка helper — отдельный `cargo build` по собственному манифесту
  `helper/Cargo.toml`. **Корневого `Cargo.toml` и workspace нет** (см. §4).
- `PREFIX`/`DESTDIR` в скриптах сборки KCM нет — пути жёстко `/usr`.

### 1.3 Текущий цикл изменения кода

1. Изменить исходник (`helper/src/*.rs`, `kcm/*.cpp`, `package/contents/**`).
2. Пересобрать затронутый артефакт (helper: `cargo build --release --locked
   --manifest-path helper/Cargo.toml`; KCM: соответствующий `build-kcm.sh`).
3. Пересобрать переводы при изменении строк: `./build-translations.sh`.
4. Проверить локально через `./install.sh` или собрать пакет `./install-system.sh`
   и `sudo pacman -U plasma-niti-*.pkg.tar.zst`.
5. Обновить `PKGBUILD` `pkgver`/`pkgrel` и `.SRCINFO` при выпуске.

Тесты Rust (`#[cfg(test)]` в `helper/src/{cert,profile,swanctl,trust,vpn}.rs`)
вызываются командой `cargo test --locked --manifest-path helper/Cargo.toml`; фикстуры
`helper/tests/fixtures/{ca,client}.pem` и
`helper/tests/fixtures/niti-sample.conf` восстановлены (байт-в-байт из `82fceb8`),
команда собирается и проходит локально — 37 passed / 0 failed
(`TESTING.md` §1.2.1).

CI на push: `.github/workflows/test.yml` запускает
`cargo test --locked --manifest-path helper/Cargo.toml` на `push`, `pull_request` и
`workflow_dispatch`, но GitHub Actions его **ещё ни разу не запускал** —
выполненного run нет, результат 37 passed получен локально. Оба прежних
workflow (`release.yml`, `staging-release.yml`) по-прежнему запускаются только
вручную (`workflow_dispatch`) и выполняют лишь сборку тарбола, тег и публикацию
GitHub Release/AUR; ни `cargo test`, ни линтеров, ни проверки сборки KCM в них
нет (см. `TESTING.md`).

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

- Сборка helper: `cargo build --release --locked --manifest-path helper/Cargo.toml`,
  артефакт `niti-helper`, протокол `helper/PROTOCOL.md` (группы `vpn`,
  `vpn-read`, `cert`, `cert-read`, `trust`, `trust-read`).
- Тесты helper: `cargo test --locked --manifest-path helper/Cargo.toml` — 37 passed /
  0 failed на восстановленных фикстурах `helper/tests/fixtures/*` (§1.3,
  `TESTING.md` §1.2.1). Прогон локальный; CI-прогон не выполнялся.
- Сборка двух KCM и переводов, локальная установка через `install.sh`.
- Пакет `plasma-niti` через `makepkg` с polkit-файлами `polkit/*.policy` и
  `10-plasma-niti.rules`. **Ограничение `source`:** `PKGBUILD` `source=("git+https://github.com/fakelog/plasma-niti.git#branch=main")` —
  `makepkg` клонирует **удалённую ветку `main`**, а не правки рабочего дерева
  разработчика; локальные незакоммиченные/не запушенные изменения в пакет не
  попадают (подробнее в `PACKAGING.md` §7.5). Воспроизводимый выпуск требует
  тега/коммита в origin.
- `helper/PROTOCOL.md` — действующий внутренний контракт helper (stdin/stdout,
  один процесс на запрос, `pkexec`), группы `vpn`, `vpn-read`, `cert`,
  `cert-read`, `trust`, `trust-read`; `backend.py` вызывает read-группы
  (`vpn-read`/`cert-read`/`trust-read`) для операций чтения (подтверждено
  `backend.py:1184,1276,1318`). Это не стабильный публичный API Niti.

### 2.2 Целевое (требует реализации по roadmap, сейчас отсутствует)

- Демон `niti-daemon`, D-Bus API, systemd-юниты, провайдеры, `crates/` workspace,
  каталог `tests/{unit,integration,compatibility,e2e}/` — в дереве **нет**.
- `cargo test` на уровне workspace, `cargo clippy`, `cargo fmt --check`,
  CI-пайплайн с матрицами версий — отсутствуют (существующий
  `.github/workflows/test.yml` запускает один `cargo test` без матрицы и пока
  не выполнялся).
- Изолированные сетевые namespaces/QEMU-стенды, D-Bus contract tests, тесты
  lifecycles/cancel/rollback провайдеров, polkit-авторизация как тестируемый
  контракт, проверки утечки секретов, persistence/migrations/rollback,
  Plasma-совместимость как автоматический слой — **не существуют**; критерии
  описаны в `TESTING.md` как целевые требования, а не как отчёты о выполнении.

Никакая часть целевого процесса не должна цитироваться как «работает». Если
команда не перечислена в §2.1, она относится к целевой стратегии.

## 3. Кодирование и документация: действующие правила

- **Источник истины.** Фактическое поведение подтверждается кодом и
  конфигурациями. Целевое направление фиксируется в `architecture/TARGET.md`
  и принятых ADR; предложенное, но ещё не принятое решение требует нового ADR.
- **Изменение решения** — новый ADR, не переписывание старого.
- **Helper протокол.** Изменение групп/действий/формата `helper/PROTOCOL.md`
  требует одновременного обновления: `helper/src/*`, `helper/PROTOCOL.md`,
  `polkit/org.kde.niti.helper.policy` (argv1 и уровень прав), вызовов в
  `package/contents/scripts/backend.py` и, при изменении путей/прав, `PKGBUILD`.
  В `main.rs` группа, не входящая в фиксированный список, даёт ошибку и
  ненулевой код выхода.
- **Секреты.** Запрещено писать секреты в stdout/stderr/argv/журналы; путь не
  принимается от клиента, а вычисляется из проверенного идентификатора
  (`helper/src/paths.rs`). Любой PR, нарушающий это, не принимается.
- **Идентификаторы.** Профиль: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; сертификат:
  `sha256:` + 64 hex. Это проверяется и в `paths.rs`, и в `profile.rs`.
- **Права polkit.** Группы `vpn-read`, `cert-read`, `trust-read` имеют
  `allow_active=yes`; записывающие группы `vpn`, `cert`, `trust` требуют
  `auth_admin_keep`. Полный действующий список действий и прав находится в
  `helper/PROTOCOL.md` и `polkit/org.kde.niti.helper.policy`. Отдельное
  JS-правило `10-plasma-niti.rules` для read-действий не требуется — их
  `allow_active` уже задан политикой.

## 4. Rust workspace: текущее состояние

`helper/` — **автономный (standalone) crate** с собственным `Cargo.toml`
(`name = "niti-helper"`, `[[bin]] name = "niti-helper" path = "src/main.rs"`)
и собственным `Cargo.lock`. Корневого `Cargo.toml` в репозитории **нет**,
workspace не объявлен. [Целевая карта](../architecture/TARGET.md#10-целевая-структура-репозитория-карта-целевых-границ)
предполагает корневой `Cargo.toml` + `crates/{niti-core,niti-daemon,...}` — это
направление миграции, а не текущее устройство.

Практические следствия для разработки сегодня:

- Сборка и тесты: только `--manifest-path helper/Cargo.toml`. Корневых команд
  `cargo build`/`cargo test` нет и они не должны документироваться как рабочие.
- Зависимости фиксируются `--locked`; `Cargo.lock` версионируется в `helper/`.
- Пока workspace не создан, `helper` нельзя собирать как часть корневого
  workspace, и любые «общие» crates (API, типы) отсутствуют.
- **Не** создавайте корневой `Cargo.toml`/workspace в рамках этой документации —
  это изменение кода, а не доков; миграция описана в roadmap.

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
- Бэкенд аплета `backend.py` — Python (sys-dep `python`); не Rust, не демон.
- Никаких ограничений по версиям Plasma/Qt в коде не закодировано (нет
  проверок минимальной версии); совместимость обеспечивается только набором
  зависимостей пакета. Целевые требования (контракт версии D-Bus, матрица
  Plasma) — в `TESTING.md`, раздел «Целевые слои», и не существуют как код.

## 6. Известные пробелы реализации / блокеры выпуска

Это открытая работа в коде, а не выполненные изменения документации:

1. **CI-прогон тестов ещё не выполнялся.** `.github/workflows/test.yml` с шагом
   `cargo test --locked --manifest-path helper/Cargo.toml` существует, но GitHub Actions
   его ещё не запускал; локальный прогон даёт 37 passed / 0 failed (§1.3).
   Пока выполненного run нет, «тесты проходят в CI» не утверждается.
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
6. **`PKGBUILD` `source` — git URL удалённого `main`.** `source=("git+https://
   github.com/fakelog/plasma-niti.git#branch=main")` означает: `makepkg`
   клонирует **удалённую ветку `main`**, а не произвольные правки рабочего
   дерева разработчика. Локальные незакоммиченные/не запушенные изменения в
   `makepkg` не попадают; чтобы собрать конкретное состояние, нужен тег/коммит
   в origin (или правка `source` на локальный путь). Это ограничение
   пакетирования, а не дефект кода — документировано здесь, без изменения
   `PKGBUILD`.

Старое «расхождение polkit» закрыто: `helper/PROTOCOL.md`,
`polkit/org.kde.niti.helper.policy` и `helper/src/main.rs::dispatch`
согласованы на шести действиях (`vpn`/`vpn-read`/`cert`/`cert-read`/`trust`/
`trust-read`), read-группы с `allow_active=yes`; `backend.py` вызывает
`vpn-read`/`cert-read`/`trust-read` для чтения. Отдельное JS-правило
`10-plasma-niti.rules` для read-действий не требуется и не должно добавляться —
их `allow_active` уже задан политикой. Путь helper (`/usr/lib/niti/niti-helper`)
совпадает в `PROTOCOL.md`, политике и `PKGBUILD` шаге 3 — расхождения нет.
