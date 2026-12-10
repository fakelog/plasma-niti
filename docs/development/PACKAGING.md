# Пакетирование Niti

Документ разделяет **текущее пакетирование Arch (`plasma-niti`)** — артефакты,
пути, скрипты, которые реально есть в репозитории, — и **целевую раскладку
systemd/dbus/провайдеров** из согласованной цели, которая требует реализации.
Он не утверждает, что целевые пакеты существуют.

Статусы формулировок — по словарю в [DEVELOPMENT.md](DEVELOPMENT.md#0-статусы-этого-документа):
«текущее (подтверждено)» / «отсутствует» / «целевое (требует реализации)» /
«не утверждается». Для команд: если шаг не перечислен в §1.3 как текущий — он
относится к целевой стратегии, а не к рабочему процессу.

## 1. Текущий пакет `plasma-niti` (подтверждено `PKGBUILD`, `install.sh`, `install-system.sh`)

### 1.1 Идентификация и метаданные

- `pkgname=plasma-niti`, `pkgver=0.1.0`, `pkgrel=1`, `GPL-3.0-or-later`,
  архитектуры `x86_64` и `aarch64`.
- `pkgdesc` называет проект drop-in заменой `plasma-nm` поверх
  `systemd-networkd` & `NetworkManager`.
- `provides=('plasma-nm' 'plasma-nm-networkd')`, `conflicts=('plasma-nm')`,
  `replaces=('plasma-nm-networkd')`. Установка пакета **заменяет** официальный
  `plasma-nm`; возврат — `sudo pacman -S plasma-nm` (транзакция снимет
  `plasma-niti` из-за `conflicts`).
- Источник — `git+https://github.com/fakelog/plasma-niti.git#branch=main`,
  `sha256sums=('SKIP')`.

### 1.2 Артефакты, которые ставит `package()`

| Артефакт | Куда ставится | Комментарий |
|---|---|---|
| Plasmoid `package/*` | `/usr/share/plasma/plasmoids/org.kde.plasma.networkmanagement/` | `__pycache__` вычищается, `backend.py` получает `+x` |
| `kcm/kcm_networkmanagement.so` | `/usr/lib/qt6/plugins/plasma/kcms/systemsettings/` | бинарный KCM для Networking |
| `kcm/kcm_networkmanagement.desktop` | `/usr/share/applications/` | вход System Settings |
| `kcm_certificates/kcm_certificates.so` | `/usr/lib/qt6/plugins/plasma/kcms/systemsettings/` | KCM сертификатов |
| `kcm_certificates/kcm_certificates.desktop` | `/usr/share/applications/` | вход System Settings |
| `niti-helper` | `/usr/lib/niti/niti-helper` | собирается из `helper/Cargo.toml` в `${srcdir}/helper/target` |
| Перевод `tr` `.mo` | `/usr/share/locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.networkmanagement.mo` | имя пакета `networkmanagement`, а не `networkd` |
| Политика polkit | `/usr/share/polkit-1/actions/org.kde.niti.helper.policy` | actions `vpn`, `vpn.read`, `cert`, `cert.read`, `trust`, `trust.read` |
| Правила polkit | `/usr/share/polkit-1/rules.d/10-plasma-niti.rules` | беспарольный доступ к сетевым действиям systemd/NetworkManager/iwd для `wheel`/`sudo` |
| `LICENSE` | `/usr/share/licenses/plasma-niti/LICENSE` | — |

Критичные пути polkit, которые **обязаны совпадать** с бинарём и кодом:

- политика: `org.freedesktop.policykit.exec.path=/usr/lib/niti/niti-helper`,
  `exec.argv1` = `vpn` / `vpn-read` / `cert` / `cert-read` / `trust` / `trust-read`.
- helper принимает argv1 из фиксированного списка: `vpn`, `vpn-read`, `cert`,
  `cert-read`, `trust`, `trust-read` (см. `helper/src/main.rs` `dispatch`).
  Любой другой аргумент — ошибка. Расхождение пути в политике и установленного
  бинарника ломает авторизацию молча (pkexec не найдёт файл) — это проверяется
  только ручной установкой, не тестом.

### 1.3 Скрипты установки

- `install.sh` — **пользовательская** установка plasmoid в
  `~/.local/share/plasma/plasmoids/org.kde.plasma.networkmanagement`, KCM.desktop
  в `~/.local/share/applications/`; при доступном беспарольном sudo KCM `.so`
  ставится системно. Правит `plasma-org.kde.plasma.desktop-appletsrc`
  (`extraItems`/`knownItems`/`shownItems`). `backend.py` — `+x`.
- `install-system.sh` — собирает пакет `makepkg -f --nodeps` и подсказывает
  `sudo pacman -U`. `--nodeps` означает: транзитивные зависимости не
  проверяются при сборке — недостающие `makedepends` дадут ошибку только на
  машине без них.
- `uninstall.sh` — снимает `org.kde.plasma.networkd` (не `networkmanagement`!),
  чистит `~/.local/share/locale/*/LC_MESSAGES/*.mo` и правит конфиг обратно на
  `plasma-nm`. **Несоответствие ID**: `install.sh` ставит
  `org.kde.plasma.networkmanagement`, а `uninstall.sh` удаляет
  `org.kde.plasma.networkd` — см. §7.

### 1.4 CI не собирает и не тестирует пакет

Тестовый workflow (`.github/workflows/test.yml`) запускает
`cargo test --locked --manifest-path helper/Cargo.toml` на `push`, `pull_request` и
`workflow_dispatch`; он **ещё ни разу не выполнялся в GitHub Actions**, поэтому
«тесты проходят в CI» не утверждается (локальный прогон — 37 passed / 0 failed,
`TESTING.md` §1.2.1). Пакет CI по-прежнему не собирает: `release.yml` и
`staging-release.yml` запускаются только вручную (`workflow_dispatch`) и
тегируют версию из `PKGBUILD`, генерируют changelog, пакуют source
tarball (`plasma-niti-v${VERSION}.tar.gz`, исключая `*.pkg.tar.zst`, `kcm/*.so`,
`kcm/*.desktop`, `moc_*`, `qrc_*`) и публикуют GitHub Release. `release.yml`
дополнительно публикует в AUR (`.github/scripts/aur-release.sh` в контейнере
`archlinux:latest`). `staging-release.yml` делает то же с суффиксом
`-staging.N` и `prerelease: true`. Ни `makepkg` с проверкой
зависимостей, ни установки в чистое окружение в CI нет — утверждение «пакет
собирается» в release notes есть артефакт публикации, а не прогон тестов.

### 1.5 Зависимости (текущие, из `PKGBUILD`)

Сборка: `git`, `cargo`, `qt6-base`, `kcmutils`, `kcoreaddons`, `ki18n`,
`gettext`. Runtime: `libplasma`, `kcmutils`, `kirigami`, `kirigami-addons`,
`python`, `p11-kit`, `openssl`. Опционально: `strongswan`, `networkmanager`,
`systemd`, `iwd`, `wpa_supplicant`. `python` и `p11-kit` в `depends` отражают
текущий Python-backend и p11-kit trust; целевой стек — Rust-first без Python в
основном runtime (см. [TARGET.md](../architecture/TARGET.md)).

## 2. Целевая раскладка (ТРЕБУЕТ РЕАЛИЗАЦИИ, не существует в репозитории)

[Целевая архитектура](../architecture/TARGET.md) фиксирует раскладку, к которой
пакетирование обязано прийти. **Ни одна из перечисленных единиц сейчас не
устанавливается и не собирается** — это требования к M1–M10, а не описание
существующих файлов.

```
/etc/niti/            config.toml, policies.d/, providers.d/, profiles.d/
/var/lib/niti/        profiles/, credentials/{metadata,certificates}/, state/, migrations/
/run/niti/            runtime/, providers/
/usr/lib/niti/        niti-daemon, niti-system-agent, providers/
/usr/share/niti/      schemas/, defaults/, provider-manifests/
~/.config/niti/preferences.toml
~/.local/share/niti/user-profiles/
```

Целевой стек (§11): Rust, Tokio, zbus/D-Bus, Netlink/rtnetlink, Serde, SQLite
(метаданные/состояние), `cryptoki` (PKCS#11), `x509-cert`, RustCrypto (PKCS#8),
`tss-esapi` (TPM), `oo7` (пользовательские секреты), systemd credentials
(системные секреты), strongSwan/VICI, Kernel WireGuard/BoringTun, systemd D-Bus,
Polkit, tracing/journald, Qt6/QML/Kirigami для Plasma.

### 2.1 systemd

- Цель требует `systemd/` с юнитами `niti-daemon.service` (и
  `niti-system-agent` при разделении привилегий). Сейчас **никаких `.service`
  файлов в репозитории нет**; `plasma-niti.install` лишь подсказывает
  `systemctl --user restart plasma-plasmashell.service`.
- Требование цели: демон — не один root-процесс. Системный агент выполняет
  привилегированные сетевые операции, Credential Broker — контролируемое
  использование ключей; граница — Public D-Bus API → niti-daemon (polkit) →
  niti-system-agent → Linux System Services/Kernel. Текущий helper — один
  процесс на запрос через `pkexec`, что является переходной формой, а не
  целевым демоном.

### 2.2 D-Bus

- Цель: versioned public D-Bus API, события, polkit. Сейчас **публичного
  D-Bus-интерфейса нет**: плазмоид вызывает helper через `pkexec` на каждый
  запрос статуса (`backend.py`). Контракт helper — stdin/stdout JSON
  (`helper/PROTOCOL.md`), не D-Bus. D-Bus contract tests — целевая работа M1.

### 2.3 Провайдеры и layout

- Каталоги `providers/{network,vpn,credentials,secrets}/` и
  `clients/plasma/{applet,kcm-network,kcm-vpn,kcm-certificates}/` — целевая
  карта репозитория (§10). Сегодня: `kcm/`, `kcm_certificates/`, `package/`,
  `helper/` — плоский форк без этих границ. Не создавать отдельный crate на
  каждую подсистему раньше реальной функциональности (§10, примечание).

## 3. Что НЕ утверждается (честный статус)

1. Целевые пакеты `niti-daemon`, `niti-system-agent`, провайдеры — **не
   существуют**; нет ни одного `.service`, ни D-Bus `.service`/`conf`, ни
   `dbus/`, ни `systemd/` в дереве на момент написания.
2. Реестр `provides=('plasma-nm' 'plasma-nm-networkd')` и
   `conflicts=('plasma-nm')` — текущее поведение пакета плазмоида, а не
   заявление о совместимости целевой платформы с `plasma-nm`.
3. AUR-публикация в `release.yml` существует как шаг CI; корректность AUR-
   пакета и его работа на чужой машине не проверяются тестами репозитория.
   Тестовый workflow `test.yml` прогоняет только `cargo test` для helper и
   пакет не собирает.
4. `makepkg -f --nodeps` в `install-system.sh` собирает с пропуском проверки
   зависимостей — это локальное удобство, а не воспроизводимая сборка.

## 4. Безопасность пакета

Текущее состояние (подтверждено `polkit/org.kde.niti.helper.policy`,
`10-plasma-niti.rules`, `helper/PROTOCOL.md`, `helper/src/main.rs`):

- **Авторизация**: политика polkit на `argv1` — чтение `auth_admin`/`yes`
  (`vpn.read`, `cert.read`, `trust.read` — `allow_active=yes`), запись
  `auth_admin_keep`. Правила `10-plasma-niti.rules` открывают беспарольный
  доступ к `org.freedesktop.network1.*`, `resolve1.*`, `iwd.*`,
  `NetworkManager.*` и управлению только сетевыми юнитами
  (`systemd-networkd.service`, `systemd-resolved.service`, `iwd.service`,
  `NetworkManager.service`, `strongswan.service`) для членов `wheel`/`sudo`.
  Обоснование в комментарии правил: blanket `manage-units` равен root, т.к.
  любой юнит запускает произвольный исполняемый файл.
- **Секреты**: helper не пишет секреты в stdout/stderr/argv/журнал; секрет
  приходит только в `payload` (stdin) и живёт в памяти процесса; пароли
  OpenSSL передаются файловым дескриптором, не argv; файлы ключей/паролей —
  `0600`, `O_CREAT|O_EXCL` во временном каталоге, затем `rename`. VPN-профиль
  хранит ссылку на `cert_id`/`ca_id` (sha256), не абсолютный путь к ключу.
  `eap_secret` принимается только в `save`, в ответах отсутствует.
- **Идентификаторы**: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; пути не принимаются
  от клиента — вычисляются из проверенного id по `paths.rs`.

Целевые требования безопасности для пакетирования (к реализации, не
существующие сегодня): изоляция сторонних провайдеров, аудит операций с
сертификатами, восстановление после сбоя, разделение User Secrets (oo7/KWallet/
GNOME Keyring) и System Secrets (systemd credentials/TPM) без извлечения
закрытых ключей из защищённого хранилища, отсутствие секретов в argv/окружении/
журналах на всех уровнях, polkit на каждой чувствительной D-Bus-операции.

## 5. Обновления и uninstall

Текущее:

- Версия и changelog при выпуске берутся из `PKGBUILD` (`pkgver`) и
  `.github/scripts/generate-changelog.sh` (режимы `stable`/`staging`); тег
  `v${VERSION}` и GitHub Release создаются в CI. `staging` добавляет
  `-staging.N` от последнего стабильного тега.
- `plasma-niti.install`: `post_install`/`post_upgrade` только печатают
  инструкцию перезапустить `plasma-plasmashell.service`.
- `uninstall.sh` — пользовательский деинсталлятор plasmoid
  (`org.kde.plasma.networkd`), чистит `.mo` и возвращает `plasma-nm` в конфиг
  трея. Системный пакет удаляется `pacman -R plasma-niti`.

Целевое (требует реализации): миграции `/var/lib/niti/migrations/` с
версионированным состоянием и rollback (§9), uninstall обязан снимать systemd-
юниты, D-Bus-сервисы и polkit-политику целевого пакета, возвращать
`plasma-nm`/NetworkManager как управляющий backend интерфейса, не оставлять
`/etc/niti/providers.d` и `/run/niti/providers` активным. **Ни одна из этих
процедур не существует** — это приёмка M10, не текущая документация.

## 6. Совместимость с Plasma (текущие ограничения)

- Плазмоид регистрируется под ID `org.kde.plasma.networkmanagement`
  (`package/metadata.json`, `install.sh`), переводы — под тем же именем; в
  `build-translations.sh` и `PKGBUILD` `networkmanagement.mo` дополнительно
  копируется как `networkd.mo` (alias для legacy networkd ID).
- `uninstall.sh` оперирует ID `org.kde.plasma.networkd` — **расхождение ID
  между install и uninstall** (см. §7).
- Плазма кэширует QML в памяти: после установки/снятия нужен
  `plasmashell --replace &` (README, `install.sh`, `uninstall.sh`).
- `conflicts=('plasma-nm')`: одновременно `plasma-niti` и официальный
  `plasma-nm` стоять не могут; возврат к upstream — `sudo pacman -S plasma-nm`.
- KCM ставятся в `plasma/kcms/systemsettings` (Qt6/KF6) — требуют Plasma 6 /
  KF6; сборка жёстко привязана к путям `/usr/lib/qt6`, `/usr/lib/kf6`,
  `kcmdesktopfilegenerator`.
- Целевой Plasma-клиент (M2: Plasmoid и KCM на D-Bus, Kirigami) — направление;
  текущие KCM не используют D-Bus-контракт и работают с Python-backend напрямую.

## 7. Известные пробелы реализации / блокеры выпуска

Это открытая работа в коде, а не выполненные изменения документации.
Статусы — по словарю в `DEVELOPMENT.md` §0.

1. **`uninstall.sh` удаляет не тот plasmoid.** `install.sh` ставит
   `org.kde.plasma.networkmanagement`; `uninstall.sh` удаляет
   `org.kde.plasma.networkd` (`PLUGIN_ID="org.kde.plasma.networkd"`) и чистит
   `plasma_applet_org.kde.plasma.networkd.mo`. После `install.sh`+`uninstall.sh`
   пользовательский plasmoid остаётся на месте. Привести ID в `uninstall.sh` к
   `org.kde.plasma.networkmanagement` (и соответствующим `.mo`).
2. **Тесты helper требуют восстановленных фикстур.** `helper/src/cert.rs:496,497`
   ссылаются `include_str!("../tests/fixtures/ca.pem")` и
   `../tests/fixtures/client.pem` (compile-time); `helper/src/vpn.rs:433`
   копирует `helper/tests/fixtures/niti-sample.conf` во время выполнения теста.
   Все три файла восстановлены байт-в-байт из коммита `82fceb8` и присутствуют
   в дереве, поэтому `cargo test --locked --manifest-path helper/Cargo.toml` собирается и
   проходит локально (37 passed / 0 failed, `TESTING.md` §1.2.1). Фикстуры —
   часть пакета исходников: их удаление или правка тестов ради сокрытия разрыва
   возвращает невоспроизводимость базиса.
3. **CI не собирает пакет и ещё не прогонял тесты.** `release.yml`/
   `staging-release.yml` собирают только tarball и тег; нет шага `cargo build
   --release --locked`, `makepkg` с проверкой зависимостей и установки в чистое
   окружение. Добавленный `test.yml` запускает `cargo test` для helper, но
   GitHub Actions его ещё ни разу не выполнял. Release notes не должны
   утверждать «test run» без прогона.
4. **`PKGBUILD` `makedepends` не полон для фактической сборки**: `g++`,
   `moc`/`rcc`/`kcmdesktopfilegenerator` (из `qt6-tools`/`kcmutils`), `msgfmt`
   (`gettext`) требуются скриптами `build-kcm.sh`/`build-translations.sh`, но
   часть присутствует неявно. Перечислить явно, иначе `makepkg` без них упадёт
   (в `install-system.sh` стоит `--nodeps`, что маскирует проблему).
5. **`PKGBUILD` `source` — git URL удалённого `main`.** `source=("git+https://
   github.com/fakelog/plasma-niti.git#branch=main")`: `makepkg` клонирует
   **удалённую ветку `main`**, а не произвольные правки рабочего дерева.
   Локальные незакоммиченные/не запушенные изменения в сборку не попадают; для
   воспроизводимого выпуска нужен тег/коммит в origin (или правка `source` на
   локальный путь). Ограничение пакетирования, не дефект кода; здесь
   документировано, `PKGBUILD` не меняется.

Старое «расхождение polkit» закрыто: `helper/PROTOCOL.md`,
`polkit/org.kde.niti.helper.policy` и `helper/src/main.rs::dispatch`
согласованы на шести действиях (`vpn`/`vpn-read`/`cert`/`cert-read`/`trust`/
`trust-read`), read-группы с `allow_active=yes`; `package/contents/scripts/backend.py`
вызывает `vpn-read`/`cert-read`/`trust-read` для чтения. Отдельное JS-правило
`10-plasma-niti.rules` для read-действий не требуется и не должно добавляться —
их `allow_active` уже задан политикой. JS-правило открывает только сетевые
действия systemd/NetworkManager/iwd (не действия helper) — это намеренное
разделение, а не пробел.

## 8. Чек-лист сопровождающего (кратко)

1. Изменил код → пересобрал артефакт → `./build-translations.sh` при смене
   строк → локально `./install.sh` или `./install-system.sh`.
2. Перед release: `pkgver`/`pkgrel` и `.SRCINFO` синхронны; `PKGBUILD`
   `source`/`sha256sums` актуальны.
3. Проверить совпадение пути polkit (`/usr/lib/niti/niti-helper`) и
   установленного бинарника; `argv1` в политике = группы в `main.rs`.
4. Не коммитить `kcm/*.so`, `kcm/moc_*`, `kcm/qrc_*`, `kcm/*.desktop`,
   `pkg/`, `src/`, `*.pkg.tar.*`, `.upstream/` (в `.gitignore`).
5. Не создавать `Cargo.toml` workspace и каталоги `crates/`, `providers/`,
   `systemd/`, `dbus/`, `packaging/`, `tests/` до реальной функциональности
   (roadmap M1–M10) — [целевая карта](../architecture/TARGET.md), не текущая
   структура.
6. `docs/development/*` — единственный источник о процессе разработки; не
   дублировать в `docs/README.md` (он перечисляет разделы, не процедуру).
