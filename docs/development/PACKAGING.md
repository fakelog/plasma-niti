# Пакетирование Niti

Документ разделяет **текущее пакетирование Arch (`plasma-niti`)** — артефакты,
пути, скрипты, которые реально есть в репозитории, — и **целевую раскладку
systemd/dbus/провайдеров** из согласованной цели, которая требует реализации.
Он не утверждает, что целевые пакеты существуют.

Статусы формулировок — по словарю в [DEVELOPMENT.md](DEVELOPMENT.md#0-статусы-этого-документа):
«текущее (подтверждено)» / «отсутствует» / «целевое (требует реализации)» /
«не утверждается». Для команд: если шаг не перечислен в §1.3 как текущий — он
относится к целевой стратегии, а не к рабочему процессу.

Проверки пакетирования ограничены сборкой и проверкой содержимого артефакта
без установки. Проверки установленного пакета, обновления и удаления не
проводятся (см. [границы проверок](TESTING.md)); будущие изолированные проверки
на подготовленном дереве — §9.

Рецепт `PKGBUILD` собирает Sfera через `sfera/Makefile` и размещает KCM
в Параметрах системы, без входа в меню приложений. Он включает личный
D-Bus-брокер и [машинный каталог](../api/SFERA_MACHINE_CERTIFICATES.md):
systemd запускает `sfera-machine-certificates` от `sfera-machine` без root,
а tmpfiles описывает два приватных каталога `0700`. Для контура Sfera
рецепт добавляет `dbus`, `glib2`, `libsecret`, `sqlite` и сборочную
зависимость `glib2-devel`; активация машинного сервиса требует systemd.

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
| `niti-helper` (M0 контур; M1 база lib) | `/usr/lib/niti/niti-helper` | собирается из `helper/Cargo.toml` (bin + lib `niti_helper`) в `${srcdir}/target` |
| `niti-daemon` (M1) | `/usr/lib/niti/niti-daemon` | `cargo build --release --locked --workspace`, `systemd/niti-daemon.service` → юнит; `dbus/org.niti.v1.service` + `dbus/org.niti.v1.conf` |
| `niti-system-agent` (M1) | `/usr/lib/niti/niti-system-agent` | `systemd/niti-system-agent.service` → юнит; `dbus/org.niti.SystemAgent.service` + `dbus/org.niti.SystemAgent.conf` |
| Перевод `tr` `.mo` | `/usr/share/locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.networkmanagement.mo` | имя пакета `networkmanagement`, а не `networkd` |
| Политика polkit M0 (переходная) | `/usr/share/polkit-1/actions/org.kde.niti.helper.policy` | actions `vpn`, `vpn.read`, `cert`, `cert.read`, `trust`, `trust.read` (argv1-группы helper) |
| Политика polkit M1 (текущая граница API) | `/usr/share/polkit-1/actions/org.niti.v1.policy` | 12 действий `org.niti.v1.*` по операции; записи `auth_admin_keep`, чтения без polkit, `owner` `unix-user:niti`; проверка `crates/niti-daemon/tests/polkit_live.rs` (`#[ignore]`, без песочницы пропускается) |
| Правила polkit | `/usr/share/polkit-1/rules.d/10-plasma-niti.rules` | беспарольный доступ к сетевым действиям systemd/NetworkManager/iwd для `wheel`/`sudo` (не действия helper/демона) |
| systemd-юниты M1 | `/usr/lib/systemd/system/niti-daemon.service`, `/usr/lib/systemd/system/niti-system-agent.service` | `Type=dbus`, `BusName=org.niti.v1` / `org.niti.SystemAgent`, `User=niti` (демон), `StateDirectory=niti/state`; `sysusers.d/niti.conf` (пользователь/группа `niti`) |
| D-Bus M1 | `/usr/share/dbus-1/system.d/org.niti.v1.conf`, `org.niti.SystemAgent.conf`; `/usr/share/dbus-1/system-services/org.niti.v1.service`, `org.niti.SystemAgent.service` | политика: daemon владеет `org.niti.v1`, клиенты могут вызывать; агент владеет `org.niti.SystemAgent` |
| `LICENSE` | `/usr/share/licenses/plasma-niti/LICENSE` | — |

Критичные пути polkit и D-Bus, которые **обязаны совпадать** с бинарём и кодом:

- M0 политика (переходная): `org.freedesktop.policykit.exec.path=/usr/lib/niti/niti-helper`,
  `exec.argv1` = `vpn` / `vpn-read` / `cert` / `cert-read` / `trust` / `trust-read`.
- helper принимает argv1 из фиксированного списка: `vpn`, `vpn-read`, `cert`,
  `cert-read`, `trust`, `trust-read` (см. `helper/src/main.rs` `dispatch`).
  Любой другой аргумент — ошибка. Расхождение пути в политике и установленного
  бинарника ломает авторизацию молча (pkexec не найдёт файл). Путь сверяется с
  содержимым артефакта без установки. Агент M1 собственного пути не добавляет:
  он вызывается демоном по D-Bus (`org.niti.SystemAgent1.Execute`), авторизация —
  UID демона (плюс шина-системная), не pkexec.
- M1 граница (текущая для API, не pkexec): демон авторизует вызовы действием
  метода (`org.niti.v1.*`, 12 действий в `/usr/share/polkit-1/actions/org.niti.v1.policy`,
  чтения без polkit, `owner` `unix-user:niti` — по адресу `systemd/niti-daemon.service`
  `User=niti`); агент — UID вызывающего. Пути/имена юнитов, сервисов и conf
  (`systemd/`, `dbus/`, `polkit/org.niti.v1.policy`) обязаны совпадать с
  установленными файлами; расхождение — молчаливый отказ на шине. Авторизация на
  приватной шине проверяется заглушкой (`Authorizer::mock`), не `polkitd`;
  `crates/niti-daemon/tests/polkit_live.rs` (12 действий, fail-closed) помечен
  `#[ignore]` и в обычном прогоне не выполняется. Совпадение файлов пакета
  тестом не проверяется — целевая проверка в §9.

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

Тестовый workflow (`.github/workflows/test.yml`) содержит jobs `helper`
(`cargo test --locked --manifest-path helper/Cargo.toml`) и `workspace`
(`cargo test --locked --workspace`) на `push`, `pull_request` и `workflow_dispatch`;
он **ещё ни разу не выполнялся в GitHub Actions** — выполненного run нет, «тесты
проходят в CI» не утверждается. Локальные результаты — **историческая запись**
(не CI, дерево ими не перепроверяется): helper 37/0 (M0-базис), workspace 188/0;
live-polkit — отдельный `#[ignore]`-тест (12 действий, пропуск без песочницы), в
прогон 188 не входит; тот же 188/0 на чистом добавляемом снапшоте.
Пакет CI по-прежнему не собирает и `makepkg` не запускался: `release.yml` и
`staging-release.yml` — только вручную (`workflow_dispatch`), тегируют версию из
`PKGBUILD`, генерируют changelog, пакуют source tarball
(`plasma-niti-v${VERSION}.tar.gz`, исключая `*.pkg.tar.zst`, `kcm/*.so`,
`kcm/*.desktop`, `moc_*`, `qrc_*`) и публикуют GitHub Release/AUR
(`.github/scripts/aur-release.sh`, контейнер `archlinux:latest`; `-staging.N` +
`prerelease: true` у staging). Ни `cargo build --release --locked --workspace`,
ни `makepkg` с проверкой зависимостей и установки в чистое окружение в CI нет —
«пакет собирается» в release notes остаётся артефактом публикации, не прогоном.

### 1.5 Зависимости (текущие, из `PKGBUILD`)

Сборка: `git`, `cargo`, `qt6-base`, `kcmutils`, `kcoreaddons`, `ki18n`,
`gettext` (M0; M1 фактически требует `cargo build --release --locked --workspace`
и systemd/dbus/polkit файлы — полнота makedepends для M1 не проверена `makepkg`,
§7.4). Runtime: `libplasma`, `kcmutils`, `kirigami`, `kirigami-addons`, `python`,
`p11-kit`, `openssl`, `polkit` (M1: демон/агент и 12 действий
`org.niti.v1.policy` — polkit в `depends`). Опционально: `strongswan`,
`networkmanager`, `systemd`, `iwd`, `wpa_supplicant`. `python`/`p11-kit` в
`depends` отражают текущий M0 Python-backend и p11-kit trust; M1-стек —
Rust-first (демон/агент/SQLite) без Python в новом контуре, M0-контур остаётся
до снятия звеньев (см. [TARGET.md](../architecture/TARGET.md)).

## 2. Раскладка: M1 (текущая — принята по локальным проверкам) и целевая (ТРЕБУЕТ РЕАЛИЗАЦИИ)

[Целевая архитектура](../architecture/TARGET.md) фиксирует раскладку, к которой
пакетирование обязано прийти. Существующее M1 (принятое по локальным проверкам — ревью M1
закрыто; `[stable]` не ставится) уже ставится `PKGBUILD`:
`/usr/lib/niti/{niti-daemon,niti-system-agent}` (bin workspace), systemd-юниты
`niti-daemon.service`/`niti-system-agent.service` + sysusers `niti.conf`,
`dbus/org.niti.v1.conf`, `org.niti.v1.service`, `org.niti.SystemAgent.conf`/`.service`,
`polkit/org.niti.v1.policy` (12 действий) + переходная `polkit/org.kde.niti.helper.policy`,
`crates/*/Cargo.toml` workspace (сборка `cargo build --release --locked --workspace`,
тесты `cargo test --workspace --locked` 188/0 — исторический локальный прогон,
live-polkit — отдельный `#[ignore]`-тест;
GitHub Actions/makepkg не запускались — §1.4). Целевая раскладка ниже — что
осталось реализовать (M2+/M3+/M5/M6/M9/M10), не описание существующих файлов.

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

- M1 (текущее; принятое по локальным проверкам): `systemd/niti-daemon.service` — `Type=dbus`,
  `BusName=org.niti.v1`, `User=niti`, `Group=niti`, `StateDirectory=niti/state`,
  `Environment=NITI_STATE_DIR=/var/lib/niti/state`, `Restart=on-failure`,
  `NoNewPrivileges=yes`; `systemd/niti-system-agent.service` — `Type=dbus`,
  `BusName=org.niti.SystemAgent`, `Environment=NITI_DAEMON_USER=niti`,
  `NITI_SESSION_BUS=0`; `systemd/niti.conf` (sysusers: пользователь/группа
  `niti`). `plasma-niti.install` по-прежнему подсказывает только
  `systemctl --user restart plasma-plasmashell.service` (M0 UI).
- Требование цели (остаётся): демон — не один root-процесс — выполнено в M1
  формой (непривилегированный `niti-daemon` + привилегированный
  `niti-system-agent` с UID-авторизацией, без pkexec); Credential Broker —
  целевая часть (M3/M5). Целевые юниты за пределами M1 (`niti-daemon` как unit
  уже есть; прочие — `/run/niti/providers`, пользовательские юниты M2+) — по
  воротам этапов.

### 2.2 D-Bus

- M1 (текущее; принятое по локальным проверкам): versioned public D-Bus API существует —
  `org.niti.v1` на `/org/niti/v1` (`crates/niti-daemon`, `GetVersion`:
  `api: "org.niti.v1"`, `milestone: "M1"`, `provider_contract: "org.niti.provider.v1"`),
  события (журнал `CommittedEvent` → сигналы `org.niti.v1.Connection`), polkit по
  операции (12 действий `org.niti.v1.*`, чтения без polkit). Плазмоид/KCM остаются
  на M0-пути (`backend.py` + `pkexec`) — публичного D-Bus UI-клиента нет (M2).
- Переходный M0-контур: helper-протокол stdin/stdout JSON (`helper/PROTOCOL.md`),
  не D-Bus. D-Bus contract tests: M1 поверхность покрыта
  `crates/niti-daemon/tests/{dbus_integration_tests,connect_regression,polkit_live}.rs`
  (M1 принят по локальным проверкам; полная матрица приёмки M1 — `MILESTONES.md` §2);
  на приватной шине авторизация подменена заглушкой `Authorizer::mock`, `polkit_live`
  помечен `#[ignore]`; точный ответ `GetVersion` и полные имена ошибок не проверяются
  (`TESTING.md` §2.3, §2.9); целевые уровни/провайдерские контракты — M2+/M5.

### 2.3 Провайдеры и layout

- M1 (текущее; принятое по локальным проверкам): workspace уже не «плоский форк без границ» —
  корневой `Cargo.toml` + `crates/niti-core` (SQLite-состояние, типы/API/клиент
  агента), `crates/niti-daemon`, `crates/niti-system-agent`, `helper` (lib+bin);
  `systemd/`, `dbus/`, `polkit/org.niti.v1.policy` существуют. Правило §10
  остаётся: не создавать отдельный crate на подсистему раньше реальной
  функциональности (`niti-daemon`/`niti-system-agent`/`niti-core` оправдываются
  M1-функцией; `niti-api`/`niti-client`/провайдеры — целевые).
- Целевое: `providers/{network,vpn,credentials,secrets}/`,
  `clients/plasma/{applet,kcm-network,kcm-vpn,kcm-certificates}/`,
  `sdk/`, `packaging/`, `tests/{unit,integration,compatibility,e2e}/` —
  карта цели (§10), не существующие каталоги.

## 3. Что НЕ утверждается (честный статус)

1. Целевые пакеты `niti-daemon`, `niti-system-agent`, провайдеры как
   отдельные пакеты не существуют; M1-файлы в дереве есть (принятые по локальным проверкам, ревью закрыто):
   `/usr/lib/niti/{niti-daemon,niti-system-agent}` ставит текущий `PKGBUILD`,
   `systemd/{niti-daemon,niti-system-agent}.service` + `niti.conf`,
   `dbus/org.niti.v1.{conf,service}`, `dbus/org.nifi.SystemAgent.conf` +
   `.service`, `polkit/org.niti.v1.policy` (12 действий) + переходная
   `polkit/org.kde.niti.helper.policy`. Доказательство того, что пакет
   собирается (`makepkg`) и юниты/сервисы/конфы корректно устанавливаются —
   не выполнялось: `makepkg` и GitHub Actions не запускались. «Ни одного
   `.service`/`dbus/`/`systemd/` в дереве» — больше неверно (M1); верно для
   целевой раскладки `/etc/niti`, `/var/lib/niti/{profiles,credentials,
   migrations}`, `/run/niti/providers`, `/usr/share/niti` — их нет.
2. Реестр `provides=('plasma-nm' 'plasma-nm-networkd')` и
   `conflicts=('plasma-nm')` — текущее поведение пакета плазмоида, а не
   заявление о совместимости целевой платформы с `plasma-nm`.
3. AUR-публикация `release.yml` существует как шаг CI; корректность AUR-пакета
   и его работа на чужой машине не проверяются тестами репозитория. Тестовый
   workflow `test.yml` (jobs `helper` + `workspace`, `cargo test --locked`) и
   `makepkg` не выполнялись ни разу: «тесты проходят в CI» и «пакет
   собирается» не утверждаются. Записанные прогоны относятся только к M0/M1
   (локально, историческая запись: helper 37/0 —
   M0-базис; workspace 188/0, live-polkit — отдельный `#[ignore]`-тест; тот же
   188/0 на чистом добавляемом
   снапшоте; ревью M1 закрыто (финальный approve, open findings нет) — M1 принят по локальным проверкам, §1.4).
4. `makepkg -f --nodeps` в `install-system.sh` — локальное удобство с
   пропуском проверки зависимостей, а не воспроизводимая сборка; `makepkg`
   не запускался (M1-проверки — §1.4, `MILESTONES.md` §2 M1).

## 4. Безопасность пакета

Текущее состояние подтверждено: M0-контур (`polkit/org.kde.niti.helper.policy`,
`10-plasma-niti.rules`, `helper/PROTOCOL.md`, `helper/src/main.rs`) —
переходная граница звена 6 `TRANSITION.md`; M1-контур (текущая граница API,
принятая (локальные проверки; ревью M1 закрыто) — `polkit/org.niti.v1.policy`, `crates/niti-daemon/src/authorization.rs`,
`crates/niti-system-agent/src/service.rs`, live-тест `crates/niti-daemon/tests/polkit_live.rs`.

- **Авторизация M0 (переходная)**: одна политика polkit на `argv1` — чтение
  `auth_admin`/`yes` (`vpn.read`/`cert.read`/`trust.read` — `allow_active=yes`),
  запись `auth_admin_keep`. `10-plasma-niti.rules` — беспарольный доступ только к
  сетевым префиксам `org.freedesktop.network1.*`/`resolve1.*`/`iwd.*`/
  `NetworkManager.*` и управлению только 5 сетевыми юнитами
  (`systemd-networkd.service`, `systemd-resolved.service`, `iwd.service`,
  `NetworkManager.service`, `strongswan.service`) для `wheel`/`sudo`; blanket
  `manage-units` равен root (любой юнит запускает произвольный исполняемый
  файл) — обоснование в комментарии правил. Снятие границы — ворота M5
  (`TRANSITION.md` §9.3).
- **Авторизация M1 (текущая для API)**: polkit по операции — 12 действий
  `org.niti.v1.*` (`polkit/org.niti.v1.policy`: записи `auth_admin_keep`,
  чтения без polkit, `owner`-аннотация `unix-user:niti` — демон авторизует
  вызовы как `User=niti` из `systemd/niti-daemon.service`); неизвестное действие
  fail-closed (live-тест 12 действий, `#[ignore]`: в обычном прогоне не
  выполняется, на приватной шине решение выдаёт заглушка). `niti-system-agent` — не polkit:
  авторизация UID демона на шине (только `vpn`/`vpn-read`/`cert-read`/`trust-read`;
  запись `cert`/`trust` и секретные поля отвергаются до обработчика — M3 не
  реализован и не доступен через агента даже для UID демона).
- **Секреты**: M0 — helper не пишет секреты в stdout/stderr/argv/журнал, секрет
  только в `payload` (stdin) и памяти процесса, пароли OpenSSL — файловым
  дескриптором не argv, ключевые файлы `0600` `O_CREAT|O_EXCL`+rename; VPN-профиль
  хранит ссылку `cert_id`/`ca_id` (sha256), не путь к ключу; `eap_secret` только
  в `save`, в ответах отсутствует. M1: демон не переносит секрет (агент
  принимает структурированные команды без секретных полей; события —
  идентификаторы без секретов `CommittedEvent`); `NITI_SECRET_B64` M0-контура
  остаётся переходным исключением K-1/A-1 (снятие M4), не соответствие запрету.
- **Идентификаторы**: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; сертификат
  `sha256:`+64 hex; пути не от клиента — вычисляются из проверенного id
  (`helper/src/paths.rs`); M1: те же правила в `crates/niti-core/src/types.rs`
  (`Profile::validate`: `ProfileId`/`CredentialId`), валидация до вызова агента.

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

Целевое (требует реализации; M1-файлы уже ставятся `PKGBUILD`, но процедуры
снятия не существует): uninstall целевого пакета обязан снимать systemd-юниты
`niti-daemon.service`/`niti-system-agent.service`, D-Bus-сервисы/conf
(`org.niti.v1`, `org.niti.SystemAgent`), polkit-политику `org.niti.v1.policy`
(и переходную `org.kde.niti.helper.policy` до снятия M5), не оставлять
`/usr/lib/niti/{niti-daemon,niti-system-agent}` активными, возвращать
`plasma-nm`/NetworkManager управляющим backend интерфейса; миграции
`/var/lib/niti/migrations/` версионированы с rollback (§9/M10). **Ни одна из
этих процедур не существует** — текущая M1-раскладка ставится `package()`
(§1.2), но uninstall/deinstall-шаги не реализованы и `makepkg` не запускался;
это приёмка M10, не текущая документация (`MILESTONES.md` §2 M10).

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
4. **M1-проверки не выполнялись в CI/`makepkg`.** `cargo test --workspace
   --locked` — 188/0 в историческом локальном прогоне (live-polkit — отдельный
   `#[ignore]`-тест), тот же результат на
   чистом добавляемом снапшоте; `.github/workflows/test.yml` (jobs `helper`,
   `workspace`) добавлен, но без единого run; `makepkg` не запускался — «пакет
   собирается» не утверждается (§3.3–3.4, `MILESTONES.md` §2 M1). Ревью M1
   закрыто (финальный approve, open findings нет); `[stable]` не ставится.
5. **`PKGBUILD` `makedepends` не полон для фактической сборки**: `g++`,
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
   строк → проверить содержимое артефакта без запуска установки.
2. Перед release: `pkgver`/`pkgrel` и `.SRCINFO` синхронны; `PKGBUILD`
   `source`/`sha256sums` актуальны.
3. Сверить путь polkit (`/usr/lib/niti/niti-helper`) с содержимым артефакта;
   сверить `argv1` в политике с группами в `main.rs`.
4. Не коммитить `kcm/*.so`, `kcm/moc_*`, `kcm/qrc_*`, `kcm/*.desktop`,
   `pkg/`, `src/`, `*.pkg.tar.*`, `.upstream/` (в `.gitignore`).
5. M1 уже создал workspace и каталоги: корневой `Cargo.toml` + `crates/niti-core`,
   `crates/niti-daemon`, `crates/niti-system-agent`, `helper` (lib `niti_helper` +
   bin), `systemd/`, `dbus/`, `polkit/org.niti.v1.policy`. Целевая карта за
   пределами M1 (новые crates `niti-api`/`niti-client`/`niti-cli`, провайдеры,
   `clients/plasma/`, `sdk/`, `packaging/`, `tests/{unit,integration,
   compatibility,e2e}/`) не создавать раньше реальной функциональности (M2+/
   M3+/M5/M6/M9/M10) — это карта цели (`../architecture/TARGET.md` §10), не
   текущая структура.

## 9. Проверки пакетирования по этапам (будущие изолированные)

Это целевые проверки на подготовленном дереве пакета в рабочей копии или
`/tmp`. Они не устанавливают пакет, не запускают реальные службы и не
подтверждают совместимость с живой системой. Остальные сценарии описаны
в [TESTING.md](TESTING.md) §2.9.

- **M3 — упакованная идентичность исполнителя доверия и права выходов.**
  В подготовленном дереве проверяются фактические владелец (UID/группа) и права
  бинаря исполнителя, его юнита, D-Bus-политики и polkit-действий, а также
  права целевого вывода доверия и backend-разрешения (ADR 0009 п. 7). Права не
  предполагаются: `User=niti` в `systemd/niti-daemon.service` — идентичность
  демона, а не исполнителя, и проверкой исполнителя не является
  ([MILESTONES.md](../roadmap/MILESTONES.md#m3--credential-framework),
  [ADR 0009](../adr/0009-system-trust-store-provider.md)).
- **M3/M5 — снятие старых grants.** В дереве пакета не остаётся polkit-действий
  и точек входа для уже выведенных групп: сертификатов и доверия после M3,
  VPN после M5. Проверка состава пакета дополняет проверку операций на
  приватной шине, но не заменяет её.
- **M9 — пример на клиентском SDK вне дерева.** Пример собирается вне дерева
  Niti по поставляемому SDK; проверяется, что пакет содержит только
  документированные заголовки/интерфейсы SDK и пример не требует внутренних
  путей репозитория ([MILESTONES.md](../roadmap/MILESTONES.md#m9--public-sdk)).
- **M10 — подготовленное дерево и откат БД.** Неразрушающая симуляция
  update/uninstall/восстановления владения на staged-дереве с заглушками (без
  установки в систему) и миграции БД на копии: применение, откат, прерывание,
  стабильность `sha256:` id. Проверяется отсутствие остаточных артефактов
  прежней версии, а не только успешный код возврата. Откат БД M10 отделён от
  переноса профилей M5: M5 отвечает за профили и handoff, M10 — за схему БД и
  процедуры пакета (§5,
  [MILESTONES.md](../roadmap/MILESTONES.md#m10--production-release)).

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
| `niti-helper` (M0 контур; M1 база lib) | `/usr/lib/niti/niti-helper` | собирается из `helper/Cargo.toml` (bin + lib `niti_helper`) в `${srcdir}/target` |
| `niti-daemon` (M1) | `/usr/lib/niti/niti-daemon` | `cargo build --release --locked --workspace`, `systemd/niti-daemon.service` → юнит; `dbus/org.niti.v1.service` + `dbus/org.niti.v1.conf` |
| `niti-system-agent` (M1) | `/usr/lib/niti/niti-system-agent` | `systemd/niti-system-agent.service` → юнит; `dbus/org.niti.SystemAgent.service` + `dbus/org.niti.SystemAgent.conf` |
| Перевод `tr` `.mo` | `/usr/share/locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.networkmanagement.mo` | имя пакета `networkmanagement`, а не `networkd` |
| Политика polkit M0 (переходная) | `/usr/share/polkit-1/actions/org.kde.niti.helper.policy` | actions `vpn`, `vpn.read`, `cert`, `cert.read`, `trust`, `trust.read` (argv1-группы helper) |
| Политика polkit M1 (текущая граница API) | `/usr/share/polkit-1/actions/org.niti.v1.policy` | 12 действий `org.niti.v1.*` по операции; записи `auth_admin_keep`, чтения без polkit, `owner` `unix-user:niti`; проверка `crates/niti-daemon/tests/polkit_live.rs` (`#[ignore]`, без песочницы пропускается) |
| Правила polkit | `/usr/share/polkit-1/rules.d/10-plasma-niti.rules` | беспарольный доступ к сетевым действиям systemd/NetworkManager/iwd для `wheel`/`sudo` (не действия helper/демона) |
| systemd-юниты M1 | `/usr/lib/systemd/system/niti-daemon.service`, `/usr/lib/systemd/system/niti-system-agent.service` | `Type=dbus`, `BusName=org.niti.v1` / `org.niti.SystemAgent`, `User=niti` (демон), `StateDirectory=niti/state`; `sysusers.d/niti.conf` (пользователь/группа `niti`) |
| D-Bus M1 | `/usr/share/dbus-1/system.d/org.niti.v1.conf`, `org.niti.SystemAgent.conf`; `/usr/share/dbus-1/system-services/org.niti.v1.service`, `org.niti.SystemAgent.service` | политика: daemon владеет `org.niti.v1`, клиенты могут вызывать; агент владеет `org.niti.SystemAgent` |
| `LICENSE` | `/usr/share/licenses/plasma-niti/LICENSE` | — |

Критичные пути polkit и D-Bus, которые **обязаны совпадать** с бинарём и кодом:

- M0 политика (переходная): `org.freedesktop.policykit.exec.path=/usr/lib/niti/niti-helper`,
  `exec.argv1` = `vpn` / `vpn-read` / `cert` / `cert-read` / `trust` / `trust-read`.
- helper принимает argv1 из фиксированного списка: `vpn`, `vpn-read`, `cert`,
  `cert-read`, `trust`, `trust-read` (см. `helper/src/main.rs` `dispatch`).
  Любой другой аргумент — ошибка. Расхождение пути в политике и установленного
  бинарника ломает авторизацию молча (pkexec не найдёт файл). Путь сверяется с
  содержимым артефакта без установки. Агент M1 собственного пути не добавляет:
  он вызывается демоном по D-Bus (`org.niti.SystemAgent1.Execute`), авторизация —
  UID демона (плюс шина-системная), не pkexec.
- M1 граница (текущая для API, не pkexec): демон авторизует вызовы действием
  метода (`org.niti.v1.*`, 12 действий в `/usr/share/polkit-1/actions/org.niti.v1.policy`,
  чтения без polkit, `owner` `unix-user:niti` — по адресу `systemd/niti-daemon.service`
  `User=niti`); агент — UID вызывающего. Пути/имена юнитов, сервисов и conf
  (`systemd/`, `dbus/`, `polkit/org.niti.v1.policy`) обязаны совпадать с
  установленными файлами; расхождение — молчаливый отказ на шине. Авторизация на
  приватной шине проверяется заглушкой (`Authorizer::mock`), не `polkitd`;
  `crates/niti-daemon/tests/polkit_live.rs` (12 действий, fail-closed) помечен
  `#[ignore]` и в обычном прогоне не выполняется. Совпадение файлов пакета
  тестом не проверяется — целевая проверка в §9.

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

Тестовый workflow (`.github/workflows/test.yml`) содержит jobs `helper`
(`cargo test --locked --manifest-path helper/Cargo.toml`) и `workspace`
(`cargo test --locked --workspace`) на `push`, `pull_request` и `workflow_dispatch`;
он **ещё ни разу не выполнялся в GitHub Actions** — выполненного run нет, «тесты
проходят в CI» не утверждается. Локальные результаты — **историческая запись**
(не CI, дерево ими не перепроверяется): helper 37/0 (M0-базис), workspace 188/0;
live-polkit — отдельный `#[ignore]`-тест (12 действий, пропуск без песочницы), в
прогон 188 не входит; тот же 188/0 на чистом добавляемом снапшоте.
Пакет CI по-прежнему не собирает и `makepkg` не запускался: `release.yml` и
`staging-release.yml` — только вручную (`workflow_dispatch`), тегируют версию из
`PKGBUILD`, генерируют changelog, пакуют source tarball
(`plasma-niti-v${VERSION}.tar.gz`, исключая `*.pkg.tar.zst`, `kcm/*.so`,
`kcm/*.desktop`, `moc_*`, `qrc_*`) и публикуют GitHub Release/AUR
(`.github/scripts/aur-release.sh`, контейнер `archlinux:latest`; `-staging.N` +
`prerelease: true` у staging). Ни `cargo build --release --locked --workspace`,
ни `makepkg` с проверкой зависимостей и установки в чистое окружение в CI нет —
«пакет собирается» в release notes остаётся артефактом публикации, не прогоном.

### 1.5 Зависимости (текущие, из `PKGBUILD`)

Сборка: `git`, `cargo`, `qt6-base`, `kcmutils`, `kcoreaddons`, `ki18n`,
`gettext` (M0; M1 фактически требует `cargo build --release --locked --workspace`
и systemd/dbus/polkit файлы — полнота makedepends для M1 не проверена `makepkg`,
§7.4). Runtime: `libplasma`, `kcmutils`, `kirigami`, `kirigami-addons`, `python`,
`p11-kit`, `openssl`, `polkit` (M1: демон/агент и 12 действий
`org.niti.v1.policy` — polkit в `depends`). Опционально: `strongswan`,
`networkmanager`, `systemd`, `iwd`, `wpa_supplicant`. `python`/`p11-kit` в
`depends` отражают текущий M0 Python-backend и p11-kit trust; M1-стек —
Rust-first (демон/агент/SQLite) без Python в новом контуре, M0-контур остаётся
до снятия звеньев (см. [TARGET.md](../architecture/TARGET.md)).

## 2. Раскладка: M1 (текущая — принята по локальным проверкам) и целевая (ТРЕБУЕТ РЕАЛИЗАЦИИ)

[Целевая архитектура](../architecture/TARGET.md) фиксирует раскладку, к которой
пакетирование обязано прийти. Существующее M1 (принятое по локальным проверкам — ревью M1
закрыто; `[stable]` не ставится) уже ставится `PKGBUILD`:
`/usr/lib/niti/{niti-daemon,niti-system-agent}` (bin workspace), systemd-юниты
`niti-daemon.service`/`niti-system-agent.service` + sysusers `niti.conf`,
`dbus/org.niti.v1.conf`, `org.niti.v1.service`, `org.niti.SystemAgent.conf`/`.service`,
`polkit/org.niti.v1.policy` (12 действий) + переходная `polkit/org.kde.niti.helper.policy`,
`crates/*/Cargo.toml` workspace (сборка `cargo build --release --locked --workspace`,
тесты `cargo test --workspace --locked` 188/0 — исторический локальный прогон,
live-polkit — отдельный `#[ignore]`-тест;
GitHub Actions/makepkg не запускались — §1.4). Целевая раскладка ниже — что
осталось реализовать (M2+/M3+/M5/M6/M9/M10), не описание существующих файлов.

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

- M1 (текущее; принятое по локальным проверкам): `systemd/niti-daemon.service` — `Type=dbus`,
  `BusName=org.niti.v1`, `User=niti`, `Group=niti`, `StateDirectory=niti/state`,
  `Environment=NITI_STATE_DIR=/var/lib/niti/state`, `Restart=on-failure`,
  `NoNewPrivileges=yes`; `systemd/niti-system-agent.service` — `Type=dbus`,
  `BusName=org.niti.SystemAgent`, `Environment=NITI_DAEMON_USER=niti`,
  `NITI_SESSION_BUS=0`; `systemd/niti.conf` (sysusers: пользователь/группа
  `niti`). `plasma-niti.install` по-прежнему подсказывает только
  `systemctl --user restart plasma-plasmashell.service` (M0 UI).
- Требование цели (остаётся): демон — не один root-процесс — выполнено в M1
  формой (непривилегированный `niti-daemon` + привилегированный
  `niti-system-agent` с UID-авторизацией, без pkexec); Credential Broker —
  целевая часть (M3/M5). Целевые юниты за пределами M1 (`niti-daemon` как unit
  уже есть; прочие — `/run/niti/providers`, пользовательские юниты M2+) — по
  воротам этапов.

### 2.2 D-Bus

- M1 (текущее; принятое по локальным проверкам): versioned public D-Bus API существует —
  `org.niti.v1` на `/org/niti/v1` (`crates/niti-daemon`, `GetVersion`:
  `api: "org.niti.v1"`, `milestone: "M1"`, `provider_contract: "org.niti.provider.v1"`),
  события (журнал `CommittedEvent` → сигналы `org.niti.v1.Connection`), polkit по
  операции (12 действий `org.niti.v1.*`, чтения без polkit). Плазмоид/KCM остаются
  на M0-пути (`backend.py` + `pkexec`) — публичного D-Bus UI-клиента нет (M2).
- Переходный M0-контур: helper-протокол stdin/stdout JSON (`helper/PROTOCOL.md`),
  не D-Bus. D-Bus contract tests: M1 поверхность покрыта
  `crates/niti-daemon/tests/{dbus_integration_tests,connect_regression,polkit_live}.rs`
  (M1 принят по локальным проверкам; полная матрица приёмки M1 — `MILESTONES.md` §2);
  на приватной шине авторизация подменена заглушкой `Authorizer::mock`, `polkit_live`
  помечен `#[ignore]`; точный ответ `GetVersion` и полные имена ошибок не проверяются
  (`TESTING.md` §2.3, §2.9); целевые уровни/провайдерские контракты — M2+/M5.

### 2.3 Провайдеры и layout

- M1 (текущее; принятое по локальным проверкам): workspace уже не «плоский форк без границ» —
  корневой `Cargo.toml` + `crates/niti-core` (SQLite-состояние, типы/API/клиент
  агента), `crates/niti-daemon`, `crates/niti-system-agent`, `helper` (lib+bin);
  `systemd/`, `dbus/`, `polkit/org.niti.v1.policy` существуют. Правило §10
  остаётся: не создавать отдельный crate на подсистему раньше реальной
  функциональности (`niti-daemon`/`niti-system-agent`/`niti-core` оправдываются
  M1-функцией; `niti-api`/`niti-client`/провайдеры — целевые).
- Целевое: `providers/{network,vpn,credentials,secrets}/`,
  `clients/plasma/{applet,kcm-network,kcm-vpn,kcm-certificates}/`,
  `sdk/`, `packaging/`, `tests/{unit,integration,compatibility,e2e}/` —
  карта цели (§10), не существующие каталоги.

## 3. Что НЕ утверждается (честный статус)

1. Целевые пакеты `niti-daemon`, `niti-system-agent`, провайдеры как
   отдельные пакеты не существуют; M1-файлы в дереве есть (принятые по локальным проверкам, ревью закрыто):
   `/usr/lib/niti/{niti-daemon,niti-system-agent}` ставит текущий `PKGBUILD`,
   `systemd/{niti-daemon,niti-system-agent}.service` + `niti.conf`,
   `dbus/org.niti.v1.{conf,service}`, `dbus/org.nifi.SystemAgent.conf` +
   `.service`, `polkit/org.niti.v1.policy` (12 действий) + переходная
   `polkit/org.kde.niti.helper.policy`. Доказательство того, что пакет
   собирается (`makepkg`) и юниты/сервисы/конфы корректно устанавливаются —
   не выполнялось: `makepkg` и GitHub Actions не запускались. «Ни одного
   `.service`/`dbus/`/`systemd/` в дереве» — больше неверно (M1); верно для
   целевой раскладки `/etc/niti`, `/var/lib/niti/{profiles,credentials,
   migrations}`, `/run/niti/providers`, `/usr/share/niti` — их нет.
2. Реестр `provides=('plasma-nm' 'plasma-nm-networkd')` и
   `conflicts=('plasma-nm')` — текущее поведение пакета плазмоида, а не
   заявление о совместимости целевой платформы с `plasma-nm`.
3. AUR-публикация `release.yml` существует как шаг CI; корректность AUR-пакета
   и его работа на чужой машине не проверяются тестами репозитория. Тестовый
   workflow `test.yml` (jobs `helper` + `workspace`, `cargo test --locked`) и
   `makepkg` не выполнялись ни разу: «тесты проходят в CI» и «пакет
   собирается» не утверждаются. Записанные прогоны относятся только к M0/M1
   (локально, историческая запись: helper 37/0 —
   M0-базис; workspace 188/0, live-polkit — отдельный `#[ignore]`-тест; тот же
   188/0 на чистом добавляемом
   снапшоте; ревью M1 закрыто (финальный approve, open findings нет) — M1 принят по локальным проверкам, §1.4).
4. `makepkg -f --nodeps` в `install-system.sh` — локальное удобство с
   пропуском проверки зависимостей, а не воспроизводимая сборка; `makepkg`
   не запускался (M1-проверки — §1.4, `MILESTONES.md` §2 M1).

## 4. Безопасность пакета

Текущее состояние подтверждено: M0-контур (`polkit/org.kde.niti.helper.policy`,
`10-plasma-niti.rules`, `helper/PROTOCOL.md`, `helper/src/main.rs`) —
переходная граница звена 6 `TRANSITION.md`; M1-контур (текущая граница API,
принятая (локальные проверки; ревью M1 закрыто) — `polkit/org.niti.v1.policy`, `crates/niti-daemon/src/authorization.rs`,
`crates/niti-system-agent/src/service.rs`, live-тест `crates/niti-daemon/tests/polkit_live.rs`.

- **Авторизация M0 (переходная)**: одна политика polkit на `argv1` — чтение
  `auth_admin`/`yes` (`vpn.read`/`cert.read`/`trust.read` — `allow_active=yes`),
  запись `auth_admin_keep`. `10-plasma-niti.rules` — беспарольный доступ только к
  сетевым префиксам `org.freedesktop.network1.*`/`resolve1.*`/`iwd.*`/
  `NetworkManager.*` и управлению только 5 сетевыми юнитами
  (`systemd-networkd.service`, `systemd-resolved.service`, `iwd.service`,
  `NetworkManager.service`, `strongswan.service`) для `wheel`/`sudo`; blanket
  `manage-units` равен root (любой юнит запускает произвольный исполняемый
  файл) — обоснование в комментарии правил. Снятие границы — ворота M5
  (`TRANSITION.md` §9.3).
- **Авторизация M1 (текущая для API)**: polkit по операции — 12 действий
  `org.niti.v1.*` (`polkit/org.niti.v1.policy`: записи `auth_admin_keep`,
  чтения без polkit, `owner`-аннотация `unix-user:niti` — демон авторизует
  вызовы как `User=niti` из `systemd/niti-daemon.service`); неизвестное действие
  fail-closed (live-тест 12 действий, `#[ignore]`: в обычном прогоне не
  выполняется, на приватной шине решение выдаёт заглушка). `niti-system-agent` — не polkit:
  авторизация UID демона на шине (только `vpn`/`vpn-read`/`cert-read`/`trust-read`;
  запись `cert`/`trust` и секретные поля отвергаются до обработчика — M3 не
  реализован и не доступен через агента даже для UID демона).
- **Секреты**: M0 — helper не пишет секреты в stdout/stderr/argv/журнал, секрет
  только в `payload` (stdin) и памяти процесса, пароли OpenSSL — файловым
  дескриптором не argv, ключевые файлы `0600` `O_CREAT|O_EXCL`+rename; VPN-профиль
  хранит ссылку `cert_id`/`ca_id` (sha256), не путь к ключу; `eap_secret` только
  в `save`, в ответах отсутствует. M1: демон не переносит секрет (агент
  принимает структурированные команды без секретных полей; события —
  идентификаторы без секретов `CommittedEvent`); `NITI_SECRET_B64` M0-контура
  остаётся переходным исключением K-1/A-1 (снятие M4), не соответствие запрету.
- **Идентификаторы**: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; сертификат
  `sha256:`+64 hex; пути не от клиента — вычисляются из проверенного id
  (`helper/src/paths.rs`); M1: те же правила в `crates/niti-core/src/types.rs`
  (`Profile::validate`: `ProfileId`/`CredentialId`), валидация до вызова агента.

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

Целевое (требует реализации; M1-файлы уже ставятся `PKGBUILD`, но процедуры
снятия не существует): uninstall целевого пакета обязан снимать systemd-юниты
`niti-daemon.service`/`niti-system-agent.service`, D-Bus-сервисы/conf
(`org.niti.v1`, `org.niti.SystemAgent`), polkit-политику `org.niti.v1.policy`
(и переходную `org.kde.niti.helper.policy` до снятия M5), не оставлять
`/usr/lib/niti/{niti-daemon,niti-system-agent}` активными, возвращать
`plasma-nm`/NetworkManager управляющим backend интерфейса; миграции
`/var/lib/niti/migrations/` версионированы с rollback (§9/M10). **Ни одна из
этих процедур не существует** — текущая M1-раскладка ставится `package()`
(§1.2), но uninstall/deinstall-шаги не реализованы и `makepkg` не запускался;
это приёмка M10, не текущая документация (`MILESTONES.md` §2 M10).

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
4. **M1-проверки не выполнялись в CI/`makepkg`.** `cargo test --workspace
   --locked` — 188/0 в историческом локальном прогоне (live-polkit — отдельный
   `#[ignore]`-тест), тот же результат на
   чистом добавляемом снапшоте; `.github/workflows/test.yml` (jobs `helper`,
   `workspace`) добавлен, но без единого run; `makepkg` не запускался — «пакет
   собирается» не утверждается (§3.3–3.4, `MILESTONES.md` §2 M1). Ревью M1
   закрыто (финальный approve, open findings нет); `[stable]` не ставится.
5. **`PKGBUILD` `makedepends` не полон для фактической сборки**: `g++`,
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
   строк → проверить содержимое артефакта без запуска установки.
2. Перед release: `pkgver`/`pkgrel` и `.SRCINFO` синхронны; `PKGBUILD`
   `source`/`sha256sums` актуальны.
3. Сверить путь polkit (`/usr/lib/niti/niti-helper`) с содержимым артефакта;
   сверить `argv1` в политике с группами в `main.rs`.
4. Не коммитить `kcm/*.so`, `kcm/moc_*`, `kcm/qrc_*`, `kcm/*.desktop`,
   `pkg/`, `src/`, `*.pkg.tar.*`, `.upstream/` (в `.gitignore`).
5. Не создавать `Cargo.toml` workspace и каталоги `crates/`, `providers/`,
   `systemd/`, `dbus/`, `packaging/`, `tests/` до реальной функциональности
   (roadmap M1–M10) — [целевая карта](../architecture/TARGET.md), не текущая
   структура.
6. `docs/development/*` — единственный источник о процессе разработки; не
   дублировать в `docs/README.md` (он перечисляет разделы, не процедуру).
