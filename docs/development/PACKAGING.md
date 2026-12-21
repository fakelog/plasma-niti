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

- `pkgname=plasma-niti`, `pkgver=0.1.0`, `pkgrel=4`, `GPL-3.0-or-later`,
  архитектуры `x86_64` и `aarch64`.
- `pkgdesc` называет проект drop-in заменой `plasma-nm` поверх
  `systemd-networkd` & `NetworkManager`.
- `provides=('plasma-nm' 'plasma-nm-networkd')`, `conflicts=('plasma-nm')`,
  `replaces=('plasma-nm-networkd')`. Установка пакета **заменяет** официальный
  `plasma-nm`; возврат — `sudo pacman -S plasma-nm` (транзакция снимет
  `plasma-niti` из-за `conflicts`).
- `source` в `PKGBUILD` и `.SRCINFO` задаёт полный Git ID (`#commit=`).
  Для загрузки этот коммит должен быть доступен в удалённом репозитории.
  `sha256sums=('SKIP')` — отдельная контрольная сумма архива не проверяется.

<a id="packaging-artifacts"></a>

### 1.2 Артефакты, которые ставит `package()`

| Артефакт | Куда ставится | Комментарий |
|---|---|---|
| Plasmoid `package/*` | `/usr/share/plasma/plasmoids/org.kde.plasma.networkmanagement/` | `__pycache__` вычищается, `backend.py` получает `+x` |
| `kcm/kcm_networkmanagement.so` | `/usr/lib/qt6/plugins/plasma/kcms/systemsettings/` | бинарный KCM для Networking |
| `kcm/kcm_networkmanagement.desktop` | `/usr/share/applications/` | вход System Settings |
| `niti-helper` (M0 контур; M1 база lib) | `/usr/lib/niti/niti-helper` | собирается из `helper/Cargo.toml` (bin + lib `niti_helper`) в `${srcdir}/target` |
| `niti-daemon` (M1) | `/usr/lib/niti/niti-daemon` | `cargo build --release --locked --workspace`, `systemd/niti-daemon.service` → юнит; `dbus/org.niti.v1.service` + `dbus/org.niti.v1.conf` |
| `niti-system-agent` (M1) | `/usr/lib/niti/niti-system-agent` | `systemd/niti-system-agent.service` → юнит; `dbus/org.niti.SystemAgent.service` + `dbus/org.niti.SystemAgent.conf` |
| `niti-network` (MED-23) | `/usr/lib/niti/niti-network` | Непривилегированный клиент из `crates/niti-daemon/src/bin/niti-network/main.rs`. Собирается в workspace, входит в `binaries` в `PKGBUILD`. Перед установкой оверлея `install.sh` проверяет наличие исполняемого файла. |
| `niti-trust-store` (M3, только чтение) | `/usr/lib/niti/niti-trust-store`; `/usr/lib/systemd/system/niti-trust-store.service`; `/usr/share/dbus-1/system.d/org.niti.TrustStore1.conf`; `/usr/share/dbus-1/system-services/org.niti.TrustStore1.service` | Отдельный бинарник из `crates/niti-system-agent/Cargo.toml`. Учётная запись `niti-trust` объявлена в `/usr/lib/sysusers.d/niti.conf`. |
| `niti-user-session` (MED-127, непривилегированный получатель сеанса) | `/usr/lib/niti/niti-user-session`; `/etc/xdg/autostart/org.niti.UserSecret1.desktop`; `/usr/share/dbus-1/system.d/org.niti.UserSecret1.conf` | Отдельный бинарник из `crates/niti-secrets/Cargo.toml` (`[[bin]] niti-user-session`; фича `secret-service` включается на `niti-secrets` — нужна только сеансовому брокеру `niti-user-session`, не демону — и не фичей демона). Собирается `_build_niti` с `--features trust-arch,niti-secrets/secret-service` (фича только для брокера; демон собирается тем же workspace-вызовом без потребности в ней); `_package_niti` ставит бинарник (0755), KDE XDG Autostart и политику шины. Запуск от непривилегированного пользователя сеанса, не root и без аргументов. |
| Системный брокер (MED-134) | `/usr/lib/niti/niti-machine-secret` (0755); `/usr/lib/systemd/system/niti-secret.service`; `/usr/lib/sysusers.d/niti-secret.conf`; `/usr/share/dbus-1/system.d/org.niti.MachineSecret1.conf`; `/usr/share/dbus-1/system-services/org.niti.MachineSecret1.service` | Отдельная учётная запись `niti-secret`, политика с отказом по умолчанию. Без привязок, секретов и сетевого потребителя машинного PSK. |
| Перевод `tr` `.mo` | `/usr/share/locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.networkmanagement.mo` | имя пакета `networkmanagement`; `plasma_applet_org.kde.plasma.networkd.mo` — только alias перевода, не ID установки/удаления |
| Политика polkit M0 (переходная) | `/usr/share/polkit-1/actions/org.kde.niti.helper.policy` | actions `vpn`, `vpn.read`, `cert`, `cert.read`, `trust`, `trust.read` (argv1-группы helper) |
| Политика polkit M1 (текущая граница API) | `/usr/share/polkit-1/actions/org.niti.v1.policy` | 15 действий `org.niti.v1.*` по операции; `credential.trust`, `connection.reconfigure`, `connection.transfer-ownership` и `diagnostics.read` — `auth_admin`, остальные записи — `auth_admin_keep`, прочие чтения `ListLinks`/`GetLink`/`GetCapabilities`/`GetConnectionState`/`ListProfiles`/`GetProfile`/`GetPolicy` polkit не авторизует; `GetEntries` авторизуется `org.niti.v1.diagnostics.read`, `ObserveVpn` отдельно требует поставляемое администратором `org.niti.v1.profile.observe` (не входит в 15 поставляемых), `owner` `unix-user:niti`; проверка `crates/niti-daemon/tests/polkit_live.rs` (15 действий, `#[ignore]`, без песочницы пропускается) |
| Правила polkit | `/usr/share/polkit-1/rules.d/10-plasma-niti.rules` | беспарольный доступ `wheel`/`sudo` к отдельным действиям systemd и NetworkManager (не действия helper/демона) |
| systemd-юниты M1 | `/usr/lib/systemd/system/niti-daemon.service`, `/usr/lib/systemd/system/niti-system-agent.service` | `Type=dbus`, `BusName=org.niti.v1` / `org.niti.SystemAgent`, `User=niti` (демон), `StateDirectory=niti/state`; `sysusers.d/niti.conf` (пользователь/группа `niti`) |
| D-Bus M1 | `/usr/share/dbus-1/system.d/org.niti.v1.conf`, `org.niti.SystemAgent.conf`; `/usr/share/dbus-1/system-services/org.niti.v1.service`, `org.niti.SystemAgent.service` | политика: daemon владеет `org.niti.v1`, клиенты могут вызывать; агент владеет `org.niti.SystemAgent` |
| `LICENSE` | `/usr/share/licenses/plasma-niti/LICENSE` | — |

Критичные пути polkit и D-Bus, которые **обязаны совпадать** с бинарём и кодом:

- Политика `org.freedesktop.policykit.exec.path=/usr/lib/niti/niti-helper`
  задаёт `exec.argv1` = `vpn` / `vpn-read` / `trust-dispatch`.
- Для JSON-запросов helper принимает `vpn`, `vpn-read` и только со сборкой
  `trust-arch` — `trust-dispatch`. Переходные `cert`, `cert-read`, `trust`,
  `trust-read` отключены в бинарнике; `kcm_certificates` не упаковывается.
  Любой другой аргумент — ошибка. Расхождение пути в политике и установленного
  бинарника ломает авторизацию молча (pkexec не найдёт файл). Путь сверяется с
  содержимым артефакта без установки. Агент M1 собственного пути не добавляет:
  он вызывается демоном по D-Bus (`org.niti.SystemAgent1.Execute`), авторизация —
  по UID демона на системной шине, не через pkexec.
  `org.niti.SystemAgent1.ReconfigureEthernet` — отдельный метод с той же
  проверкой UID, не группа `Execute`.
- Демон проверяет [действие polkit для операции](../security/AUTHORIZATION.md#12-действующая-polkit-политика-api).
  Аннотация `owner` со значением `unix-user:niti` соответствует `User=niti`
  в `systemd/niti-daemon.service`. Пути и имена юнитов, сервисов и конфигураций
  (`systemd/`, `dbus/`, `polkit/org.niti.v1.policy`) обязаны совпадать с
  установленными файлами; расхождение — молчаливый отказ на шине. Авторизация на
  приватной шине проверяется заглушкой (`Authorizer::mock`), не `polkitd`;
  тест `crates/niti-daemon/tests/polkit_live.rs` (15 действий, fail-closed) помечен
  `#[ignore]` и в обычном прогоне не выполняется. Совпадение файлов пакета
  тестом не проверяется — целевая проверка в §9.
- **Trust Store (M3)**: для `org.niti.TrustStore1` задана активация через
  `niti-trust-store.service` (`ExecStart=/usr/lib/niti/niti-trust-store`,
  `User=niti-trust`, `Group=niti-trust`). Имя принадлежит `niti-trust`.
  Политика шины разрешает демону `niti` только `ListManagedTrustCandidates`,
  `IsReady` и `GetTrustOutcome` на `/org/niti/TrustStore1`, интерфейс `org.niti.TrustStore1`. Исполнитель
  отдельно сверяет UID отправителя с UID демона и отказывает при ошибке.
  Это [чтение снимка](../api/PUBLIC_API.md#4-объекты-и-интерфейсы), а не
  право записи доверия по [ADR 0009](https://linear.app/medusium/document/adr-0009-provajder-sistemnogo-hranilisha-doveriya-eb16c0c1e2d0).
  По [ADR 0013](https://linear.app/medusium/document/adr-0013-razovoe-povyshenie-prav-dlya-zapisi-sistemnogo-doveriya-4465e76500ae) повышать права
  `niti-trust` для записи не требуется.
  `niti-trust-session` — непривилегированный получатель запуска для
  [ADR 0013](https://linear.app/medusium/document/adr-0013-razovoe-povyshenie-prav-dlya-zapisi-sistemnogo-doveriya-4465e76500ae). В рецепте Arch
  `_build_niti` собирает весь workspace с `trust-arch` (прямые `add` и
  `remove` отключены), `_package_niti` размещает в `pkgdir`
  также `/usr/lib/niti/niti-trust-session`, политику получателя, правило
  очистки и [XDG Autostart для KDE](../../systemd/org.niti.TrustLauncher1.desktop)
  в `/etc/xdg/autostart/`. Запуск не повышает права. Наличие записи
  автозапуска не доказывает принадлежность процесса сеансу: если login1
  не связывает получателя и клиента с одним активным локальным сеансом
  (в частности, при запуске через менеджер пользователя), демон отказывает
  до резервирования. Привязку к исходникам выпуска выполняет release workflow.
  Для поставки требуются `bubblewrap`, `ca-certificates-utils`, первичная
  подготовка журнала и запуск получателя в активном локальном сеансе.
  `niti-user-session` — непривилегированный получатель сеанса для
  [MED-127](https://linear.app/medusium/issue/MED-127) (интерфейсы
  `org.niti.UserSecret1` и `org.niti.UserWifi1` по контракту
  [CURRENT.md](../api/CURRENT.md#61-управление-сеансовой-операцией-wi-fi)).
  В рецепте Arch `_build_niti` собирает workspace с
  `--features trust-arch,niti-secrets/secret-service` (фича нужна только
  сеансовому брокеру `niti-user-session`, не демону; проверка отсутствия
  прямой зависимости демона от `libsecret` — `readelf -d` для release-бинарника),
  `_package_niti` ставит в `pkgdir` `/usr/lib/niti/niti-user-session` (0755),
  [XDG Autostart для KDE](../../systemd/org.niti.UserSecret1.desktop) в
  `/etc/xdg/autostart/org.niti.UserSecret1.desktop` (OnlyShowIn=KDE, Exec/TryExec
  `/usr/lib/niti/niti-user-session`) и политику шины
  [org.niti.UserSecret1.conf](../../dbus/org.niti.UserSecret1.conf) в
  `/usr/share/dbus-1/system.d/org.niti.UserSecret1.conf`. Префикс владения —
  `org.niti.UserSecret1` (имя процесса `org.niti.UserSecret1.u<uid>`); политика
  разрешает демону `niti` только `Open` на `/org/niti/UserSecret1`
  (интерфейс `org.niti.UserSecret1`) и `Prepare`/`AwaitInput`/`Run`/`Save`/`Cancel`/`RevokeInput` на
  `/org/niti/UserWifi1` (интерфейс `org.niti.UserWifi1`). Запуск — только непривилегированный пользователь сеанса
  (не root, uid равен euid, без аргументов), отдельная учётная запись `niti`
  отлична от пользователя. Запуск не повышает права и сам не включает Wi-Fi
  через `Secret.AuthorizeSecret`.
  [Политика получателя](../../dbus/org.niti.TrustLauncher1.conf) пока
  проверяется только на приватной шине. Она разрешает владение именами
  с префиксом `org.niti.TrustLauncher1`, а вызовы `Ready` и `Launch` —
  демону `niti`. В [обеих политиках](https://linear.app/medusium/issue/MED-168)
  `own_prefix` относится только к владению именем. `dbus-broker` 37 игнорирует
  `send_destination_prefix`, что превращало отказ в запрет всех `method_call`.
  Отказ теперь ограничен точными путями объектов Niti, разрешение для `niti` —
  также интерфейсом и методом. Эти правила не различают получателей с
  одинаковым путём и интерфейсом. Демон проверяет UID владельца ожидаемого
  имени и адресует вызовы его уникальному имени; получатели отдельно
  проверяют отправителя. Префикс не связывает суффикс имени с UID: чужой процесс
  может занять имя и помешать запуску, но проверка UID владельца и сеанса
  в демоне не допускает передачу ему операции.
  Дочерний процесс после `Arm` заменяет себя через `exec` на
  `/usr/bin/pkexec --disable-internal-agent /usr/lib/niti/niti-helper trust-dispatch`:
  stdin предназначен для `trust_dispatch`, не для текстовой аутентификации.
  Для [MED-7](https://linear.app/medusium/issue/MED-7) команда
  `python3 -B -m unittest discover -s tests -p test_trust_store_policy.py`
  сверяет объявления `sysusers`, активации и юнита и проверяет `RequestName`
  на отдельной шине с копией политики пакета. Роли сопоставляются с UID
  фикстуры без смены пользователя. Это не проверка установленных учётных
  записей, активации сервиса или прав на файлы хранилища.
  При `ProtectSystem=strict` у поставляемого юнита нет исключений для записи
  в системные каталоги. Прав на изменение общего каталога якорей и выходов
  `update-ca-trust extract` пакет исполнителю не выдаёт. До переключения
  нужен контракт конкретного backend: исполняемый файл, входы только для
  чтения, точный набор изменяемых выходов и подтверждение прав на них.
  Переходный писатель должен быть отключён до включения нового.
  В непривилегированной файловой фикстуре `cargo test --offline --locked -p
  niti-helper --lib managed_trust` проверяет, что при запрете записи в
  каталог результата исполнитель сохраняет состояние восстановления и
  блокирует следующую операцию даже после переоткрытия журнала. Фикстура
  не запускает системный backend и не подтверждает права `niti-trust`.

  **Arch Linux, `ca-certificates-utils 20240618-1`, `p11-kit 0.26.6-1.1`.**
  `/usr/bin/update-ca-trust extract` читает `trust-source` под
  `/usr/share/ca-certificates` и `/etc/ca-certificates`. В
  `/etc/ca-certificates/extracted` он обновляет `tls-ca-bundle.pem`,
  `email-ca-bundle.pem`, `objsign-ca-bundle.pem`, `ca-bundle.trust.crt`,
  `edk2-cacerts.bin`, `java-cacerts.jks` и `cadir/`. Затем создаёт ссылки
  в `/etc/ssl/certs`, удаляет там битые ссылки верхнего уровня и обновляет
  `java/cacerts`. С `-o` на другой каталог этот последний этап пропускается.

  В изолированной KVM с открытым тестовым CA и подменёнными каталогами
  запрет записи в `extracted` остановил создание первого файла. Разрешение
  записи только в `extracted` оставило частичный результат: создание ссылки
  завершилось ошибкой. С доступом к обоим выходным деревьям OpenSSL нашёл
  CA через `-CApath /etc/ssl/certs`. Это проверка backend, а не разрешение
  выдавать исполнителю запись во весь общий каталог: там есть и чужие ссылки.
  Штатные каталоги принадлежат `root:root` с режимом `0755`; исключения
  `ReadWritePaths` сами по себе не дают UID права записи.

  **Изолированная проверка ссылок [MED-118](https://linear.app/medusium/issue/MED-118)
  и обмена снимков [MED-119](https://linear.app/medusium/issue/MED-119).**
  В выделенной Arch KVM с `bwrap`, OpenSSL и указанными выше инструментами:
  `cargo test --offline --locked -p niti-helper --features arch-integration --test arch_links`.
  Входы `update-ca-trust extract -o` подменены тестовыми деревьями.
  Для каждого имени `cadir` (включая хеш-ссылки) целевая ссылка в `certs`
  указывает на конечный PEM через `../../ca-certificates/extracted/cadir/`.
  Фикстура сравнивает два снимка `cadir`, проверяет прежние цели и готовит
  разницу в отдельном пустом каталоге на той же файловой системе. Новые
  ссылки перемещаются без замены, прежние сохраняются для отката; смена цели
  использует обмен имён. Нет общей очистки битых ссылок. Требуется отсутствие
  посторонних изменений во время публикации: `flock` не принуждает внешние
  инструменты к сериализации.

  Фикстура обменивает `extracted` и подготовленный каталог через
  `RENAME_EXCHANGE`. Допустимы ровно шесть перечисленных файлов и `cadir`.
  Ссылка `java/cacerts` должна уже указывать на
  `../../../ca-certificates/extracted/java-cacerts.jks`; она не заменяется.
  До обмена сохраняются отпечатки обоих снимков. После выхода процесса
  проверяется повторное открытие при частичной и полной публикации,
  восстановление прежней версии и повторное подтверждение новой.
  В [MED-120](https://linear.app/medusium/issue/MED-120) снимки связаны
  с токеном, отпечатком и направлением операции. Журнал хранит SHA-256 записи
  обмена вместе с незавершённой операцией: другая пара снимков с тем же
  запросом не подходит для отката. При переоткрытии файловой
  фикстуры незавершённая запись журнала `SetTrust` требует восстановления
  якоря и выходов до фиксации отката. Подтверждённая запись `Applied`
  проверяется без повторного обмена. В [MED-121](https://linear.app/medusium/issue/MED-121)
  транзакция под блокировкой формирует временный набор якорей с проверенным
  изменением и вызывает изолированный генератор до изменения действующих
  файлов. При отказе генератора не создаётся запись о применении. Повтор
  завершённой операции не запускает генерацию. Это не проверка системного
  запуска, полного состава источников установленной системы или потери питания.

  В Arch-фикстуре [MED-7](https://linear.app/medusium/issue/MED-7) пути
  отсчитываются от дескриптора временного корня. Вход только для чтения —
  `/etc/niti/providers.d/trust-store/candidates`, управляемые якоря —
  `/etc/ca-certificates/trust-source/anchors/niti-<sha256>.pem` (`0644`
  для новых). При удалении режим исходного якоря сохраняется в записи
  обмена для отката; биты вне `0644` не допускаются. Восстановление
  повторно сверяет оба выходных каталога с путями от проверенного корня.
  Отсутствие каталога кандидатов не препятствует удалению оставшегося
  якоря. Отдельная блокировка писателя берётся на `/var/lib/niti-trust`,
  журнал размещён в его `state/`, не в доступном демону дереве `/var/lib/niti`.
  Раскладка (MED-7): каталог `/var/lib/niti-trust` — `root:niti-trust 0750`,
  `state/` — `root:niti-trust 2750` (setgid, журнал наследует группу
  `niti-trust`), `state/journal.json` — `0640` с унаследованной группой после
  каждой замены. Поиск `GetTrustOutcome` не создаёт и не инициализирует
  отсутствующий журнал. Пакет пока не создаёт эти каталоги для записи.

  Для первичного развёртывания в сборке `trust-arch` предусмотрен
  [режим инициализации helper](../../helper/PROTOCOL.md). Только после
  создания учётной записи `niti-trust` и проверки, что это первая установка,
  администратор может создать новое дерево. Существующий `/var/lib/niti-trust`
  (даже пустой), `.niti-work` или наследуемый ACL на `/var/lib` исключают
  инициализацию: режим `0640` при расширенном ACL не гарантирует доступ
  именно группе владельца. При прерывании
  требуется проверка администратором, при утрате состояния — восстановление
  из резервной копии. Отсутствие всего дерева само по себе не доказывает
  первую установку. Автоматического вызова из `post_install` нет:
  `post_upgrade` вызывает тот же хук.

  При переходе (MED-12) прежние управляемые `niti-<sha256>.pem` остаются
  в `trust-source/anchors`: провайдер перечитывает и проверяет их на месте.
  Якорь без кандидата можно удалить, но для повторного добавления администратор
  должен предоставить CA в каталоге кандидатов. Старый каталог VPN не служит
  запасным источником. Прежние личные сертификаты импортируют в Sfera вручную;
  пакет не переносит закрытые ключи и не удаляет исходные записи. При откате
  незавершённого изменения восстанавливают состояние по журналу, не включая
  старого писателя параллельно с новым.

  Генератор Arch в библиотеке helper вызывает `/usr/bin/bwrap` с
  `--ro-bind-fd` для `/usr/share/ca-certificates`, локального `trust-source`
  и проекции `anchors`. Единственный доступный для записи каталог снаружи
  песочницы — новый снимок (`--bind-fd` в `/out`). После успешного
  `update-ca-trust extract -o /out` каталог получает `0755` до обмена
  с `extracted`. Нужна версия bubblewrap с обоими вариантами привязки
  дескрипторов; при ошибке запуска нет повтора вне песочницы.
  Подготовка и восстановление открывают `/etc/ca-certificates/.niti-work`
  относительно проверенного каталога CA. Путь не задаётся запросом.
  Backend создаёт рабочие каталоги с режимом `0700`. Под блокировкой
  писателя, только без незавершённой операции, перед новой генерацией
  прежнее дерево переносится без замены в `.niti-retired/<dev>-<ino>`,
  если его состав и содержимое совпадают с SHA-256, сохранённым после
  фиксации результата. Незавершённые или изменённые деревья без
  подтверждённого совпадения сохраняются в `.niti-preserved` вне очистки.
  После восстановления отпечаток заново не создаётся: проверка выходов
  не подтверждает происхождение оставшихся входных файлов.
  Повтор по квитанции не переносит снимок. `.niti-retired` (`0700`) —
  исключительно для отработанных деревьев. Правило
  [tmpfiles](../../systemd/niti-trust-tmpfiles.conf) охватывает всё его
  содержимое при ближайшем `systemd-tmpfiles --clean`, но не создаёт
  каталог и не затрагивает `.niti-work`, `extracted` или журнал. Без
  запуска очистки архивы накапливаются.

### 1.3 Скрипты установки

- `install.sh` — локальный **overlay**, только пользовательские пути, без `sudo`
  и системных записей (root-запуск отклоняется: нужен непривилегированный
  пользователь с абсолютным `$HOME`). Требует упакованный модуль `org.niti.qml`
  (`/usr/lib/qt6/qml/org/niti/qml/{qmldir,libnitiqmlplugin.so}` — иначе отказ до
  записи файлов). Копирует апплет в `~/.local/share/plasma/plasmoids/org.kde.plasma.networkmanagement`
  и готовый файл `kcm_networkmanagement.desktop` в `~/.local/share/applications/`.
  Сам KCM не собирает и не устанавливает. При наличии `msgfmt` копирует оба
  перевода в `~/.local/share/locale/tr/LC_MESSAGES/`. Правки
  `plasma-org.kde.plasma.desktop-appletsrc` (`extraItems`/`knownItems`/`shownItems`)
  и список файлов с контрольными суммами записываются в приватный манифест
  `~/.local/state/plasma-niti/overlay-v1.json` (режим `0600`). Существующие
  назначения не заменяются. Перед обновлением снимите предыдущую копию через
  `./uninstall.sh`. Скрипты рассчитаны на личные каталоги без записи для группы
  и остальных. `backend.py` — `+x`.
- `install-system.sh` вызывает `makepkg -f` со штатной проверкой зависимостей.
  При ошибке скрипт завершается до вывода инструкции `sudo pacman -U`.
  Недостающие пакеты автоматически не устанавливаются.
- `uninstall.sh` — снимает тот же ID `org.kde.plasma.networkmanagement`
  ([MED-68](https://linear.app/medusium/issue/MED-68)). Удаляет только файлы
  из манифеста после сверки содержимого и отменяет записанные изменения списков
  трея. При изменении файла или подмене пути симлинком снятие блокируется.
  Старые установки без манифеста требуют ручной проверки.
  Проверка на фикстурах: `python3 -B -m unittest discover -s tests -p 'test_overlay*.py'`.
  Вызовы удаления подменены; это не проверка установленной системы или Plasma.

<a id="14-ci-не-собирает-и-не-тестирует-пакет"></a>

### 1.4 Проверки перед выпуском

Тестовый workflow (`.github/workflows/test.yml`) содержит задания `helper`,
`workspace` и `sfera` на `push`, `pull_request`, `workflow_dispatch` и `workflow_call`.
Результат CI для конкретной ревизии отслеживается в
[MED-73](https://linear.app/medusium/issue/MED-73). Локальные результаты — **историческая запись**
(не CI, дерево ими не перепроверяется): helper 37/0 (M0-базис), workspace 188/0;
live-polkit — отдельный `#[ignore]`-тест (пропуск без песочницы), в
прогон 188 не входит; тот же 188/0 на чистом добавляемом снапшоте.

**Условия публикации** ([MED-75](https://linear.app/medusium/issue/MED-75)).
`staging-release.yml` вызывает `release.yml` с `staging=true`. В обоих
режимах ручной запуск по умолчанию выполняет проверки без публикации.
`publish=true` разрешает создать тег и GitHub Release только после успеха
`checks` (весь `test.yml`), `build` (архив исходников) и `package` (сборка
этого архива). В заметки попадают SHA и ссылка на прогон. Только stable
обновляет AUR.

`package` подготавливает зависимости в одноразовом контейнере Arch,
сверяет `.SRCINFO` с рецептом и SHA события и запускает `makepkg` без
root и без установки собранного пакета. `build()` в `PKGBUILD` включает
`cargo build --release --locked --workspace`, KCM и модуль QML.
Для получения Git-исходников и зависимостей Cargo нужна сеть или кэш.
Локальные проверки на фикстурах не подтверждают сборку в GitHub Actions.

**Ревизия выпуска** ([MED-77](https://linear.app/medusium/issue/MED-77)).
При подготовке архива и перед публикацией `release.yml` запускает
`bash .github/scripts/pin-release-source.sh "$VERSION"` (версия без `v`).
Скрипт сверяет `HEAD` и существующий тег `v${VERSION}` с `GITHUB_SHA`.
При совпадении он записывает SHA события в `PKGBUILD` и `.SRCINFO`.
В архив попадают отслеживаемые файлы рабочего дерева, включая обновлённый
рецепт и `.desktop` KCM, но не сгенерированные заметки. Стабильный workflow
повторяет привязку перед передачей рецепта в AUR, где `aur-release.sh`
заново генерирует `.SRCINFO`.

Для сборки выпуска подходят **только** вложение `plasma-niti-v${VERSION}.tar.gz`
и стабильный AUR-пакет. Изменения рецепта не коммитятся: в checkout тега
и автоматических архивах GitHub «Source code» остаётся базовая ревизия.
При сборке `prepare()` проверяет `HEAD` полученных исходников и отклоняет
изменённое дерево, включая неотслеживаемые и игнорируемые файлы.
Изолированная проверка выбора исходников без установки:
`python3 -B -m unittest discover -s tests -p test_release_source.py`.

**Самостоятельная поставка Sfera ([MED-71](https://linear.app/medusium/issue/MED-71)).**
Точка входа — «Параметры системы» → «Безопасность и конфиденциальность» →
«Сертификаты и доверие» (`kcm_sfera.so`), без отдельного приложения в меню. Помимо KCM,
в состав входят `sfera-broker`, `sfera-machine-certificates`, два файла
активации D-Bus, политика системной шины, две политики polkit,
[правило системной роли Niti](../../sfera/49-sfera-niti.rules), системный
юнит, декларации sysusers и tmpfiles. Точные пути и режимы всех 12 файлов
задаёт [проверка состава](../../sfera/tests/verify_packaged_tree.py).
Для системного доверия клиент использует [публичный API Niti](../api/PUBLIC_API.md),
а не внутренние файлы Niti. Готовность к выделению не означает публикацию
отдельного пакета или приёмку M3.

Для [проверок Sfera](TESTING.md#14-первый-срез-sfera) задание `sfera` извлекает
через `git archive` только каталог `sfera/` из ревизии события. После сборки
`make install` раскладывает файлы во временный `DESTDIR`. Скрипт
`sfera/tests/verify_packaged_tree.py <destdir> <build_dir>` проверяет состав
дерева, режим `0755` у родительских каталогов внутри `DESTDIR`, пути, типы
и режимы файлов, сравнивает бинарники с результатом сборки,
а метаданные — с исходниками. Проверяются и сами декларации прав и владельцев
([границы проверки](../../sfera/tests/CATALOG_ACCESS.md)). В `DESTDIR`
попадает штатный сервис на C++, а не вариант с Rust-каталогом.
Эта проверка не собирает пакет `plasma-niti`,
не устанавливает его, не активирует службы и не подтверждает фактические
права доступа на установленной системе.
Для ревизии `7e9f548` [задание прошло](https://github.com/fakelog/plasma-niti/actions/runs/49148863196/job/151190847698)
([MED-63](https://linear.app/medusium/issue/MED-63)).

### 1.5 Зависимости (текущие, из `PKGBUILD`)

`makedepends`: `git`, `cargo`, `gcc`, `qt6-base`, `qt6-declarative`,
`kcmutils`, `kcoreaddons`, `ki18n`, `gettext`, `glib2-devel`.
Состав `depends` и `optdepends` задаёт `PKGBUILD`. `python` в `depends`
остаётся для переходного `backend.py`, `p11-kit` — для p11-kit trust. После
переключения MED-23 пакет не требует `python-dbus`/`python-gobject`: проверки
владения выполняет нативная Rust-команда `niti-network`
(`crates/niti-daemon/src/bin/niti-network`, ставится `/usr/lib/niti/niti-network`),
а не Python-адаптер `scripts/niti/network.py`; контур `scripts/niti/secrets.py`
из поставки выведен. M1-стек — Rust-first (демон/агент/SQLite) без Python в новом
контуре. `python-dbus`/`python-gobject` нужны только тестам (M2-проверки Plasma
в [TESTING.md](TESTING.md#28-plasma-совместимость)), не пакету.

Все пять инструментов [MED-76](https://linear.app/medusium/issue/MED-76)
обеспечены явными зависимостями сборки. Основание — списки файлов Arch Linux
для x86_64, не результат сборки и не подтверждение для aarch64:

| Путь | Пакет | Где нужен |
|:--|:--|:--|
| `/usr/bin/g++` | [gcc](https://archlinux.org/packages/core/x86_64/gcc/files/) | KCM, модуль QML, Sfera |
| `/usr/lib/qt6/moc`, `/usr/lib/qt6/rcc` | [qt6-base](https://archlinux.org/packages/extra/x86_64/qt6-base/files/) | Оба KCM; `moc` также нужен модулю QML |
| `/usr/lib/kf6/kcmdesktopfilegenerator` | [kcmutils](https://archlinux.org/packages/extra/x86_64/kcmutils/files/) | Генерация `.desktop` обоих KCM |
| `/usr/bin/msgfmt` | [gettext](https://archlinux.org/packages/core/x86_64/gettext/files/) | Переводы в `build()`; в локальном overlay необязателен |

## 2. Раскладка: M1 (текущая — принята по локальным проверкам) и целевая (ТРЕБУЕТ РЕАЛИЗАЦИИ)

[Целевая архитектура](../architecture/TARGET.md) фиксирует раскладку, к которой
пакетирование обязано прийти. Существующее M1 (принятое по локальным проверкам — ревью M1
закрыто; `[stable]` не ставится) уже ставится `PKGBUILD`:
`/usr/lib/niti/{niti-daemon,niti-system-agent,niti-network}` (bin workspace), systemd-юниты
`niti-daemon.service`/`niti-system-agent.service` + sysusers `niti.conf`,
`dbus/org.niti.v1.conf`, `org.niti.v1.service`, `org.niti.SystemAgent.conf`/`.service`,
`polkit/org.niti.v1.policy` (15 действий) + переходная `polkit/org.kde.niti.helper.policy`,
`crates/*/Cargo.toml` workspace (сборка `cargo build --release --locked --workspace`,
тесты `cargo test --workspace --locked` 188/0 — исторический локальный прогон,
live-polkit — отдельный `#[ignore]`-тест; проверка Sfera в `DESTDIR` не
заменяет сборку и установку пакета — §1.4). Целевая раскладка ниже — что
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
  `niti-system-agent` с UID-авторизацией, без pkexec). Брокеры Sfera
  остаются в поставке независимо от целевого пути VPN по
  [ADR 0016](https://linear.app/medusium/document/adr-0016-sfera-i-shtatnyj-dostup-vpn-dvizhka-k-vneshnemu-klyuchu-4cc3bde13254). Целевые юниты за пределами M1 (`niti-daemon` как unit
  уже есть; прочие — `/run/niti/providers`, пользовательские юниты M2+) — по
  воротам этапов. Предлагаемый машинный контур (MED-126) не входит в M1/M3 как принятая
  поставка: `niti-secret.service` + `sysusers.d/niti-secret.conf` — строка
  рецепта в кандидате (не вне коммита), реализованная в кандидате точка входа
  `crates/niti-secrets/src/machine_main.rs` (`[[bin]] niti-machine-secret`) и
  упаковка (`_package_niti` бинарь, `package()` §7 юнит/sysusers/политика/
  activation-stub), статически проверены `tests/test_machine_package.py`
  (фикстурный масштаб, без запуска/включения юнита). Реализация обработчиков в
  `crates/niti-secrets` не подтверждает поставку или запуск юнита.

### 2.2 D-Bus

- M1 (текущее; принятое по локальным проверкам): versioned public D-Bus API существует —
  `org.niti.v1` на `/org/niti/v1` (`crates/niti-daemon`, `GetVersion`:
  `api: "org.niti.v1"`, `milestone: "M1"`, `provider_contract: "org.niti.provider.v1"`),
  события (журнал `CommittedEvent` → сигналы `org.niti.v1.Connection`), polkit по
  операции (15 поставляемых действий; `ObserveVpn` отдельно требует политики
  администратора). Для [Ethernet.Reconfigure](../api/PUBLIC_API.md#ethernet-reconfigure)
  не нужны новое имя на шине или отдельный юнит; [Ethernet.TransferOwnership](../api/PUBLIC_API.md#ethernet-transfer)
  использует тот же объект и не добавляет отдельный юнит. Маршрут Plasma для физических
  интерфейсов остаётся [переходным](../architecture/CURRENT.md#transition).
- `niti-system-agent.service` использует отдельный `StateDirectory=niti-ownership`
  (`/var/lib/niti-ownership`, root, `0700`). Удаление незавершённого журнала,
  загрузка профилей networkd и изменение правил NetworkManager не входят в
  установку или обновление. Перед откатом пакета требуется завершить
  [транзакцию владения](https://linear.app/medusium/document/adr-0023-tranzakcionnaya-peredacha-podgotovlennogo-ethernet-3b3d09cd912e).
- Переходный M0-контур: helper-протокол stdin/stdout JSON (`helper/PROTOCOL.md`),
  не D-Bus. D-Bus contract tests: M1 поверхность покрыта
  `crates/niti-daemon/tests/{dbus_integration_tests,connect_regression,polkit_live}.rs`
  (M1 принят по локальным проверкам; [история приёмки](../README.md#linear));
  на приватной шине авторизация подменена заглушкой `Authorizer::mock`, `polkit_live`
  помечен `#[ignore]`; точный ответ `GetVersion` и полные имена ошибок не проверяются
  (`TESTING.md` §2.3, §2.9); целевые уровни/провайдерские контракты — M2+/M5.
- Политика машинного контура (MED-126; системная шина, deny-by-default): `dbus/org.niti.MachineSecret1.conf` (deny-by-default: владение `org.niti.MachineSecret1` только `niti-secret`; `Prepare`/`Cancel` `/org/niti/MachineWifi1` и `Apply` `/org/niti/MachineSecret1` только от `unix-user:niti`; без `allow_any`/`allow_default`), activation-stub `dbus/org.niti.MachineSecret1.service` (`Exec=/bin/false`, `User=niti-secret`, `SystemdService=niti-secret.service`) входят в кандидат (`package()` §7); `tests/test_machine_package.py` загружает её в приватный `dbus-daemon` (uid-подстановка, deny-by-default) — фикстурный масштаб, [TESTING.md §2.10](TESTING.md#med126-acceptance). Не проверка на системной шине с реальным NetworkManager и не запуск службы.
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
   `/usr/lib/niti/{niti-daemon,niti-system-agent,niti-network}` ставит текущий `PKGBUILD`,
   `systemd/{niti-daemon,niti-system-agent}.service` + `niti.conf`,
   `dbus/org.niti.v1.{conf,service}`, `dbus/org.nifi.SystemAgent.conf` +
   `.service`, `polkit/org.niti.v1.policy` (15 действий) + переходная
   `polkit/org.kde.niti.helper.policy`. Задание `package` в `release.yml`
   требует сборку, но не проверяет установку юнитов, служб и конфигурации.
   Результат `test.yml` в [MED-73](https://linear.app/medusium/issue/MED-73)
   не включает эту сборку (см. [тестирование](TESTING.md) §1). «Ни одного
   `.service`/`dbus/`/`systemd/` в дереве» — больше неверно (M1); верно для
   целевой раскладки `/etc/niti`, `/var/lib/niti/{profiles,credentials,
   migrations}`, `/run/niti/providers`, `/usr/share/niti` — их нет.
2. Реестр `provides=('plasma-nm' 'plasma-nm-networkd')` и
   `conflicts=('plasma-nm')` — текущее поведение пакета плазмоида, а не
   заявление о совместимости целевой платформы с `plasma-nm`.
3. AUR-публикация `release.yml` существует как шаг CI; корректность AUR-пакета
   и его работа на чужой машине не проверяются тестами репозитория. Результаты
   `test.yml` и `makepkg` нельзя выводить из локальных прогонов M0/M1
   (локально, историческая запись: helper 37/0 —
   M0-базис; workspace 188/0, live-polkit — отдельный `#[ignore]`-тест; тот же
   188/0 на чистом добавляемом
   снапшоте; ревью M1 закрыто (финальный approve, open findings нет) — M1 принят по локальным проверкам, §1.4).
4. [Проверка зависимостей makepkg](https://man.archlinux.org/man/makepkg.8.en)
   и фиксированный Git ID не гарантируют побитовую воспроизводимость пакета.
   ID определяет содержимое исходников, но не удостоверяет издателя.

## 4. Безопасность пакета

Текущее состояние подтверждено: M0-контур (`polkit/org.kde.niti.helper.policy`,
`10-plasma-niti.rules`, `helper/PROTOCOL.md`, `helper/src/main.rs`) —
переходная граница [звена 6](../architecture/CURRENT.md#transition); M1-контур (текущая граница API,
принятая (локальные проверки; ревью M1 закрыто) — `polkit/org.niti.v1.policy`, `crates/niti-daemon/src/authorization.rs`,
`crates/niti-system-agent/src/service.rs`, live-тест `crates/niti-daemon/tests/polkit_live.rs`.

- **Авторизация M0 (переходная)**: одна политика polkit на `argv1` —
  `vpn.read`/`cert.read`/`trust.read` — `allow_active=yes`, `trust` —
  `auth_admin`, `vpn` и `cert` — `auth_admin_keep`. `10-plasma-niti.rules` сопоставляет полные
  идентификаторы действий, для `manage-units` — также юнит и операцию.
  Изменение профилей NetworkManager и включение юнитов в автозагрузку
  остаются за штатной политикой. VPN-группы helper сохраняются до выполнения
  [условий перехода](../architecture/CURRENT.md#transition) после 1.0.
- **Авторизация M1 (текущая для API)**: polkit по операции — 15 действий
  `org.niti.v1.*` (`polkit/org.niti.v1.policy`: `credential.trust`,
  `connection.reconfigure`, `connection.transfer-ownership` и `diagnostics.read` —
  `auth_admin` на каждый вызов, остальные записи — `auth_admin_keep`,
  `allow_any`/`allow_inactive` = `no`, `owner` `unix-user:niti`); прочие чтения
  `ListLinks`/`GetLink`/`GetCapabilities`/`GetConnectionState`/`ListProfiles`/`GetProfile`/`GetPolicy`
  polkit не авторизует; `GetEntries` авторизуется `org.niti.v1.diagnostics.read`,
  `ObserveVpn` отдельно требует поставляемое администратором
  `org.niti.v1.profile.observe` (не входит в 15 поставляемых). Демон авторизует
  вызовы как `User=niti` из `systemd/niti-daemon.service`. Агент проверяет
  UID демона на шине. Метод `Execute` допускает только `vpn`, `vpn-read`,
  `cert-read`, `trust-read`; запись `cert`/`trust` и секретные поля
  отвергаются до обработчика.
  Live-проверка `crates/niti-daemon/tests/polkit_live.rs` (15 действий, fail-closed)
  помечена `#[ignore]` и в обычном прогоне не выполняется; вне чистого снапшота
  делает capability-skip — такой прогон **не** живое подтверждение политики.
- **Секреты**: VPN-профиль хранит ссылки `cert_id`/`ca_id` (sha256), не
  пути к ключам. `vpn_save` и helper отклоняют секретные поля. Агент принимает
  только структурированные команды без секретов. `wifi_connect` и `vpn_save`
  не принимают `NITI_SECRET_B64`. Существующие файлы секретов не удаляются
  при обновлении; риск их внешней загрузки описан в K-1.
- **Идентификаторы**: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; сертификат
  `sha256:`+64 hex; пути не от клиента — вычисляются из проверенного id
  (`helper/src/paths.rs`); M1: те же правила в `crates/niti-core/src/types.rs`
  (`Profile::validate`: `ProfileId`/`CredentialId`), валидация до вызова агента.
- **Системный брокер.** По [ADR 0017](https://linear.app/medusium/document/adr-0017-mashinnyj-wi-fi-psk-cherez-sistemnyj-broker-posle-10-cb8a5bbf29fa)
  `niti-machine-secret` регистрирует `MachineSecret1.Apply` без `MachineWifi1`
  и не загружает `/etc/niti/machine-wifi.conf`. Без `CREDENTIALS_DIRECTORY`
  от супервизора запуск отклоняется. Юнит не задаёт источник секретов;
  пакет не включает и не запускает его. Разрешение политики на отправку
  `Prepare` не создаёт объекта на шине.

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
- `uninstall.sh` снимает только [пользовательский апплет](#13-скрипты-установки).
  Системный пакет удаляется `pacman -R plasma-niti`.

<a id="secret-cutover"></a>

**Переход M4 без автоматического удаления данных** ([MED-46](https://linear.app/medusium/issue/MED-46)).
Для Wi-Fi сохраняется ссылка `wifi:<SSID>` / `psk` в Secret Service пользователя.
При отсутствии записи пользователь заново вводит пароль через клиент; запись
происходит только после подтверждения подключения.

1. Если в `/etc/swanctl/conf.d` есть `niti-*.secrets.conf`, администратор
   планирует переход вне работы strongSwan и Niti, исключает параллельные
   изменения, активацию и автозагрузку прежних настроек. До перехода helper
   блокирует сохранение, удаление и подключение **всех** VPN-профилей,
   но не отключение и не просмотр.
2. Сохранить действующие профили и ссылки `cert_id`/`ca_id`. Для `cert` и
   `eap-tls` требуется доступный ключ сертификата, не парольный EAP.
   При наличии других потребителей секрета сначала согласовать их перенос.
   Обычные файлы прежних секретов перенести без копирования в закрытое
   администраторское хранилище на том же разделе вне всех путей включения
   strongSwan. Не следовать по ссылкам; при неоднозначной принадлежности
   остановить переход. Не удалять исходные данные.
3. Перед возобновлением подключений исключить прежние данные из конфигурации
   и памяти провайдера. Проверка имён в helper не контролирует произвольные
   внешние `include` и уже загруженные ключи. Откат профиля — повторное
   сохранение предыдущих несекретных настроек и проверка перезагрузки
   соединений. Не возвращать файлы секретов в `conf.d` и не включать старый
   env-канал.

**Граница ответственности при снятии** ([MED-72](https://linear.app/medusium/issue/MED-72)).
Pacman снимает файлы по списку установленного пакета (§1.2), а не по имени
каталога или префиксу. Это относится и к компонентам Sfera, пока они входят
в пакет. В `plasma-niti.install` нет `pre_remove` или `post_remove`. Само
по себе это не доказывает ни сохранение пакетных файлов, ни остановку процессов.

| Компонент | Что снимает пакетный менеджер | Что этим не подтверждается |
|:--|:--|:--|
| systemd | Бинарники и системные юниты демона, агента, Trust Store и машинного каталога Sfera | Остановка работающих процессов, перечитывание конфигурации менеджером |
| D-Bus | Файлы системной активации и политик, файл активации пользовательского брокера Sfera | Освобождение имён, завершение брокера в сеансах и отсутствие уже принятых запросов |
| polkit | Действия Niti, переходного helper и Sfera, сетевое правило пакета | Отзыв действующих разрешений и применение изменений конкретной службой |
| sysusers и tmpfiles | Декларации `niti.conf` и `sfera-machine.conf` из каталогов пакета | Удаление учётных записей, групп, каталогов состояния или смена владельцев |

Процедуры пакета не должны уничтожать данные при снятии или обновлении.
Сохраняются UID/GID `niti`, `niti-trust`, `sfera-machine`, метаданные
и сертификаты Sfera, SQLite с сопутствующими файлами и история миграций.
Нельзя рекурсивно чистить общий `/var/lib/niti`, удалять профили, ключи,
содержимое пользовательских хранилищ, якоря доверия или пользовательский
апплет. Снятие пакета не означает прекращения доверия к ранее добавленным CA.

**Целевое M10.** До передачи управления нужно прекратить новые операции,
завершить или компенсировать начатые изменения и подтвердить остановку
прежних писателей. Отдельно проверяются невозможность повторной активации,
возврат к `plasma-nm` и передача управления интерфейсами без двух владельцев.
Эти гарантии не следуют из удаления файлов. Проверка обновления, отката БД
и возврата к upstream остаётся в [MED-50](https://linear.app/medusium/issue/MED-50) и §9.

## 6. Совместимость с Plasma (текущие ограничения)

- Плазмоид регистрируется под ID `org.kde.plasma.networkmanagement`
  (`package/metadata.json`, `install.sh`/`uninstall.sh`), переводы — под тем же
  именем; `networkmanagement.mo` дополнительно копируется как `networkd.mo`
  (alias перевода, а не ID установки/удаления).
- Плазма кэширует QML в памяти: после установки/снятия нужен
  `plasmashell --replace &` (README, `install.sh`, `uninstall.sh`).
- `conflicts=('plasma-nm')`: одновременно `plasma-niti` и официальный
  `plasma-nm` стоять не могут; возврат к upstream — `sudo pacman -S plasma-nm`.
- KCM ставятся в `plasma/kcms/systemsettings` (Qt6/KF6) — требуют Plasma 6 /
  KF6; сборка жёстко привязана к путям `/usr/lib/qt6`, `/usr/lib/kf6`,
  `kcmdesktopfilegenerator`.
- Целевой Plasma-клиент (M2: Plasmoid и KCM на D-Bus, Kirigami) — направление;
  текущие KCM не используют D-Bus-контракт и работают с Python-backend напрямую.

## 7. Сопровождение пакета

Задачи пакетирования ведём с меткой `Packaging` в
[Niti](https://linear.app/medusium/project/niti-e18ea9163a95) и
[Sfera](https://linear.app/medusium/project/sfera-645abf03c7d9).

- **Тесты helper требуют восстановленных фикстур (факт, не открытый пробел).**
  `helper/src/cert.rs:496,497` ссылаются `include_str!("../tests/fixtures/ca.pem")`
  и `../tests/fixtures/client.pem` (compile-time); `helper/src/vpn.rs:433`
  копирует `helper/tests/fixtures/niti-sample.conf` во время выполнения теста.
  Все три файла восстановлены байт-в-байт из коммита `82fceb8` и присутствуют
  в дереве, поэтому `cargo test --locked --manifest-path helper/Cargo.toml` собирается и
  проходит локально (37 passed / 0 failed, `TESTING.md` §1.2.1). Фикстуры —
  часть пакета исходников: их удаление или правка тестов ради сокрытия разрыва
  возвращает невоспроизводимость базиса.

`package/contents/scripts/backend.py` вызывает для чтения только `vpn-read`
с `allow_active=yes`. Отдельное JS-правило для этого не требуется.
`10-plasma-niti.rules` открывает только сетевые
действия systemd и NetworkManager (не действия helper) — это намеренное
разделение, а не пробел.

## 8. Проверка артефакта

Для проверки границы снятия (§5) из корня репозитория:

```sh
python3 -B -m unittest discover -s tests -p test_package_removal.py
```

Тесты создают временное дерево регистраций с копиями деклараций и заглушками
бинарников. Снятие моделируется в памяти без удаления файлов. Для отдельного
подготовленного дерева **одного** пакета `python3 -B tests/test_package_removal.py "$pkgdir"`
выводит список снимаемых файлов и проверяет наличие обязательных компонентов.
Не передавайте каталог установленной системы. Это не запуск pacman, системных
хуков, служб или проверка их состояния.

Чек-лист выпуска ведётся в [Linear](../README.md#linear). Без установки
сверьте `pkgver`/`pkgrel` с `.SRCINFO`, `source` и `sha256sums` с исходниками,
путь polkit `/usr/lib/niti/niti-helper` с деревом пакета, а `argv1` в политике
с группами в `main.rs`. При изменении строк пересоберите переводы
через `./build-translations.sh` (только в `package/contents/locale`).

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
  ([приёмка M3](../README.md#linear),
  [ADR 0009](https://linear.app/medusium/document/adr-0009-provajder-sistemnogo-hranilisha-doveriya-eb16c0c1e2d0)).
- **M5 — наблюдение VPN.** Проверить отсутствие новых прав на сокет
  VICI у клиента, встроенных секретов и изменения конфигураций администратора.
  Сохранить старый путь до подтверждения функционального паритета.
- **После 1.0 — внешний ключ машинного IKEv2.** В подготовленном дереве проверить
  состав и версии штатных модулей для заявленной возможности. Пакет не
  выдаёт движку доступ к каталогам Sfera или ко всему токену. Наличие модуля
  не подтверждает ограничение прав, отзыв и аудит по [ADR 0016](https://linear.app/medusium/document/adr-0016-sfera-i-shtatnyj-dostup-vpn-dvizhka-k-vneshnemu-klyuchu-4cc3bde13254).
- **Снятие старых разрешений.** В дереве пакета не остаётся polkit-действий
  и точек входа для уже выведенных групп: сертификатов и доверия после M3,
  VPN после [MED-59](https://linear.app/medusium/issue/MED-59). Проверка состава пакета дополняет проверку операций на
  приватной шине, но не заменяет её.
- **M4 — системный брокер.** `tests/test_machine_package.py` проверяет
  состав и права на фикстурах, а также политику на приватной шине.
  Это не запуск машинной службы. [Проверка двух процессов](TESTING.md#med130-acceptance)
  относится к `niti-daemon` и пользовательскому `niti-user-session`.
- **M10 — ограничение Wi-Fi.** В описании выпуска явно указать отсутствие
  машинного Wi-Fi PSK через Niti. Проверить на копиях, что пакет, миграция
  и откат не меняют профили администратора, не теряют пользовательские
  данные и не возвращают секреты в окружение или конфигурацию.
- **M9 — пример на клиентском SDK вне дерева.** Пример собирается вне дерева
  Niti по поставляемому SDK; проверяется, что пакет содержит только
  документированные заголовки/интерфейсы SDK и пример не требует внутренних
  путей репозитория ([приёмка M9](../README.md#linear)).
- **M10 — подготовленное дерево и откат БД.** Неразрушающая симуляция
  update/uninstall/восстановления владения на staged-дереве с заглушками (без
  установки в систему) и миграции БД на копии: применение, откат, прерывание,
  стабильность `sha256:` id. Проверяется отсутствие остаточных артефактов
  прежней версии, а не только успешный код возврата. Откат БД M10 отделён от
  переноса профилей M5: M5 отвечает за профили и handoff, M10 — за схему БД и
  процедуры пакета (§5,
  [приёмка M10](../README.md#linear)).
