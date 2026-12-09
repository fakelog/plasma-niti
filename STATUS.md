# Plasma Niti — Состояние

Обновлено: M0–M2 выполнены, VPN-интерфейс в работе.

## Проверено на хосте

| Проверка | Результат |
|:--|:--|
| Host | CachyOS, Plasma 6.8.4, Wayland, systemd 262 |
| Сборка KCM «Сеть» | `kcm/build-kcm.sh` — успешно |
| Сборка KCM «Сертификаты» | `kcm_certificates/build-kcm.sh` — успешно |
| Сборка helper | `cargo build --release` — успешно, 1.1 МБ |
| Тесты helper | `cargo test` — 21 пройден |
| Тесты backend | `python3 -m unittest discover -s tests` — 43 пройдены |
| Пакет | `makepkg` — `plasma-niti-0.1.0-1-x86_64.pkg.tar.zst`, 59 файлов |
| strongSwan | 6.1.0, `charon-systemd` есть, `strongswan.service` выключена, VICI сокета нет |
| Протокол helper | `status` возвращает `vici: false` и версию `strongSwan 6.1.0` |
| Проверка сервера | профиль без `ca_id` отклоняется с `invalid_arg` |
| Path traversal | `id: "../../etc/passwd"` отклоняется с `invalid_arg` |
| iwd | 3.12 установлен, `/etc/iwd` отсутствует, Wi-Fi ведёт NetworkManager через wpa_supplicant |
| Secret Service | `org.freedesktop.secrets` у `ksecretd`, `gi`/`Secret` работает |
| Python | 3.14.10; `dbus` и `gi` есть; `cryptography`, `secretstorage`, `dbus_next` отсутствуют |
| OpenSSL | 4.1.1, опции `-json` нет ни у одной подкоманды |
| p11-kit | 0.26.6, `trust` есть, системный токен защищён от записи |
| ca-certificates | каталог якорей `/etc/ca-certificates/trust-source/anchors` |

## Ограничения, подтверждённые на практике

- `trust anchor --store` без root не работает: «no configured writable location
  to store anchors». Запись якорей требует helper.
- `/etc/swanctl/swanctl.conf` и каталоги ключей недоступны пользователю,
  поэтому чтение сертификатов и профилей возможно только через helper.
- `openssl x509 -json` не существует в OpenSSL 4.1.1; helper разбирает X.509
  через `x509-parser`, backend — через `ssl._ssl._test_decode_cert`.
- Реальное подключение IKEv2 на этом хосте не проверялось: нет запущенной
  службы strongSwan, нет корпоративного профиля и сертификатов.

## Исправленные дефекты upstream

| Дефект | Исправление |
|:--|:--|
| Пароль Wi-Fi передавался в argv (`nmcli ... password`, `iwctl -P`) | Секрет идёт через `NITI_SECRET_B64`, `nmcli --passwd-file`, stdin для `iwctl` |
| Ответы апплета маршрутизировались по подстроке команды | Однозначная метка команды |
| `ip -j addr` вне try — любой сбой ронял весь status | Разбор обёрнут |
| `wifi_scan` не передавал интерфейс | Передаётся |
| `netd_wifi_connect` использовал iwctl при активном wpa_supplicant | Согласовано с `disconnect` |
| `netd_link_action` сообщал успех независимо от `networkctl` | Проверяется код возврата |
| `service_action` вызывался, но не был реализован | Реализован |
| Polkit-правило разрешало wheel управление **любыми** systemd-юнитами (= root) | Ограничено сетевыми юнитами |

## Известные риски

- `iwd` и `wpa_supplicant` не должны одновременно управлять одним интерфейсом.
  На хосте NetworkManager использует wpa_supplicant; iwd запускать нельзя.
- Записи профилей VPN требуют запущенной службы `strongswan.service` либо
  перезагрузки конфигурации; helper делает `swanctl --load-conns` после записи.

## Открытые вопросы

- Backend апплета вызывает Python на каждый опрос; замена на долгоживущий
  процесс отложена до стабилизации функциональности.
- WPA-Enterprise и Always On VPN требует iwd/strongSwan с реальной
  инфраструктурой; проверка возможна только на разрешённом профиле.
