# Границы доверия

Статус: **Целевое** (границы целевой платформы) с явно помеченным **Переходным**
слоем (текущая граница — `pkexec` по группе argv1). Диаграммы валидны для
Mermaid (flowchart; метки в кавычках, без неэкранированных `|` внутри узлов).
Нормативные требования авторизации — в [`../security/AUTHORIZATION.md`](../security/AUTHORIZATION.md)
и [`../security/THREAT_MODEL.md`](../security/THREAT_MODEL.md); здесь —
архитектурное расположение границ и соответствие им потоков
([`DATA_FLOWS.md`](DATA_FLOWS.md)), а не сами правила.

Принятые ADR, задающие границы:
[0004](../adr/0004-privilege-separation.md) (разделение привилегий),
[0001](../adr/0001-independent-framework-and-clients.md) (клиенты вне ядра),
[0002](../adr/0002-dbus-versioned-api-and-events.md) (публичный API — граница),
[0005](../adr/0005-credential-and-secret-separation.md) (секреты/ключи),
[0008](../adr/0008-exclusive-interface-ownership.md) (владение интерфейсом).

## 1. Целевая карта границ (диаграмма)

```mermaid
flowchart TD
  subgraph U["Непривилегированный пользовательский уровень"]
    A["Plasma Applet / KCM / CLI / SDK / third-party"]
  end
  subgraph API["Граница 1 — Публичный D-Bus API (ADR 0001, 0002)"]
    B["Версионированный D-Bus API · события · versioned contracts"]
  end
  subgraph D["Граница 2 — niti-daemon (непривилегированный координатор)"]
    C["State/Connection/Profile/Policy/Registry/Lifecycle/Event/Diagnostics"]
  end
  subgraph AUTH["Граница 3 — polkit: авторизация КАЖДОЙ чувствительной операции"]
    P{"polkit: операция, не группа"}
  end
  subgraph AG["Граница 4 — привилегированные компоненты"]
    SA["niti-system-agent (привилегированные сетевые операции)"]
    CB["Credential Broker (контролируемое использование ключей, без извлечения)"]
  end
  subgraph SE["Граница 5 — изоляция контуров секретов"]
    US["User Secrets: oo7 / KWallet / GNOME Keyring (сессия)"]
    SS["System Secrets: systemd credentials / TPM 2.0 (без входа)"]
  end
  SYS["Linux System Layer / Kernel (XFRM, TUN/TAP, Netlink, namespaces, Keyring)"]

  U -->|"запрос (D-Bus, версия контракта)"| B
  B -->|"проверка операции"| AUTH
  AUTH -->|"разрешено"| D
  AUTH -->|"запрещено (нет обхода через другое звено)"| U
  D -->|"сетевые операции"| SA
  D -->|"нужен ключ/секрет"| CB
  CB -->|"криптографическая операция, не ключ"| SE
  SA -->|"нативные privileged APIs"| SYS
  SE -->|"User контур"| US
  SE -->|"System контур"| SS
  US -.->|"ИЗОЛЯЦИЯ: нет доступа"| SS
  SS -.->|"ИЗОЛЯЦИЯ: нет доступа"| US
```

Границы (целевые, не реализованы):

1. **Клиент ↔ Public API**: клиенты не имеют прямого доступа к системному
   уровню и не запускают процессы-операции (ADR 0001). `org.kde.plasma.networkmanagement`
   текущего Plasmoid — идентификатор совместимости, не доказательство этой границы.
2. **Public API ↔ daemon**: polkit-авторизация каждой чувствительной операции
   (не по группе argv1, как сегодня). Обход границы через другое звено запрещён.
3. **daemon ↔ agent/broker**: daemon координирует и хранит состояние
   непривилегированно; привилегированные сетевые операции — только agent;
   ключи — только broker, без извлечения из хранилища (ADR 0004, 0005).
4. **User/System secret contours**: изолированы друг от друга (TARGET.md §4).
5. **Сторонние провайдеры**: процессуальная изоляция (Lifecycle Manager,
   `/run/niti/providers`), без доступа к системному уровню и чужим секретам.

## 2. Где живут секреты (целевое, ADR 0005)

- Секрет не в argv, окружении и журналах — целевое правило для всех контуров.
- Закрытый ключ используется через криптографический интерфейс (broker),
  не извлекается из хранилища.
- VPN-профиль хранит ссылку на credential id, не путь к ключу и не сам секрет.
- Секреты остаются в защищённых хранилищах; в `/var/lib/niti/credentials/`
  — метаданные и ссылки (ADR 0007), не ключи.

## 3. Переходная граница (фактическая, подтверждена кодом)

Статус: **Переходное**. Единственная действующая граница сегодня —
`pkexec /usr/lib/niti/niti-helper <group>` с гранулярностью по **группе argv1**
(`vpn`, `vpn-read`, `cert`, `cert-read`, `trust`, `trust-read`), чтение групп `*-read` — `allow_active=yes`; запись групп `vpn`/`cert`/`trust` —
`auth_admin_keep` (одна политика
`/usr/share/polkit-1/actions/org.kde.niti.helper.policy`,
`helper/PROTOCOL.md` «Права»; ссылка, не копия). Секрет не пишется в
stdout/stderr/журнал/argv (подтверждено `helper/src/vpn.rs`, `backend.py`):
`NITI_SECRET_B64` удаляется из env дочернего pkexec-процесса; Wi-Fi PSK — через
passwd-file/stdin.

```mermaid
flowchart TD
  subgraph NOW["Переходная граница (CURRENT.md §5–6, helper/PROTOCOL.md)"]
    Q["QML/KCM (непривилегированный)"]
    BP["backend.py (pkexec только для vpn/cert/trust)"]
    H["niti-helper (один процесс, pkexec)"]
    SW["strongSwan / p11-kit (привилегированные каталоги /etc/swanctl, /etc/ca-certificates)"]
  end
  Q -->|"QProcess, секрет в env NITI_SECRET_B64"| BP
  BP -->|"pkexec niti-helper <group> · stdin JSON"| H
  H -->|"swanctl / update-ca-trust"| SW
  BP -.->|"NITI_SECRET_B64 удалён из env дочернего процесса"| H
  H -.->|"секрет только в stdin payload · памяти процесса · 0600+O_EXCL+rename"| SW
  Q -.->|"сеть: nmcli/networkctl/resolvectl — БЕЗ pkexec (README Passwordless Actions)"| SW
```

Это НЕ целевые границы: гранулярность по группе заменяется авторизацией по
операции (условие замены — в [TRANSITION.md](TRANSITION.md) §3); pkexec-путь
заменяется daemon → agent + polkit (ADR 0004); одноразовый helper — провайдером
по контракту (ADR 0003). `helper/PROTOCOL.md` остаётся источником переходного
контракта и не объявляется стабильным публичным API Niti.

## 4. Секреты: переходный контур vs целевой

```mermaid
flowchart TD
  subgraph TN["Переходное (CURRENT.md §4, §7)"]
    N1["NITI_SECRET_B64 (env, одноразовый канал)"]
    N2["niti_secrets: KWallet/Secret Service, только User-контур"]
    N3["Wi-Fi PSK через passwd-file / stdin iwctl (0600 temp + rename)"]
  end
  subgraph TG["Целевое (TARGET.md §4, ADR 0005)"]
    T1["User Secrets: oo7 / KWallet / GNOME Keyring — изолированный контур"]
    T2["System Secrets: systemd credentials / TPM 2.0 — изолированный контур"]
    T3["Credential Broker: ключ не извлекается, криптографический интерфейс"]
  end
  TN -.->|"условие замены (TRANSITION.md §4): env-канал и pkexec-путь секрета"| TG
```

В переходном устройстве **нет** System-контура (systemd credentials/TPM) и нет
broker: секрет проходит через env→payload→файл 0600 в одноразовом процессе.
Это целевое направление, не выполненное (CURRENT.md §7).

## 5. Чего нет (защита от «planned as implemented»)

- Целевые границы 1–5 (раздел 1) **не реализованы**: нет демона, нет
  polkit-по-операции, нет agent/broker, нет изоляции контуров как сервиса.
- `helper/PROTOCOL.md` **не** является стабильным публичным API Niti; это
  переходный внутренний контракт (ссылка, без копирования схем).
- `org.kde.plasma.networkmanagement` — идентификатор совместимости Plasmoid,
  не доказательство границы «клиент ↔ публичный API».
- Требования авторизации (что именно polkit-авторизуется и как) — в
  `docs/security`, не в этом разделе (правило согласованности docs/README).
