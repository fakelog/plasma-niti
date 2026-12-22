# Документация Niti

Этот каталог — нормативная архитектурная база проекта. Он описывает как существующий `plasma-niti`, так и целевой **Niti Linux Network & Credential Framework**. Это не заявление о том, что целевая платформа уже реализована.

## Статусы

- **Текущее** — подтверждено исходным кодом и действующими файлами этого репозитория.
- **Переходное** — временное устройство на пути к цели; обязательно имеет условия замены или вывода из эксплуатации.
- **Целевое** — принятое архитектурное направление, которое требует реализации по roadmap.
- **Предложенное** — ещё не принятое решение; не может использоваться как основание для реализации без ADR.

Перечисление компонента, интерфейса или возможности в целевом документе не означает его наличия. Планы и критерии приёмки не являются отчётами о выполнении.

## Разделы

| Раздел | Содержимое |
|:--|:--|
| Архитектура | [Текущее устройство](architecture/CURRENT.md), [условия перехода](architecture/CURRENT.md#transition), [целевая архитектура](architecture/TARGET.md), [контракты провайдеров](architecture/PROVIDER_CONTRACTS.md), [потоки данных](architecture/DATA_FLOWS.md), [границы доверия](architecture/TRUST_BOUNDARIES.md) |
| [Реестр ADR в Linear](https://linear.app/medusium/document/reestr-adr-niti-i-sfera-6b2bcbbbda70) | Архитектурные решения и предложения Niti и Sfera, их последствия и статус |
| [Безопасность](security/THREAT_MODEL.md) | [Модель угроз](security/THREAT_MODEL.md), [авторизация](security/AUTHORIZATION.md), [ключи и секреты](security/KEY_MANAGEMENT.md) |
| [Linear](#linear) | Проекты, этапы, приёмка, план миграции и процессы разработки |
| [API](api/README.md) | [Текущие внутренние интерфейсы](api/CURRENT.md), [целевой публичный API](api/PUBLIC_API.md), [события](api/EVENTS.md), [ошибки](api/ERRORS.md) |
| Разработка | [Разработка](development/DEVELOPMENT.md), [тестирование](development/TESTING.md), [пакетирование](development/PACKAGING.md) |

Действующий протокол привилегированного процесса остаётся в [`helper/PROTOCOL.md`](../helper/PROTOCOL.md). Это внутренний контракт текущей реализации, а не стабильный публичный API Niti.

## Linear

В [Niti](https://linear.app/medusium/project/niti-e18ea9163a95) и
[Sfera](https://linear.app/medusium/project/sfera-645abf03c7d9) ведём задачи,
ошибки, планы, ADR и приёмку этапов. Код, пакет и проверки Sfera находятся в
отдельном проекте `/home/fakelog/Проекты/Sfera`; этот репозиторий описывает
только Niti и её D-Bus-обращение к Sfera. Единственный нормативный источник ADR —
Linear Documents. Сверяйте решения с контрактами и
[условиями перехода](architecture/CURRENT.md#transition) из проверяемой ревизии кода.

Планирование: [дорожная карта и критерии M0–M11](https://linear.app/medusium/document/dorozhnaya-karta-i-priyomka-m0-m11-7e5f3cdccf66)
и [стратегия миграции](https://linear.app/medusium/document/strategiya-migracii-niti-15eff2e3bd1c).

| Документы | Niti | Sfera |
|:--|:--|:--|
| Продукт | [Видение](https://linear.app/medusium/document/videnie-produkta-niti-b5d998e99c3b) | [Видение и границы](https://linear.app/medusium/document/sfera-produktovoe-videnie-i-granicy-proekta-0b0e404fbee8), [управление сертификатами](https://linear.app/medusium/document/sfera-upravlenie-lichnymi-i-mashinnymi-sertifikatami-d77afd5e055b) |
| Архитектура | [Обзор](https://linear.app/medusium/document/obzor-arhitektury-niti-c336c90a6a06), [карта компонентов](https://linear.app/medusium/document/karta-komponentov-platformy-fddc5e8e0869) | [Обзор](https://linear.app/medusium/document/sfera-obzor-arhitektury-i-granic-doveriya-84c7000de0ed), [интеграция с Niti](https://linear.app/medusium/document/sfera-i-niti-kontrakt-integracii-i-razdelenie-otvetstvennosti-d8240ca38de9) |
| Разработка | [Процесс](https://linear.app/medusium/document/process-razrabotki-niti-636923205e0a), [тестирование](https://linear.app/medusium/document/strategiya-testirovaniya-niti-901188945ca6), [выпуск](https://linear.app/medusium/document/podgotovka-vypuska-niti-7ac16aa0b56d) | [Выделение репозитория](https://linear.app/medusium/document/vydelenie-sfera-v-otdelnyj-repozitorij-usloviya-i-granicy-44fc848f9f99), [проверки](https://linear.app/medusium/document/strategiya-proverok-sfera-chto-pokryto-i-chto-net-bd6c89061884), [выпуск](https://linear.app/medusium/document/upravlenie-vypuskom-sfera-postavka-proverki-i-versii-042716f08a5b) |

Работа с задачами: [регламент и шаблон Bug](https://linear.app/medusium/document/kak-vesti-zadachi-i-bagi-sfera-i-niti-6ebead2f7758)
и [инструкция Mixdog](https://linear.app/medusium/document/rabota-v-mixdog-razrabotka-niti-i-sfera-3992705a3617).

Приёмка: [история M0–M1](https://linear.app/medusium/document/istoriya-priyomki-m0-i-m1-06d6b4fcfffd),
[M2](https://linear.app/medusium/issue/MED-2),
[M3 Sfera](https://linear.app/medusium/issue/MED-30) и [M3 Niti](https://linear.app/medusium/issue/MED-3),
[M4](https://linear.app/medusium/issue/MED-5),
[M5 для 1.0](https://linear.app/medusium/issue/MED-158)
([полная приёмка после выпуска](https://linear.app/medusium/issue/MED-4) по [ADR 0022](https://linear.app/medusium/document/adr-0022-upravlenie-vydelennym-strongswan-posle-10-177afef84342)),
[M6](https://linear.app/medusium/issue/MED-18), [M7](https://linear.app/medusium/issue/MED-24),
[M8](https://linear.app/medusium/issue/MED-31), [M9](https://linear.app/medusium/issue/MED-41),
[M10](https://linear.app/medusium/issue/MED-48). [M11](https://linear.app/medusium/issue/MED-55) — исследование.

## Правила согласованности

1. Для фактического поведения источником истины являются код и действующие конфигурации. Документация обязана отражать их, а не объявлять желаемое реализованным.
2. Целевые границы фиксируются в `architecture/TARGET.md` и принятых ADR. Остальные документы раскрывают их, не создавая конкурирующих версий.
3. Публичные контракты, события и ошибки целевой платформы определяются в `docs/api`; roadmap связывает их реализацию с этапами.
4. Модель безопасности и правила авторизации определяются в `docs/security`; диаграммы архитектуры показывают соответствующие границы, но не заменяют нормативные требования.
5. Противоречие устраняется в том же изменении, которое его обнаружило. Нельзя оставлять две одинаково нормативные версии одного решения.
6. При изменении решения существующий ADR не переписывается задним числом: создаётся новый ADR, который явно заменяет прежний.
7. Исторические и полезные действующие документы сохраняются; навигация обновляется вместо создания параллельной документации.
