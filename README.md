# b24onlyoffice

## Платформа управления уязвимостями и обновлениями — концепция

Проектный разбор идеи клиент-серверной системы: инвентаризация ПО → сверка с БДУ ФСТЭК / CVE /
вендорскими фидами → критичность → установка обновлений и ПО на рабочих станциях и серверах →
зеркало репозиториев → дашборд.

- [docs/README.md](docs/README.md) — краткий вердикт, главные выводы, навигация
- [docs/01-architecture.md](docs/01-architecture.md) — как система работает
- [docs/02-remediation-and-platforms.md](docs/02-remediation-and-platforms.md) — исправления, ОС, репозитории, безопасность платформы
- [docs/03-weaknesses.md](docs/03-weaknesses.md) — слабости и риски идеи
- [docs/04-roadmap-and-improvements.md](docs/04-roadmap-and-improvements.md) — MVP, этапы, команда, улучшения
- [docs/05-one-click-update.md](docs/05-one-click-update.md) — режим «обновить всё по кнопке»: план, ограждения, отчёт
- [docs/06-agent-trust.md](docs/06-agent-trust.md) — как агент принимает команды только от сервера (модель доверия)
- [docs/07-ui.md](docs/07-ui.md) — визуал и UX
- [docs/08-product-roadmap.md](docs/08-product-roadmap.md) — план развития до конечного продукта: фазы, гейты, команда, бюджет
- [docs/09-scanner-strategy.md](docs/09-scanner-strategy.md) — какой сканер работает внутри (и почему не один)
- [ui/prototype.html](ui/prototype.html) — интерактивный прототип интерфейса (открыть в браузере)
