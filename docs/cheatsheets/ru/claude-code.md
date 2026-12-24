---
reference: commands
title: "Шпаргалка по Claude Code: CLI и слеш-команды | LabEx"
description: "Команды Claude Code для планирования, разрешений, CLAUDE.md, восстановления сеансов, контекста и вывода JSON."
pdfUrl: '/cheatsheets/pdf/claude-code-cheatsheet.pdf'
---

# Шпаргалка по Claude Code

> [Практика LabEx · Claude Code](https://labex.io/tutorials/online-claude-code-playground-656100)
>
> Команды Claude Code для планирования, разрешений, CLAUDE.md, восстановления сеансов, контекста и вывода JSON.

## Claude Code CLI

### Терминал

<!-- quick: claude --help -->

Параметры проверены в 2.1.311. Уточните доступные команды через `claude --help` в терминале и `/help` в сеансе.

| Команда | Действие |
| --- | --- |
| `claude --version` | Версия |
| `claude --help` | Параметры CLI |
| `claude` | Интерактивный сеанс |
| `claude "Explain README.md"` | Начальный запрос |

### Возобновление в терминале

<!-- quick: claude --continue -->

| Команда | Действие |
| --- | --- |
| `claude --continue` | Последний сеанс в каталоге |
| `claude --resume` | Выбор сеанса |
| `claude --resume docs-fix` | По имени |

## Слеш-команды

### Управление сеансом

<!-- quick: /help -->

| Команда | Действие |
| --- | --- |
| `/help` | Доступные команды |
| `/rename docs-fix` | Назвать сеанс |
| `/branch` | Ответвить диалог |
| `/resume` | Открыть диалог |
| `/exit` | Выйти |

### Модель и состояние

| Команда | Действие |
| --- | --- |
| `/model` | Выбор модели |
| `/status` | Аккаунт и подключение |
| `/usage` | Расход и лимиты |
| `/doctor` | Диагностика |

:::quiz claude-code-resume
Как продолжить последний диалог здесь без имени?

- [ ] `claude --help`
- [x] `claude --continue`
- [ ] `claude --version`
- [ ] `claude --resume docs-fix`

`claude -c` = `claude --continue`.
:::

## Инструкции и разрешения

### CLAUDE.md

<!-- quick: /init -->

| Команда | Действие |
| --- | --- |
| `/init` | Создать инструкции |
| `/memory` | Проверить файлы памяти |
| `/permissions` | Настроить доступ инструментов |

### План и проверка

<!-- quick: claude --permission-mode plan -->

| Команда | Действие |
| --- | --- |
| `claude --permission-mode plan` | Терминал · режим плана |
| `/plan` | Сеанс · план |
| `/diff` | Сеанс · изменения |

:::quiz claude-code-rules
Где проверить правила доступа к инструментам?

- [ ] `/plan`
- [ ] `/diff`
- [x] `/permissions`
- [ ] `/model`

`/permissions` -> `allow`, `ask`, `deny`.
:::

## Контекст и вывод

### Контекст диалога

<!-- quick: /context -->

| Команда | Действие |
| --- | --- |
| `/context` | Проверить объём |
| `/compact Keep test failures` | Сжатие с акцентом |
| `/clear` | Новый диалог |

### Неинтерактивный CLI

<!-- quick: claude -p "Explain git status" -->

Используйте этот режим только в доверенных каталогах. Запрос доверия рабочей области пропускается.

| Команда | Действие |
| --- | --- |
| `claude -p "Explain git status"` | Ответ и выход |
| `claude -p "Explain JSON" --output-format json` | Оболочка JSON |
| `claude -p "Explain JSON" --no-session-persistence` | Не сохранять сеанс локально |

:::quiz claude-code-compact
Какая команда сжимает текущий диалог?

- [ ] `/clear`
- [ ] `/context`
- [ ] `/exit`
- [x] `/compact`

`/compact` создаёт сводку, `/clear` начинает новый диалог.
:::

## Полезные ссылки

[Claude Code справочник](https://code.claude.com/docs/en/cli-reference) · [/help · Claude Code](https://code.claude.com/docs/en/commands)

- [Шпаргалка по командам Git](./git.md)
- [Шпаргалка по Markdown](./markdown.md)
- [Шпаргалка по Neovim](./neovim.md)
- [Шпаргалка по jq](./jq.md)
