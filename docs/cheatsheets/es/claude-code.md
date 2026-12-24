---
reference: commands
title: "Guía rápida de Claude Code: CLI y comandos de barra | LabEx"
description: "Consulta opciones de Claude Code y comandos para planes, permisos, CLAUDE.md, sesiones, contexto y salida JSON."
pdfUrl: '/cheatsheets/pdf/claude-code-cheatsheet.pdf'
---

# Guía rápida de Claude Code

> [Laboratorio LabEx · Claude Code](https://labex.io/tutorials/online-claude-code-playground-656100)
>
> Consulta opciones de Claude Code y comandos para planes, permisos, CLAUDE.md, sesiones, contexto y salida JSON.

## Claude Code CLI

### Terminal

<!-- quick: claude --help -->

Opciones verificadas en 2.1.311. Consulta `claude --help` en la terminal y `/help` en la sesión para tu versión.

| Comando | Acción |
| --- | --- |
| `claude --version` | Versión |
| `claude --help` | Opciones CLI |
| `claude` | Sesión interactiva |
| `claude "Explain README.md"` | Iniciar con una petición |

### Retomar desde terminal

<!-- quick: claude --continue -->

| Comando | Acción |
| --- | --- |
| `claude --continue` | Última en este directorio |
| `claude --resume` | Elegir sesión |
| `claude --resume docs-fix` | Por nombre |

## Comandos de barra

### Control de sesión

<!-- quick: /help -->

| Comando | Acción |
| --- | --- |
| `/help` | Comandos disponibles |
| `/rename docs-fix` | Nombrar sesión |
| `/branch` | Ramificar conversación |
| `/resume` | Reabrir conversación |
| `/exit` | Salir |

### Modelo y estado

| Comando | Acción |
| --- | --- |
| `/model` | Elegir modelo |
| `/status` | Cuenta y conexión |
| `/usage` | Uso y límites |
| `/doctor` | Diagnóstico |

:::quiz claude-code-resume
¿Cómo retomar aquí la última conversación sin su nombre?

- [ ] `claude --help`
- [x] `claude --continue`
- [ ] `claude --version`
- [ ] `claude --resume docs-fix`

`claude -c` = `claude --continue`.
:::

## Instrucciones y permisos

### CLAUDE.md

<!-- quick: /init -->

| Comando | Acción |
| --- | --- |
| `/init` | Iniciar instrucciones |
| `/memory` | Ver archivos de memoria |
| `/permissions` | Gestionar permisos |

### Plan y revisión

<!-- quick: claude --permission-mode plan -->

| Comando | Acción |
| --- | --- |
| `claude --permission-mode plan` | Terminal · modo de plan |
| `/plan` | Sesión · planificar |
| `/diff` | Sesión · ver cambios |

:::quiz claude-code-rules
¿Dónde revisar permisos de herramientas?

- [ ] `/plan`
- [ ] `/diff`
- [x] `/permissions`
- [ ] `/model`

`/permissions` -> `allow`, `ask`, `deny`.
:::

## Contexto y salida

### Contexto de conversación

<!-- quick: /context -->

| Comando | Acción |
| --- | --- |
| `/context` | Ver uso |
| `/compact Keep test failures` | Resumir con énfasis |
| `/clear` | Nueva conversación |

### CLI no interactiva

<!-- quick: claude -p "Explain git status" -->

Usa este modo solo en directorios de confianza. Omite la confirmación interactiva del espacio de trabajo.

| Comando | Acción |
| --- | --- |
| `claude -p "Explain git status"` | Imprimir y salir |
| `claude -p "Explain JSON" --output-format json` | Respuesta en JSON |
| `claude -p "Explain JSON" --no-session-persistence` | No guardar sesión local |

:::quiz claude-code-compact
¿Qué comando resume la conversación y libera contexto?

- [ ] `/clear`
- [ ] `/context`
- [ ] `/exit`
- [x] `/compact`

`/compact` resume y `/clear` empieza de cero.
:::

## Enlaces relacionados

[Claude Code referencia](https://code.claude.com/docs/en/cli-reference) · [/help · Claude Code](https://code.claude.com/docs/en/commands)

- [Hoja de trucos de comandos Git](./git.md)
- [Guía rápida de Markdown](./markdown.md)
- [Guía rápida de Neovim](./neovim.md)
- [Guía rápida de jq](./jq.md)
