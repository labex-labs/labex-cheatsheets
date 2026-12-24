---
reference: commands
title: "Guia rápido de Claude Code: CLI e comandos de barra | LabEx"
description: "Consulte opções do Claude Code para planos, permissões, CLAUDE.md, retomada de sessões, contexto e saída JSON."
pdfUrl: '/cheatsheets/pdf/claude-code-cheatsheet.pdf'
---

# Guia rápido de Claude Code

> [Laboratório LabEx · Claude Code](https://labex.io/tutorials/online-claude-code-playground-656100)
>
> Consulte opções do Claude Code para planos, permissões, CLAUDE.md, retomada de sessões, contexto e saída JSON.

## Claude Code CLI

### Terminal

<!-- quick: claude --help -->

Opções conferidas na versão 2.1.311. Consulte `claude --help` no terminal e `/help` na sessão para sua versão.

| Comando | Ação |
| --- | --- |
| `claude --version` | Versão |
| `claude --help` | Opções da CLI |
| `claude` | Sessão interativa |
| `claude "Explain README.md"` | Iniciar com pedido |

### Retomar no terminal

<!-- quick: claude --continue -->

| Comando | Ação |
| --- | --- |
| `claude --continue` | Última neste diretório |
| `claude --resume` | Escolher sessão |
| `claude --resume docs-fix` | Por nome |

## Comandos de barra

### Controle da sessão

<!-- quick: /help -->

| Comando | Ação |
| --- | --- |
| `/help` | Comandos disponíveis |
| `/rename docs-fix` | Nomear sessão |
| `/branch` | Ramificar conversa |
| `/resume` | Reabrir conversa |
| `/exit` | Sair |

### Modelo e estado

| Comando | Ação |
| --- | --- |
| `/model` | Escolher modelo |
| `/status` | Conta e conexão |
| `/usage` | Uso e limites |
| `/doctor` | Diagnóstico |

:::quiz claude-code-resume
Como retomar a última conversa aqui sem o nome?

- [ ] `claude --help`
- [x] `claude --continue`
- [ ] `claude --version`
- [ ] `claude --resume docs-fix`

`claude -c` = `claude --continue`.
:::

## Instruções e permissões

### CLAUDE.md

<!-- quick: /init -->

| Comando | Ação |
| --- | --- |
| `/init` | Iniciar instruções |
| `/memory` | Revisar arquivos de memória |
| `/permissions` | Gerenciar permissões |

### Plano e revisão

<!-- quick: claude --permission-mode plan -->

| Comando | Ação |
| --- | --- |
| `claude --permission-mode plan` | Terminal · modo de plano |
| `/plan` | Sessão · planejar |
| `/diff` | Sessão · ver alterações |

:::quiz claude-code-rules
Onde conferir permissões das ferramentas?

- [ ] `/plan`
- [ ] `/diff`
- [x] `/permissions`
- [ ] `/model`

`/permissions` -> `allow`, `ask`, `deny`.
:::

## Contexto e saída

### Contexto da conversa

<!-- quick: /context -->

| Comando | Ação |
| --- | --- |
| `/context` | Ver uso |
| `/compact Keep test failures` | Resumir com foco |
| `/clear` | Nova conversa |

### CLI não interativa

<!-- quick: claude -p "Explain git status" -->

Use este modo apenas em pastas confiáveis. A confirmação interativa de confiança é omitida.

| Comando | Ação |
| --- | --- |
| `claude -p "Explain git status"` | Imprimir e sair |
| `claude -p "Explain JSON" --output-format json` | Resposta em JSON |
| `claude -p "Explain JSON" --no-session-persistence` | Sem salvar sessão local |

:::quiz claude-code-compact
Qual comando resume a conversa para liberar contexto?

- [ ] `/clear`
- [ ] `/context`
- [ ] `/exit`
- [x] `/compact`

`/compact` resume e `/clear` recomeça.
:::

## Links relacionados

[Claude Code referência](https://code.claude.com/docs/en/cli-reference) · [/help · Claude Code](https://code.claude.com/docs/en/commands)

- [Folha de consulta de comandos Git](./git.md)
- [Guia rápido de Markdown](./markdown.md)
- [Guia rápido de Neovim](./neovim.md)
- [Guia rápido de jq](./jq.md)
