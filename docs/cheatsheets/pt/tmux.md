---
reference: keys
title: "Guia rápido do tmux: atalhos de teclado e comandos | LabEx"
description: "Divida painéis, troque de janela e retome sessões do tmux. Pressione Ctrl+b, solte as duas teclas e pressione a próxima. Baixe o PDF para imprimir."
pdfUrl: '/cheatsheets/pdf/tmux-cheatsheet.pdf'
---

# Guia rápido do tmux

> [Pratique tmux no LabEx](https://labex.io/tutorials/linux-tmux-command-with-practical-examples-422960)
>
> Mantenha seus processos em execução ao encerrar a conexão SSH.

## Atalhos de teclado do tmux

### Como usar o prefixo

No tmux, pressione `Ctrl+b`, solte as duas teclas e pressione `%` para dividir o painel em duas colunas. Siga a mesma sequência nos outros atalhos. Execute os comandos que começam com `tmux` no shell.

| Atalho | Ação |
| --- | --- |
| `Ctrl+b %` | Dividir em duas colunas |
| `Ctrl+b "` | Dividir em duas linhas |
| `Ctrl+b Arrow` | Ir para o painel na direção da seta |
| `Ctrl+b z` | Ampliar o painel ou restaurar a disposição |
| `Ctrl+b c` | Criar uma janela |
| `Ctrl+b w` | Escolher uma janela na árvore |
| `Ctrl+b d` | Desconectar sem parar os programas |
| `Ctrl+b s` | Trocar de sessão |
| `Ctrl+b [` | Entrar no modo de cópia para rolar a tela |
| `Ctrl+b ]` | Colar o último conteúdo do buffer do tmux |
| `Ctrl+b :` | Abrir a linha de comandos do tmux |
| `Ctrl+b ?` | Listar atalhos |

## Sessões

### Criar uma sessão com nome

<!-- quick[Nova sessão]: tmux new -s work -->

| Comando | Ação |
| --- | --- |
| `tmux new -s work` | Execute fora do tmux. Troque work pelo nome do projeto. Cada sessão contém janelas, e cada janela contém um ou mais painéis. |

### Desconectar e listar sessões

<!-- quick[Listar sessões]: tmux ls -->

| Comando | Ação |
| --- | --- |
| `tmux ls` | Pressione Ctrl+b e depois d. Para listar as sessões, use a mesma conta na mesma máquina. |

### Retomar uma sessão após uma queda do SSH

<!-- quick[Reconectar]: tmux attach -t work -->

| Comando | Ação |
| --- | --- |
| `tmux attach -t work` | Entre novamente via SSH e execute o comando na máquina remota. Reiniciar a máquina encerra a sessão. |

### Criar ou retomar uma sessão

| Comando | Ação |
| --- | --- |
| `tmux new -As work` | Com -A, o tmux retoma work se ela existir ou cria a sessão. Dentro do tmux, use Ctrl+b e depois s para trocar de sessão. |

### Renomear ou encerrar uma sessão

Use `Ctrl+b` e depois `$` para renomear. Salve seu trabalho antes de usar `tmux kill-session -t work`. O comando encerra a sessão e fecha as janelas que ela não compartilha com outras sessões.

## Janelas

### Alternar, renomear e fechar janelas

As janelas funcionam como abas. Na barra de status, `*` indica a janela ativa.

| Atalho | Ação |
| --- | --- |
| `Ctrl+b n` | Próxima janela |
| `Ctrl+b p` | Janela anterior |
| `Ctrl+b l` | Última janela ativa |
| `Ctrl+b 0–9` | Selecionar pelo número |
| `Ctrl+b ,` | Renomear a janela |
| `Ctrl+b &` | Confirmar o fechamento da janela e de todos os seus painéis |

## Divisão e tamanho dos painéis

### Dividir na horizontal ou na vertical

Em um painel, use `-h` para abrir um shell à direita e depois `-v` para dividir o lado direito em duas linhas.

```bash
tmux split-window -h
tmux split-window -v
```

### Alternar, redimensionar e fechar painéis

Pressione `Ctrl+b` e depois `:`, digite `resize-pane -R 5` e pressione Enter para mover a divisória cinco colunas à direita.

| Atalho | Ação |
| --- | --- |
| `Ctrl+b o` | Ir para o próximo painel |
| `Ctrl+b q` | Exibir os números e pressionar um deles para ir ao painel |
| `Ctrl+b Ctrl+Arrow` | Ajustar uma linha ou coluna |
| `Ctrl+b Space` | Alternar entre layouts |
| `Ctrl+b !` | Mover o painel para uma nova janela |
| `Ctrl+b x` | Fechar o painel após confirmação |

## Rolagem, pesquisa, cópia e colagem

### Ver o histórico no modo de cópia

| Comando | Ação |
| --- | --- |
| `tmux show-options -Awv mode-keys` | Pressione Ctrl+b e depois [. Role com as setas ou Page Up e Page Down. Saia com q. Confira as teclas ativas com o comando abaixo. |

### Copiar texto com as teclas do Emacs ou vi

No modo de cópia, dispense o prefixo. Inicie a seleção, mova o cursor e copie. Use `Ctrl+b` e depois `]` para colar do buffer do tmux. A integração com a área de transferência depende do terminal e das configurações.

| Ação | Emacs | vi |
| --- | --- | --- |
| Buscar para trás | `Ctrl+r` | `?` |
| Iniciar seleção | `Ctrl+Space` | `Space` |
| Copiar e sair | `Alt+w` | `Enter` |

## Configuração e solução de problemas

### Ativar o mouse e as teclas do vi

Adicione estas linhas a `~/.tmux.conf` para rolar e selecionar painéis com o mouse e usar as teclas do vi no modo de cópia.

```text
set -g mouse on
setw -g mode-keys vi
```

### Recarregar ~/.tmux.conf

| Comando | Ação |
| --- | --- |
| `tmux source-file ~/.tmux.conf` | Após salvar, execute em um painel para aplicar as alterações sem reiniciar o tmux. |

### Por que Ctrl+b não funciona?

Confira o prefixo e os atalhos. Se o primeiro comando retornar `C-a`, use `Ctrl+a`.

```bash
tmux show-options -gv prefix
tmux list-keys -T prefix
```

:::quiz tmux-detach-1
Você iniciou uma compilação via SSH em um painel do tmux. Como se desconectar sem interrompê-la?

- [ ] `Ctrl+b` `x`
- [x] `Ctrl+b` `d`
- [ ] `Ctrl+b` `&`
- [ ] `exit`

Pressione `Ctrl+b` e depois `d`. Ao voltar à mesma máquina, procure a sessão com `tmux ls` e retome-a com `tmux attach -t work` se o nome for `work`.
:::

## Links relacionados

[Manual do tmux](https://man.openbsd.org/tmux.1)

- [Folha de consulta de comandos Ubuntu](./linux.md)
- [Folha de consulta de comandos Bash](./shell.md)
- [Folha de consulta de comandos Vim](./vim.md)
- [Guia rápido de Neovim](./neovim.md)
