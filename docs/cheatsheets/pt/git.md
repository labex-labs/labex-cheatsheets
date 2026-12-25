---
reference: commands
title: 'Folha de consulta de comandos Git | LabEx'
description: 'Confira as alterações antes do commit, compare branches, consulte o histórico e retire um arquivo da área de preparação sem perder suas edições.'
pdfUrl: '/cheatsheets/pdf/git-cheatsheet.pdf'
---

# Folha de consulta de comandos Git

> [Pratique comandos Git com laboratórios práticos](https://labex.io/pt/learn/git)
>
> Use esta folha de consulta de comandos Git como referência rápida para tarefas diárias de controle de versão. Ela cobre configuração de repositório, staging, commits, branches, merges, rebases, remotes, stashes, histórico, comandos de desfazer e colaboração no GitHub.

## Configuração e Inicialização de Repositório

### Inicializar Repositório: `git init`

| Comando | Ação |
| --- | --- |
| `git init` | Inicializar novo repositório |
| `git init project-name` | Inicializar em novo diretório |
| `git init --bare` | Inicializar repositório bare (sem diretório de trabalho) |
| `git init --template=path` | Usar diretório de template personalizado |

### Clonar Repositório: `git clone`

| Comando | Ação |
| --- | --- |
| `git clone https://github.com/user/repo.git` | Clonar via HTTPS |
| `git clone git@github.com:user/repo.git` | Clonar via SSH |
| `git clone repo.git local-name` | Clonar com nome personalizado |
| `git clone --depth 1 repo.git` | Clonagem superficial (apenas o commit mais recente) |

### Configuração Global: `git config`

| Comando | Ação |
| --- | --- |
| `git config --global user.name "Your Name"` | Nome do autor |
| `git config --global user.email "your.email@example.com"` | E-mail do autor |
| `git config --global init.defaultBranch main` | Branch padrão |
| `git config --list` | Visualizar todas as configurações |

### Configuração Local: `git config --local`

| Comando | Ação |
| --- | --- |
| `git config user.name "Project Name"` | Definir apenas para o repositório atual |
| `git config user.email "project@example.com"` | E-mail específico do projeto |

### Gerenciamento de Remotos: `git remote`

| Comando | Ação |
| --- | --- |
| `git remote add origin https://github.com/user/repo.git` | Adicionar remoto |
| `git remote -v` | Listar todos os remotos com URLs |
| `git remote show origin` | Mostrar informações detalhadas do remoto |
| `git remote rename origin upstream` | Renomear remoto |
| `git remote remove upstream` | Remover remoto |

### Armazenamento de Credenciais: `git config credential`

| Comando | Ação |
| --- | --- |
| `git config --global credential.helper cache` | Cache por 15 minutos |
| `git config --global credential.helper store` | Salvar em texto simples |
| `git config --global credential.helper 'cache --timeout=3600'` | Cache por 1 hora |

## Informações e Status do Repositório

### Verificar Status: `git status`

<!-- quick: git status -sb -->

| Comando | Ação |
| --- | --- |
| `git status` | Informações de status completas |
| `git status -s` | Formato de status curto |
| `git status --porcelain` | Formato legível por máquina |
| `git status --ignored` | Mostrar também arquivos ignorados |

### Visualizar Diferenças: `git diff`

<!-- quick: git diff -->

| Comando | Ação |
| --- | --- |
| `git diff` | Alterações no diretório de trabalho vs staging |
| `git diff --staged` | Alterações no staging vs último commit |
| `git diff HEAD` | Todas as alterações não confirmadas |
| `git diff file.txt` | Alterações em um arquivo específico |

### Visualizar Histórico: `git log`

<!-- quick: git log --oneline -10 -->

| Comando | Ação |
| --- | --- |
| `git log` | Histórico de commits completo |
| `git log --oneline` | Formato condensado de uma linha |
| `git log -5` | Mostrar os últimos 5 commits |
| `git log --graph --all` | Gráfico visual de branches |

## Staging e Confirmação de Alterações

### Preparar Arquivos: `git add`

| Comando | Ação |
| --- | --- |
| `git add file.txt` | Preparar arquivo específico |
| `git add .` | Preparar todas as alterações no diretório atual |
| `git add -A` | Preparar todas as alterações (incluindo exclusões) |
| `git add *.js` | Preparar todos os arquivos JavaScript |
| `git add -p` | Preparação interativa (modo patch) |

### Confirmar Alterações: `git commit`

| Comando | Ação |
| --- | --- |
| `git commit -m "Add user authentication"` | Commit com mensagem |
| `git commit -a -m "Update docs"` | Preparar e confirmar arquivos modificados |
| `git commit --amend` | Modificar o último commit |
| `git commit --no-edit --amend` | Modificar sem alterar a mensagem |

:::quiz git-commit-1
O que `git commit -m "message"` faz?

- [x] Cria um novo commit com a mensagem especificada
- [ ] Prepara todas as alterações no diretório de trabalho
- [ ] Envia as alterações para o repositório remoto
- [ ] Cria uma nova branch

O comando `git commit -m` cria um novo commit com as alterações preparadas e as salva no histórico do repositório com a mensagem fornecida. Ele não envia para o remoto nem cria branches.
:::

### Despreparar Arquivos: `git reset`

<!-- quick: git restore --staged README.md -->

| Comando | Ação |
| --- | --- |
| `git reset file.txt` | Despreparar arquivo específico |
| `git reset` | Despreparar todos os arquivos |
| `git reset --soft HEAD~1` | Desfazer último commit, mantendo alterações preparadas |
| `git reset --hard HEAD~1` | Desfazer último commit, descartando alterações |

### Descartar Alterações: `git checkout` / `git restore`

| Comando | Ação |
| --- | --- |
| `git checkout -- file.txt` | Descartar alterações no arquivo (sintaxe antiga) |
| `git restore file.txt` | Descartar alterações no arquivo (nova sintaxe) |
| `git restore --staged file.txt` | Despreparar arquivo (nova sintaxe) |
| `git checkout .` | Descartar todas as alterações não confirmadas |

## Operações de Branch

### Listar Branches: `git branch`

<!-- quick: git branch -a -->

| Comando | Ação |
| --- | --- |
| `git branch` | Listar branches locais |
| `git branch -a` | Listar todos os branches (locais e remotos) |
| `git branch -r` | Listar apenas branches remotos |
| `git branch -v` | Mostrar último commit em cada branch |

### Criar e Mudar: `git checkout` / `git switch`

<!-- quick: git switch -c feature/login -->

| Comando | Ação |
| --- | --- |
| `git checkout -b feature-branch` | Criar e mudar para nova branch |
| `git switch -c feature-branch` | Criar e mudar (nova sintaxe) |
| `git checkout main` | Mudar para branch existente |
| `git switch main` | Mudar para branch existente (nova sintaxe) |

:::quiz git-branch-1
O que `git checkout -b feature-branch` faz?

- [ ] Deleta a branch feature-branch
- [x] Cria uma nova branch chamada feature-branch e muda para ela
- [ ] Mescla feature-branch na branch atual
- [ ] Mostra o histórico de commits da feature-branch

A flag `-b` cria uma nova branch, e `checkout` muda para ela. Este comando combina ambas as operações: criar a branch e imediatamente mudar para ela.
:::

### Mesclar Branches: `git merge`

| Comando | Ação |
| --- | --- |
| `git merge feature-branch` | Mesclar feature-branch na branch atual |
| `git merge --no-ff feature-branch` | Mesclagem forçada |
| `git merge --squash feature-branch` | Agrupar commits antes de mesclar |

### Deletar Branches: `git branch -d`

| Comando | Ação |
| --- | --- |
| `git branch -d feature-branch` | Deletar branch mesclada |
| `git branch -D feature-branch` | Deletar branch não mesclada forçadamente |
| `git push origin --delete feature-branch` | Deletar branch remota |

## Operações de Repositório Remoto

### Buscar Atualizações: `git fetch`

<!-- quick: git fetch origin -->

| Comando | Ação |
| --- | --- |
| `git fetch` | Buscar do remoto padrão |
| `git fetch origin` | Buscar de um remoto específico |
| `git fetch --all` | Buscar de todos os remotos |
| `git fetch origin main` | Buscar branch específica |

### Puxar Alterações: `git pull`

| Comando | Ação |
| --- | --- |
| `git pull` | Puxar da branch de rastreamento |
| `git pull origin main` | Puxar de branch remota específica |
| `git pull --rebase` | Puxar com rebase em vez de merge |
| `git pull --ff-only` | Apenas fast-forward, sem commits de merge |

:::quiz git-pull-1
Qual é a diferença entre `git fetch` e `git pull`?

- [ ] Não há diferença; eles fazem a mesma coisa
- [ ] git fetch envia alterações, git pull baixa alterações
- [x] git fetch baixa alterações sem mesclar, git pull baixa e mescla alterações
- [ ] git fetch funciona com repositórios locais, git pull funciona com repositórios remotos

`git fetch` baixa alterações do repositório remoto, mas não as mescla na sua branch atual. `git pull` executa ambas as operações: ele busca as alterações e depois as mescla na sua branch atual.
:::

### Enviar Alterações: `git push`

| Comando | Ação |
| --- | --- |
| `git push` | Enviar para a branch de rastreamento |
| `git push origin main` | Enviar para branch remota específica |
| `git push -u origin feature` | Enviar e configurar rastreamento upstream |
| `git push --force-with-lease` | Envio forçado seguro |

:::quiz git-push-1
O que `git push -u origin feature` faz?

- [ ] Deleta a branch feature do remoto
- [ ] Puxa alterações da branch feature
- [ ] Mescla a branch feature em main
- [x] Envia a branch feature para origin e configura o rastreamento

A flag `-u` (ou `--set-upstream`) envia a branch para o repositório remoto e configura o rastreamento, para que comandos futuros de `git push` e `git pull` saibam qual branch remota usar.
:::

### Rastrear Branches Remotas: `git branch --track`

| Comando | Ação |
| --- | --- |
| `git branch --set-upstream-to=origin/main main` | Configurar rastreamento |
| `git checkout -b local-branch origin/remote-branch` | Rastrear branch remota |

## Stashing e Armazenamento Temporário

### Stash Alterações: `git stash`

| Comando | Ação |
| --- | --- |
| `git stash` | Stash alterações atuais |
| `git stash save "Work in progress on feature X"` | Stash com mensagem |
| `git stash -u` | Incluir arquivos não rastreados |
| `git stash --keep-index` | Stash apenas alterações não preparadas |

### Listar Stashes: `git stash list`

<!-- quick: git stash list -->

| Comando | Ação |
| --- | --- |
| `git stash list` | Mostrar todos os stashes |
| `git stash show` | Mostrar alterações no stash mais recente |
| `git stash show stash@{1}` | Mostrar alterações em um stash específico |

### Aplicar Stashes: `git stash apply`

| Comando | Ação |
| --- | --- |
| `git stash apply` | Aplicar stash mais recente |
| `git stash apply stash@{1}` | Aplicar stash específico |
| `git stash pop` | Aplicar e remover o stash mais recente |
| `git stash drop` | Deletar stash mais recente |
| `git stash branch new-branch stash@{1}` | Criar branch a partir do stash |
| `git stash clear` | Deletar todos os stashes |

:::quiz git-stash-1
Qual é a diferença entre `git stash apply` e `git stash pop`?

- [ ] git stash apply remove o stash, git stash pop o mantém
- [x] git stash apply mantém o stash, git stash pop o remove após a aplicação
- [ ] git stash apply funciona com repositórios remotos, git stash pop funciona localmente
- [ ] Não há diferença; eles fazem a mesma coisa

`git stash apply` restaura as alterações salvas, mas mantém o stash na lista de stashes. `git stash pop` aplica o stash e depois o remove da lista de stashes, o que é útil quando você não precisa mais do stash.
:::

## Análise de Histórico e Log

### Visualizar Histórico de Commits: `git log`

| Comando | Ação |
| --- | --- |
| `git log --oneline --graph --all` | Histórico visual de branches |
| `git log --author="John Doe"` | Commits de um autor específico |
| `git log --since="2 weeks ago"` | Commits recentes |
| `git log --grep="bug fix"` | Buscar mensagens de commit |

### Culpar e Anotar: `git blame`

| Comando | Ação |
| --- | --- |
| `git blame file.txt` | Mostrar autoria linha por linha |
| `git blame -L 10,20 file.txt` | Blame em linhas específicas |
| `git annotate file.txt` | Alternativa para blame |

### Pesquisar Repositório: `git grep`

| Comando | Ação |
| --- | --- |
| `git grep "function"` | Pesquisar texto em arquivos rastreados |
| `git grep -n "TODO"` | Pesquisar com números de linha |
| `git grep --cached "bug"` | Pesquisar em arquivos preparados |

### Mostrar Detalhes do Commit: `git show`

| Comando | Ação |
| --- | --- |
| `git show` | Mostrar detalhes do último commit |
| `git show HEAD~1` | Mostrar commit anterior |
| `git show abc123` | Mostrar commit específico pelo hash |
| `git show --stat` | Mostrar commit com estatísticas de arquivo |

## Desfazendo Alterações e Editando Histórico

### Reverter Commits: `git revert`

| Comando | Ação |
| --- | --- |
| `git revert HEAD` | Reverter o último commit |
| `git revert abc123` | Reverter commit específico |
| `git revert HEAD~3..HEAD` | Reverter intervalo de commits |
| `git revert --no-commit abc123` | Reverter sem commit automático |

### Resetar Histórico: `git reset`

| Comando | Ação |
| --- | --- |
| `git reset --soft HEAD~1` | Desfazer commit, manter alterações preparadas |
| `git reset --mixed HEAD~1` | Desfazer commit e staging |
| `git reset --hard HEAD~1` | Desfazer commit, staging e diretório de trabalho |

### Rebase Interativo: `git rebase -i`

| Comando | Ação |
| --- | --- |
| `git rebase -i HEAD~3` | Rebase interativo dos últimos 3 commits |
| `git rebase -i main` | Rebase da branch atual sobre main |
| `git rebase --continue` | Continuar após resolver conflitos |
| `git rebase --abort` | Cancelar operação de rebase |

### Cherry-pick: `git cherry-pick`

| Comando | Ação |
| --- | --- |
| `git cherry-pick abc123` | Aplicar commit específico na branch atual |
| `git cherry-pick abc123..def456` | Aplicar intervalo de commits |
| `git cherry-pick -n abc123` | Cherry-pick sem confirmar |

## Resolução de Conflitos

### Conflitos de Merge: Processo de Resolução

| Comando | Ação |
| --- | --- |
| `git status` | Verificar arquivos em conflito |
| `git add resolved-file.txt` | Marcar conflito como resolvido |
| `git commit` | Completar o merge |
| `git merge --abort` | Cancelar merge e retornar ao estado anterior |

### Ferramentas de Merge: `git mergetool`

| Comando | Ação |
| --- | --- |
| `git mergetool` | Iniciar ferramenta de merge padrão |
| `git config --global merge.tool vimdiff` | Definir ferramenta de merge padrão |
| `git mergetool --tool=meld` | Usar ferramenta específica para este merge |

### Marcadores de Conflito: Entendendo o Formato

Interpreta os marcadores de conflito do Git nos arquivos.

```text
<<<<<<< HEAD
Conteúdo da branch atual
=======
Conteúdo da branch de entrada
>>>>>>> feature-branch
```

Após editar o arquivo para resolver:

```bash
git add conflicted-file.txt
git commit
```

### Ferramentas de Diff: `git difftool`

| Comando | Ação |
| --- | --- |
| `git difftool` | Iniciar ferramenta de diff para alterações |
| `git config --global diff.tool vimdiff` | Definir ferramenta de diff padrão |

## Marcação e Lançamentos (Tagging)

### Criar Tags: `git tag`

| Comando | Ação |
| --- | --- |
| `git tag v1.0` | Criar tag leve (lightweight) |
| `git tag -a v1.0 -m "Version 1.0 release"` | Criar tag anotada |
| `git tag -a v1.0 abc123` | Marcar commit específico |
| `git tag -s v1.0` | Criar tag assinada |

### Listar e Mostrar Tags: `git tag -l`

| Comando | Ação |
| --- | --- |
| `git tag` | Listar todas as tags |
| `git tag -l "v1.*"` | Listar tags que correspondem ao padrão |
| `git show v1.0` | Mostrar detalhes da tag |

### Enviar Tags: `git push --tags`

| Comando | Ação |
| --- | --- |
| `git push origin v1.0` | Enviar tag específica |
| `git push --tags` | Enviar todas as tags |
| `git push origin --tags` | Enviar todas as tags para um remoto específico |

### Deletar Tags: `git tag -d`

| Comando | Ação |
| --- | --- |
| `git tag -d v1.0` | Deletar tag local |
| `git push origin --delete tag v1.0` | Deletar tag remota |
| `git push origin :refs/tags/v1.0` | Sintaxe alternativa para deletar |

## Configuração e Aliases do Git

### Visualizar Configuração: `git config --list`

| Comando | Ação |
| --- | --- |
| `git config --list` | Mostrar todas as configurações |
| `git config --global --list` | Mostrar apenas configurações globais |
| `git config --local --list` | Mostrar configurações específicas do repositório |
| `git config user.name` | Mostrar uma configuração específica |

### Criar Aliases: `git config alias`

| Comando | Ação |
| --- | --- |
| `git config --global alias.st status` | git st = git status |
| `git config --global alias.co checkout` | git co = git checkout |
| `git config --global alias.br branch` | git br = git branch |
| `git config --global alias.ci commit` | git ci = git commit |

### Aliases Avançados: Comandos Complexos

| Comando | Ação |
| --- | --- |
| `git config --global alias.lg "log --oneline --graph --all"` | git lg |
| `git config --global alias.unstage "reset HEAD --"` | git unstage |
| `git config --global alias.last "log -1 HEAD"` | git last |
| `git config --global alias.visual "!gitk"` | git visual |

### Configuração do Editor: `git config core.editor`

| Comando | Ação |
| --- | --- |
| `git config --global core.editor "code --wait"` | VS Code |
| `git config --global core.editor "vim"` | Vim |
| `git config --global core.editor "nano"` | Nano |

## Desempenho e Otimização

### Manutenção do Repositório: `git gc`

| Comando | Ação |
| --- | --- |
| `git gc` | Coleta de lixo padrão |
| `git gc --aggressive` | Otimização mais completa |
| `git gc --auto` | Executar apenas se necessário |
| `git fsck` | Verificar integridade do repositório |

### Manipulação de Arquivos Grandes: `git lfs`

| Comando | Ação |
| --- | --- |
| `git lfs install` | Instalar LFS no repositório |
| `git lfs track "*.pdf"` | Rastrear arquivos PDF com LFS |
| `git lfs ls-files` | Listar arquivos rastreados por LFS |
| `git lfs migrate import --include="*.zip"` | Migrar arquivos existentes |

### Clonagens Rasas (Shallow Clones): Reduzindo o Tamanho do Repositório

| Comando | Ação |
| --- | --- |
| `git clone --depth 1 https://github.com/user/repo.git` | Apenas o commit mais recente |
| `git clone --depth 10 repo.git` | Últimos 10 commits |
| `git fetch --unshallow` | Converter clone raso em completo |

### Sparse Checkout: Trabalhando com Subdiretórios

Faz checkout apenas de partes específicas de repositórios grandes.

```bash
git config core.sparseCheckout true
echo "src/*" > .git/info/sparse-checkout
# Aplicar sparse checkout
git read-tree -m -u HEAD
```

## Instalação e Configuração do Git

### Gerenciadores de Pacotes: `apt`, `yum`, `brew`

| Comando | Ação |
| --- | --- |
| `sudo apt install git` | Ubuntu/Debian |
| `sudo yum install git` | CentOS/RHEL |
| `brew install git` | macOS com Homebrew |
| `winget install Git.Git` | Windows com winget |

### Download e Instalação: Instaladores Oficiais

| Comando | Ação |
| --- | --- |
| `git --version` | Verificar instalação |
| `which git` | Mostrar caminho do executável do Git |

Baixar de [git-scm.com](https://git-scm.com/downloads)

### Configuração Inicial: Identidade do Usuário

| Comando | Ação |
| --- | --- |
| `git config --global user.name "Your Full Name"` | Nome do autor |
| `git config --global user.email "your.email@example.com"` | E-mail do autor |
| `git config --global init.defaultBranch main` | Branch padrão |
| `git config --global pull.rebase false` | Definir comportamento de merge |

## Fluxos de Trabalho e Melhores Práticas do Git

### Fluxo de Branch de Recurso (Feature Branch Workflow)

| Comando | Ação |
| --- | --- |
| `git checkout main` | Começar da branch main |
| `git pull origin main` | Obter últimas alterações |
| `git checkout -b feature/user-auth` | Criar branch de recurso |
| `git push -u origin feature/user-auth` | Enviar branch de recurso |

### Git Flow: Modelo Estruturado de Branching

| Comando | Ação |
| --- | --- |
| `git flow init` | Inicializar Git Flow |
| `git flow feature start new-feature` | Iniciar recurso |
| `git flow feature finish new-feature` | Finalizar recurso |
| `git flow release start 1.0.0` | Iniciar branch de lançamento |

### Convenções de Mensagens de Commit

| Comando | Ação |
| --- | --- |
| `git commit -m "feat(auth): add user login functionality"` | feat |
| `git commit -m "fix(api): resolve null pointer exception"` | fix |
| `git commit -m "docs(readme): update installation instructions"` | docs |
| `git commit -m "refactor(utils): simplify date formatting"` | refactor |

`<type>(<scope>): <subject>`

### Commits Atômicos: Melhores Práticas

| Comando | Ação |
| --- | --- |
| `git add -p` | Preparar alterações interativamente |
| `git commit -m "Add validation to email field"` | Alteração específica |

```bash
# Evitar: git commit -m "Fix stuff" # Muito vago
# Bom:  git commit -m "Fix email validation regex pattern"
```

## Solução de Problemas e Recuperação

### Reflog: Ferramenta de Recuperação

| Comando | Ação |
| --- | --- |
| `git reflog` | Mostrar log de referências |
| `git reflog show HEAD` | Mostrar movimentos do HEAD |
| `git checkout abc123` | Recuperar commit perdido |
| `git branch recovery-branch abc123` | Criar branch a partir de commit perdido |

### Repositório Corrompido: Reparo

| Comando | Ação |
| --- | --- |
| `git fsck --full` | Verificar integridade do repositório |
| `git fsck --unreachable` | Verificar objetos inacessíveis |
| `git ls-files --stage` | Inspecionar o índice |

### Problemas de Autenticação

| Comando | Ação |
| --- | --- |
| `git remote set-url origin https://github.com/user/repo.git` | Definir a URL HTTPS do remoto |
| `ssh-add ~/.ssh/id_rsa` | Adicionar chave SSH ao agente |
| `git config --global credential.helper manager-core` | Gerenciador de credenciais do Windows |

### Problemas de Desempenho: Depuração

| Comando | Ação |
| --- | --- |
| `git count-objects -vH` | Mostrar tamanho do repositório |
| `git log --oneline \| wc -l` | Contar total de commits |
| `git for-each-ref --format='%(refname:short)' \| wc -l` | Contar branches |

## Links Relevantes

- [Guia rápido de comandos do Linux](https://linux-commands.labex.io/pt)
- [Cheat Sheet de Shell](./shell.md)
- [Cheat Sheet de DevOps](./devops.md)
- [Cheat Sheet de Docker](./docker.md)
- [Cheat Sheet de Kubernetes](./kubernetes.md)
- [Cheat Sheet de Ansible](./ansible.md)
- [Cheat Sheet de Python](https://labex.io/pythoncheatsheet/pt)
- [Cheat Sheet de JavaScript](./javascript.md)
- [Guia rápido de Markdown](./markdown.md)
- [Guia rápido de Claude Code](./claude-code.md)
