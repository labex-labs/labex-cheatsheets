---
reference: commands
title: 'Folha de consulta de comandos Bash | LabEx'
description: 'Mude de diretório e procure arquivos por nome ou conteúdo. Combine comandos Bash com pipes e redirecionamentos.'
pdfUrl: '/cheatsheets/pdf/shell-cheatsheet.pdf'
---

# Folha de consulta de comandos Bash

> [Pratique comandos Bash com laboratórios práticos](https://labex.io/pt/learn/shell)
>
> Use esta folha de consulta de comandos Bash como referência rápida para shell: arquivos e diretórios, navegação, permissões, busca, processamento de texto, pipes, redirecionamento, processos, histórico, aliases, variáveis, loops, funções e automação.

## Operações de Arquivo e Diretório

### Listar Arquivos: `ls`

<!-- quick: ls -la -->

| Comando | Ação |
| --- | --- |
| `ls` | Listar arquivos no diretório atual |
| `ls -l` | Listar com informações detalhadas |
| `ls -a` | Mostrar arquivos ocultos |
| `ls -lh` | Listar com tamanhos de arquivo legíveis por humanos |
| `ls -lt` | Ordenar por tempo de modificação |

### Criar Arquivos: `touch`

| Comando | Ação |
| --- | --- |
| `touch newfile.txt` | Criar um novo arquivo |
| `touch file1.txt file2.txt file3.txt` | Criar múltiplos arquivos |
| `touch existing_file.txt` | Atualizar carimbo de data/hora de arquivo existente |

### Criar Diretórios: `mkdir`

| Comando | Ação |
| --- | --- |
| `mkdir my_directory` | Criar um diretório |
| `mkdir -p parent/child/grandchild` | Criar diretórios aninhados |
| `mkdir dir1 dir2 dir3` | Criar múltiplos diretórios |

### Copiar Arquivos: `cp`

| Comando | Ação |
| --- | --- |
| `cp source.txt destination.txt` | Copiar um arquivo |
| `cp -r source_dir dest_dir` | Copiar diretório recursivamente |
| `cp -i file1.txt file2.txt` | Copiar com solicitação de confirmação |
| `cp -p original.txt copy.txt` | Preservar atributos do arquivo |

### Mover/Renomear: `mv`

| Comando | Ação |
| --- | --- |
| `mv oldname.txt newname.txt` | Renomear um arquivo |
| `mv file.txt /path/to/directory/` | Mover arquivo para diretório |
| `mv file1 file2 file3 target_directory/` | Mover múltiplos arquivos |

### Excluir Arquivos: `rm`

| Comando | Ação |
| --- | --- |
| `rm file.txt` | Excluir um arquivo |
| `rm -r directory/` | Excluir diretório e conteúdo |
| `rm -f file.txt` | Excluir forçadamente sem confirmação |
| `rm -i *.txt` | Exclusão interativa (confirmar cada um) |

## Navegação e Gerenciamento de Caminho

### Diretório Atual: `pwd`

<!-- quick: pwd -->

| Comando | Ação |
| --- | --- |
| `pwd` | Imprime o caminho do diretório de trabalho atual. |

```bash
# Mostrar diretório atual
pwd
# Exemplo de saída:
/home/user/documents
```

### Mudar Diretório: `cd`

<!-- quick: cd - -->

| Comando | Ação |
| --- | --- |
| `cd ~` | Ir para o diretório home |
| `cd ..` | Ir para o diretório pai |
| `cd -` | Ir para o diretório anterior |
| `cd /path/to/directory` | Ir para um diretório específico |

:::quiz shell-cd-1
O que `cd ~` faz?

- [x] Muda para o diretório home
- [ ] Muda para o diretório raiz
- [ ] Muda para o diretório pai
- [ ] Cria um novo diretório

O símbolo `~` é um atalho para o diretório home. `cd ~` navega para o seu diretório home, o que é equivalente a `cd $HOME` ou `cd /home/username`.
:::

### Árvore de Diretórios: `tree`

| Comando | Ação |
| --- | --- |
| `tree` | Mostrar árvore de diretórios |
| `tree -L 2` | Limitar a profundidade a 2 níveis |
| `tree -d` | Mostrar apenas diretórios |

## Processamento de Texto e Pesquisa

### Visualizar Arquivos: `cat` / `less` / `head` / `tail`

<!-- quick: head -n 10 README.md -->

| Comando | Ação |
| --- | --- |
| `cat file.txt` | Exibir arquivo inteiro |
| `less file.txt` | Visualizar arquivo página por página |
| `head file.txt` | Mostrar as primeiras 10 linhas |
| `tail file.txt` | Mostrar as últimas 10 linhas |
| `tail -n 20 file.txt` | Mostrar as últimas 20 linhas |
| `tail -f logfile.txt` | Seguir mudanças no arquivo (útil para logs) |

### Pesquisar em Arquivos: `grep`

<!-- quick: grep -n 'TODO' README.md -->

| Comando | Ação |
| --- | --- |
| `grep "pattern" file.txt` | Pesquisar por padrão em arquivo |
| `grep -i "pattern" file.txt` | Pesquisa sem distinção entre maiúsculas e minúsculas |
| `grep -r "pattern" directory/` | Pesquisar recursivamente em diretórios |
| `grep -n "pattern" file.txt` | Mostrar números de linha |
| `grep -c "pattern" file.txt` | Contar linhas correspondentes |

:::quiz shell-grep-1
O que `grep -r "pattern" directory/` faz?

- [ ] Pesquisa apenas no arquivo atual
- [x] Pesquisa recursivamente em todos os arquivos no diretório
- [ ] Substitui o padrão nos arquivos
- [ ] Exclui arquivos que contêm o padrão

O sinalizador `-r` faz com que o grep pesquise recursivamente em todos os arquivos e subdiretórios. Isso é útil para encontrar padrões de texto em toda a árvore de diretórios.
:::

### Encontrar Arquivos: `find`

<!-- quick: find . -type f -name '*.sh' -->

| Comando | Ação |
| --- | --- |
| `find . -name "*.txt"` | Encontrar arquivos por nome |
| `find . -type f -name "config*"` | Encontrar arquivos por tipo |
| `find . -type d -name "backup"` | Encontrar diretórios |
| `find . -mtime -7` | Encontrar arquivos modificados nos últimos 7 dias |
| `find . -name "*.log" -delete` | Encontrar e executar comando |

### Manipulação de Texto: `sed` / `awk` / `sort`

| Comando | Ação |
| --- | --- |
| `sed 's/old/new/g' file.txt` | Substituir texto em arquivo |
| `awk '{print $1, $3}' file.txt` | Extrair colunas específicas |
| `sort file.txt` | Ordenar conteúdo do arquivo |
| `sort file.txt \| uniq` | Remover linhas duplicadas |
| `cat file.txt \| tr ' ' '\n' \| sort \| uniq -c` | Contar frequência de palavras |

## Permissões e Propriedade de Arquivos

### Visualizar Permissões: `ls -l`

| Comando | Ação |
| --- | --- |
| `ls -l` | Exibe permissões detalhadas e propriedade de arquivos. |

```bash
# Mostrar informações detalhadas do arquivo
ls -l
# Exemplo de saída:
# -rw-r--r-- 1 user group 1024 Jan 1 12:00 file.txt
# d = diretório, r = leitura, w = escrita, x = execução
```

### Mudar Permissões: `chmod`

| Comando | Ação |
| --- | --- |
| `chmod +x script.sh` | Dar permissão de execução ao proprietário |
| `chmod 755 file.txt` | Definir permissões específicas (755) |
| `chmod go-w file.txt` | Remover permissão de escrita para grupo/outros |
| `chmod -R 644 directory/` | Mudança de permissão recursiva |

:::quiz shell-chmod-1
O que `chmod 755 file.txt` define?

- [ ] Leitura, escrita, execução para todos os usuários
- [ ] Leitura e escrita para o proprietário, leitura para os outros
- [x] Leitura, escrita, execução para o proprietário; leitura, execução para grupo e outros
- [ ] Apenas leitura para todos os usuários

`chmod 755` define as permissões como: proprietário = 7 (rwx), grupo = 5 (r-x), outros = 5 (r-x). Esta é uma configuração de permissão comum para arquivos e diretórios executáveis.
:::

### Mudar Propriedade: `chown` / `chgrp`

| Comando | Ação |
| --- | --- |
| `chown newowner file.txt` | Mudar proprietário |
| `chown newowner:newgroup file.txt` | Mudar proprietário e grupo |
| `chgrp newgroup file.txt` | Mudar apenas o grupo |
| `chown -R user:group directory/` | Mudança de propriedade recursiva |

### Números de Permissão

| Comando | Ação |
| --- | --- |
| `755 = rwxr-xr-x` | Entendendo a notação numérica de permissões. |

```text
# Cálculo de permissão:
# 4 = leitura (r), 2 = escrita (w), 1 = execução (x)
# 755 = rwxr-xr-x (proprietário: rwx, grupo: r-x, outros: r-x)
# 644 = rw-r--r-- (proprietário: rw-, grupo: r--, outros: r--)
# 777 = rwxrwxrwx (permissões totais para todos)
# 600 = rw------- (proprietário: rw-, grupo: ---, outros: ---)
```

## Gerenciamento de Processos

### Visualizar Processos: `ps` / `top` / `htop`

| Comando | Ação |
| --- | --- |
| `ps` | Mostrar processos para o usuário atual |
| `ps aux` | Mostrar todos os processos com detalhes |
| `ps -ef --forest` | Mostrar processos em formato de árvore |
| `top` | Visualizador de processos interativo |
| `htop` | Visualizador de processos aprimorado (se disponível) |

### Tarefas em Segundo Plano: `&` / `jobs` / `fg` / `bg`

| Comando | Ação |
| --- | --- |
| `command &` | Executar comando em segundo plano |
| `jobs` | Listar tarefas ativas |
| `fg %1` | Trazer tarefa para primeiro plano |
| `bg %1` | Enviar tarefa para segundo plano |
| `Ctrl+Z` | Suspender processo atual |

### Encerrar Processos: `kill` / `killall`

| Comando | Ação |
| --- | --- |
| `kill 1234` | Encerrar processo por PID |
| `kill -9 1234` | Encerrar processo forçadamente |
| `killall firefox` | Encerrar todos os processos com nome |
| `kill -TERM 1234` | Enviar sinal específico |

### Monitoramento do Sistema: `free` / `df` / `du`

| Comando | Ação |
| --- | --- |
| `free -h` | Mostrar uso de memória |
| `df -h` | Mostrar espaço em disco |
| `du -sh directory/` | Mostrar tamanho do diretório |
| `du -h --max-depth=1 \| sort -hr` | Mostrar diretórios maiores |

## Redirecionamento de Entrada/Saída

### Redirecionamento: `>` / `>>` / `<`

| Comando | Ação |
| --- | --- |
| `command > output.txt` | Redirecionar saída para arquivo (sobrescrever) |
| `command >> output.txt` | Anexar saída ao arquivo |
| `command > output.txt 2>&1` | Redirecionar saída e erros |
| `command > /dev/null` | Descartar saída |

```bash
# Redirecionar saída para arquivo (sobrescrever)
command > output.txt
# Anexar saída ao arquivo
command >> output.txt
# Redirecionar entrada do arquivo
command < input.txt
# Redirecionar saída e erros
command > output.txt 2>&1
# Descartar saída
command > /dev/null
```

:::quiz shell-redirect-1
Qual é a diferença entre `>` e `>>` no redirecionamento shell?

- [ ] `>` anexa, `>>` sobrescreve
- [x] `>` sobrescreve o arquivo, `>>` anexa ao arquivo
- [ ] `>` redireciona stdout, `>>` redireciona stderr
- [ ] Não há diferença

O operador `>` sobrescreve o arquivo de destino se ele existir, enquanto `>>` anexa a saída ao final do arquivo. Use `>>` quando quiser preservar o conteúdo existente.
:::

### Pipes: `|`

| Comando | Ação |
| --- | --- |
| `command1 \| command2` | Uso básico de pipe |
| `cat file.txt \| grep "pattern" \| sort \| uniq` | Múltiplos pipes |
| `ps aux \| wc -l` | Contar linhas na saída |
| `ls -la \| less` | Paginar através de saída longa |

### Tee: `tee`

| Comando | Ação |
| --- | --- |
| `command \| tee output.txt` | Salvar saída e exibi-la |
| `command \| tee -a output.txt` | Anexar ao arquivo |
| `command \| tee file1.txt file2.txt` | Múltiplas saídas |

### Here Documents: `<<`

Fornece entrada de múltiplas linhas para comandos.

```bash
# Criar arquivo com here document
cat << EOF > file.txt
Linha 1
Linha 2
Linha 3
EOF
# Enviar e-mail com here document
mail user@example.com << EOF
Subject: Teste
Esta é uma mensagem de teste.
EOF
```

## Variáveis e Ambiente

### Variáveis: Atribuição e Uso

| Comando | Ação |
| --- | --- |
| `name="Alice"` | Cria e usa variáveis shell. |

```bash
# Atribuir variáveis (sem espaços ao redor de =)
name="John"
count=42
# Usar variáveis
echo $name
echo "Hello, $name"
echo "Count: ${count}"
# Substituição de comando
current_dir=$(pwd)
date_today=$(date +%Y-%m-%d)
```

### Variáveis de Ambiente: `export` / `env`

| Comando | Ação |
| --- | --- |
| `env` | Visualizar todas as variáveis de ambiente |
| `unset MY_VAR` | Desdefinir variável |

```bash
# Exportar variável para o ambiente
export PATH="/new/path:$PATH"
export MY_VAR="value"
# Visualizar todas as variáveis de ambiente
env
# Visualizar variável específica
echo $HOME
echo $PATH
# Desdefinir variável
unset MY_VAR
```

### Variáveis Especiais

| Comando | Ação |
| --- | --- |
| `$0` | Nome do script |
| `$1, $2, $3...` | Primeiro, segundo, terceiro argumento |
| `$#` | Número de argumentos |
| `$@` | Todos os argumentos como palavras separadas |
| `$*` | Todos os argumentos como uma única palavra |
| `$?` | Status de saída do último comando |
| `$$` | PID do shell atual |
| `$!` | PID do último comando em segundo plano |

### Expansão de Parâmetros

| Comando | Ação |
| --- | --- |
| `${name:-Guest}` | Técnicas avançadas de manipulação de variáveis. |

```bash
# Valores padrão
${var:-default}  # Usar padrão se var estiver vazio
${var:=default}  # Definir var para padrão se vazio
# Manipulação de strings
${var#pattern}   # Remover a correspondência mais curta do
início
${var##pattern}  # Remover a correspondência mais longa do
início
${var%pattern}   # Remover a correspondência mais curta do final
${var%%pattern}  # Remover a correspondência mais longa do final
```

## Noções Básicas de Scripting

### Estrutura do Script

| Comando | Ação |
| --- | --- |
| `chmod +x script.sh` | Tornar script executável |
| `./script.sh` | Executar script |

```bash
#!/bin/bash
# Este é um comentário
# Variáveis
greeting="Hello, World!"
user=$(whoami)
# Saída
echo $greeting
echo "Current user: $user"
# Tornar script executável:
chmod +x script.sh
# Executar script:
./script.sh
```

### Declarações Condicionais: `if`

| Comando | Ação |
| --- | --- |
| `if [ -f file.txt ]; then echo "Found"; fi` | Controla o fluxo do script com condições. |

```bash
#!/bin/bash
if [ -f "file.txt" ]; then
    echo "Arquivo existe"
elif [ -d "directory" ]; then
    echo "Diretório existe"
else
    echo "Nenhum dos dois existe"
fi
# Comparação de strings
if [ "$USER" = "root" ]; then
    echo "Executando como root"
fi
# Comparação numérica
if [ $count -gt 10 ]; then
    echo "Contagem é maior que 10"
fi
```

### Loops: `for` / `while`

| Comando | Ação |
| --- | --- |
| `for f in *.txt; do echo "$f"; done` | Repete comandos usando loops. |

```bash
#!/bin/bash
# Loop for com intervalo
for i in {1..5}; do
    echo "Número: $i"
done
# Loop for com arquivos
for file in *.txt; do
    echo "Processando: $file"
done
# Loop while
count=1
while [ $count -le 5 ]; do
    echo "Contagem: $count"
    count=$((count + 1))
done
```

### Funções

| Comando | Ação |
| --- | --- |
| `greet() { echo "Hello, $1"; }` | Cria blocos de código reutilizáveis. |

```bash
#!/bin/bash
# Definir função
greet() {
    local name=$1
    echo "Hello, $name!"
}
# Função com valor de retorno
add_numbers() {
    local sum=$(($1 + $2))
    echo $sum
}
# Chamar funções
greet "Alice"
result=$(add_numbers 5 3)
echo "Soma: $result"
```

## Comandos de Rede e Sistema

### Comandos de Rede

| Comando | Ação |
| --- | --- |
| `ping -c 4 google.com` | Enviar apenas 4 pacotes |
| `dig google.com` | Configuração de rede |
| `ip addr show` | Mostrar endereços IP |
| `ip route show` | Mostrar tabela de roteamento |

```bash
# Testar conectividade de rede
ping google.com
ping -c 4 google.com  # Enviar apenas 4 pacotes
# Pesquisa DNS
nslookup google.com
dig google.com
# Configuração de rede
ip addr show  # Mostrar endereços IP
ip route show # Mostrar tabela de roteamento
# Baixar arquivos
wget https://example.com/file.txt
curl -O https://example.com/file.txt
```

### Informações do Sistema: `uname` / `whoami` / `date`

| Comando | Ação |
| --- | --- |
| `uname -a` | Todas as informações do sistema |
| `uname -r` | Versão do kernel |
| `hostname` | Nome do computador |
| `whoami` | Nome de usuário atual |
| `id` | ID do usuário e grupos |
| `date` | Data/hora atual |
| `date +%Y-%m-%d` | Formato personalizado |
| `uptime` | Tempo de atividade do sistema |

### Arquivo e Compressão: `tar` / `zip`

| Comando | Ação |
| --- | --- |
| `tar -czf archive.tar.gz directory/` | Criar arquivo tar |
| `tar -xzf archive.tar.gz` | Extrair arquivo tar |
| `zip -r archive.zip directory/` | Criar arquivo zip |
| `unzip archive.zip` | Extrair arquivo zip |

```bash
# Criar arquivo tar
tar -czf archive.tar.gz directory/
# Extrair arquivo tar
tar -xzf archive.tar.gz
# Criar arquivo zip
zip -r archive.zip directory/
# Extrair arquivo zip
unzip archive.zip
# Visualizar conteúdo do arquivo
tar -tzf archive.tar.gz
unzip -l archive.zip
```

### Transferência de Arquivos: `scp` / `rsync`

| Comando | Ação |
| --- | --- |
| `scp file.txt user@server:/path/to/destination` | Copiar arquivo para servidor remoto |
| `scp user@server:/path/to/file.txt .` | Copiar de servidor remoto |
| `rsync -avz local_dir/ user@server:/remote_dir/` | Sincronizar diretórios (local para remoto) |
| `rsync -avz --delete local_dir/ user@server:/remote_dir/` | Sincronizar com exclusão (espelhar) |

## Histórico de Comandos e Atalhos

### Histórico de Comandos: `history`

| Comando | Ação |
| --- | --- |
| `history` | Mostrar histórico de comandos |
| `history 10` | Mostrar últimos 10 comandos |
| `!!` | Executar comando anterior |
| `!123` | Executar comando por número |
| `!ls` | Executar último comando que começa com 'ls' |
| `Ctrl+R` | Pesquisar histórico interativamente |

### Expansão de Histórico

| Comando | Ação |
| --- | --- |
| `!$` | Último argumento do comando anterior |
| `!^` | Primeiro argumento do comando anterior |
| `!*` | Todos os argumentos do comando anterior |
| `cd !$` | Vai para /very/long/path/to/file.txt |

```bash
# Argumentos do último comando
!$    # Último argumento do comando anterior
!^    # Primeiro argumento do comando anterior
!*    # Todos os argumentos do comando anterior
# Exemplo de uso:
ls /very/long/path/to/file.txt
cd !$  # Vai para /very/long/path/to/file.txt
```

### Atalhos de Teclado

| Comando | Ação |
| --- | --- |
| `Ctrl+A` | Mover para o início da linha |
| `Ctrl+E` | Mover para o final da linha |
| `Ctrl+F` | Mover um caractere para frente |
| `Ctrl+B` | Mover um caractere para trás |
| `Alt+F` | Mover uma palavra para frente |
| `Alt+B` | Mover uma palavra para trás |
| `Ctrl+U` | Limpar linha antes do cursor |
| `Ctrl+K` | Limpar linha depois do cursor |
| `Ctrl+W` | Excluir palavra antes do cursor |
| `Ctrl+Y` | Colar texto excluído mais recentemente |
| `Ctrl+C` | Interromper comando atual |
| `Ctrl+Z` | Suspender comando atual |
| `Ctrl+D` | Sair do shell ou EOF |

## Combinações e Dicas de Comandos

### Combinações de Comandos Úteis

| Comando | Ação |
| --- | --- |
| `find . -name "*.txt" -exec sed -i 's/old/new/g' {} \;` | Encontrar e substituir texto em múltiplos arquivos |
| `du -ah . \| sort -rh \| head -10` | Encontrar os maiores arquivos no diretório atual |
| `tail -f /var/log/syslog \| grep "ERROR"` | Monitorar arquivo de log em busca de um padrão específico |
| `ls -1 \| wc -l` | Contar arquivos no diretório |
| `cp file.txt file.txt.backup.$(date +%Y%m%d-%H%M%S)` | Criar backup com carimbo de data/hora |

### Aliases e Funções

| Comando | Ação |
| --- | --- |
| `alias ll='ls -la'` | Cria atalhos para comandos usados frequentemente. |

```bash
# Criar aliases (adicionar a ~/.bashrc)
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'
alias ..='cd ..'
alias ...='cd ../..'
# Visualizar todos os aliases
alias
# Criar aliases persistentes em ~/.bashrc:
echo "alias mycommand='long command here'" >>
~/.bashrc
source ~/.bashrc
```

### Controle de Tarefas e Sessões Screen

| Comando | Ação |
| --- | --- |
| `nohup long_running_command &` | Iniciar comando em segundo plano |
| `screen -S mysession` | Iniciar sessão screen |
| `screen -r mysession` | Reconectar ao screen |
| `screen -ls` | Listar sessões screen |
| `tmux new -s mysession` | Alternativa: tmux |

```bash
# Iniciar comando em segundo plano
nohup long_running_command &
# Iniciar sessão screen
screen -S mysession
# Desanexar do screen: Ctrl+A seguido de D
# Reconectar ao screen
screen -r mysession
# Listar sessões screen
screen -ls
# Alternativa: tmux
tmux new -s mysession
# Desanexar: Ctrl+B seguido de D
tmux attach -t mysession
```

### Manutenção do Sistema

| Comando | Ação |
| --- | --- |
| `sudo apt update && sudo apt upgrade` | Atualizar listas de pacotes (Ubuntu/Debian) |
| `dpkg -l \| grep package_name` | Procurar por pacotes instalados |

```bash
# Verificar uso de disco
df -h
du -sh /*
# Verificar uso de memória
free -h
cat /proc/meminfo
# Verificar serviços em execução
systemctl status service_name
systemctl list-units --type=service
# Atualizar listas de pacotes (Ubuntu/Debian)
sudo apt update && sudo apt upgrade
# Procurar por pacotes instalados
dpkg -l | grep package_name
```

## Links Relevantes

- [Guia rápido de comandos do Linux](https://linux-commands.labex.io/pt)
- [Guia rápido do tmux](./tmux.md)
- [Folha de Dicas Red Hat Enterprise Linux](./rhel.md)
- [Folha de Dicas Git](./git.md)
- [Folha de Dicas Docker](./docker.md)
- [Folha de Dicas Kubernetes](./kubernetes.md)
- [Folha de Dicas Ansible](./ansible.md)
- [Folha de Dicas DevOps](./devops.md)
- [Folha de Dicas Python](https://labex.io/pythoncheatsheet/pt)
- [Guia rápido de comandos do PowerShell](./powershell.md)
- [Guia rápido de jq](./jq.md)
