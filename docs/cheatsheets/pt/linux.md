---
reference: commands
title: 'Folha de consulta de comandos Ubuntu | LabEx'
description: 'Encontre arquivos no Ubuntu, confira o uso de disco e memória e consulte os processos em execução e os logs do sistema.'
pdfUrl: '/cheatsheets/pdf/linux-cheatsheet.pdf'
---

# Folha de consulta de comandos Ubuntu

> [Explore mais comandos Ubuntu e Linux](https://linux-commands.labex.io/)
>
> Use esta folha de consulta de comandos Ubuntu como referência prática de administração Linux. Ela cobre informações do sistema, arquivos, permissões, usuários, pacotes apt, serviços systemd, processos, rede, armazenamento, logs, conceitos básicos de firewall e atualizações de segurança.

## Informações e Status do Sistema

### Informações do Sistema: `uname`

<!-- quick: uname -a -->

| Comando | Ação |
| --- | --- |
| `uname` | Mostrar nome do kernel |
| `uname -a` | Mostrar todas as informações do sistema |
| `uname -r` | Mostrar versão do kernel |
| `uname -m` | Mostrar arquitetura |
| `uname -o` | Mostrar sistema operacional |

### Informações de Hardware: `lscpu`, `lsblk`

| Comando | Ação |
| --- | --- |
| `lscpu` | Informações da CPU |
| `lsblk` | Dispositivos de bloco (discos, partições) |
| `free -h` | Informações de memória |
| `df -h` | Uso de disco por sistema de arquivos |

### Tempo de Atividade do Sistema: `uptime`

<!-- quick: uptime -->

| Comando | Ação |
| --- | --- |
| `uptime` | Tempo de atividade e carga do sistema |
| `uptime -p` | Informações de tempo de atividade mais detalhadas |
| `uptime -s` | Mostrar tempo de atividade desde uma data específica |

### Usuários Atuais: `who`, `w`

| Comando | Ação |
| --- | --- |
| `who` | Mostrar usuários logados |
| `w` | Informações detalhadas do usuário com atividades |
| `whoami` | Mostrar nome de usuário atual |
| `last` | Mostrar histórico de login |

### Variáveis de Ambiente: `env`

| Comando | Ação |
| --- | --- |
| `env` | Mostrar todas as variáveis de ambiente |
| `echo $HOME` | Mostrar variável específica |
| `export PATH=$PATH:/novo/caminho` | Definir variável de ambiente |
| `echo $PATH` | Mostrar variável PATH |

### Data e Hora: `date`, `timedatectl`

| Comando | Ação |
| --- | --- |
| `date` | Data e hora atuais |
| `date MMddhhmmyyyy` | Definir hora do sistema (como root) |
| `timedatectl` | Informações de fuso horário |
| `timedatectl set-timezone America/New_York` | Definir fuso horário |

## Operações de Arquivos e Diretórios

### Listar Arquivos: `ls`

<!-- quick: ls -lah -->

| Comando | Ação |
| --- | --- |
| `ls` | Listar arquivos no diretório atual |
| `ls -l` | Listagem detalhada com permissões |
| `ls -la` | Mostrar arquivos ocultos |
| `ls -lh` | Tamanhos de arquivo legíveis por humanos |
| `ls -lt` | Ordenar por tempo de modificação |

### Navegar Diretórios: `cd`, `pwd`

| Comando | Ação |
| --- | --- |
| `cd` | Ir para o diretório home |
| `cd /caminho/para/diretorio` | Ir para um diretório específico |
| `cd ..` | Subir um nível |
| `pwd` | Mostrar diretório atual |
| `cd -` | Ir para o diretório anterior |

:::quiz linux-cd-pwd-1
Qual comando mostra o diretório de trabalho atual?

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

O comando `pwd` (print working directory) exibe o caminho completo do diretório atual em que você está.
:::

### Criar e Remover: `mkdir`, `rmdir`, `rm`

| Comando | Ação |
| --- | --- |
| `mkdir novo_dir` | Criar diretório |
| `mkdir -p caminho/para/dir/aninhado` | Criar diretórios aninhados |
| `rmdir nome_dir` | Remover diretório vazio |
| `rm nome_arquivo` | Remover arquivo |
| `rm -rf nome_dir` | Remover diretório recursivamente |

### Visualizar Conteúdo de Arquivo: `cat`, `less`, `head`, `tail`

| Comando | Ação |
| --- | --- |
| `cat nome_arquivo` | Exibir arquivo inteiro |
| `less nome_arquivo` | Visualizar arquivo com paginação |
| `head nome_arquivo` | Mostrar as primeiras 10 linhas |
| `tail nome_arquivo` | Mostrar as últimas 10 linhas |
| `tail -f logfile` | Seguir mudanças no arquivo em tempo real |

### Copiar e Mover: `cp`, `mv`

| Comando | Ação |
| --- | --- |
| `cp origem.txt destino.txt` | Copiar arquivo |
| `cp -r dir_origem/ dir_destino/` | Copiar diretório recursivamente |
| `mv nome_antigo.txt nome_novo.txt` | Mover/renomear arquivo |
| `mv arquivo.txt /caminho/para/destino/` | Mover para diretório diferente |
| `cp -p arquivo.txt backup.txt` | Copiar preservando atributos |

### Encontrar Arquivos: `find`, `locate`

<!-- quick: find . -name '*.log' -->

| Comando | Ação |
| --- | --- |
| `find /caminho -name "nome_arquivo"` | Encontrar por nome |
| `find /caminho -mtime -7` | Encontrar arquivos modificados nos últimos 7 dias |
| `find /caminho -type f -name "*.txt"` | Encontrar por tipo de arquivo |
| `locate nome_arquivo` | Localizar arquivos rapidamente (requer updatedb) |
| `find /caminho -name "*.log" -exec rm {} \;` | Encontrar e executar comando |

### Permissões de Arquivo: `chmod`, `chown`

| Comando | Ação |
| --- | --- |
| `chmod 755 nome_arquivo` | Mudar permissões (numérico) |
| `chmod +x script.sh` | Adicionar permissão de execução |
| `chown usuario:grupo nome_arquivo` | Mudar propriedade |
| `chown -R usuario:grupo diretorio/` | Mudar propriedade recursivamente |
| `ls -l nome_arquivo` | Ver permissões de arquivo |

:::quiz linux-chmod-1
O que `chmod 755 nome_arquivo` define como permissão?

- [ ] Leitura, escrita, execução para o proprietário; leitura para grupo e outros
- [ ] Leitura, escrita para o proprietário; leitura, execução para grupo e outros
- [x] Leitura, escrita, execução para o proprietário; leitura, execução para grupo e outros
- [ ] Leitura, escrita para o proprietário; leitura para grupo e outros

`chmod 755` define: proprietário = 7 (rwx), grupo = 5 (r-x), outros = 5 (r-x). Este é um conjunto de permissões comum para arquivos e diretórios executáveis.
:::

## Gerenciamento de Processos

### Listagem de Processos: `ps`

<!-- quick: ps aux -->

| Comando | Ação |
| --- | --- |
| `ps` | Mostrar processos do usuário |
| `ps aux` | Mostrar todos os processos com detalhes |
| `ps -ef --forest` | Mostrar árvore de processos |
| `ps -u nome_usuario` | Mostrar processos por usuário |

### Matar Processos: `kill`, `killall`

| Comando | Ação |
| --- | --- |
| `top` | Monitor de processos em tempo real |
| `kill 1234` | Matar processo por PID |
| `kill -9 1234` | Matar processo à força |
| `killall nome_processo` | Matar por nome do processo |
| `kill -l` | Listar todos os sinais |
| `kill -HUP 1234` | Enviar sinal específico |

:::quiz linux-kill-1
Qual sinal o comando `kill -9` envia a um processo?

- [ ] SIGTERM (terminar graciosamente)
- [ ] SIGHUP (desligar)
- [ ] SIGINT (interrupção)
- [x] SIGKILL (matar à força, não pode ser ignorado)

`kill -9` envia SIGKILL, que termina um processo à força imediatamente. Este sinal não pode ser capturado ou ignorado pelo processo, sendo útil para matar processos que não respondem.
:::

### Tarefas em Segundo Plano: `jobs`, `bg`, `fg`

| Comando | Ação |
| --- | --- |
| `jobs` | Listar tarefas ativas |
| `bg %1` | Enviar tarefa para segundo plano |
| `fg %1` | Trazer tarefa para primeiro plano |
| `comando &` | Executar comando em segundo plano |
| `nohup comando &` | Desanexar do terminal |

### Monitor do Sistema: `htop`, `systemctl`

| Comando | Ação |
| --- | --- |
| `htop` | Visualizador de processos aprimorado (se instalado) |
| `systemctl status nome_servico` | Verificar status do serviço |
| `systemctl start nome_servico` | Iniciar serviço |
| `systemctl enable nome_servico` | Habilitar serviço na inicialização |
| `journalctl -f` | Visualizar logs do sistema |

## Operações de Rede

### Configuração de Rede: `ip`, `ifconfig`

| Comando | Ação |
| --- | --- |
| `ip addr show` | Mostrar interfaces de rede |
| `ip route show` | Mostrar tabela de roteamento |
| `ip addr add 192.168.1.10/24 dev eth0` | Configurar interface (temporário) |
| `ip link set eth0 up` | Ativar/desativar interface |
| `ifconfig` | Configuração de interface legada |

### Teste de Rede: `ping`, `traceroute`

| Comando | Ação |
| --- | --- |
| `ping google.com` | Testar conectividade |
| `ping -c 4 192.168.1.1` | Ping com limite de contagem |
| `traceroute google.com` | Rastrear rota até o destino |
| `mtr google.com` | MTR - ferramenta de diagnóstico de rede |

:::quiz linux-ping-1
O que o comando `ping -c 4` faz?

- [ ] Pingar com tempo limite de 4 segundos
- [x] Enviar 4 pacotes ping e parar
- [ ] Pingar 4 hosts diferentes
- [ ] Esperar 4 segundos entre os pings

A opção `-c` especifica a contagem de pacotes a serem enviados. `ping -c 4` enviará exatamente 4 pacotes de solicitação de eco ICMP e depois parará, exibindo os resultados.
:::

### Análise de Porta e Conexão: `netstat`, `ss`

| Comando | Ação |
| --- | --- |
| `netstat -tuln` | Mostrar todas as conexões |
| `netstat -tuln \| grep LISTEN` | Mostrar portas de escuta |
| `ss -tuln` | Substituição moderna para netstat |
| `netstat -tulnp` | Mostrar processos usando portas |
| `netstat -tuln \| grep :80` | Verificar porta específica |

### Transferência de Arquivos: `scp`, `rsync`

| Comando | Ação |
| --- | --- |
| `scp arquivo.txt usuario@host:/caminho/` | Copiar arquivo para host remoto |
| `scp usuario@host:/caminho/arquivo.txt ./` | Copiar de host remoto |
| `rsync -avz localdir/ usuario@host:/remotedir/` | Sincronizar diretórios |
| `rsync -avz --progress origem/ destino/` | Rsync com progresso |

## Processamento de Texto e Pesquisa

### Pesquisa de Texto: `grep`

| Comando | Ação |
| --- | --- |
| `grep "padrao" nome_arquivo` | Pesquisar por padrão em arquivo |
| `grep -i "padrao" nome_arquivo` | Pesquisa sem distinção entre maiúsculas e minúsculas |
| `grep -r "padrao" /caminho/` | Pesquisa recursiva em diretórios |
| `grep -n "padrao" nome_arquivo` | Mostrar números de linha |
| `grep -c "padrao" nome_arquivo` | Contar linhas correspondentes |

:::quiz linux-grep-1
Qual opção do `grep` realiza uma pesquisa sem distinção entre maiúsculas e minúsculas?

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

A opção `-i` torna o grep insensível a maiúsculas e minúsculas, então ele corresponderá a letras maiúsculas e minúsculas. Por exemplo, `grep -i "erro" arquivo.txt` corresponderá a "Erro", "ERRO" e "erro".
:::

### Manipulação de Texto: `sed`, `awk`

| Comando | Ação |
| --- | --- |
| `sed 's/antigo/novo/g' nome_arquivo` | Substituir texto em arquivo |
| `sed '/padrao/d' nome_arquivo` | Excluir linhas contendo padrão |
| `awk '{print $1, $3}' nome_arquivo` | Imprimir campos específicos |
| `awk '{soma += $1} END {print soma}' nome_arquivo` | Somar valores em uma coluna |

### Ordenar e Contar: `sort`, `uniq`, `wc`

| Comando | Ação |
| --- | --- |
| `sort nome_arquivo` | Ordenar conteúdo do arquivo |
| `sort -n numeros.txt` | Ordenar numericamente |
| `uniq nome_arquivo` | Remover linhas duplicadas |
| `sort nome_arquivo \| uniq` | Ordenar e remover duplicatas |
| `wc nome_arquivo` | Contar linhas, palavras, caracteres |
| `wc -l nome_arquivo` | Contar apenas linhas |

### Cortar e Colar: `cut`, `paste`

| Comando | Ação |
| --- | --- |
| `cut -d',' -f1 arquivo.csv` | Extrair primeira coluna |
| `cut -c1-10 nome_arquivo` | Extrair intervalo de caracteres |
| `paste arquivo1.txt arquivo2.txt` | Combinar arquivos lado a lado |
| `cut -d':' -f1,3 /etc/passwd` | Usar delimitador personalizado |

## Arquivo e Compressão

### Criar Arquivos: `tar`

| Comando | Ação |
| --- | --- |
| `tar -cf arquivo.tar arquivos/` | Criar arquivo tar |
| `tar -czf arquivo.tar.gz arquivos/` | Criar arquivo compactado |
| `tar -xf arquivo.tar` | Extrair arquivo |
| `tar -xzf arquivo.tar.gz` | Extrair arquivo compactado |
| `tar -tf arquivo.tar` | Listar conteúdo do arquivo |

### Compressão: `gzip`, `zip`

| Comando | Ação |
| --- | --- |
| `gzip nome_arquivo` | Comprimir arquivo com gzip |
| `gunzip nome_arquivo.gz` | Descomprimir arquivo gzip |
| `zip arquivo.zip arquivo1 arquivo2` | Criar arquivo zip |
| `unzip arquivo.zip` | Extrair arquivo zip |
| `unzip -l arquivo.zip` | Listar conteúdo do zip |

### Arquivos Avançados: Opções `tar`

| Comando | Ação |
| --- | --- |
| `tar -czvf backup.tar.gz /home/usuario/` | Criar arquivo com compressão |
| `tar -xzf arquivo.tar.gz -C /destino/` | Extrair para diretório específico |
| `tar -rf arquivo.tar novoarquivo.txt` | Adicionar arquivos a arquivo existente |
| `tar -uf arquivo.tar arquivos/` | Atualizar arquivo com arquivos mais recentes |

### Espaço em Disco: `du`

<!-- quick: df -h -->

| Comando | Ação |
| --- | --- |
| `du -h /caminho/` | Mostrar tamanhos de diretório |
| `du -sh /caminho/` | Resumo do tamanho total |
| `du -h --max-depth=1 /caminho/` | Mostrar tamanhos de todos os subdiretórios |
| `du -h \| sort -hr \| head -10` | Maiores diretórios primeiro |

## Monitoramento de Sistema e Desempenho

### Uso de Memória: `free`, `vmstat`

<!-- quick: free -h -->

| Comando | Ação |
| --- | --- |
| `free -h` | Resumo do uso de memória |
| `cat /proc/meminfo` | Estatísticas detalhadas de memória |
| `vmstat` | Estatísticas de memória virtual |
| `vmstat 2` | Uso de memória a cada 2 segundos |
| `swapon --show` | Mostrar uso de swap |

### Disco I/O: `iostat`, `iotop`

| Comando | Ação |
| --- | --- |
| `iostat` | Estatísticas de I/O (requer sysstat) |
| `iostat 2` | Estatísticas de I/O a cada 2 segundos |
| `iotop` | Monitorar I/O de disco por processo |
| `iostat -x /dev/sda` | Mostrar uso de I/O para dispositivo específico |

### Carga do Sistema: `top`, `htop`

| Comando | Ação |
| --- | --- |
| `top` | Monitor de processos em tempo real |
| `htop` | Visualizador de processos aprimorado |
| `uptime` | Mostrar médias de carga |
| `lscpu` | Mostrar informações da CPU |
| `top -p PID` | Monitorar processo específico |

### Arquivos de Log: `journalctl`, `dmesg`

<!-- quick: journalctl -n 50 -->

| Comando | Ação |
| --- | --- |
| `journalctl` | Visualizar logs do sistema |
| `journalctl -f` | Seguir logs em tempo real |
| `journalctl -u nome_servico` | Mostrar logs para serviço específico |
| `dmesg` | Mensagens do Kernel |
| `dmesg \| tail` | Mensagens do último boot |

## Gerenciamento de Usuários e Permissões

### Operações de Usuário: `useradd`, `usermod`, `userdel`

| Comando | Ação |
| --- | --- |
| `useradd nome_usuario` | Adicionar novo usuário |
| `useradd -m nome_usuario` | Adicionar usuário com diretório home |
| `usermod -aG grupo_nome nome_usuario` | Modificar conta de usuário |
| `userdel nome_usuario` | Excluir conta de usuário |
| `userdel -r nome_usuario` | Excluir conta de usuário com diretório home |

### Gerenciamento de Grupo: `groupadd`, `groups`

| Comando | Ação |
| --- | --- |
| `groupadd nome_grupo` | Criar novo grupo |
| `groups nome_usuario` | Mostrar grupos do usuário |
| `cat /etc/group` | Mostrar todos os grupos |
| `usermod -aG grupo_nome nome_usuario` | Adicionar usuário ao grupo |
| `usermod -g grupo_nome nome_usuario` | Mudar grupo primário do usuário |

### Mudar Usuários: `su`, `sudo`

| Comando | Ação |
| --- | --- |
| `su -` | Mudar para usuário root |
| `su - nome_usuario` | Mudar para usuário específico |
| `sudo comando` | Executar comando como root |
| `sudo -u nome_usuario comando` | Executar comando como usuário específico |
| `visudo` | Editar arquivo sudoers |

### Gerenciamento de Senha: `passwd`, `chage`

| Comando | Ação |
| --- | --- |
| `passwd` | Mudar senha |
| `passwd nome_usuario` | Mudar senha de outro usuário (como root) |
| `chage -l nome_usuario` | Mostrar informações de envelhecimento da senha |
| `chage -M 90 nome_usuario` | Definir expiração de senha |
| `passwd -e nome_usuario` | Forçar mudança de senha no próximo login |

## Gerenciamento de Pacotes

### APT (Debian/Ubuntu): `apt`, `apt-get`

| Comando | Ação |
| --- | --- |
| `apt update` | Atualizar lista de pacotes |
| `apt upgrade` | Atualizar todos os pacotes |
| `apt install nome_pacote` | Instalar pacote |
| `apt remove nome_pacote` | Remover pacote |
| `apt search nome_pacote` | Pesquisar por pacotes |
| `apt show nome_pacote` | Mostrar informações do pacote |

### YUM/DNF (RHEL/Fedora): `yum`, `dnf`

| Comando | Ação |
| --- | --- |
| `yum install nome_pacote` | Instalar pacote |
| `yum update` | Atualizar todos os pacotes |
| `yum remove nome_pacote` | Remover pacote |
| `yum search nome_pacote` | Pesquisar por pacotes |
| `yum list installed` | Listar pacotes instalados |

### Pacotes Snap: `snap`

| Comando | Ação |
| --- | --- |
| `snap install nome_pacote` | Instalar pacote snap |
| `snap list` | Listar snaps instalados |
| `snap refresh` | Atualizar pacotes snap |
| `snap remove nome_pacote` | Remover pacote snap |
| `snap find nome_pacote` | Pesquisar pacotes snap |

### Pacotes Flatpak: `flatpak`

| Comando | Ação |
| --- | --- |
| `flatpak install nome_pacote` | Instalar flatpak |
| `flatpak list` | Listar flatpaks instalados |
| `flatpak update` | Atualizar pacotes flatpak |
| `flatpak uninstall nome_pacote` | Remover flatpak |
| `flatpak search nome_pacote` | Pesquisar pacotes flatpak |

## Shell e Scripting

### Histórico de Comandos: `history`

| Comando | Ação |
| --- | --- |
| `history` | Mostrar histórico de comandos |
| `history 10` | Mostrar últimos 10 comandos |
| `!!` | Executar comando anterior |
| `!123` | Executar comando por número |
| `Ctrl+R` | Pesquisar histórico interativamente |

### Aliases e Funções: `alias`

| Comando | Ação |
| --- | --- |
| `alias ll='ls -la'` | Criar alias |
| `alias` | Mostrar todos os aliases |
| `unalias ll` | Remover alias |
| `echo "alias ll='ls -la'" >> ~/.bashrc` | Tornar alias permanente (adicionar a .bashrc) |

### Redirecionamento de Entrada/Saída

| Comando | Ação |
| --- | --- |
| `comando > saida.txt` | Redirecionar saída para arquivo |
| `comando >> saida.txt` | Anexar saída ao arquivo |
| `comando &> saida.txt` | Redirecionar stdout e stderr |
| `comando1 \| comando2` | Enviar saída para outro comando |

```bash
# Redirecionar saída para arquivo
comando > saida.txt
# Anexar saída ao arquivo
comando >> saida.txt
# Redirecionar entrada de arquivo
comando < entrada.txt
# Redirecionar stdout e stderr
comando &> saida.txt
# Enviar saída para outro comando
comando1 | comando2
```

### Configuração de Ambiente: `.bashrc`, `.profile`

| Comando | Ação |
| --- | --- |
| `nano ~/.bashrc` | Editar configuração bash |
| `source ~/.bashrc` | Recarregar configuração |
| `export VARIAVEL=valor` | Definir variável de ambiente |
| `export PATH=$PATH:/novo/caminho` | Adicionar ao PATH |
| `printenv` | Mostrar variáveis de ambiente |

## Instalação e Configuração do Sistema

### Opções de Distribuição: Ubuntu, CentOS, Debian

| Comando | Ação |
| --- | --- |
| `wget ubuntu-server.iso` | Ubuntu Server |
| `wget centos-stream.iso` | CentOS Stream |
| `wget debian.iso` | Debian Estável |
| `sha256sum linux.iso` | Verificar integridade da ISO |

### Inicialização e Instalação: USB, Rede

| Comando | Ação |
| --- | --- |
| `dd if=linux.iso of=/dev/sdX bs=4M` | Criar USB inicializável (Linux) |

```bash
# Criar USB inicializável (Linux)
dd if=linux.iso of=/dev/sdX bs=4M
# Criar USB inicializável (multiplataforma)
# Use ferramentas como Rufus, Etcher ou UNetbootin
# Instalação em rede
# Configurar boot PXE para instalações de rede
```

### Configuração Inicial: Usuários, Rede, SSH

| Comando | Ação |
| --- | --- |
| `hostnamectl set-hostname novo_nome` | Definir nome do host |

```bash
# Definir nome do host
hostnamectl set-hostname novo_nome
# Configurar IP estático
# Editar /etc/netplan/ (Ubuntu) ou /etc/network/interfaces
# Habilitar serviço SSH
systemctl enable ssh
systemctl start ssh
# Configurar firewall
ufw enable
ufw allow ssh
```

## Segurança e Melhores Práticas

### Configuração de Firewall: `ufw`, `iptables`

| Comando | Ação |
| --- | --- |
| `ufw enable` | Habilitar firewall UFW |
| `ufw allow 22/tcp` | Permitir porta específica |
| `ufw allow ssh` | Permitir serviço por nome |
| `ufw deny 23` | Negar acesso |
| `ufw status verbose` | Mostrar status do firewall |
| `iptables -L` | Regras avançadas com iptables |

### Integridade de Arquivos: `checksums`

| Comando | Ação |
| --- | --- |
| `md5sum nome_arquivo` | Gerar checksum MD5 |
| `sha256sum nome_arquivo` | Gerar checksum SHA256 |
| `sha256sum -c checksums.txt` | Verificar checksum |
| `sha256sum *.txt > checksums.txt` | Criar arquivo de checksum |

### Atualizações do Sistema: Patches de Segurança

| Comando | Ação |
| --- | --- |
| `apt update && apt upgrade` | Atualizações de segurança do Ubuntu |
| `unattended-upgrades` | Atualizações de segurança automáticas |
| `yum update --security` | Atualizações CentOS/RHEL |
| `apt list --upgradable` | Listar atualizações disponíveis |

### Monitoramento de Logs: Eventos de Segurança

| Comando | Ação |
| --- | --- |
| `tail -f /var/log/auth.log` | Monitorar logs de autenticação |
| `grep "Failed password" /var/log/auth.log` | Verificar tentativas de login falhas |
| `tail -f /var/log/syslog` | Monitorar logs do sistema |
| `last` | Ver histórico de login |
| `journalctl -p err` | Verificar atividades suspeitas |

## Solução de Problemas e Recuperação

### Problemas de Inicialização: Recuperação do GRUB

| Comando | Ação |
| --- | --- |
| `mount /dev/sda1 /mnt` | Montar sistema de arquivos raiz |
| `chroot /mnt` | Chroot para o sistema |
| `grub-install /dev/sda` | Reinstalar GRUB |
| `update-grub` | Atualizar configuração do GRUB |

```bash
# Inicializar a partir do modo de resgate
# Acessar menu GRUB durante a inicialização
# Montar sistema de arquivos raiz
mount /dev/sda1 /mnt
# Chroot para o sistema
chroot /mnt
# Reinstalar GRUB
grub-install /dev/sda
# Atualizar configuração do GRUB
update-grub
```

### Reparo do Sistema de Arquivos: `fsck`

| Comando | Ação |
| --- | --- |
| `fsck /dev/sda1` | Verificar sistema de arquivos |
| `fsck -f /dev/sda1` | Forçar verificação do sistema de arquivos |
| `fsck -y /dev/sda1` | Reparo automático |
| `fsck -A` | Verificar todos os sistemas de arquivos montados |

### Problemas de Serviço: `systemctl`

| Comando | Ação |
| --- | --- |
| `systemctl status nome_servico` | Verificar status do serviço |
| `journalctl -u nome_servico` | Visualizar logs do serviço |
| `systemctl restart nome_servico` | Reiniciar serviço com falha |
| `systemctl enable nome_servico` | Habilitar serviço na inicialização |
| `systemctl --failed` | Listar serviços com falha |

### Problemas de Desempenho: Análise de Recursos

| Comando | Ação |
| --- | --- |
| `df -h` | Verificar espaço em disco |
| `iotop` | Monitorar uso de I/O |
| `free -h` | Verificar uso de memória |
| `top` | Identificar uso de CPU |
| `lsof` | Listar arquivos abertos |

## Links Relevantes

- [Folha de Dicas Shell](./shell.md)
- [Guia rápido do tmux](./tmux.md)
- [Folha de Dicas Red Hat Enterprise Linux](./rhel.md)
- [Folha de Dicas Docker](./docker.md)
- [Folha de Dicas Kubernetes](./kubernetes.md)
- [Folha de Dicas Git](./git.md)
- [Folha de Dicas Ansible](./ansible.md)
- [Folha de Dicas DevOps](./devops.md)
- [Folha de Dicas de Cibersegurança](./cybersecurity.md)
- [Guia rápido de OpenSSL](./openssl.md)
