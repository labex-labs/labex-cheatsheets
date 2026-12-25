---
reference: commands
title: 'Folha de Dicas Red Hat Enterprise Linux | LabEx'
description: 'Aprenda administração Red Hat Enterprise Linux (RHEL) com esta folha de dicas abrangente. Referência rápida para comandos RHEL, gerenciamento de sistema, SELinux, gerenciamento de pacotes e administração de Linux empresarial.'
pdfUrl: '/cheatsheets/pdf/red-hat-linux-cheatsheet.pdf'
---

# Folha de Dicas do Red Hat Enterprise Linux

> [Aprenda Red Hat Enterprise Linux com Laboratórios Práticos](https://labex.io/pt/learn/rhel)
>
> Aprenda Red Hat Enterprise Linux através de laboratórios práticos e cenários do mundo real. O LabEx oferece cursos abrangentes de RHEL que cobrem administração essencial do sistema, gerenciamento de pacotes, gerenciamento de serviços, configuração de rede, gerenciamento de armazenamento e segurança. Domine as operações de Linux empresarial e as técnicas de gerenciamento de sistema.

## Informações do Sistema e Monitoramento

### Versão do Sistema: `cat /etc/redhat-release`

<!-- quick: cat /etc/redhat-release -->

| Comando | Ação |
| --- | --- |
| `cat /etc/redhat-release` | Mostrar versão do RHEL |
| `cat /etc/os-release` | Método alternativo |
| `uname -r` | Mostrar versão do kernel |
| `uname -m` | Mostrar arquitetura do sistema |

### Desempenho do Sistema: `top` / `htop`

| Comando | Ação |
| --- | --- |
| `top` | Monitor de processos em tempo real |
| `htop` | Visualizador de processos aprimorado (se instalado) |
| `pstree` | Mostrar árvore de processos |
| `ps aux` | Mostrar todos os processos |

### Informações de Memória: `free` / `cat /proc/meminfo`

<!-- quick: free -h -->

| Comando | Ação |
| --- | --- |
| `free -h` | Mostrar uso de memória em formato legível por humanos |
| `cat /proc/meminfo` | Mostrar informações detalhadas da memória |
| `swapon --show` | Mostrar uso de swap |

### Uso de Disco: `df` / `du`

<!-- quick: df -h -->

| Comando | Ação |
| --- | --- |
| `df -h` | Mostrar uso do sistema de arquivos |
| `du -sh /var/log/*` | Mostrar tamanhos de diretórios |
| `du -h --max-depth=1 / \| sort -hr` | Mostrar diretórios maiores |

### Tempo de Atividade do Sistema: `uptime` / `who`

| Comando | Ação |
| --- | --- |
| `uptime` | Mostrar tempo de atividade e carga do sistema |
| `who` | Mostrar usuários logados |
| `whoami` | Mostrar usuário atual |
| `last` | Mostrar últimos logins |

### Informações de Hardware: `lscpu` / `lsblk`

| Comando | Ação |
| --- | --- |
| `lscpu` | Mostrar informações da CPU |
| `lsblk` | Mostrar dispositivos de bloco |
| `lspci` | Mostrar dispositivos PCI |
| `lsusb` | Mostrar dispositivos USB |

## Gerenciamento de Pacotes

### Instalação de Pacotes: `dnf install` / `yum install`

| Comando | Ação |
| --- | --- |
| `sudo dnf install package-name` | Instalar um pacote (RHEL 8+) |
| `sudo yum install package-name` | Instalar um pacote (RHEL 7) |
| `sudo rpm -i package.rpm` | Instalar arquivo RPM local |

```bash
# Instalar um pacote (RHEL 8+)
sudo dnf install package-name
# Instalar um pacote (RHEL 7)
sudo yum install package-name
# Instalar arquivo RPM local
sudo rpm -i package.rpm
# Instalar de um repositório específico
sudo dnf install --enablerepo=repo-
name package
```

:::quiz rhel-package-1
Qual é a diferença entre `dnf` e `yum` no RHEL?

- [x] dnf é o gerenciador de pacotes mais novo para RHEL 8+, yum é usado no RHEL 7
- [ ] dnf é para pacotes de desenvolvimento, yum é para produção
- [ ] Não há diferença, eles são os mesmos
- [ ] dnf está obsoleto, yum deve ser sempre usado

DNF (Dandified YUM) é a versão de próxima geração do YUM e é o gerenciador de pacotes padrão no RHEL 8 e posterior. O YUM ainda é usado no RHEL 7. O DNF oferece melhor desempenho e resolução de dependências.
:::

### Atualização de Pacotes: `dnf update` / `yum update`

| Comando | Ação |
| --- | --- |
| `sudo dnf update` | Atualizar todos os pacotes |
| `sudo dnf update package-name` | Atualizar pacote específico |
| `dnf check-update` | Verificar atualizações disponíveis |
| `sudo dnf update --security` | Atualizar apenas patches de segurança |

### Informações de Pacotes: `dnf info` / `rpm -q`

<!-- quick: dnf info bash -->

| Comando | Ação |
| --- | --- |
| `dnf info package-name` | Mostrar informações do pacote |
| `rpm -qa` | Listar pacotes instalados |
| `dnf search keyword` | Procurar por pacotes |
| `dnf deplist package-name` | Mostrar dependências do pacote |

## Operações de Arquivos e Diretórios

### Navegação: `cd` / `pwd` / `ls`

| Comando | Ação |
| --- | --- |
| `cd /path/to/directory` | Mudar diretório |
| `pwd` | Mostrar diretório atual |
| `ls -la` | Listar arquivos e diretórios |
| `ls -lh` | Listar com tamanhos de arquivo |
| `ls -a` | Mostrar arquivos ocultos |

### Operações de Arquivo: `cp` / `mv` / `rm`

| Comando | Ação |
| --- | --- |
| `cp source.txt destination.txt` | Copiar arquivo |
| `cp -r /source/dir/ /dest/dir/` | Copiar diretório recursivamente |
| `mv oldname.txt newname.txt` | Mover/renomear arquivo |
| `rm filename.txt` | Remover arquivo |
| `rm -rf directory/` | Remover diretório recursivamente |

:::quiz rhel-file-ops-1
O que `cp -r` faz?

- [ ] Copia apenas arquivos
- [x] Copia diretórios recursivamente, incluindo todos os subdiretórios e arquivos
- [ ] Remove arquivos
- [ ] Renomeia arquivos

O flag `-r` (recursivo) permite que `cp` copie diretórios e seu conteúdo, incluindo todos os subdiretórios e arquivos dentro deles. Sem `-r`, `cp` não pode copiar diretórios.
:::

### Conteúdo de Arquivo: `cat` / `less` / `head` / `tail`

| Comando | Ação |
| --- | --- |
| `cat filename.txt` | Exibir conteúdo do arquivo |
| `less filename.txt` | Visualizar arquivo página por página |
| `head filename.txt` | Mostrar as primeiras 10 linhas |
| `tail filename.txt` | Mostrar as últimas 10 linhas |
| `tail -f /var/log/messages` | Seguir arquivo de log em tempo real |

:::quiz rhel-tail-1
O que `tail -f /var/log/messages` faz?

- [ ] Mostra apenas as primeiras 10 linhas
- [ ] Exclui o arquivo de log
- [x] Exibe as últimas 10 linhas e segue novas entradas em tempo real
- [ ] Arquiva o arquivo de log

O flag `-f` faz com que `tail` siga o arquivo, exibindo novas entradas de log à medida que são escritas. Isso é essencial para monitoramento de logs em tempo real e solução de problemas.
:::

### Permissões de Arquivo: `chmod` / `chown` / `chgrp`

| Comando | Ação |
| --- | --- |
| `chmod 755 script.sh` | Mudar permissões de arquivo |
| `sudo chown user:group filename.txt` | Mudar propriedade do arquivo |
| `sudo chgrp newgroup filename.txt` | Mudar propriedade do grupo |
| `sudo chmod -R 644 /path/to/directory/` | Mudança de permissão recursiva |

### Pesquisa de Arquivo: `find` / `locate` / `grep`

| Comando | Ação |
| --- | --- |
| `find /path -name "*.txt"` | Encontrar arquivos por nome |
| `find /path -size +100M` | Encontrar arquivos por tamanho |
| `grep "pattern" filename.txt` | Procurar texto em arquivos |
| `grep -r "pattern" /path/to/directory/` | Pesquisa de texto recursiva |

### Arquivo e Compressão: `tar` / `gzip`

| Comando | Ação |
| --- | --- |
| `tar -czf archive.tar.gz /path/to/directory/` | Criar arquivo tar |
| `tar -xzf archive.tar.gz` | Extrair arquivo tar |
| `zip -r archive.zip /path/to/directory/` | Criar arquivo zip |
| `unzip archive.zip` | Extrair arquivo zip |

## Gerenciamento de Serviços

### Controle de Serviço: `systemctl`

| Comando | Ação |
| --- | --- |
| `sudo systemctl start service-name` | Iniciar um serviço |
| `sudo systemctl stop service-name` | Parar um serviço |
| `sudo systemctl restart service-name` | Reiniciar um serviço |
| `systemctl status service-name` | Verificar status do serviço |
| `sudo systemctl enable service-name` | Habilitar serviço na inicialização |
| `sudo systemctl disable service-name` | Desabilitar serviço na inicialização |

### Informações de Serviço: `systemctl list-units`

<!-- quick: systemctl status sshd -->

| Comando | Ação |
| --- | --- |
| `systemctl list-units --type=service` | Listar todos os serviços ativos |
| `systemctl list-unit-files --type=service --state=enabled` | Listar todos os serviços habilitados |
| `systemctl list-dependencies service-name` | Mostrar dependências do serviço |

### Logs do Sistema: `journalctl`

<!-- quick: journalctl -b -p err -->

| Comando | Ação |
| --- | --- |
| `journalctl` | Visualizar todos os logs |
| `journalctl -u service-name` | Visualizar logs para um serviço específico |
| `journalctl -f` | Seguir logs em tempo real |
| `journalctl -b` | Visualizar logs da última inicialização |
| `journalctl --since "2024-01-01" --until "2024-01-31"` | Visualizar logs por intervalo de tempo |

### Gerenciamento de Processos: `ps` / `kill` / `killall`

| Comando | Ação |
| --- | --- |
| `ps aux` | Mostrar processos em execução |
| `kill 1234` | Matar processo por PID |
| `killall process-name` | Matar processo por nome |
| `kill -9 1234` | Matar processo à força |
| `pstree` | Mostrar hierarquia de processos |

## Gerenciamento de Usuários e Grupos

### Gerenciamento de Usuários: `useradd` / `usermod` / `userdel`

| Comando | Ação |
| --- | --- |
| `sudo useradd -m username` | Adicionar novo usuário |
| `sudo passwd username` | Definir senha do usuário |
| `sudo userdel -r username` | Excluir conta de usuário |
| `sudo usermod -L username` | Bloquear conta de usuário |

```bash
# Adicionar novo usuário
sudo useradd -m username
# Definir senha do usuário
sudo passwd username
# Modificar conta de usuário
sudo usermod -aG groupname
username
# Excluir conta de usuário
sudo userdel -r username
# Bloquear conta de usuário
sudo usermod -L username
```

### Gerenciamento de Grupos: `groupadd` / `groupmod` / `groupdel`

| Comando | Ação |
| --- | --- |
| `sudo groupadd groupname` | Adicionar novo grupo |
| `sudo groupdel groupname` | Excluir grupo |
| `groups username` | Listar grupos do usuário |

```bash
# Adicionar novo grupo
sudo groupadd groupname
# Adicionar usuário ao grupo
sudo usermod -aG groupname
username
# Remover usuário do grupo
sudo gpasswd -d username
groupname
# Excluir grupo
sudo groupdel groupname
# Listar grupos do usuário
groups username
```

### Controle de Acesso: `su` / `sudo`

| Comando | Ação |
| --- | --- |
| `su -` | Mudar para usuário root |
| `su - username` | Mudar para usuário específico |
| `sudo command` | Executar comando como root |
| `sudo visudo` | Editar arquivo sudoers |
| `sudo -l` | Verificar permissões sudo |

## Configuração de Rede

### Informações de Rede: `ip` / `nmcli`

| Comando | Ação |
| --- | --- |
| `ip addr show` | Mostrar interfaces de rede |
| `ip route show` | Mostrar tabela de roteamento |
| `nmcli connection show` | Mostrar conexões do Network Manager |
| `nmcli device status` | Mostrar status do dispositivo |

### Configuração de Rede: `nmtui` / `nmcli`

| Comando | Ação |
| --- | --- |
| `sudo nmtui` | Configuração de rede baseada em texto |
| `sudo nmcli connection up "eth0"` | Ativar conexão |

```bash
# Configuração de rede baseada em texto
sudo nmtui
# Adicionar nova conexão
sudo nmcli connection add type ethernet con-name
"eth0" ifname eth0
# Modificar conexão
sudo nmcli connection modify "eth0" ipv4.addresses
192.168.1.100/24
# Ativar conexão
sudo nmcli connection up "eth0"
```

### Teste de Rede: `ping` / `curl` / `wget`

| Comando | Ação |
| --- | --- |
| `ping google.com` | Testar conectividade |
| `telnet hostname 80` | Testar porta específica |
| `wget http://example.com/file.txt` | Baixar arquivo |
| `curl -I http://example.com` | Testar requisições HTTP |

### Gerenciamento de Firewall: `firewall-cmd`

| Comando | Ação |
| --- | --- |
| `sudo firewall-cmd --state` | Mostrar status do firewall |
| `sudo firewall-cmd --get-active-zones` | Listar zonas ativas |
| `sudo firewall-cmd --permanent --add-service=http` | Adicionar serviço ao firewall |
| `sudo firewall-cmd --reload` | Recarregar regras do firewall |

## Gerenciamento de Armazenamento

### Gerenciamento de Disco: `fdisk` / `parted`

| Comando | Ação |
| --- | --- |
| `sudo fdisk -l` | Listar partições de disco |
| `sudo fdisk /dev/sda` | Editor de partição interativo |
| `sudo parted /dev/sda mklabel gpt` | Criar tabela de partição |
| `sudo parted /dev/sda mkpart primary ext4 1MiB 100GiB` | Criar nova partição |

### Gerenciamento de Sistema de Arquivos: `mkfs` / `mount`

| Comando | Ação |
| --- | --- |
| `sudo mkfs.ext4 /dev/sda1` | Criar sistema de arquivos ext4 |
| `sudo mount /dev/sda1 /mnt/data` | Montar sistema de arquivos |
| `sudo umount /mnt/data` | Desmontar sistema de arquivos |
| `sudo fsck /dev/sda1` | Verificar sistema de arquivos |

### Gerenciamento LVM: `pvcreate` / `vgcreate` / `lvcreate`

| Comando | Ação |
| --- | --- |
| `sudo pvcreate /dev/sdb` | Criar volume físico |
| `sudo vgcreate vg_data /dev/sdb` | Criar grupo de volumes |
| `sudo lvcreate -L 10G -n lv_data vg_data` | Criar volume lógico |
| `sudo lvextend -L +5G /dev/vg_data/lv_data` | Estender volume lógico |

### Configuração de Montagem: `/etc/fstab`

| Comando | Ação |
| --- | --- |
| `sudo vi /etc/fstab` | Editar arquivo fstab |
| `sudo mount -a` | Testar entradas fstab |
| `mount \| column -t` | Mostrar sistemas de arquivos montados |

## Segurança e SELinux

### Gerenciamento SELinux: `getenforce` / `setenforce`

| Comando | Ação |
| --- | --- |
| `getenforce` | Verificar status do SELinux |
| `sudo setenforce 0` | Definir SELinux para permissivo |
| `sudo setenforce 1` | Definir SELinux para enforcing |
| `ls -Z filename` | Verificar contexto SELinux |
| `sudo chcon -t httpd_exec_t /path/to/file` | Mudar contexto SELinux |

### Ferramentas SELinux: `sealert` / `ausearch`

| Comando | Ação |
| --- | --- |
| `sudo sealert -a /var/log/audit/audit.log` | Verificar alertas do SELinux |
| `sudo ausearch -m avc -ts recent` | Procurar logs de auditoria |

```bash
# Verificar alertas do SELinux
sudo sealert -a /var/log/audit/audit.log
# Procurar logs de auditoria
sudo ausearch -m avc -ts recent
# Gerar política SELinux
sudo audit2allow -M mypolicy < /var/log/audit/audit.log
```

### Configuração SSH: `/etc/ssh/sshd_config`

| Comando | Ação |
| --- | --- |
| `sudo vi /etc/ssh/sshd_config` | Editar configuração SSH |
| `sudo systemctl restart sshd` | Reiniciar serviço SSH |
| `ssh user@hostname` | Testar conexão SSH |
| `ssh-copy-id user@hostname` | Copiar chave SSH |

### Atualizações do Sistema: `dnf update`

| Comando | Ação |
| --- | --- |
| `sudo dnf update` | Atualizar todos os pacotes |
| `sudo dnf update --security` | Atualizar apenas patches de segurança |
| `dnf check-update --security` | Verificar atualizações disponíveis |
| `sudo systemctl enable dnf-automatic.timer` | Habilitar atualizações automáticas |

## Monitoramento de Desempenho

### Monitoramento do Sistema: `iostat` / `vmstat`

| Comando | Ação |
| --- | --- |
| `iostat -x 1` | Mostrar estatísticas de I/O |
| `vmstat 1` | Mostrar estatísticas de memória virtual |
| `ss -tuln` | Mostrar estatísticas de rede |
| `iotop` | Mostrar I/O de disco |

### Uso de Recursos: `sar` / `top`

| Comando | Ação |
| --- | --- |
| `sar -u 1 3` | Relatório de atividade do sistema |
| `sar -r` | Relatório de uso de memória |
| `sar -n DEV` | Relatório de atividade de rede |
| `uptime` | Monitoramento de média de carga |

### Análise de Processos: `strace` / `lsof`

| Comando | Ação |
| --- | --- |
| `strace -p 1234` | Rastrear chamadas de sistema |
| `lsof` | Listar arquivos abertos |
| `lsof -p 1234` | Mostrar arquivos abertos por processo |
| `lsof -i` | Mostrar conexões de rede |

### Ajuste de Desempenho: `tuned`

| Comando | Ação |
| --- | --- |
| `tuned-adm list` | Listar perfis disponíveis |
| `tuned-adm active` | Mostrar perfil ativo |
| `sudo tuned-adm profile throughput-performance` | Definir perfil de desempenho |
| `sudo tuned-adm profile_mode` | Criar perfil personalizado |

## Instalação e Configuração do RHEL

### Registro do Sistema: `subscription-manager`

| Comando | Ação |
| --- | --- |
| `subscription-manager status` | Registra o sistema no Portal do Cliente Red Hat. |

```bash
# Registrar sistema
sudo subscription-manager
register --username
your_username
# Anexar assinaturas automaticamente
sudo subscription-manager
attach --auto
# Listar assinaturas disponíveis
subscription-manager list --
available
# Mostrar status do sistema
subscription-manager status
```

### Gerenciamento de Repositórios: `dnf config-manager`

| Comando | Ação |
| --- | --- |
| `dnf repolist` | Gerencia repositórios de software. |

```bash
# Listar repositórios habilitados
dnf repolist
# Habilitar repositório
sudo dnf config-manager --
enable repository-name
# Desabilitar repositório
sudo dnf config-manager --
disable repository-name
# Adicionar novo repositório
sudo dnf config-manager --add-
repo https://example.com/repo
```

### Configuração do Sistema: `hostnamectl` / `timedatectl`

| Comando | Ação |
| --- | --- |
| `hostnamectl` | Mostrar informações do sistema |
| `timedatectl` | Mostrar configurações de tempo |

```bash
# Definir nome do host
sudo hostnamectl set-hostname
new-hostname
# Mostrar informações do sistema
hostnamectl
# Definir fuso horário
sudo timedatectl set-timezone
America/New_York
# Mostrar configurações de tempo
timedatectl
```

## Solução de Problemas e Diagnóstico

### Logs do Sistema: `/var/log/`

| Comando | Ação |
| --- | --- |
| `sudo tail -f /var/log/messages` | Visualizar mensagens do sistema |
| `sudo tail -f /var/log/secure` | Visualizar logs de autenticação |
| `sudo journalctl -b` | Visualizar logs de inicialização |
| `dmesg \| tail` | Visualizar mensagens do kernel |

### Diagnóstico de Hardware: `dmidecode` / `lshw`

| Comando | Ação |
| --- | --- |
| `sudo dmidecode -t system` | Mostrar informações de hardware |
| `sudo lshw -short` | Listar componentes de hardware |
| `sudo dmidecode -t memory` | Verificar informações de memória |
| `lscpu` | Mostrar informações da CPU |

### Solução de Problemas de Rede: `netstat` / `ss`

| Comando | Ação |
| --- | --- |
| `ss -tuln` | Mostrar conexões de rede |
| `ip route show` | Mostrar tabela de roteamento |
| `nslookup google.com` | Testar resolução DNS |
| `traceroute google.com` | Rastrear caminho de rede |

### Recuperação e Resgate: `systemctl rescue`

| Comando | Ação |
| --- | --- |
| `sudo systemctl rescue` | Entrar no modo de resgate |
| `sudo systemctl emergency` | Entrar no modo de emergência |
| `sudo systemctl reset-failed` | Redefinir serviços com falha |
| `sudo grub2-mkconfig -o /boot/grub2/grub.cfg` | Reconfigurar carregador de boot |

## Automação e Scripting

### Tarefas Cron: `crontab`

| Comando | Ação |
| --- | --- |
| `crontab -e` | Editar crontab do usuário |
| `crontab -l` | Listar crontab do usuário |
| `crontab -r` | Remover crontab do usuário |
| `0 2 * * * /path/to/script.sh` | Exemplo: Executar script diariamente às 2 da manhã |

### Scripting Shell: `bash`

| Comando | Ação |
| --- | --- |
| `bash -n script.sh` | Cria e executa scripts shell para automação. |

```bash
#!/bin/bash
# Script simples de backup
DATE=$(date +%Y%m%d)
tar -czf backup_$DATE.tar.gz /home/user/documents
echo "Backup concluído: backup_$DATE.tar.gz"
```

### Variáveis de Ambiente: `export` / `env`

| Comando | Ação |
| --- | --- |
| `export MY_VAR="value"` | Definir variável de ambiente |
| `env` | Mostrar todas as variáveis de ambiente |
| `echo $PATH` | Mostrar variável específica |
| `export PATH=$PATH:/new/directory` | Adicionar ao PATH |

### Automação do Sistema: `systemd timers`

| Comando | Ação |
| --- | --- |
| `sudo vi /etc/systemd/system/backup.timer` | Criar arquivo de unidade timer |
| `systemctl list-timers` | Listar timers ativos |

```bash
# Criar arquivo de unidade timer
sudo vi /etc/systemd/system/backup.timer
# Habilitar e iniciar timer
sudo systemctl enable backup.timer
sudo systemctl start backup.timer
# Listar timers ativos
systemctl list-timers
```

## Links Relevantes

- [Guia rápido de comandos do Linux](https://linux-commands.labex.io/pt)
- [Folha de Dicas do Shell](./shell.md)
- [Folha de Dicas do Git](./git.md)
- [Folha de Dicas do Docker](./docker.md)
- [Folha de Dicas do Kubernetes](./kubernetes.md)
- [Folha de Dicas do Ansible](./ansible.md)
- [Folha de Dicas do DevOps](./devops.md)
- [Folha de Dicas de Cibersegurança](./cybersecurity.md)
