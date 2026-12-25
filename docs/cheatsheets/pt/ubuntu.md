---
reference: commands
title: "Guia rápido de comandos do Ubuntu | LabEx"
description: "Confira a versão do Ubuntu, simule atualizações com o APT, gerencie pacotes Snap e diagnostique problemas com systemd, Netplan, SSH e UFW."
pdfUrl: '/cheatsheets/pdf/pt/ubuntu-cheatsheet.pdf'
---

# Guia rápido de comandos do Ubuntu

> [Guia rápido de comandos do Linux](https://linux-commands.labex.io/pt)
>
> Confira a versão do Ubuntu, simule atualizações com o APT, gerencie pacotes Snap e diagnostique problemas com systemd, Netplan, SSH e UFW.

## Versão e atualização do Ubuntu

<!-- anchors: informacoes-e-status-do-sistema instalacao-e-configuracao-do-sistema opcoes-de-distribuicao-ubuntu-centos-debian -->

### Versão e kernel

<!-- quick[Versão do Ubuntu]: cat /etc/os-release -->

<!-- anchors: informacoes-do-sistema-uname informacoes-de-hardware-lscpu-lsblk tempo-de-atividade-do-sistema-uptime data-e-hora-date-timedatectl -->

| Comando | Tarefa |
| --- | --- |
| `cat /etc/os-release` | Versão e codinome |
| `uname -a` | Kernel em uso e arquitetura |
| `dpkg --print-architecture` | Arquitetura nativa dos pacotes |
| `uptime -s` | Última inicialização |

### Antes de mudar de versão

<!-- anchors: atualizacoes-do-sistema-patches-de-seguranca -->

| Comando | Tarefa |
| --- | --- |
| `sudo apt update` | Atualizar o índice de pacotes |
| `apt list --upgradable` | Listar atualizações disponíveis |
| `sudo apt -s full-upgrade` | Simular inclusive as remoções |
| `sudo apt full-upgrade` | Revisar remoções antes de aceitar |
| `sudo do-release-upgrade -c` | Buscar nova versão do Ubuntu |
| `sudo do-release-upgrade` | Iniciar após atualizar e fazer backup |

:::quiz ubuntu-release-1
Qual comando verifica se há uma nova versão do Ubuntu sem iniciar a atualização?

- [ ] `apt list --upgradable`
- [x] `do-release-upgrade -c`
- [ ] `uname -a`
- [ ] `apt update`

A opção -c apenas verifica a versão. O APT gerencia os pacotes da versão atual.
:::

## Pacotes e repositórios

<!-- anchors: gerenciamento-de-pacotes yumdnf-rhelfedora-yum-dnf -->

### Versões e origens do APT

<!-- quick[Versão candidata no APT]: apt-cache policy curl -->

<!-- anchors: apt-debianubuntu-apt-apt-get -->

| Comando | Tarefa |
| --- | --- |
| `apt-cache policy curl` | Versão instalada e candidata |
| `apt show curl` | Dependências e descrição |
| `sudo apt install curl` | Instalar ou atualizar o curl |
| `apt-mark showhold` | Listar pacotes retidos |
| `ls /etc/apt/sources.list.d/` | Localizar arquivos .sources e .list |

### Localizar arquivos com dpkg

| Comando | Tarefa |
| --- | --- |
| `dpkg -S /usr/bin/apt` | Qual pacote fornece o arquivo? |
| `dpkg -L coreutils` | Listar arquivos do coreutils |
| `dpkg -s openssh-server` | Verificar instalação local |

### Pacotes Snap

<!-- quick[Atualizações do Snap]: snap refresh --list -->

<!-- anchors: pacotes-snap-snap pacotes-flatpak-flatpak -->

| Comando | Tarefa |
| --- | --- |
| `snap list` | Snaps instalados e canais |
| `snap refresh --list` | Ver atualizações pendentes |
| `sudo snap refresh firefox` | Atualizar o snap do Firefox |
| `snap changes` | Consultar alterações recentes |

:::quiz ubuntu-dpkg-1
Qual comando identifica o pacote instalado que fornece um arquivo?

- [ ] `dpkg -L coreutils`
- [ ] `apt list --upgradable`
- [x] `dpkg -S /usr/bin/apt`
- [ ] `snap changes`

Use -S para buscar pelo caminho e -L para listar os arquivos do pacote.
:::

## Usuários, sudo e SSH

<!-- anchors: gerenciamento-de-usuarios-e-permissoes configuracao-inicial-usuarios-rede-ssh -->

### Contas e permissões

<!-- anchors: usuarios-atuais-who-w operacoes-de-usuario-useradd-usermod-userdel gerenciamento-de-grupo-groupadd-groups mudar-usuarios-su-sudo gerenciamento-de-senha-passwd-chage -->

| Comando | Tarefa |
| --- | --- |
| `id` | UID e grupos atuais |
| `getent group sudo` | Consultar o grupo sudo |
| `sudo -l` | Listar comandos permitidos |
| `sudo adduser devuser` | Criar a conta devuser |

### Chaves SSH e permissões

<!-- anchors: operacoes-de-arquivos-e-diretorios listar-arquivos-ls navegar-diretorios-cd-pwd criar-e-remover-mkdir-rmdir-rm visualizar-conteudo-de-arquivo-cat-less-head-tail copiar-e-mover-cp-mv encontrar-arquivos-find-locate permissoes-de-arquivo-chmod-chown transferencia-de-arquivos-scp-rsync shell-e-scripting historico-de-comandos-history aliases-e-funcoes-alias redirecionamento-de-entradasaida configuracao-de-ambiente-bashrc-profile variaveis-de-ambiente-env -->

| Comando | Tarefa |
| --- | --- |
| `pwd` | Verificar diretório atual |
| `ls -ld ~/.ssh` | Ver dono e permissões |
| `chmod 700 ~/.ssh` | Restringir a pasta ao dono |
| `chmod 600 ~/.ssh/authorized_keys` | Só o dono pode ler e gravar |

:::quiz linux-cd-pwd-1
Qual comando mostra o diretório de trabalho atual?

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

O comando `pwd` (print working directory) exibe o caminho completo do diretório atual em que você está.
:::

:::quiz linux-chmod-1
O que `chmod 755 nome_arquivo` define como permissão?

- [ ] Leitura, escrita, execução para o proprietário; leitura para grupo e outros
- [ ] Leitura, escrita para o proprietário; leitura, execução para grupo e outros
- [x] Leitura, escrita, execução para o proprietário; leitura, execução para grupo e outros
- [ ] Leitura, escrita para o proprietário; leitura para grupo e outros

`chmod 755` define: proprietário = 7 (rwx), grupo = 5 (r-x), outros = 5 (r-x). Este é um conjunto de permissões comum para arquivos e diretórios executáveis.
:::

### Validar OpenSSH antes de recarregar

| Comando | Tarefa |
| --- | --- |
| `sudo sshd -t` | Verificar sintaxe e chaves do host |
| `sudo sshd -T` | Exibir configuração efetiva |
| `sudo sshd -t && sudo systemctl reload ssh` | Mantenha a sessão e teste outro acesso |

## Serviços e processos

<!-- anchors: gerenciamento-de-processos monitor-do-sistema-htop-systemctl problemas-de-servico-systemctl -->

### Unidades do systemd com falha

<!-- quick[Unidades com falha]: systemctl --failed -->

| Comando | Tarefa |
| --- | --- |
| `systemctl --failed` | Listar falhas |
| `systemctl status cron` | Estado e mensagens recentes |
| `systemctl is-enabled cron` | Início automático ativado? |
| `systemctl cat cron` | Ver unidade e ajustes locais |

### Aplicar alterações

| Comando | Tarefa |
| --- | --- |
| `sudo systemctl daemon-reload` | Reler arquivos de unidade |
| `sudo systemctl restart cron` | Reiniciar o agendador |
| `sudo systemctl enable --now cron` | Iniciar agora e ativar no boot |
| `systemctl list-timers --all` | Ver tarefas agendadas do APT |

### Inspecionar um processo

<!-- anchors: listagem-de-processos-ps matar-processos-kill-killall tarefas-em-segundo-plano-jobs-bg-fg carga-do-sistema-top-htop -->

| Comando | Tarefa |
| --- | --- |
| `pgrep -a -x cron` | Localizar cron pelo nome exato |
| `ps -C cron -o pid,user,etime,cmd` | Ver usuário e tempo de execução |
| `kill -l 9` | Consultar o sinal 9 sem enviá-lo |

:::quiz linux-kill-1
Qual sinal o comando `kill -9` envia a um processo?

- [ ] SIGTERM (terminar graciosamente)
- [ ] SIGHUP (desligar)
- [ ] SIGINT (interrupção)
- [x] SIGKILL (matar à força, não pode ser ignorado)

`kill -9` envia SIGKILL, que termina um processo à força imediatamente. Este sinal não pode ser capturado ou ignorado pelo processo, sendo útil para matar processos que não respondem.
:::

## Netplan, IP e DNS

<!-- anchors: operacoes-de-rede -->

### Configuração do Netplan

<!-- anchors: configuracao-de-rede-ip-ifconfig -->

| Comando | Tarefa |
| --- | --- |
| `ls /etc/netplan/` | Localizar arquivos YAML |
| `sudo netplan get ethernets` | Ver configuração Ethernet mesclada |
| `sudo netplan generate` | Gerar arquivos sem aplicar |
| `sudo netplan try --timeout 120` | No console, teste a conexão antes de confirmar em até 120 s |

### Rotas e resolução DNS

<!-- quick[Endereços IP]: ip -br addr -->

<!-- anchors: teste-de-rede-ping-traceroute -->

| Comando | Tarefa |
| --- | --- |
| `ip -br addr` | Endereços por interface |
| `ip route show default` | Rota IPv4 padrão |
| `resolvectl status` | Servidores DNS por interface |
| `resolvectl query ubuntu.com` | Testar resolução de nomes |
| `ping -c 4 127.0.0.1` | Testar apenas o loopback local |

:::quiz linux-ping-1
O que o comando `ping -c 4` faz?

- [ ] Pingar com tempo limite de 4 segundos
- [x] Enviar 4 pacotes ping e parar
- [ ] Pingar 4 hosts diferentes
- [ ] Esperar 4 segundos entre os pings

A opção `-c` especifica a contagem de pacotes a serem enviados. `ping -c 4` enviará exatamente 4 pacotes de solicitação de eco ICMP e depois parará, exibindo os resultados.
:::

## Firewall UFW

<!-- anchors: seguranca-e-melhores-praticas configuracao-de-firewall-ufw-iptables -->

### Verificar portas e regras

<!-- quick[Estado do UFW]: sudo ufw status verbose -->

<!-- anchors: analise-de-porta-e-conexao-netstat-ss -->

| Comando | Tarefa |
| --- | --- |
| `sudo ss -lntp` | Portas TCP em escuta e processos |
| `sudo ufw status verbose` | Estado e políticas se ativo |
| `sudo ufw status numbered` | Numerar regras ativas |

### Antes de liberar o SSH

| Comando | Tarefa |
| --- | --- |
| `sudo ufw app info OpenSSH` | Ver a porta do perfil instalado |
| `sudo ufw --dry-run allow OpenSSH` | Apenas simular. Confira a porta real |
| `sudo ufw show added` | Ver regras salvas mesmo com o UFW inativo |

:::quiz ubuntu-ufw-1
Qual opção simula uma mudança no UFW sem aplicá-la?

- [x] `--dry-run`
- [ ] `--force`
- [ ] `--version`
- [ ] `--help`

A simulação exibe as mudanças sem alterar o firewall.
:::

## Logs e recuperação

<!-- anchors: processamento-de-texto-e-pesquisa arquivos-de-log-journalctl-dmesg monitoramento-de-logs-eventos-de-seguranca -->

### Logs de inicialização e SSH

<!-- quick[Erros desde o boot]: sudo journalctl -b -p err -->

<!-- anchors: inicializacao-e-instalacao-usb-rede problemas-de-inicializacao-recuperacao-do-grub -->

| Comando | Tarefa |
| --- | --- |
| `sudo journalctl -b -p err` | Erros ou eventos mais graves desde o boot |
| `sudo journalctl --list-boots` | Listar inicializações registradas |
| `sudo journalctl -b -1 -e` | Fim do boot anterior, se disponível |
| `sudo journalctl -u ssh -n 50 --no-pager` | Últimas 50 mensagens do SSH |

### Histórico e reparo do APT

<!-- anchors: pesquisa-de-texto-grep manipulacao-de-texto-sed-awk ordenar-e-contar-sort-uniq-wc cortar-e-colar-cut-paste -->

| Comando | Tarefa |
| --- | --- |
| `grep -i 'upgrade:' /var/log/apt/history.log` | Buscar atualizações no log atual |
| `sudo dpkg --audit` | Detectar instalações incompletas |
| `sudo dpkg --configure -a` | Retomar a configuração quando o APT estiver livre |
| `sudo apt-get -s --fix-broken install` | Simular correção de dependências |

:::quiz linux-grep-1
Qual opção do `grep` realiza uma pesquisa sem distinção entre maiúsculas e minúsculas?

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

A opção `-i` torna o grep insensível a maiúsculas e minúsculas, então ele corresponderá a letras maiúsculas e minúsculas. Por exemplo, `grep -i "erro" arquivo.txt` corresponderá a "Erro", "ERRO" e "erro".
:::

## Armazenamento e memória

<!-- anchors: monitoramento-de-sistema-e-desempenho solucao-de-problemas-e-recuperacao problemas-de-desempenho-analise-de-recursos -->

### Falta de espaço ou memória

<!-- quick[Espaço livre]: df -h / /boot -->

<!-- anchors: espaco-em-disco-du uso-de-memoria-free-vmstat disco-io-iostat-iotop reparo-do-sistema-de-arquivos-fsck -->

| Comando | Tarefa |
| --- | --- |
| `df -h / /boot` | Espaço antes de atualizar o kernel |
| `df -i /` | Verificar inodes livres |
| `sudo du -xhd1 /var` | Comparar pastas no mesmo sistema de arquivos |
| `sudo journalctl --disk-usage` | Espaço usado pelo journal |
| `free -h` | Conferir RAM disponível e swap |

### Backup da configuração do APT

<!-- anchors: arquivo-e-compressao criar-arquivos-tar compressao-gzip-zip arquivos-avancados-opcoes-tar integridade-de-arquivos-checksums -->

| Comando | Tarefa |
| --- | --- |
| `umask 077` | Restringir novos arquivos ao dono neste shell |
| `test ! -e apt.tgz && tar -C /etc/apt -czf apt.tgz sources.list.d` | Salvar em local privado com nome novo |
| `tar -tzf apt.tgz` | Listar sem extrair |

## Links Relevantes

- [Folha de Dicas Shell](./shell.md)
- [Guia rápido do tmux](./tmux.md)
- [Folha de Dicas Docker](./docker.md)
- [Folha de Dicas Ansible](./ansible.md)
- [Folha de Dicas DevOps](./devops.md)
