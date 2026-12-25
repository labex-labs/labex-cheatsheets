---
reference: commands
title: 'Folha de consulta de comandos Docker | LabEx'
description: 'Liste os contêineres, abra um shell e leia as últimas 50 linhas do log. Substitua web pelo nome ou ID do seu contêiner.'
pdfUrl: '/cheatsheets/pdf/docker-cheatsheet.pdf'
---

# Folha de consulta de comandos Docker

> [Pratique comandos Docker com laboratórios práticos](https://labex.io/pt/learn/docker)
>
> Use esta folha de consulta de comandos Docker como referência rápida para instalar Docker, executar contêineres, gerenciar imagens, ler logs, executar comandos, criar Dockerfiles, configurar volumes e redes, usar Docker Compose e limpar recursos locais.

## Instalação e Configuração

### Instalação no Linux

| Comando | Ação |
| --- | --- |
| `sudo apt update` | Atualizar gerenciador de pacotes |
| `sudo apt update && sudo apt install docker-ce` | Instalar Docker |

```bash
# Atualizar gerenciador de pacotes
sudo apt update
# Instalar pré-requisitos
sudo apt install apt-transport-https ca-certificates curl software-properties-common
# Adicionar a chave GPG oficial do Docker
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo apt-key add -
# Adicionar repositório Docker
sudo add-apt-repository "deb [arch=amd64] https://download.docker.com/linux/ubuntu bionic stable"
# Instalar Docker
sudo apt update && sudo apt install docker-ce
# Iniciar serviço Docker
sudo systemctl start docker
sudo systemctl enable docker
```

### Windows e macOS

| Comando | Ação |
| --- | --- |
| `brew install --cask docker` | Instale o Docker Desktop para gerenciamento baseado em GUI. |

```bash
# Windows: Baixar Docker Desktop em docker.com
# macOS: Usar Homebrew ou baixar de docker.com
brew install --cask docker
# Ou baixar diretamente de:
# https://www.docker.com/products/docker-desktop
```

### Configuração Pós-Instalação

| Comando | Ação |
| --- | --- |
| `docker run hello-world` | Configure o Docker para uso não-root e verifique a instalação. |

```bash
# Adicionar usuário ao grupo docker (Linux)
sudo usermod -aG docker $USER
# Sair e fazer login novamente para que as alterações de grupo tenham efeito
# Verificar instalação do Docker
docker --version
docker run hello-world
```

### Instalação do Docker Compose

| Comando | Ação |
| --- | --- |
| `docker compose version` | Instale o Docker Compose para aplicações multi-contêineres. |

```bash
# Linux: Instalar via curl
sudo curl -L
"https://github.com/docker/compose/releases/download
/v2.24.0/docker-compose-$(uname -s)-$(uname -m)" -o
/usr/local/bin/docker-compose
sudo chmod +x /usr/local/bin/docker-compose
# Verificar instalação
docker-compose --version
# Nota: Docker Desktop inclui o Compose
```

## Comandos Básicos do Docker

### Informações do Sistema: `docker version` / `docker system info`

<!-- quick: docker info -->

| Comando | Ação |
| --- | --- |
| `docker info` | Verifique os detalhes da instalação e do ambiente Docker. |

```bash
# Exibir informações de versão do Docker
docker version
# Mostrar informações do sistema Docker
information
docker system info
# Exibir ajuda para comandos Docker
docker help
docker <comando> --help
```

### Executando Contêineres: `docker run`

| Comando | Ação |
| --- | --- |
| `docker run -it ubuntu:latest bash` | Executar um contêiner interativamente |
| `docker run -p 8080:80 nginx` | Executar com mapeamento de porta |
| `docker run --rm hello-world` | Executar com remoção automática após a saída |

```bash
# Executar um contêiner interativamente
docker run -it ubuntu:latest bash
# Executar contêiner em segundo plano
(detached)
docker run -d --name meu-container
nginx
# Executar com mapeamento de porta
docker run -p 8080:80 nginx
# Executar com remoção automática após a saída
docker run --rm hello-world
```

:::quiz docker-run-1
O que `docker run -d` faz?

- [ ] Executa o contêiner em modo de depuração
- [ ] Exclui o contêiner após ele parar
- [x] Executa o contêiner em modo desanexado (background)
- [ ] Executa o contêiner com configurações padrão

O flag `-d` executa o contêiner em modo desanexado, o que significa que ele roda em segundo plano e retorna o controle imediatamente ao terminal. Isso é útil para serviços de longa execução.
:::

### Listar Contêineres: `docker ps`

<!-- quick: docker ps -a -->

| Comando | Ação |
| --- | --- |
| `docker ps` | Listar contêineres em execução |
| `docker ps -q` | Listar apenas IDs de contêineres |
| `docker ps -l` | Mostrar o contêiner criado mais recentemente |

```bash
# Listar contêineres em execução
docker ps
# Listar todos os contêineres (incluindo
parados)
docker ps -a
# Listar apenas IDs de contêineres
docker ps -q
# Mostrar o contêiner criado mais recentemente
docker ps -l
```

## Gerenciamento de Contêineres

### Ciclo de Vida do Contêiner: `start` / `stop` / `restart`

| Comando | Ação |
| --- | --- |
| `docker stop nome_do_container` | Parar um contêiner em execução |
| `docker start nome_do_container` | Iniciar um contêiner parado |
| `docker restart nome_do_container` | Reiniciar um contêiner |

```bash
# Parar um contêiner em execução
docker stop nome_do_container
# Iniciar um contêiner parado
docker start nome_do_container
# Reiniciar um contêiner
docker restart nome_do_container
# Pausar/despausar processos do contêiner
docker pause nome_do_container
docker unpause nome_do_container
```

### Executar Comandos: `docker exec`

<!-- quick: docker exec -it web sh -->

| Comando | Ação |
| --- | --- |
| `docker exec -it nome_do_container bash` | Executar shell bash interativo |
| `docker exec nome_do_container ls -la` | Executar um único comando |
| `docker exec -u root nome_do_container whoami` | Executar como usuário diferente |
| `docker exec -w /app nome_do_container pwd` | Executar em um diretório específico |

### Remoção de Contêineres: `docker rm`

| Comando | Ação |
| --- | --- |
| `docker rm nome_do_container` | Remover um contêiner parado |
| `docker rm -f nome_do_container` | Remover forçadamente um contêiner em execução |
| `docker rm container1 container2` | Remover múltiplos contêineres |
| `docker container prune` | Remover todos os contêineres parados |

### Logs do Contêiner: `docker logs`

<!-- quick: docker logs --tail 50 web -->

| Comando | Ação |
| --- | --- |
| `docker logs nome_do_container` | Visualizar logs do contêiner |
| `docker logs -f nome_do_container` | Seguir logs em tempo real |
| `docker logs --tail 50 nome_do_container` | Mostrar apenas logs recentes |
| `docker logs -t nome_do_container` | Mostrar logs com carimbos de data/hora |

## Gerenciamento de Imagens

### Construção de Imagens: `docker build`

| Comando | Ação |
| --- | --- |
| `docker build .` | Construir imagem a partir do diretório atual |
| `docker build -t minhaapp:latest .` | Construir e taguear uma imagem |
| `docker build --build-arg VERSION=1.0 -t minhaapp .` | Construir com argumentos de construção |
| `docker build --no-cache -t minhaapp .` | Construir sem usar cache |

:::quiz docker-build-1
O que `docker build -t minhaapp:latest .` faz?

- [x] Constrói uma imagem Docker com a tag "minhaapp:latest" a partir do diretório atual
- [ ] Executa um contêiner chamado "minhaapp"
- [ ] Puxa a imagem "minhaapp:latest" do Docker Hub
- [ ] Exclui a imagem "minhaapp:latest"

O flag `-t` tagueia a imagem com o nome "minhaapp:latest", e o `.` especifica o contexto de construção (diretório atual). Este comando constrói uma nova imagem a partir de um Dockerfile no diretório atual.
:::

### Inspeção de Imagens: `docker images` / `docker inspect`

<!-- quick: docker image ls -->

| Comando | Ação |
| --- | --- |
| `docker images` | Listar todas as imagens locais |
| `docker images nginx` | Listar imagens com filtros específicos |
| `docker inspect nome_da_imagem` | Mostrar detalhes da imagem |
| `docker history nome_da_imagem` | Ver histórico de construção da imagem |

### Operações de Registro: `docker pull` / `docker push`

| Comando | Ação |
| --- | --- |
| `docker pull nginx:latest` | Puxar imagem do Docker Hub |
| `docker pull ubuntu:20.04` | Puxar versão específica |
| `docker push meuusuario/minhaapp:latest` | Enviar imagem para o registro |
| `docker tag minhaapp:latest meuusuario/minhaapp:v1.0` | Taguear imagem antes de enviar |

### Limpeza de Imagens: `docker rmi` / `docker image prune`

| Comando | Ação |
| --- | --- |
| `docker rmi nome_da_imagem` | Remover uma imagem específica |
| `docker image prune` | Remover imagens não utilizadas |
| `docker image prune -a` | Remover todas as imagens não utilizadas (não apenas pendentes) |
| `docker rmi -f nome_da_imagem` | Remover imagem forçadamente |

## Fundamentos do Dockerfile

### Instruções Essenciais

| Comando | Ação |
| --- | --- |
| `FROM node:22` | Comandos centrais do Dockerfile para construir imagens. |

```dockerfile
# Imagem base
FROM ubuntu:20.04
# Definir informação do mantenedor
LABEL maintainer="user@example.com"
# Instalar pacotes
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*
# Copiar arquivos do host para o contêiner
COPY app.py /app/
# Definir diretório de trabalho
WORKDIR /app
# Expor porta
EXPOSE 8000
```

:::quiz dockerfile-1
Qual é o propósito da instrução `FROM` em um Dockerfile?

- [ ] Copia arquivos do host para o contêiner
- [x] Especifica a imagem base sobre a qual construir
- [ ] Define variáveis de ambiente
- [ ] Define o comando a ser executado quando o contêiner inicia

A instrução `FROM` deve ser a primeira instrução não-comentada em um Dockerfile. Ela especifica a imagem base sobre a qual sua imagem será construída, fornecendo a fundação para seu contêiner.
:::

### Configuração de Execução

| Comando | Ação |
| --- | --- |
| `CMD ["node", "server.js"]` | Configure como o contêiner será executado. |

```dockerfile
# Definir variáveis de ambiente
ENV PYTHON_ENV=production
ENV PORT=8000
# Criar usuário para segurança
RUN groupadd -r appuser && useradd -r -g appuser
appuser
USER appuser
# Definir comando de inicialização
CMD ["python3", "app.py"]
# Ou usar ENTRYPOINT para comandos fixos
ENTRYPOINT ["python3"]
CMD ["app.py"]
# Definir verificação de saúde
HEALTHCHECK --interval=30s --timeout=3s \
  CMD curl -f http://localhost:8000/ || exit 1
```

## Docker Compose

### Comandos Básicos do Compose: `docker-compose up` / `docker-compose down`

<!-- quick: docker compose ps -->

| Comando | Ação |
| --- | --- |
| `docker-compose up` | Iniciar serviços em primeiro plano |
| `docker-compose up -d` | Iniciar serviços em segundo plano |
| `docker-compose up --build` | Construir e iniciar serviços |
| `docker-compose down` | Parar e remover serviços |
| `docker-compose down -v` | Parar e remover com volumes |

:::quiz docker-compose-1
O que `docker-compose up -d` faz?

- [ ] Para todos os contêineres em execução
- [ ] Constrói imagens sem iniciar contêineres
- [ ] Mostra logs de todos os serviços
- [x] Inicia todos os serviços definidos em docker-compose.yml em modo desanexado

O flag `-d` executa contêineres em modo desanexado (background). `docker-compose up` lê o arquivo docker-compose.yml e inicia todos os serviços definidos, facilitando o gerenciamento de aplicações multi-contêineres.
:::

### Gerenciamento de Serviços

| Comando | Ação |
| --- | --- |
| `docker-compose ps` | Listar serviços em execução |
| `docker-compose logs nome_do_servico` | Visualizar logs de serviço |
| `docker-compose logs -f` | Seguir logs para todos os serviços |
| `docker-compose restart nome_do_servico` | Reiniciar um serviço específico |

### Exemplo de docker-compose.yml

| Comando | Ação |
| --- | --- |
| `docker compose config` | Exemplo de configuração de aplicação multi-serviço. |

```yaml
version: '3.8'
services:
  web:
    build: .
    ports:
      - "8000:8000"
    environment:
      -
DATABASE_URL=postgresql://user:pass@db:5432/myapp
    depends_on:
      - db
    volumes:
      - .:/app

  db:
    image: postgres:13
    environment:
      POSTGRES_DB: myapp
      POSTGRES_USER: user
      POSTGRES_PASSWORD: pass
    volumes:
      - db_data:/var/lib/postgresql/data
volumes:
  db_data:
```

## Rede e Volumes

### Rede de Contêineres

| Comando | Ação |
| --- | --- |
| `docker network ls` | Listar redes |
| `docker network create mynetwork` | Criar uma rede personalizada |
| `docker run --network mynetwork nginx` | Executar contêiner em rede específica |
| `docker network connect mynetwork nome_do_container` | Conectar contêiner em execução à rede |
| `docker network inspect mynetwork` | Inspecionar detalhes da rede |

### Mapeamento de Portas

| Comando | Ação |
| --- | --- |
| `docker run -p 8080:80 nginx` | Mapear porta única |
| `docker run -p 8080:80 -p 8443:443 nginx` | Mapear múltiplas portas |
| `docker run -p 127.0.0.1:8080:80 nginx` | Mapear para interface host específica |
| `docker run -P nginx` | Expor todas as portas definidas na imagem |

:::quiz docker-port-1
Em `docker run -p 8080:80 nginx`, o que os números das portas significam?

- [x] 8080 é a porta do host, 80 é a porta do contêiner
- [ ] 80 é a porta do host, 8080 é a porta do contêiner
- [ ] Ambas as portas são portas de contêiner
- [ ] Ambas as portas são portas do host

O formato é `-p porta_host:porta_container`. A porta 8080 na sua máquina host é mapeada para a porta 80 dentro do contêiner, permitindo que você acesse o servidor web nginx rodando no contêiner via localhost:8080.
:::

### Volumes de Dados: `docker volume`

<!-- quick: docker volume ls -->

| Comando | Ação |
| --- | --- |
| `docker volume create myvolume` | Criar um volume nomeado |
| `docker volume ls` | Listar todos os volumes |
| `docker volume inspect myvolume` | Inspecionar detalhes do volume |
| `docker volume rm myvolume` | Remover volume |
| `docker volume prune` | Remover volumes não utilizados |

### Montagem de Volumes

| Comando | Ação |
| --- | --- |
| `docker run -v myvolume:/data nginx` | Montar volume nomeado |
| `docker run -v /caminho/no/host:/caminho/no/container nginx` | Montar diretório do host (bind mount) |
| `docker run -v $(pwd):/app nginx` | Montar diretório atual |
| `docker run -v /caminho/no/host:/caminho/no/container:ro nginx` | Montagem somente leitura |

## Inspeção e Depuração de Contêineres

### Detalhes do Contêiner: `docker inspect`

| Comando | Ação |
| --- | --- |
| `docker inspect nome_do_container` | Inspecionar configuração do contêiner |
| `docker inspect --format='{{.Mounts}}' nome_do_container` | Obter volumes montados |

```bash
# Inspecionar configuração do contêiner
docker inspect nome_do_container
# Obter informação específica usando formatação
docker inspect --format='{{.State.Status}}'
nome_do_container
# Obter endereço IP
docker inspect --format='{{.NetworkSettings.IPAddress}}'
nome_do_container
# Obter volumes montados
docker inspect --format='{{.Mounts}}' nome_do_container
```

### Monitoramento de Recursos

<!-- quick: docker stats --no-stream -->

| Comando | Ação |
| --- | --- |
| `docker top nome_do_container` | Mostrar processos em execução no contêiner |
| `docker stats` | Exibir estatísticas de uso de recursos ao vivo |
| `docker stats nome_do_container` | Mostrar estatísticas para contêiner específico |
| `docker events` | Monitorar eventos em tempo real |

### Operações de Arquivo: `docker cp`

| Comando | Ação |
| --- | --- |
| `docker cp nome_do_container:/caminho/do/arquivo ./` | Copiar arquivo do contêiner para o host |
| `docker cp ./arquivo nome_do_container:/caminho/do/destino` | Copiar arquivo do host para o contêiner |
| `docker cp -a ./diretorio nome_do_container:/caminho/` | Copiar com modo de arquivo para preservar permissões |

```bash
# Copiar arquivo do contêiner para o host
docker cp nome_do_container:/caminho/do/arquivo ./
# Copiar arquivo do host para o contêiner
docker cp ./arquivo nome_do_container:/caminho/do/destino
# Copiar diretório
docker cp ./diretorio
nome_do_container:/caminho/do/destino/
# Copiar com modo de arquivo para preservar permissões
docker cp -a ./diretorio nome_do_container:/caminho/
```

### Solução de Problemas

| Comando | Ação |
| --- | --- |
| `docker exec nome_do_container ps aux` | Visualizar processos do contêiner |
| `docker exec nome_do_container ping google.com` | Testar conectividade de rede |
| `docker exec nome_do_container df -h` | Verificar uso de disco |

```bash
# Verificar código de saída do contêiner
docker inspect --format='{{.State.ExitCode}}'
nome_do_container
# Visualizar processos do contêiner
docker exec nome_do_container ps aux
# Testar conectividade de rede
docker exec nome_do_container ping google.com
# Verificar uso de disco
docker exec nome_do_container df -h
```

## Registro e Autenticação

### Operações do Docker Hub: `docker login` / `docker search`

| Comando | Ação |
| --- | --- |
| `docker login` | Fazer login no Docker Hub |
| `docker login registry.example.com` | Fazer login em registro específico |
| `docker search nginx` | Procurar por imagens no Docker Hub |
| `docker search --filter stars=100 nginx` | Procurar com filtro |

### Marcação e Publicação de Imagens

| Comando | Ação |
| --- | --- |
| `docker push usuario/minhaapp:v1.0` | Enviar para o Docker Hub |
| `docker push registry.example.com/minhaapp:latest` | Enviar para registro privado |

```bash
# Taguear imagem para o registro
docker tag minhaapp:latest usuario/minhaapp:v1.0
docker tag minhaapp:latest
registry.example.com/minhaapp:latest
# Enviar para o Docker Hub
docker push usuario/minhaapp:v1.0
# Enviar para registro privado
docker push registry.example.com/minhaapp:latest
```

### Registro Privado

| Comando | Ação |
| --- | --- |
| `docker pull registry.company.com/minhaapp:latest` | Puxar de registro privado |
| `docker run -d -p 5000:5000 --name registry registry:2` | Executar registro local |

```bash
# Puxar de registro privado
docker pull registry.company.com/minhaapp:latest
# Executar registro local
docker run -d -p 5000:5000 --name registry registry:2
# Enviar para registro local
docker tag minhaapp localhost:5000/minhaapp
docker push localhost:5000/minhaapp
```

### Segurança de Imagens

| Comando | Ação |
| --- | --- |
| `export DOCKER_CONTENT_TRUST=1` | Habilitar Docker Content Trust |
| `docker push usuario/minhaapp:signed` | Assinar e enviar imagem |
| `docker trust inspect usuario/minhaapp:signed` | Inspecionar assinaturas de imagem |
| `docker scan minhaapp:latest` | Escanear imagens em busca de vulnerabilidades |

## Limpeza e Manutenção do Sistema

### Limpeza do Sistema: `docker system prune`

| Comando | Ação |
| --- | --- |
| `docker system prune` | Remover contêineres, redes, imagens não utilizados |
| `docker system prune -a --volumes` | Incluir volumes não utilizados na limpeza |
| `docker system prune -a -f` | Remover tudo (use com cautela) |
| `docker system df` | Mostrar uso de espaço |

### Limpeza Direcionada

| Comando | Ação |
| --- | --- |
| `docker container prune` | Remover contêineres parados |
| `docker image prune -a` | Remover imagens não utilizadas |
| `docker volume prune` | Remover volumes não utilizados |
| `docker network prune` | Remover redes não utilizadas |

### Operações em Massa

| Comando | Ação |
| --- | --- |
| `docker stop $(docker ps -q)` | Parar todos os contêineres em execução |
| `docker rm $(docker ps -aq)` | Remover todos os contêineres |
| `docker rmi $(docker images -q)` | Remover todas as imagens |
| `docker rmi $(docker images -f "dangling=true" -q)` | Remover apenas imagens pendentes (dangling) |

### Limites de Recursos

| Comando | Ação |
| --- | --- |
| `docker run --memory=512m nginx` | Limitar uso de memória |
| `docker run --cpus="1.5" nginx` | Limitar uso de CPU |
| `docker run --memory=1g --cpus="2.0" nginx` | Limitar CPU e memória |
| `docker run --restart=always nginx` | Definir política de reinicialização |

## Configuração e Configurações do Docker

### Configuração do Daemon

| Comando | Ação |
| --- | --- |
| `docker info` | Configurar o daemon Docker para uso em produção. |

```bash
# Editar configuração do daemon
sudo nano
/etc/docker/daemon.json
# Exemplo de configuração:
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "storage-driver": "overlay2"
}
# Reiniciar serviço Docker
sudo systemctl restart docker
```

### Variáveis de Ambiente

| Comando | Ação |
| --- | --- |
| `printenv DOCKER_HOST` | Configurar o comportamento do cliente Docker com variáveis de ambiente. |

```bash
# Definir host Docker
export
DOCKER_HOST=tcp://remote-docker:2376
# Habilitar verificação TLS
export DOCKER_TLS_VERIFY=1
export
DOCKER_CERT_PATH=/caminho/para/cert
s
# Definir registro padrão
export
DOCKER_REGISTRY=registry.co
mpany.com
# Saída de depuração
export DOCKER_BUILDKIT=1
```

### Ajuste de Desempenho

| Comando | Ação |
| --- | --- |
| `docker stats --no-stream` | Otimizar o Docker para melhor desempenho. |

```bash
# Habilitar recursos experimentais
echo '{"experimental": true}' |
sudo tee
/etc/docker/daemon.json
# Opções de driver de armazenamento
{
  "storage-driver": "overlay2",
  "storage-opts": [

"overlay2.override_kernel_check
=true"
  ]
}
# Configurar logging
{
  "log-driver": "syslog",
  "log-opts": {"syslog-address":
"udp://logs.company.com:514"}
}
```

## Melhores Práticas

### Melhores Práticas de Segurança

| Comando | Ação |
| --- | --- |
| `docker run --read-only --rm alpine echo hello` | Mantenha seus contêineres seguros e prontos para produção. |

```dockerfile
# Executar como usuário não-root no Dockerfile
RUN groupadd -r appuser && useradd -r -g appuser
appuser
USER appuser
# Usar tags de imagem específicas, não 'latest'
FROM node:16.20.0-alpine
# Usar sistemas de arquivos somente leitura quando possível
docker run --read-only nginx
```

### Otimização de Desempenho

| Comando | Ação |
| --- | --- |
| `docker system df` | Otimize contêineres para velocidade e eficiência de recursos. |

```dockerfile
# Usar builds multi-stage para reduzir o tamanho da imagem
FROM node:16 AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production
FROM node:16-alpine
WORKDIR /app
COPY --from=builder /app/node_modules
./node_modules
COPY . .
CMD ["node", "server.js"]
```

## Links Relevantes

- [Kubernetes Cheat Sheet](./kubernetes.md)
- [Guia rápido de comandos do Linux](https://linux-commands.labex.io/pt)
- [Shell Cheat Sheet](./shell.md)
- [DevOps Cheat Sheet](./devops.md)
- [Ansible Cheat Sheet](./ansible.md)
- [Git Cheat Sheet](./git.md)
- [Red Hat Enterprise Linux Cheat Sheet](./rhel.md)
- [Python Cheat Sheet](https://labex.io/pythoncheatsheet/pt)
