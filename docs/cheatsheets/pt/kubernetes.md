---
reference: commands
title: 'Folha de consulta de comandos Kubernetes | LabEx'
description: 'Confira o contexto do kubectl, encontre pods em todos os namespaces e consulte implantações, serviços e eventos recentes.'
pdfUrl: '/cheatsheets/pdf/kubernetes-cheatsheet.pdf'
---

# Folha de consulta de comandos Kubernetes

> [Pratique comandos Kubernetes com laboratórios práticos](https://labex.io/pt/learn/kubernetes)
>
> Use esta folha de consulta de comandos Kubernetes como referência rápida para fluxos kubectl: acesso ao cluster, pods, deployments, services, ingress, namespaces, config maps, secrets, logs, exec, escala, rollouts, inspeção de recursos e troubleshooting.

## Instalação e Configuração

### Instalar kubectl

| Comando | Ação |
| --- | --- |
| `brew install kubectl` | macOS com Homebrew |
| `choco install kubernetes-cli` | Windows com Chocolatey |

```bash
# macOS com Homebrew
brew install kubectl
# Linux (binário oficial)
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
chmod +x kubectl
sudo mv kubectl /usr/local/bin/
# Windows com Chocolatey
choco install kubernetes-cli
```

### Verificar Instalação

| Comando | Ação |
| --- | --- |
| `kubectl version --client` | Verificar versão do kubectl |
| `kubectl version` | Verificar versões do cliente e do servidor |
| `kubectl cluster-info` | Obter informações do cluster |

### Configurar kubectl

| Comando | Ação |
| --- | --- |
| `kubectl config view` | Visualizar configuração atual |
| `kubectl config get-contexts` | Listar todos os contextos |
| `kubectl config use-context meu-cluster` | Mudar para um contexto |
| `kubectl config set-context --current --namespace=meu-namespace` | Definir namespace padrão |

### Configuração Minikube

| Comando | Ação |
| --- | --- |
| `minikube start` | Iniciar Minikube |
| `minikube status` | Verificar status |
| `minikube dashboard` | Acessar dashboard |
| `minikube stop` | Parar cluster |

## Comandos Básicos e Informações do Cluster

### Informações do Cluster: `kubectl cluster-info`

<!-- quick: kubectl cluster-info -->

| Comando | Ação |
| --- | --- |
| `kubectl cluster-info` | Obter informações do cluster |
| `kubectl config view` | Obter configuração do cluster |
| `kubectl api-resources` | Verificar recursos da API disponíveis |
| `kubectl api-versions` | Exibir versões da API suportadas |

### Gerenciamento de Nós: `kubectl get nodes`

<!-- quick: kubectl get nodes -->

| Comando | Ação |
| --- | --- |
| `kubectl get nodes` | Listar todos os nós |
| `kubectl get nodes -o wide` | Informações detalhadas dos nós |
| `kubectl describe node worker-1` | Descrever nó específico |
| `kubectl top nodes` | Obter uso de recursos do nó |

### Operações de Namespace: `kubectl get namespaces`

<!-- quick: kubectl get namespaces -->

| Comando | Ação |
| --- | --- |
| `kubectl get namespaces` | Listar todos os namespaces |
| `kubectl create namespace meu-namespace` | Criar um namespace |
| `kubectl delete namespace meu-namespace` | Excluir um namespace |
| `kubectl get all -n meu-namespace` | Obter recursos em um namespace específico |

:::quiz kubernetes-namespace-1
Qual é o propósito principal dos namespaces do Kubernetes?

- [ ] Para melhorar o desempenho do cluster
- [x] Para organizar e isolar recursos dentro de um cluster
- [ ] Para conectar clusters entre si
- [ ] Para armazenar imagens de contêineres

Namespaces fornecem uma maneira de dividir os recursos do cluster entre vários usuários ou equipes. Eles ajudam a organizar recursos e fornecem escopo para nomes, permitindo que você tenha recursos com o mesmo nome em namespaces diferentes.
:::

## Gerenciamento de Pods

### Criar e Executar Pods: `kubectl run` / `kubectl create`

| Comando | Ação |
| --- | --- |
| `kubectl run nginx --image=nginx` | Executar um pod simples |
| `kubectl create -f pod.yaml` | Criar pod a partir de arquivo YAML |
| `kubectl run busybox --image=busybox -- echo "Hello World"` | Executar pod com comando |
| `kubectl create job hello --image=busybox:1.28 -- echo "Hello World"` | Criar job |

### Visualizar Informações do Pod: `kubectl get pods`

<!-- quick: kubectl get pods -A -->

| Comando | Ação |
| --- | --- |
| `kubectl get pods` | Listar todos os pods no namespace padrão |
| `kubectl get pods -o wide` | Listar pods com mais detalhes |
| `kubectl get pods --all-namespaces` | Listar pods em todos os namespaces |
| `kubectl get pods --watch` | Observar mudanças de status do pod |

:::quiz kubernetes-pods-1
O que `kubectl get pods --all-namespaces` faz?

- [ ] Lista apenas pods em execução
- [ ] Lista pods no namespace padrão
- [x] Lista pods em todos os namespaces do cluster
- [ ] Exclui todos os pods

O flag `--all-namespaces` (ou `-A`) mostra pods de todos os namespaces, não apenas do namespace padrão. Isso é útil para visibilidade em todo o cluster.
:::

### Detalhes do Pod: `kubectl describe pod`

| Comando | Ação |
| --- | --- |
| `kubectl describe pod web` | Descrever um pod específico |
| `kubectl describe pod web -n default` | Descrever pod em namespace específico |

### Operações de Pod: `kubectl exec` / `kubectl delete`

| Comando | Ação |
| --- | --- |
| `kubectl logs web` | Obter logs do pod |
| `kubectl logs -f web` | Seguir logs em tempo real |
| `kubectl exec -it web -- /bin/bash` | Executar comando no pod |
| `kubectl exec -it web -c nginx -- sh` | Executar comando em contêiner específico |
| `kubectl delete pod web` | Excluir um pod |
| `kubectl delete pod web --grace-period=0 --force` | Forçar exclusão de um pod |

## Deployments e ReplicaSets

### Criar Deployments: `kubectl create deployment`

| Comando | Ação |
| --- | --- |
| `kubectl create deployment nginx --image=nginx` | Criar deployment |
| `kubectl create deployment webapp --image=nginx --replicas=3` | Criar deployment com réplicas |
| `kubectl apply -f deployment.yaml` | Criar a partir de arquivo YAML |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | Expor deployment como serviço |

:::quiz kubernetes-deployment-1
Qual é o principal propósito de um Deployment do Kubernetes?

- [x] Gerenciar e manter um número desejado de réplicas de pod
- [ ] Expor pods ao tráfego externo
- [ ] Armazenar dados de configuração
- [ ] Gerenciar nós do cluster

Um Deployment gerencia um ReplicaSet, que garante que um número especificado de réplicas de pod esteja em execução. Ele fornece atualizações declarativas, atualizações progressivas (rolling updates) e capacidades de rollback.
:::

### Gerenciar Deployments: `kubectl get deployments`

<!-- quick: kubectl get deployments -->

| Comando | Ação |
| --- | --- |
| `kubectl get deployments` | Listar deployments |
| `kubectl describe deployment nginx` | Descrever deployment |
| `kubectl edit deployment nginx` | Editar deployment |
| `kubectl delete deployment nginx` | Excluir deployment |

### Escalonamento: `kubectl scale`

| Comando | Ação |
| --- | --- |
| `kubectl scale deployment nginx --replicas=5` | Escalar deployment |
| `kubectl scale rs web-rs --replicas=3` | Escalar ReplicaSet |
| `kubectl autoscale deployment nginx --min=2 --max=10 --cpu-percent=80` | Auto-escalar deployment |

:::quiz kubernetes-scale-1
O que `kubectl scale deployment nginx --replicas=5` faz?

- [ ] Cria 5 novos deployments
- [x] Escala o deployment nginx para executar 5 réplicas de pod
- [ ] Exclui 5 pods do deployment
- [ ] Atualiza a imagem do deployment

O comando `scale` ajusta o número de réplicas para um deployment. Este comando garante que o deployment nginx execute exatamente 5 réplicas de pod, criando ou excluindo pods conforme necessário.
:::

### Rolling Updates: `kubectl rollout`

| Comando | Ação |
| --- | --- |
| `kubectl rollout status deployment/nginx` | Verificar status do rollout |
| `kubectl rollout history deployment/nginx` | Visualizar histórico de rollout |
| `kubectl rollout undo deployment/nginx` | Reverter para versão anterior |
| `kubectl rollout undo deployment/nginx --to-revision=2` | Reverter para revisão específica |

## Serviços e Rede

### Expor Serviços: `kubectl expose`

| Comando | Ação |
| --- | --- |
| `kubectl expose deployment nginx --port=80` | Expor deployment como serviço ClusterIP |
| `kubectl expose deployment nginx --port=80 --type=NodePort` | Expor como serviço NodePort |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | Expor como LoadBalancer |
| `kubectl apply -f service.yaml` | Criar serviço a partir de YAML |

:::quiz kubernetes-service-1
Qual é o tipo de serviço padrão ao usar `kubectl expose`?

- [x] ClusterIP
- [ ] NodePort
- [ ] LoadBalancer
- [ ] ExternalName

ClusterIP é o tipo de serviço padrão. Ele expõe o serviço em um IP interno do cluster, tornando-o acessível apenas dentro do cluster. Os tipos NodePort e LoadBalancer fornecem acesso externo.
:::

### Descoberta de Serviço: `kubectl get services`

<!-- quick: kubectl get services -->

| Comando | Ação |
| --- | --- |
| `kubectl get services` | Listar todos os serviços |
| `kubectl get svc -o wide` | Listar serviços com mais detalhes |
| `kubectl describe service nginx` | Descrever serviço específico |
| `kubectl get endpoints` | Obter endpoints do serviço |

### Port Forwarding: `kubectl port-forward`

| Comando | Ação |
| --- | --- |
| `kubectl port-forward pod/web 8080:80` | Encaminhar porta do pod para a máquina local |
| `kubectl port-forward svc/web 8080:80` | Encaminhar porta do serviço |
| `kubectl port-forward deployment/web 8080:80` | Encaminhar porta do deployment |
| `kubectl port-forward pod/web 8080:80 8443:443` | Encaminhar múltiplas portas |

### Gerenciamento de Ingress

| Comando | Ação |
| --- | --- |
| `kubectl get ingress` | Listar recursos de ingress |
| `kubectl describe ingress web` | Descrever ingress |
| `kubectl apply -f ingress.yaml` | Criar ingress a partir de YAML |

## ConfigMaps e Secrets

### ConfigMaps: `kubectl create configmap`

| Comando | Ação |
| --- | --- |
| `kubectl create configmap app-config --from-literal=database_url=localhost --from-literal=debug=true` | Criar ConfigMap a partir de literais |
| `kubectl create configmap app-config --from-file=app.properties` | Criar a partir de arquivo |
| `kubectl create configmap app-config --from-file=config/` | Criar a partir de diretório |

### Uso de ConfigMap

| Comando | Ação |
| --- | --- |
| `kubectl get configmap app-config -o yaml` | Obter YAML do ConfigMap |
| `kubectl edit configmap app-config` | Editar ConfigMap |
| `kubectl delete configmap app-config` | Excluir ConfigMap |

```bash
# Visualizar ConfigMap
kubectl get configmaps
kubectl describe configmap app-config
# Obter YAML do ConfigMap
kubectl get configmap app-config -o yaml
# Editar ConfigMap
kubectl edit configmap app-config
# Excluir ConfigMap
kubectl delete configmap app-config
```

### Secrets: `kubectl create secret`

| Comando | Ação |
| --- | --- |
| `kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123` | Criar segredo genérico |
| `kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key` | Criar segredo a partir de arquivo |

```bash
# Criar segredo genérico
kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123
# Criar segredo a partir de arquivo
kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key
# Criar segredo de registro docker
kubectl create secret docker-registry my-registry --docker-server=myregistry.com --docker-username=user --docker-password=pass
```

### Gerenciamento de Secrets

| Comando | Ação |
| --- | --- |
| `kubectl get secrets` | Listar segredos |
| `kubectl describe secret db-secret` | Descrever segredo (valores são ocultos) |
| `kubectl get secret db-secret -o jsonpath='{.data.password}' \| base64 -d` | Decodificar valores de segredo |
| `kubectl delete secret db-secret` | Excluir segredo |

## Armazenamento e Volumes

### Persistent Volumes: `kubectl get pv`

| Comando | Ação |
| --- | --- |
| `kubectl get pv` | Listar volumes persistentes |
| `kubectl describe pv my-pv` | Descrever volume persistente |
| `kubectl apply -f persistent-volume.yaml` | Criar PV a partir de YAML |
| `kubectl delete pv my-pv` | Excluir volume persistente |

### Persistent Volume Claims: `kubectl get pvc`

| Comando | Ação |
| --- | --- |
| `kubectl get pvc` | Listar PVCs |
| `kubectl describe pvc my-pvc` | Descrever PVC |
| `kubectl apply -f pvc.yaml` | Criar PVC a partir de YAML |
| `kubectl delete pvc my-pvc` | Excluir PVC |

### Storage Classes: `kubectl get storageclass`

| Comando | Ação |
| --- | --- |
| `kubectl get storageclass` | Listar classes de armazenamento |
| `kubectl describe storageclass standard` | Descrever classe de armazenamento |

```bash
# Listar classes de armazenamento
kubectl get storageclass
# Descrever classe de armazenamento
kubectl describe storageclass standard
# Definir classe de armazenamento padrão
kubectl patch storageclass standard -p '{"metadata": {"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}'
```

### Operações de Volume

| Comando | Ação |
| --- | --- |
| `kubectl describe pod web \| grep -A5 "Mounts:"` | Verificar montagens de volume no pod |
| `kubectl get pod web -o yaml \| grep -A10 "volumes:"` | Listar volumes no pod |

## Solução de Problemas e Depuração

### Logs e Eventos: `kubectl logs` / `kubectl get events`

<!-- quick: kubectl get events -->

| Comando | Ação |
| --- | --- |
| `kubectl logs web` | Visualizar logs do pod |
| `kubectl logs -f web` | Seguir logs em tempo real |
| `kubectl logs web --previous` | Visualizar logs do contêiner anterior |
| `kubectl logs web -c nginx` | Visualizar logs de contêiner específico |
| `kubectl get events --sort-by=.metadata.creationTimestamp` | Visualizar eventos do cluster |

### Inspeção de Recursos: `kubectl describe`

| Comando | Ação |
| --- | --- |
| `kubectl describe pod web` | Descrever pod |
| `kubectl describe deployment nginx` | Descrever deployment |
| `kubectl describe service nginx` | Descrever serviço |
| `kubectl describe node worker-1` | Descrever nó |

### Uso de Recursos: `kubectl top`

| Comando | Ação |
| --- | --- |
| `kubectl top nodes --sort-by=cpu` | Uso de recursos do nó |
| `kubectl top pods --sort-by=cpu` | Uso de recursos do pod |
| `kubectl top pods -n default` | Uso de recursos do pod em namespace |
| `kubectl top pods --sort-by=cpu` | Ordenar pods por uso de CPU |

### Depuração Interativa: `kubectl exec` / `kubectl debug`

| Comando | Ação |
| --- | --- |
| `kubectl exec -it web -- /bin/bash` | Executar shell interativo |
| `kubectl debug web -it --image=busybox` | Depurar com contêiner efêmero (K8s 1.23+) |
| `kubectl cp web:/path/to/file ./local-file` | Copiar arquivos do pod |
| `kubectl cp ./local-file web:/path/to/destination` | Copiar arquivos para o pod |

## Gerenciamento de Recursos

### Aplicar Recursos: `kubectl apply`

| Comando | Ação |
| --- | --- |
| `kubectl apply -f deployment.yaml` | Aplicar arquivo único |
| `kubectl apply -f deployment.yaml -f service.yaml` | Aplicar múltiplos arquivos |
| `kubectl apply -f ./k8s-configs/` | Aplicar diretório inteiro |
| `kubectl apply -f https://example.com/manifest.yaml` | Aplicar a partir de URL |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | Mostrar o que seria aplicado (dry run) |

### Operações de Recursos: `kubectl get` / `kubectl delete`

| Comando | Ação |
| --- | --- |
| `kubectl get all` | Obter todos os recursos no namespace |
| `kubectl get pods -o custom-columns=NOME:.metadata.name,STATUS:.status.phase` | Obter recursos com colunas personalizadas |

```bash
# Obter todos os recursos no namespace
kubectl get all
# Obter recursos com colunas personalizadas
kubectl get pods -o custom-columns=NOME:.metadata.name,STATUS:.status.phase
# Obter recursos como JSON/YAML
kubectl get deployment nginx -o yaml
kubectl get pod web -o json
# Excluir recursos
kubectl delete -f deployment.yaml
kubectl delete pod,service -l app=nginx
```

### Edição de Recursos: `kubectl edit` / `kubectl patch`

| Comando | Ação |
| --- | --- |
| `kubectl edit deployment nginx` | Editar recurso interativamente |
| `kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'` | Aplicar patch no recurso com merge estratégico |
| `kubectl replace -f updated-deployment.yaml` | Substituir recurso inteiramente |

```bash
# Editar recurso interativamente
kubectl edit deployment nginx
# Aplicar patch no recurso com merge estratégico
kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'
# Aplicar patch no recurso com merge JSON
kubectl patch pod web --type='json' -p='[{"op": "replace", "path": "/metadata/labels/env", "value": "prod"}]'
# Substituir recurso inteiramente
kubectl replace -f updated-deployment.yaml
```

### Validação de Recursos: `kubectl diff` / `kubectl explain`

| Comando | Ação |
| --- | --- |
| `kubectl diff -f deployment.yaml` | Mostrar diferenças antes de aplicar |
| `kubectl explain pod.spec.containers` | Explicar estrutura do recurso |
| `kubectl explain deployment --recursive` | Explicar com exemplos |
| `kubectl apply -f deployment.yaml --dry-run=client --validate=true` | Validar recurso sem aplicar |

## Operações Avançadas

### Gerenciamento de Nós: `kubectl cordon` / `kubectl drain`

| Comando | Ação |
| --- | --- |
| `kubectl cordon worker-1` | Marcar nó como não agendável |
| `kubectl uncordon worker-1` | Marcar nó como agendável |
| `kubectl drain worker-1 --ignore-daemonsets --delete-emptydir-data` | Drenar nó para manutenção |
| `kubectl taint nodes worker-1 key=value:NoSchedule` | Adicionar taint ao nó |
| `kubectl taint nodes worker-1 key:NoSchedule-` | Remover taint do nó |

### Rotulagem e Anotações: `kubectl label` / `kubectl annotate`

| Comando | Ação |
| --- | --- |
| `kubectl label pod web environment=production` | Adicionar rótulo a recurso |
| `kubectl label pod web environment-` | Remover rótulo de recurso |
| `kubectl annotate pod web description="Frontend web server"` | Adicionar anotação a recurso |

```bash
# Adicionar rótulo a recurso
kubectl label pod web environment=production
# Remover rótulo de recurso
kubectl label pod web environment-
# Adicionar anotação a recurso
kubectl annotate pod web description="Frontend web server"
# Selecionar recursos por rótulo
kubectl get pods -l environment=production
kubectl get pods -l 'environment in (production,staging)'
```

### Proxy e Autenticação: `kubectl proxy` / `kubectl auth`

| Comando | Ação |
| --- | --- |
| `kubectl proxy --port=8080` | Iniciar proxy para API do Kubernetes |
| `kubectl get pods --as=system:serviceaccount:default:my-sa` | Impersonar usuário |
| `kubectl config view --raw -o jsonpath='{.users[*].name}'` | Visualizar informações de autenticação do usuário |

```bash
# Iniciar proxy para API do Kubernetes
kubectl proxy --port=8080
# Verificar se o usuário pode realizar ação
kubectl auth can-i create pods
kubectl auth can-i '*' '*' --as=system:serviceaccount:default:my-sa
# Impersonar usuário
kubectl get pods --as=system:serviceaccount:default:my-sa
# Visualizar informações de autenticação do usuário
kubectl config view --raw -o jsonpath='{.users[*].name}'
```

### Comandos de Utilidade

| Comando | Ação |
| --- | --- |
| `kubectl wait --for=condition=Ready pod/web --timeout=300s` | Esperar por condição |
| `kubectl run tmp-pod --rm -i --tty --image=busybox -- /bin/sh` | Executar pod temporário para teste |
| `kubectl create deployment nginx --image=nginx --dry-run=client -o yaml` | Gerar YAML de recurso sem criar |
| `kubectl get pods --sort-by=.metadata.creationTimestamp` | Ordenar recursos por data de criação |

## Desempenho e Monitoramento

### Métricas de Recursos: `kubectl top`

| Comando | Ação |
| --- | --- |
| `kubectl top pods --containers=true` | Uso de recursos do contêiner |

```bash
# Uso de recursos do nó
kubectl top nodes --sort-by=cpu
kubectl top nodes --sort-by=memory
# Uso de recursos do pod
kubectl top pods --sort-by=cpu
kubectl top pods --sort-by=memory -A
# Uso de recursos do contêiner
kubectl top pods --containers=true
```

### Verificações de Saúde e Status

| Comando | Ação |
| --- | --- |
| `kubectl rollout status deployment/web` | Verificar status do rollout do deployment |
| `kubectl get pods --field-selector=status.phase=Running` | Verificar prontidão do pod |
| `kubectl get componentstatuses` | Verificar status dos componentes do cluster |

```bash
# Verificar status do rollout do deployment
kubectl rollout status deployment/web
# Verificar prontidão do pod
kubectl get pods --field-selector=status.phase=Running
# Monitorar cotas de recursos
kubectl get resourcequota
kubectl describe resourcequota
# Verificar status dos componentes do cluster
kubectl get componentstatuses
```

### Otimização de Desempenho

| Comando | Ação |
| --- | --- |
| `kubectl describe node worker-1 \| grep -A5 "Allocated resources:"` | Visualizar solicitações e limites de recursos |
| `kubectl get pdb` | Verificar orçamentos de interrupção de pod |
| `kubectl get hpa` | Visualizar autoscalers de pod horizontal |
| `kubectl get networkpolicy` | Verificar políticas de rede |

### Backup e Recuperação

| Comando | Ação |
| --- | --- |
| `kubectl get all -o yaml -n default > backup.yaml` | Fazer backup de todos os recursos no namespace |
| `kubectl get deployment nginx -o yaml > deployment-backup.yaml` | Exportar recurso específico |

```bash
# Fazer backup de todos os recursos no namespace
kubectl get all -o yaml -n default > backup.yaml
# Exportar recurso específico
kubectl get deployment nginx -o yaml > deployment-backup.yaml
# Listar todos os recursos para backup
kubectl api-resources --verbs=list --namespaced -o name | xargs -n 1 kubectl get --show-kind --ignore-not-found -n default
```

## Gerenciamento de Configuração e Contexto

### Gerenciamento de Contexto

<!-- quick: kubectl config current-context -->

| Comando | Ação |
| --- | --- |
| `kubectl config current-context` | Visualizar contexto atual |
| `kubectl config get-contexts` | Listar todos os contextos |
| `kubectl config use-context my-cluster` | Mudar contexto |
| `kubectl config set-context dev-context --cluster=dev-cluster --user=dev-user --namespace=development` | Criar novo contexto |

### Gerenciamento de Kubeconfig

| Comando | Ação |
| --- | --- |
| `kubectl config view` | Configurar o kubectl para funcionar com múltiplos clusters. |

```bash
# Visualizar kubeconfig mesclado
kubectl config view
# Definir informações do cluster
kubectl config set-cluster dev-cluster --server=https://cluster-api-url --certificate-authority=/path/to/ca.crt
# Definir credenciais do usuário
kubectl config set-credentials dev-user --client-certificate=/path/to/client.crt --client-key=/path/to/client.key
# Mesclar arquivos kubeconfig
KUBECONFIG=~/.kube/config:~/.
kube/config2 kubectl config
view --merge --flatten >
~/.kube/merged-config
```

### Configurações Padrão

| Comando | Ação |
| --- | --- |
| `kubectl config current-context` | Definir namespaces e preferências padrão para operações do kubectl. |

```bash
# Definir namespace padrão para
contexto atual
kubectl config set-context --current --namespace=
# Visualizar detalhes da configuração
kubectl config view -o jsonpath='{.users[*].name}'
kubectl config view --raw
```

## Melhores Práticas e Dicas

### Eficiência de Comando

| Comando | Ação |
| --- | --- |
| `alias k=kubectl` | Atalhos e aliases para acelerar as operações diárias. |

```bash
# Aliases comuns do kubectl
alias k=kubectl
alias kgp='kubectl get pods'
alias kgs='kubectl get services'
alias kgd='kubectl get deployments'
# Usar nomes curtos para recursos
kubectl get po        # pods
kubectl get svc       # services
kubectl get deploy    # deployments
kubectl get ns        # namespaces
kubectl get no        # nodes
# Observar recursos para mudanças
kubectl get pods --watch
kubectl get events --watch
```

### Seleção de Recursos

| Comando | Ação |
| --- | --- |
| `kubectl get pods -l app=web` | Maneiras eficientes de selecionar e filtrar recursos. |

```bash
# Selecionar por rótulos
kubectl get pods -l app=nginx
kubectl get pods -l 'environment in (prod,staging)'
kubectl get pods -l app=nginx,version!=v1.0
# Selecionar por campo
kubectl get pods --field-selector=status.phase=Running
kubectl get pods --field-selector=spec.nodeName=worker-node-1
# Combinar seletores
kubectl get pods -l app=nginx --field-selector=status.phase=Running
```

### Formatação de Saída

| Comando | Ação |
| --- | --- |
| `kubectl get pods -o wide` | Personalizar a saída do comando para melhor legibilidade e processamento. |

```bash
# Diferentes formatos de saída
kubectl get pods -o wide
kubectl get pods -o yaml
kubectl get pods -o json
kubectl get pods -o name
# Colunas personalizadas
kubectl get pods -o custom-columns=NOME:.metadata.name,STATUS:.status.phase,NODE:.spec.nodeName
# Consultas JSONPath
kubectl get pods -o jsonpath='{.items[*].metadata.name}'
kubectl get pods -o jsonpath='{.items[*].spec.containers[*].image}'
```

### Segurança e Validação

| Comando | Ação |
| --- | --- |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | Dry run para pré-visualizar mudanças |
| `kubectl apply -f deployment.yaml --validate=true --dry-run=client` | Validar configuração |
| `kubectl diff -f deployment.yaml` | Mostrar diferenças antes de aplicar |
| `kubectl delete pod web --grace-period=0 --force` | Excluir forçadamente com período de carência |

## Links Relevantes

- [Docker Cheat Sheet](./docker.md)
- [Guia rápido de comandos do Linux](https://linux-commands.labex.io/pt)
- [Shell Cheat Sheet](./shell.md)
- [DevOps Cheat Sheet](./devops.md)
- [Ansible Cheat Sheet](./ansible.md)
- [Git Cheat Sheet](./git.md)
- [Red Hat Enterprise Linux Cheat Sheet](./rhel.md)
- [Cybersecurity Cheat Sheet](./cybersecurity.md)
- [Guia rápido de jq](./jq.md)
