---
reference: commands
title: 'Hoja de trucos de comandos Kubernetes | LabEx'
description: 'Comprueba el contexto de kubectl, busca pods en todos los espacios de nombres y revisa despliegues, servicios y eventos recientes.'
pdfUrl: '/cheatsheets/pdf/kubernetes-cheatsheet.pdf'
---

# Hoja de trucos de comandos Kubernetes

> [Practica comandos Kubernetes con laboratorios prácticos](https://labex.io/es/learn/kubernetes)
>
> Use esta hoja de trucos de comandos Kubernetes como referencia rápida para flujos de kubectl: acceso al clúster, pods, deployments, services, ingress, namespaces, config maps, secrets, logs, exec, escalado, rollouts, inspección de recursos y troubleshooting.

## Instalación y Configuración

### Instalar kubectl

| Comando | Acción |
| --- | --- |
| `brew install kubectl` | macOS con Homebrew |
| `choco install kubernetes-cli` | Windows con Chocolatey |

```bash
# macOS con Homebrew
brew install kubectl
# Linux (binario oficial)
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
chmod +x kubectl
sudo mv kubectl /usr/local/bin/
# Windows con Chocolatey
choco install kubernetes-cli
```

### Verificar Instalación

| Comando | Acción |
| --- | --- |
| `kubectl version --client` | Comprobar versión de kubectl |
| `kubectl version` | Comprobar versiones del cliente y del servidor |
| `kubectl cluster-info` | Obtener información del clúster |

### Configurar kubectl

| Comando | Acción |
| --- | --- |
| `kubectl config view` | Ver configuración actual |
| `kubectl config get-contexts` | Listar todos los contextos |
| `kubectl config use-context my-cluster` | Cambiar a un contexto |
| `kubectl config set-context --current --namespace=my-namespace` | Establecer el namespace por defecto |

### Configuración de Minikube

| Comando | Acción |
| --- | --- |
| `minikube start` | Iniciar Minikube |
| `minikube status` | Comprobar estado |
| `minikube dashboard` | Acceder al dashboard |
| `minikube stop` | Detener clúster |

## Comandos Básicos e Información del Clúster

### Información del Clúster: `kubectl cluster-info`

<!-- quick: kubectl cluster-info -->

| Comando | Acción |
| --- | --- |
| `kubectl cluster-info` | Obtener información del clúster |
| `kubectl config view` | Ver configuración del clúster |
| `kubectl api-resources` | Comprobar recursos de API disponibles |
| `kubectl api-versions` | Mostrar versiones de API soportadas |

### Gestión de Nodos: `kubectl get nodes`

<!-- quick: kubectl get nodes -->

| Comando | Acción |
| --- | --- |
| `kubectl get nodes` | Listar todos los nodos |
| `kubectl get nodes -o wide` | Información detallada de los nodos |
| `kubectl describe node worker-1` | Describir nodo específico |
| `kubectl top nodes` | Obtener uso de recursos del nodo |

### Operaciones de Namespace: `kubectl get namespaces`

<!-- quick: kubectl get namespaces -->

| Comando | Acción |
| --- | --- |
| `kubectl get namespaces` | Listar todos los namespaces |
| `kubectl create namespace my-namespace` | Crear un namespace |
| `kubectl delete namespace my-namespace` | Eliminar un namespace |
| `kubectl get all -n my-namespace` | Obtener recursos en un namespace específico |

:::quiz kubernetes-namespace-1
¿Cuál es el propósito principal de los namespaces de Kubernetes?

- [ ] Para mejorar el rendimiento del clúster
- [x] Para organizar y aislar recursos dentro de un clúster
- [ ] Para conectar clústeres entre sí
- [ ] Para almacenar imágenes de contenedores

Los namespaces proporcionan una forma de dividir los recursos del clúster entre múltiples usuarios o equipos. Ayudan a organizar los recursos y proporcionan un ámbito para los nombres, permitiendo tener recursos con el mismo nombre en diferentes namespaces.
:::

## Gestión de Pods

### Crear y Ejecutar Pods: `kubectl run` / `kubectl create`

| Comando | Acción |
| --- | --- |
| `kubectl run nginx --image=nginx` | Ejecutar un pod simple |
| `kubectl create -f pod.yaml` | Crear pod desde archivo YAML |
| `kubectl run busybox --image=busybox -- echo "Hello World"` | Ejecutar pod con comando |
| `kubectl create job hello --image=busybox:1.28 -- echo "Hello World"` | Crear trabajo (job) |

### Ver Información de Pods: `kubectl get pods`

<!-- quick: kubectl get pods -A -->

| Comando | Acción |
| --- | --- |
| `kubectl get pods` | Listar todos los pods en el namespace por defecto |
| `kubectl get pods -o wide` | Listar pods con más detalles |
| `kubectl get pods --all-namespaces` | Listar pods en todos los namespaces |
| `kubectl get pods --watch` | Observar cambios de estado del pod |

:::quiz kubernetes-pods-1
¿Qué hace `kubectl get pods --all-namespaces`?

- [ ] Lista solo pods en ejecución
- [ ] Lista pods en el namespace por defecto
- [x] Lista pods en todos los namespaces del clúster
- [ ] Elimina todos los pods

El flag `--all-namespaces` (o `-A`) muestra pods de todos los namespaces, no solo del namespace por defecto. Esto es útil para la visibilidad a nivel de clúster.
:::

### Detalles del Pod: `kubectl describe pod`

| Comando | Acción |
| --- | --- |
| `kubectl describe pod web` | Describir un pod específico |
| `kubectl describe pod web -n default` | Describir pod en un namespace específico |

### Operaciones de Pod: `kubectl exec` / `kubectl delete`

| Comando | Acción |
| --- | --- |
| `kubectl logs web` | Obtener logs del pod |
| `kubectl logs -f web` | Seguir logs en tiempo real |
| `kubectl exec -it web -- /bin/bash` | Ejecutar comando en pod |
| `kubectl exec -it web -c nginx -- sh` | Ejecutar comando en contenedor específico |
| `kubectl delete pod web` | Eliminar un pod |
| `kubectl delete pod web --grace-period=0 --force` | Forzar eliminación de un pod |

## Deployments y ReplicaSets

### Crear Deployments: `kubectl create deployment`

| Comando | Acción |
| --- | --- |
| `kubectl create deployment nginx --image=nginx` | Crear deployment |
| `kubectl create deployment webapp --image=nginx --replicas=3` | Crear deployment con réplicas |
| `kubectl apply -f deployment.yaml` | Crear desde archivo YAML |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | Exponer deployment como servicio |

:::quiz kubernetes-deployment-1
¿Cuál es el propósito principal de un Deployment de Kubernetes?

- [x] Gestionar y mantener un número deseado de réplicas de pods
- [ ] Exponer pods al tráfico externo
- [ ] Almacenar datos de configuración
- [ ] Gestionar nodos del clúster

Un Deployment gestiona un ReplicaSet, que asegura que se ejecute un número especificado de réplicas de pods. Proporciona actualizaciones declarativas, actualizaciones progresivas (rolling updates) y capacidades de reversión (rollback).
:::

### Gestionar Deployments: `kubectl get deployments`

<!-- quick: kubectl get deployments -->

| Comando | Acción |
| --- | --- |
| `kubectl get deployments` | Listar deployments |
| `kubectl describe deployment nginx` | Describir deployment |
| `kubectl edit deployment nginx` | Editar deployment |
| `kubectl delete deployment nginx` | Eliminar deployment |

### Escalado: `kubectl scale`

| Comando | Acción |
| --- | --- |
| `kubectl scale deployment nginx --replicas=5` | Escalar deployment |
| `kubectl scale rs web-rs --replicas=3` | Escalar ReplicaSet |
| `kubectl autoscale deployment nginx --min=2 --max=10 --cpu-percent=80` | Auto-escalar deployment |

:::quiz kubernetes-scale-1
¿Qué hace `kubectl scale deployment nginx --replicas=5`?

- [ ] Crea 5 nuevos deployments
- [x] Escala el deployment nginx para ejecutar 5 réplicas de pods
- [ ] Elimina 5 pods del deployment
- [ ] Actualiza la imagen del deployment

El comando `scale` ajusta el número de réplicas para un deployment. Este comando asegura que el deployment nginx ejecute exactamente 5 réplicas de pods, creando o eliminando pods según sea necesario.
:::

### Actualizaciones Progresivas (Rolling Updates): `kubectl rollout`

| Comando | Acción |
| --- | --- |
| `kubectl rollout status deployment/nginx` | Comprobar estado del rollout |
| `kubectl rollout history deployment/nginx` | Ver historial de rollout |
| `kubectl rollout undo deployment/nginx` | Revertir a versión anterior |
| `kubectl rollout undo deployment/nginx --to-revision=2` | Revertir a revisión específica |

## Servicios y Redes

### Exponer Servicios: `kubectl expose`

| Comando | Acción |
| --- | --- |
| `kubectl expose deployment nginx --port=80` | Exponer deployment como servicio ClusterIP |
| `kubectl expose deployment nginx --port=80 --type=NodePort` | Exponer como servicio NodePort |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | Exponer como LoadBalancer |
| `kubectl apply -f service.yaml` | Crear servicio desde YAML |

:::quiz kubernetes-service-1
¿Cuál es el tipo de servicio por defecto al usar `kubectl expose`?

- [x] ClusterIP
- [ ] NodePort
- [ ] LoadBalancer
- [ ] ExternalName

ClusterIP es el tipo de servicio por defecto. Expone el servicio en una IP interna del clúster, haciéndolo accesible solo dentro del clúster. Los tipos NodePort y LoadBalancer proporcionan acceso externo.
:::

### Descubrimiento de Servicios: `kubectl get services`

<!-- quick: kubectl get services -->

| Comando | Acción |
| --- | --- |
| `kubectl get services` | Listar todos los servicios |
| `kubectl get svc -o wide` | Listar servicios con más detalles |
| `kubectl describe service nginx` | Describir servicio específico |
| `kubectl get endpoints` | Obtener endpoints del servicio |

### Reenvío de Puertos (Port Forwarding): `kubectl port-forward`

| Comando | Acción |
| --- | --- |
| `kubectl port-forward pod/web 8080:80` | Reenviar puerto de pod a máquina local |
| `kubectl port-forward svc/web 8080:80` | Reenviar puerto de servicio |
| `kubectl port-forward deployment/web 8080:80` | Reenviar puerto de deployment |
| `kubectl port-forward pod/web 8080:80 8443:443` | Reenviar múltiples puertos |

### Gestión de Ingress

| Comando | Acción |
| --- | --- |
| `kubectl get ingress` | Listar recursos de ingress |
| `kubectl describe ingress web` | Describir ingress |
| `kubectl apply -f ingress.yaml` | Crear ingress desde YAML |

## ConfigMaps y Secrets

### ConfigMaps: `kubectl create configmap`

| Comando | Acción |
| --- | --- |
| `kubectl create configmap app-config --from-literal=database_url=localhost --from-literal=debug=true` | Crear ConfigMap desde literales |
| `kubectl create configmap app-config --from-file=app.properties` | Crear desde archivo |
| `kubectl create configmap app-config --from-file=config/` | Crear desde directorio |

### Uso de ConfigMap

| Comando | Acción |
| --- | --- |
| `kubectl get configmap app-config -o yaml` | Obtener YAML de ConfigMap |
| `kubectl edit configmap app-config` | Editar ConfigMap |
| `kubectl delete configmap app-config` | Eliminar ConfigMap |

```bash
# Ver ConfigMap
kubectl get configmaps
kubectl describe configmap app-config
# Obtener YAML de ConfigMap
kubectl get configmap app-config -o yaml
# Editar ConfigMap
kubectl edit configmap app-config
# Eliminar ConfigMap
kubectl delete configmap app-config
```

### Secrets: `kubectl create secret`

| Comando | Acción |
| --- | --- |
| `kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123` | Crear secreto genérico |
| `kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key` | Crear secreto desde archivo |

```bash
# Crear secreto genérico
kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123
# Crear secreto desde archivo
kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key
# Crear secreto de registro docker
kubectl create secret docker-registry my-registry --docker-server=myregistry.com --docker-username=user --docker-password=pass
```

### Gestión de Secrets

| Comando | Acción |
| --- | --- |
| `kubectl get secrets` | Listar secretos |
| `kubectl describe secret db-secret` | Describir secreto (los valores están ocultos) |
| `kubectl get secret db-secret -o jsonpath='{.data.password}' \| base64 -d` | Decodificar valores de secreto |
| `kubectl delete secret db-secret` | Eliminar secreto |

## Almacenamiento y Volúmenes

### Persistent Volumes: `kubectl get pv`

| Comando | Acción |
| --- | --- |
| `kubectl get pv` | Listar persistent volumes |
| `kubectl describe pv my-pv` | Describir persistent volume |
| `kubectl apply -f persistent-volume.yaml` | Crear PV desde YAML |
| `kubectl delete pv my-pv` | Eliminar persistent volume |

### Persistent Volume Claims: `kubectl get pvc`

| Comando | Acción |
| --- | --- |
| `kubectl get pvc` | Listar PVCs |
| `kubectl describe pvc my-pvc` | Describir PVC |
| `kubectl apply -f pvc.yaml` | Crear PVC desde YAML |
| `kubectl delete pvc my-pvc` | Eliminar PVC |

### Storage Classes: `kubectl get storageclass`

| Comando | Acción |
| --- | --- |
| `kubectl get storageclass` | Listar storage classes |
| `kubectl describe storageclass standard` | Describir storage class |

```bash
# Listar storage classes
kubectl get storageclass
# Describir storage class
kubectl describe storageclass standard
# Establecer storage class por defecto
kubectl patch storageclass standard -p '{"metadata": {"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}'
```

### Operaciones de Volumen

| Comando | Acción |
| --- | --- |
| `kubectl describe pod web \| grep -A5 "Mounts:"` | Comprobar montajes de volumen en el pod |
| `kubectl get pod web -o yaml \| grep -A10 "volumes:"` | Listar volúmenes en el pod |

## Solución de Problemas y Depuración

### Logs y Eventos: `kubectl logs` / `kubectl get events`

<!-- quick: kubectl get events -->

| Comando | Acción |
| --- | --- |
| `kubectl logs web` | Ver logs del pod |
| `kubectl logs -f web` | Seguir logs en tiempo real |
| `kubectl logs web --previous` | Ver logs del contenedor anterior |
| `kubectl logs web -c nginx` | Ver logs de un contenedor específico |
| `kubectl get events --sort-by=.metadata.creationTimestamp` | Ver eventos del clúster |

### Inspección de Recursos: `kubectl describe`

| Comando | Acción |
| --- | --- |
| `kubectl describe pod web` | Describir pod |
| `kubectl describe deployment nginx` | Describir deployment |
| `kubectl describe service nginx` | Describir servicio |
| `kubectl describe node worker-1` | Describir nodo |

### Uso de Recursos: `kubectl top`

| Comando | Acción |
| --- | --- |
| `kubectl top nodes` | Uso de recursos del nodo |
| `kubectl top pods` | Uso de recursos del pod |
| `kubectl top pods -n default` | Uso de recursos del pod en namespace |
| `kubectl top pods --sort-by=cpu` | Ordenar pods por uso de CPU |

### Depuración Interactiva: `kubectl exec` / `kubectl debug`

| Comando | Acción |
| --- | --- |
| `kubectl exec -it web -- /bin/bash` | Ejecutar shell interactivo |
| `kubectl debug web -it --image=busybox` | Depurar con contenedor efímero (K8s 1.23+) |
| `kubectl cp web:/path/to/file ./local-file` | Copiar archivos desde el pod |
| `kubectl cp ./local-file web:/path/to/destination` | Copiar archivos al pod |

## Gestión de Recursos

### Aplicar Recursos: `kubectl apply`

| Comando | Acción |
| --- | --- |
| `kubectl apply -f deployment.yaml` | Aplicar archivo único |
| `kubectl apply -f deployment.yaml -f service.yaml` | Aplicar múltiples archivos |
| `kubectl apply -f ./k8s-configs/` | Aplicar directorio completo |
| `kubectl apply -f https://example.com/manifest.yaml` | Aplicar desde URL |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | Mostrar lo que se aplicaría (dry run) |

### Operaciones de Recursos: `kubectl get` / `kubectl delete`

| Comando | Acción |
| --- | --- |
| `kubectl get all` | Obtener todos los recursos en el namespace |
| `kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase` | Obtener recursos con columnas personalizadas |

```bash
# Obtener todos los recursos en el namespace
kubectl get all
# Obtener recursos con columnas personalizadas
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase
# Obtener recursos como JSON/YAML
kubectl get deployment nginx -o yaml
kubectl get pod web -o json
# Eliminar recursos
kubectl delete -f deployment.yaml
kubectl delete pod,service -l app=nginx
```

### Edición de Recursos: `kubectl edit` / `kubectl patch`

| Comando | Acción |
| --- | --- |
| `kubectl edit deployment nginx` | Editar recurso interactivamente |
| `kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'` | Aplicar parche al recurso con merge estratégico |
| `kubectl replace -f updated-deployment.yaml` | Reemplazar recurso completamente |

```bash
# Editar recurso interactivamente
kubectl edit deployment nginx
# Aplicar parche al recurso con merge estratégico
kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'
# Aplicar parche al recurso con merge JSON
kubectl patch pod web --type='json' -p='[{"op": "replace", "path": "/metadata/labels/env", "value": "prod"}]'
# Reemplazar recurso completamente
kubectl replace -f updated-deployment.yaml
```

### Validación de Recursos: `kubectl diff` / `kubectl explain`

| Comando | Acción |
| --- | --- |
| `kubectl diff -f deployment.yaml` | Mostrar diferencias antes de aplicar |
| `kubectl explain pod.spec.containers` | Explicar estructura del recurso |
| `kubectl explain deployment --recursive` | Explicar con ejemplos |
| `kubectl apply -f deployment.yaml --dry-run=client --validate=true` | Validar recurso sin aplicar |

## Operaciones Avanzadas

### Gestión de Nodos: `kubectl cordon` / `kubectl drain`

| Comando | Acción |
| --- | --- |
| `kubectl cordon worker-1` | Marcar nodo como no programable |
| `kubectl uncordon worker-1` | Marcar nodo como programable |
| `kubectl drain worker-1 --ignore-daemonsets --delete-emptydir-data` | Drenar nodo para mantenimiento |
| `kubectl taint nodes worker-1 key=value:NoSchedule` | Añadir taint a nodo |
| `kubectl taint nodes worker-1 key:NoSchedule-` | Eliminar taint de nodo |

### Etiquetado y Anotaciones: `kubectl label` / `kubectl annotate`

| Comando | Acción |
| --- | --- |
| `kubectl label pod web environment=production` | Añadir etiqueta a recurso |
| `kubectl label pod web environment-` | Eliminar etiqueta de recurso |
| `kubectl annotate pod web description="Frontend web server"` | Añadir anotación a recurso |

```bash
# Añadir etiqueta a recurso
kubectl label pod web environment=production
# Eliminar etiqueta de recurso
kubectl label pod web environment-
# Añadir anotación a recurso
kubectl annotate pod web description="Frontend web server"
# Seleccionar recursos por etiqueta
kubectl get pods -l environment=production
kubectl get pods -l 'environment in (production,staging)'
```

### Proxy y Autenticación: `kubectl proxy` / `kubectl auth`

| Comando | Acción |
| --- | --- |
| `kubectl proxy --port=8080` | Iniciar proxy a la API de Kubernetes |
| `kubectl get pods --as=system:serviceaccount:default:my-sa` | Suplantar usuario |
| `kubectl config view --raw -o jsonpath='{.users[*].name}'` | Ver información de autenticación de usuario |

```bash
# Iniciar proxy a la API de Kubernetes
kubectl proxy --port=8080
# Comprobar si el usuario puede realizar una acción
kubectl auth can-i create pods
kubectl auth can-i '*' '*' --as=system:serviceaccount:default:my-sa
# Suplantar usuario
kubectl get pods --as=system:serviceaccount:default:my-sa
# Ver información de autenticación de usuario
kubectl config view --raw -o jsonpath='{.users[*].name}'
```

### Comandos de Utilidad

| Comando | Acción |
| --- | --- |
| `kubectl wait --for=condition=Ready pod/web --timeout=300s` | Esperar a que se cumpla una condición |
| `kubectl run tmp-pod --rm -i --tty --image=busybox -- /bin/sh` | Ejecutar pod temporal para pruebas |
| `kubectl create deployment nginx --image=nginx --dry-run=client -o yaml` | Generar YAML de recurso sin crear |
| `kubectl get pods --sort-by=.metadata.creationTimestamp` | Ordenar recursos por marca de tiempo de creación |

## Rendimiento y Monitoreo

### Métricas de Recursos: `kubectl top`

| Comando | Acción |
| --- | --- |
| `kubectl top pods --containers=true` | Uso de recursos del contenedor |

```bash
# Uso de recursos del nodo
kubectl top nodes --sort-by=cpu
kubectl top nodes --sort-by=memory
# Uso de recursos del pod
kubectl top pods --sort-by=cpu
kubectl top pods --sort-by=memory -A
# Uso de recursos del contenedor
kubectl top pods --containers=true
```

### Comprobaciones de Estado

| Comando | Acción |
| --- | --- |
| `kubectl rollout status deployment/web` | Comprobar estado del rollout del deployment |
| `kubectl get pods --field-selector=status.phase=Running` | Comprobar la preparación del pod |
| `kubectl get componentstatuses` | Comprobar estado de los componentes del clúster |

```bash
# Comprobar estado del rollout del deployment
kubectl rollout status deployment/web
# Comprobar la preparación del pod
kubectl get pods --field-selector=status.phase=Running
# Monitorear cuotas de recursos
kubectl get resourcequota
kubectl describe resourcequota
# Comprobar estado de los componentes del clúster
kubectl get componentstatuses
```

### Optimización del Rendimiento

| Comando | Acción |
| --- | --- |
| `kubectl describe node worker-1 \| grep -A5 "Allocated resources:"` | Ver peticiones y límites de recursos |
| `kubectl get pdb` | Comprobar presupuestos de interrupción de pods |
| `kubectl get hpa` | Ver autoscalers horizontales de pods |
| `kubectl get networkpolicy` | Comprobar políticas de red |

### Copia de Seguridad y Recuperación

| Comando | Acción |
| --- | --- |
| `kubectl get all -o yaml -n default > backup.yaml` | Copia de seguridad de todos los recursos en el namespace |
| `kubectl get deployment nginx -o yaml > deployment-backup.yaml` | Exportar recurso específico |

```bash
# Copia de seguridad de todos los recursos en el namespace
kubectl get all -o yaml -n default > backup.yaml
# Exportar recurso específico
kubectl get deployment nginx -o yaml > deployment-backup.yaml
# Listar todos los recursos para copia de seguridad
kubectl api-resources --verbs=list --namespaced -o name | xargs -n 1 kubectl get --show-kind --ignore-not-found -n default
```

## Gestión de Configuración y Contexto

### Gestión de Contextos

<!-- quick: kubectl config current-context -->

| Comando | Acción |
| --- | --- |
| `kubectl config current-context` | Ver contexto actual |
| `kubectl config get-contexts` | Listar todos los contextos |
| `kubectl config use-context my-cluster` | Cambiar contexto |
| `kubectl config set-context dev-context --cluster=dev-cluster --user=dev-user --namespace=development` | Crear nuevo contexto |

### Gestión de Kubeconfig

| Comando | Acción |
| --- | --- |
| `kubectl config view` | Configurar kubectl para trabajar con múltiples clústeres. |

```bash
# Ver kubeconfig fusionado
kubectl config view
# Establecer información del clúster
kubectl config set-cluster dev-cluster --server=https://cluster-api-url --certificate-authority=/path/to/ca.crt
# Establecer credenciales de usuario
kubectl config set-credentials dev-user --client-certificate=/path/to/client.crt --client-key=/path/to/client.key
# Fusionar archivos kubeconfig
KUBECONFIG=~/.kube/config:~/.
kube/config2 kubectl config
view --merge --flatten >
~/.kube/merged-config
```

### Configuración por Defecto

| Comando | Acción |
| --- | --- |
| `kubectl config current-context` | Establecer namespaces y preferencias por defecto para las operaciones de kubectl. |

```bash
# Establecer namespace por defecto para el contexto actual
kubectl config set-context --current --namespace=
# Ver detalles de configuración
kubectl config view -o jsonpath='{.users[*].name}'
kubectl config view --raw
```

## Mejores Prácticas y Consejos

### Eficiencia de Comandos

| Comando | Acción |
| --- | --- |
| `alias k=kubectl` | Atajos y alias para acelerar las operaciones diarias. |

```bash
# Alias comunes de kubectl
alias k=kubectl
alias kgp='kubectl get pods'
alias kgs='kubectl get services'
alias kgd='kubectl get deployments'
# Usar nombres cortos para recursos
kubectl get po        # pods
kubectl get svc       # services
kubectl get deploy    # deployments
kubectl get ns        # namespaces
kubectl get no        # nodes
# Observar recursos para cambios
kubectl get pods --watch
kubectl get events --watch
```

### Selección de Recursos

| Comando | Acción |
| --- | --- |
| `kubectl get pods -l app=web` | Formas eficientes de seleccionar y filtrar recursos. |

```bash
# Seleccionar por etiquetas
kubectl get pods -l app=nginx
kubectl get pods -l 'environment in (prod,staging)'
kubectl get pods -l app=nginx,version!=v1.0
# Seleccionar por campo
kubectl get pods --field-selector=status.phase=Running
kubectl get pods --field-selector=spec.nodeName=worker-node-1
# Combinar selectores
kubectl get pods -l app=nginx --field-selector=status.phase=Running
```

### Formato de Salida

| Comando | Acción |
| --- | --- |
| `kubectl get pods -o wide` | Personalizar la salida del comando para una mejor legibilidad y procesamiento. |

```bash
# Diferentes formatos de salida
kubectl get pods -o wide
kubectl get pods -o yaml
kubectl get pods -o json
kubectl get pods -o name
# Columnas personalizadas
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase,NODE:.spec.nodeName
# Consultas JSONPath
kubectl get pods -o jsonpath='{.items[*].metadata.name}'
kubectl get pods -o jsonpath='{.items[*].spec.containers[*].image}'
```

### Seguridad y Validación

| Comando | Acción |
| --- | --- |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | Dry run para previsualizar cambios |
| `kubectl apply -f deployment.yaml --validate=true --dry-run=client` | Validar configuración |
| `kubectl diff -f deployment.yaml` | Mostrar diferencias antes de aplicar |
| `kubectl delete pod web --grace-period=0 --force` | Eliminación forzada con período de gracia |

## Enlaces Relevantes

- [Docker Cheat Sheet](./docker.md)
- [Guía rápida de comandos de Linux](https://linux-commands.labex.io/es)
- [Shell Cheat Sheet](./shell.md)
- [DevOps Cheat Sheet](./devops.md)
- [Ansible Cheat Sheet](./ansible.md)
- [Git Cheat Sheet](./git.md)
- [Red Hat Enterprise Linux Cheat Sheet](./rhel.md)
- [Cybersecurity Cheat Sheet](./cybersecurity.md)
- [Guía rápida de jq](./jq.md)
