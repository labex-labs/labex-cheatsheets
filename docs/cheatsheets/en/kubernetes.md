---
reference: commands
title: 'Kubernetes Commands Cheat Sheet | LabEx'
description: 'Check your kubectl context, list pods across namespaces and inspect deployments, services and recent cluster events.'
pdfUrl: '/cheatsheets/pdf/kubernetes-cheatsheet.pdf'
---

# Kubernetes Commands Cheat Sheet

> [Practice Kubernetes Commands with Hands-On Labs](https://labex.io/learn/kubernetes)
>
> Use this Kubernetes commands cheat sheet as a quick reference for kubectl workflows: cluster access, pods, deployments, services, ingress, namespaces, config maps, secrets, logs, exec, scaling, rollouts, resource inspection, and troubleshooting.

## Installation & Setup

### Install kubectl

| Command | Task |
| --- | --- |
| `brew install kubectl` | macOS with Homebrew |
| `choco install kubernetes-cli` | Windows with Chocolatey |

```bash
# macOS with Homebrew
brew install kubectl
# Linux (official binary)
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
chmod +x kubectl
sudo mv kubectl /usr/local/bin/
# Windows with Chocolatey
choco install kubernetes-cli
```

### Verify Installation

| Command | Task |
| --- | --- |
| `kubectl version --client` | Check kubectl version |
| `kubectl version` | Check both client and server versions |
| `kubectl cluster-info` | Get cluster information |

### Configure kubectl

| Command | Task |
| --- | --- |
| `kubectl config view` | View current config |
| `kubectl config get-contexts` | List all contexts |
| `kubectl config use-context my-cluster` | Switch to a context |
| `kubectl config set-context --current --namespace=my-namespace` | Set default namespace |

### Minikube Setup

| Command | Task |
| --- | --- |
| `minikube start` | Start Minikube |
| `minikube status` | Check status |
| `minikube dashboard` | Access dashboard |
| `minikube stop` | Stop cluster |

## Basic Commands & Cluster Info

### Cluster Information: `kubectl cluster-info`

<!-- quick: kubectl cluster-info -->

| Command | Task |
| --- | --- |
| `kubectl cluster-info` | Get cluster information |
| `kubectl config view` | Get cluster configuration |
| `kubectl api-resources` | Check available API resources |
| `kubectl api-versions` | Display supported API versions |

### Node Management: `kubectl get nodes`

<!-- quick: kubectl get nodes -->

| Command | Task |
| --- | --- |
| `kubectl get nodes` | List all nodes |
| `kubectl get nodes -o wide` | Detailed node information |
| `kubectl describe node worker-1` | Describe specific node |
| `kubectl top nodes` | Get node resource usage |

### Namespace Operations: `kubectl get namespaces`

<!-- quick: kubectl get namespaces -->

| Command | Task |
| --- | --- |
| `kubectl get namespaces` | List all namespaces |
| `kubectl create namespace my-namespace` | Create a namespace |
| `kubectl delete namespace my-namespace` | Delete a namespace |

```bash
# List all namespaces
kubectl get namespaces
# Create a namespace
kubectl create namespace my-namespace
# Delete a namespace
kubectl delete namespace my-namespace
# Get resources in a specific
namespace
kubectl get all -n my-namespace
```

:::quiz kubernetes-namespace-1
What is the primary purpose of Kubernetes namespaces?

- [ ] To improve cluster performance
- [x] To organize and isolate resources within a cluster
- [ ] To connect clusters together
- [ ] To store container images

Namespaces provide a way to divide cluster resources between multiple users or teams. They help organize resources and provide scope for names, allowing you to have resources with the same name in different namespaces.
:::

## Pod Management

### Create & Run Pods: `kubectl run` / `kubectl create`

| Command | Task |
| --- | --- |
| `kubectl run nginx --image=nginx` | Run a simple pod |
| `kubectl create -f pod.yaml` | Create pod from YAML file |
| `kubectl run busybox --image=busybox -- echo "Hello World"` | Run pod with command |
| `kubectl create job hello --image=busybox:1.28 -- echo "Hello World"` | Create job |

### View Pod Information: `kubectl get pods`

<!-- quick: kubectl get pods -A -->

| Command | Task |
| --- | --- |
| `kubectl get pods` | List all pods in default namespace |
| `kubectl get pods -o wide` | List pods with more details |
| `kubectl get pods --all-namespaces` | List pods in all namespaces |
| `kubectl get pods --watch` | Watch pod status changes |

:::quiz kubernetes-pods-1
What does `kubectl get pods --all-namespaces` do?

- [ ] Lists only running pods
- [ ] Lists pods in the default namespace
- [x] Lists pods across all namespaces in the cluster
- [ ] Deletes all pods

The `--all-namespaces` flag (or `-A`) shows pods from all namespaces, not just the default namespace. This is useful for cluster-wide visibility.
:::

### Pod Details: `kubectl describe pod`

| Command | Task |
| --- | --- |
| `kubectl describe pod web` | Describe a specific pod |
| `kubectl describe pod web -n default` | Describe pod in specific namespace |

### Pod Operations: `kubectl exec` / `kubectl delete`

| Command | Task |
| --- | --- |
| `kubectl logs web` | Get pod logs |
| `kubectl logs -f web` | Follow logs in real-time |
| `kubectl exec -it web -- /bin/bash` | Execute command in pod |
| `kubectl exec -it web -c nginx -- sh` | Execute command in specific container |
| `kubectl delete pod web` | Delete a pod |
| `kubectl delete pod web --grace-period=0 --force` | Force delete a pod |

## Deployments & ReplicaSets

### Create Deployments: `kubectl create deployment`

| Command | Task |
| --- | --- |
| `kubectl create deployment nginx --image=nginx` | Create deployment |
| `kubectl create deployment webapp --image=nginx --replicas=3` | Create deployment with replicas |
| `kubectl apply -f deployment.yaml` | Create from YAML file |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | Expose deployment as service |

:::quiz kubernetes-deployment-1
What is the main purpose of a Kubernetes Deployment?

- [x] To manage and maintain a desired number of pod replicas
- [ ] To expose pods to external traffic
- [ ] To store configuration data
- [ ] To manage cluster nodes

A Deployment manages a ReplicaSet, which ensures a specified number of pod replicas are running. It provides declarative updates, rolling updates, and rollback capabilities.
:::

### Manage Deployments: `kubectl get deployments`

<!-- quick: kubectl get deployments -->

| Command | Task |
| --- | --- |
| `kubectl get deployments` | List deployments |
| `kubectl describe deployment nginx` | Describe deployment |
| `kubectl edit deployment nginx` | Edit deployment |
| `kubectl delete deployment nginx` | Delete deployment |

### Scaling: `kubectl scale`

| Command | Task |
| --- | --- |
| `kubectl scale deployment nginx --replicas=5` | Scale deployment |
| `kubectl scale rs web-rs --replicas=3` | Scale ReplicaSet |
| `kubectl autoscale deployment nginx --min=2 --max=10 --cpu-percent=80` | Auto-scale deployment |

:::quiz kubernetes-scale-1
What does `kubectl scale deployment nginx --replicas=5` do?

- [ ] Creates 5 new deployments
- [x] Scales the nginx deployment to run 5 pod replicas
- [ ] Deletes 5 pods from the deployment
- [ ] Updates the deployment image

The `scale` command adjusts the number of replicas for a deployment. This command ensures the nginx deployment runs exactly 5 pod replicas, creating or deleting pods as needed.
:::

### Rolling Updates: `kubectl rollout`

| Command | Task |
| --- | --- |
| `kubectl rollout status deployment/nginx` | Check rollout status |
| `kubectl rollout history deployment/nginx` | View rollout history |
| `kubectl rollout undo deployment/nginx` | Rollback to previous version |
| `kubectl rollout undo deployment/nginx --to-revision=2` | Rollback to specific revision |

## Services & Networking

### Expose Services: `kubectl expose`

| Command | Task |
| --- | --- |
| `kubectl expose deployment nginx --port=80` | Expose deployment as ClusterIP service |
| `kubectl expose deployment nginx --port=80 --type=NodePort` | Expose as NodePort service |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | Expose as LoadBalancer |
| `kubectl apply -f service.yaml` | Create service from YAML |

:::quiz kubernetes-service-1
What is the default service type when using `kubectl expose`?

- [x] ClusterIP
- [ ] NodePort
- [ ] LoadBalancer
- [ ] ExternalName

ClusterIP is the default service type. It exposes the service on a cluster-internal IP, making it only accessible within the cluster. NodePort and LoadBalancer types provide external access.
:::

### Service Discovery: `kubectl get services`

<!-- quick: kubectl get services -->

| Command | Task |
| --- | --- |
| `kubectl get services` | List all services |
| `kubectl get svc -o wide` | List services with more details |
| `kubectl describe service nginx` | Describe specific service |
| `kubectl get endpoints` | Get service endpoints |

### Port Forwarding: `kubectl port-forward`

| Command | Task |
| --- | --- |
| `kubectl port-forward pod/web 8080:80` | Forward pod port to local machine |
| `kubectl port-forward svc/web 8080:80` | Forward service port |
| `kubectl port-forward deployment/web 8080:80` | Forward deployment port |
| `kubectl port-forward pod/web 8080:80 8443:443` | Forward multiple ports |

### Ingress Management

| Command | Task |
| --- | --- |
| `kubectl get ingress` | List ingress resources |
| `kubectl describe ingress web` | Describe ingress |
| `kubectl apply -f ingress.yaml` | Create ingress from YAML |

## ConfigMaps & Secrets

### ConfigMaps: `kubectl create configmap`

| Command | Task |
| --- | --- |
| `kubectl create configmap app-config --from-literal=database_url=localhost --from-literal=debug=true` | Create ConfigMap from literals |
| `kubectl create configmap app-config --from-file=app.properties` | Create from file |
| `kubectl create configmap app-config --from-file=config/` | Create from directory |

### ConfigMap Usage

| Command | Task |
| --- | --- |
| `kubectl get configmap app-config -o yaml` | Get ConfigMap YAML |
| `kubectl edit configmap app-config` | Edit ConfigMap |
| `kubectl delete configmap app-config` | Delete ConfigMap |

```bash
# View ConfigMap
kubectl get configmaps
kubectl describe configmap app-config
# Get ConfigMap YAML
kubectl get configmap app-config -o yaml
# Edit ConfigMap
kubectl edit configmap app-config
# Delete ConfigMap
kubectl delete configmap app-config
```

### Secrets: `kubectl create secret`

| Command | Task |
| --- | --- |
| `kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123` | Create generic secret |
| `kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key` | Create secret from file |

```bash
# Create generic secret
kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123
# Create secret from file
kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key
# Create docker registry secret
kubectl create secret docker-registry my-registry --docker-server=myregistry.com --docker-username=user --docker-password=pass
```

### Secret Management

| Command | Task |
| --- | --- |
| `kubectl get secrets` | List secrets |
| `kubectl describe secret db-secret` | Describe secret (values are hidden) |
| `kubectl get secret db-secret -o jsonpath='{.data.password}' \| base64 -d` | Decode secret values |
| `kubectl delete secret db-secret` | Delete secret |

## Storage & Volumes

### Persistent Volumes: `kubectl get pv`

| Command | Task |
| --- | --- |
| `kubectl get pv` | List persistent volumes |
| `kubectl describe pv my-pv` | Describe persistent volume |
| `kubectl apply -f persistent-volume.yaml` | Create PV from YAML |
| `kubectl delete pv my-pv` | Delete persistent volume |

### Persistent Volume Claims: `kubectl get pvc`

| Command | Task |
| --- | --- |
| `kubectl get pvc` | List PVCs |
| `kubectl describe pvc my-pvc` | Describe PVC |
| `kubectl apply -f pvc.yaml` | Create PVC from YAML |
| `kubectl delete pvc my-pvc` | Delete PVC |

### Storage Classes: `kubectl get storageclass`

| Command | Task |
| --- | --- |
| `kubectl get storageclass` | List storage classes |
| `kubectl describe storageclass standard` | Describe storage class |

```bash
# List storage classes
kubectl get storageclass
# Describe storage class
kubectl describe storageclass standard
# Set default storage class
kubectl patch storageclass standard -p '{"metadata": {"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}'
```

### Volume Operations

| Command | Task |
| --- | --- |
| `kubectl describe pod web \| grep -A5 "Mounts:"` | Check volume mounts in pod |
| `kubectl get pod web -o yaml \| grep -A10 "volumes:"` | List volumes in pod |

## Troubleshooting & Debugging

### Logs & Events: `kubectl logs` / `kubectl get events`

<!-- quick: kubectl get events -->

| Command | Task |
| --- | --- |
| `kubectl logs web` | View pod logs |
| `kubectl logs -f web` | Follow logs in real-time |
| `kubectl logs web --previous` | View previous container logs |
| `kubectl logs web -c nginx` | View logs from specific container |
| `kubectl get events --sort-by=.metadata.creationTimestamp` | View cluster events |

### Resource Inspection: `kubectl describe`

| Command | Task |
| --- | --- |
| `kubectl describe pod web` | Describe pod |
| `kubectl describe deployment nginx` | Describe deployment |
| `kubectl describe service nginx` | Describe service |
| `kubectl describe node worker-1` | Describe node |

### Resource Usage: `kubectl top`

| Command | Task |
| --- | --- |
| `kubectl top nodes` | View node resource usage |
| `kubectl top pods` | View pod resource usage |
| `kubectl top pods -n default` | View pod resource usage in namespace |
| `kubectl top pods --sort-by=cpu` | Sort pods by CPU usage |

### Interactive Debugging: `kubectl exec` / `kubectl debug`

| Command | Task |
| --- | --- |
| `kubectl exec -it web -- /bin/bash` | Execute interactive shell |
| `kubectl debug web -it --image=busybox` | Debug with ephemeral container (K8s 1.23+) |
| `kubectl cp web:/path/to/file ./local-file` | Copy files from pod |
| `kubectl cp ./local-file web:/path/to/destination` | Copy files to pod |

## Resource Management

### Apply Resources: `kubectl apply`

| Command | Task |
| --- | --- |
| `kubectl apply -f deployment.yaml` | Apply single file |
| `kubectl apply -f deployment.yaml -f service.yaml` | Apply multiple files |
| `kubectl apply -f ./k8s-configs/` | Apply entire directory |
| `kubectl apply -f https://example.com/manifest.yaml` | Apply from URL |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | Show what would be applied (dry run) |

### Resource Operations: `kubectl get` / `kubectl delete`

| Command | Task |
| --- | --- |
| `kubectl get all` | Get all resources in namespace |
| `kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase` | Get resources with custom columns |

```bash
# Get all resources in namespace
kubectl get all
# Get resources with custom columns
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase
# Get resources as JSON/YAML
kubectl get deployment nginx -o yaml
kubectl get pod web -o json
# Delete resources
kubectl delete -f deployment.yaml
kubectl delete pod,service -l app=nginx
```

### Resource Editing: `kubectl edit` / `kubectl patch`

| Command | Task |
| --- | --- |
| `kubectl edit deployment nginx` | Edit resource interactively |
| `kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'` | Patch resource with strategic merge |
| `kubectl replace -f updated-deployment.yaml` | Replace resource entirely |

```bash
# Edit resource interactively
kubectl edit deployment nginx
# Patch resource with strategic merge
kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'
# Patch with JSON merge
kubectl patch pod web --type='json' -p='[{"op": "replace", "path": "/metadata/labels/env", "value": "prod"}]'
# Replace resource entirely
kubectl replace -f updated-deployment.yaml
```

### Resource Validation: `kubectl diff` / `kubectl explain`

| Command | Task |
| --- | --- |
| `kubectl diff -f deployment.yaml` | Show differences before applying |
| `kubectl explain pod.spec.containers` | Explain resource structure |
| `kubectl explain deployment --recursive` | Explain with examples |
| `kubectl apply -f deployment.yaml --dry-run=client --validate=true` | Validate resource without applying |

## Advanced Operations

### Node Management: `kubectl cordon` / `kubectl drain`

| Command | Task |
| --- | --- |
| `kubectl cordon worker-1` | Mark node as unschedulable |
| `kubectl uncordon worker-1` | Mark node as schedulable |
| `kubectl drain worker-1 --ignore-daemonsets --delete-emptydir-data` | Drain node for maintenance |
| `kubectl taint nodes worker-1 key=value:NoSchedule` | Add taint to node |
| `kubectl taint nodes worker-1 key:NoSchedule-` | Remove taint from node |

### Labeling & Annotations: `kubectl label` / `kubectl annotate`

| Command | Task |
| --- | --- |
| `kubectl label pod web environment=production` | Add label to resource |
| `kubectl label pod web environment-` | Remove label from resource |
| `kubectl annotate pod web description="Frontend web server"` | Add annotation to resource |

```bash
# Add label to resource
kubectl label pod web environment=production
# Remove label from resource
kubectl label pod web environment-
# Add annotation to resource
kubectl annotate pod web description="Frontend web server"
# Select resources by label
kubectl get pods -l environment=production
kubectl get pods -l 'environment in (production,staging)'
```

### Proxy & Authentication: `kubectl proxy` / `kubectl auth`

| Command | Task |
| --- | --- |
| `kubectl proxy --port=8080` | Start proxy to Kubernetes API |
| `kubectl get pods --as=system:serviceaccount:default:my-sa` | Impersonate user |
| `kubectl config view --raw -o jsonpath='{.users[*].name}'` | View user authentication info |

```bash
# Start proxy to Kubernetes API
kubectl proxy --port=8080
# Check if user can perform action
kubectl auth can-i create pods
kubectl auth can-i '*' '*' --as=system:serviceaccount:default:my-sa
# Impersonate user
kubectl get pods --as=system:serviceaccount:default:my-sa
# View user authentication info
kubectl config view --raw -o jsonpath='{.users[*].name}'
```

### Utility Commands

| Command | Task |
| --- | --- |
| `kubectl wait --for=condition=Ready pod/web --timeout=300s` | Wait for condition |
| `kubectl run tmp-pod --rm -i --tty --image=busybox -- /bin/sh` | Run temporary pod for testing |
| `kubectl create deployment nginx --image=nginx --dry-run=client -o yaml` | Generate resource YAML without creating |
| `kubectl get pods --sort-by=.metadata.creationTimestamp` | Sort resources by creation time |

## Performance & Monitoring

### Resource Metrics: `kubectl top`

| Command | Task |
| --- | --- |
| `kubectl top pods --containers=true` | Container resource usage |

```bash
# Node resource usage
kubectl top nodes --sort-by=cpu
kubectl top nodes --sort-by=memory
# Pod resource usage
kubectl top pods --sort-by=cpu
kubectl top pods --sort-by=memory -A
# Container resource usage
kubectl top pods --containers=true
```

### Health Checks & Status

| Command | Task |
| --- | --- |
| `kubectl rollout status deployment/web` | Check deployment rollout status |
| `kubectl get pods --field-selector=status.phase=Running` | Check pod readiness |
| `kubectl get componentstatuses` | Check cluster component status |

```bash
# Check deployment rollout status
kubectl rollout status deployment/web
# Check pod readiness
kubectl get pods --field-selector=status.phase=Running
# Monitor resource quotas
kubectl get resourcequota
kubectl describe resourcequota
# Check cluster component status
kubectl get componentstatuses
```

### Performance Optimization

| Command | Task |
| --- | --- |
| `kubectl describe node worker-1 \| grep -A5 "Allocated resources:"` | View resource requests and limits |
| `kubectl get pdb` | Check pod disruption budgets |
| `kubectl get hpa` | View horizontal pod autoscalers |
| `kubectl get networkpolicy` | Check network policies |

### Backup & Recovery

| Command | Task |
| --- | --- |
| `kubectl get all -o yaml -n default > backup.yaml` | Backup all resources in namespace |
| `kubectl get deployment nginx -o yaml > deployment-backup.yaml` | Export specific resource |

```bash
# Backup all resources in namespace
kubectl get all -o yaml -n default > backup.yaml
# Export specific resource
kubectl get deployment nginx -o yaml > deployment-backup.yaml
# List all resources for backup
kubectl api-resources --verbs=list --namespaced -o name | xargs -n 1 kubectl get --show-kind --ignore-not-found -n default
```

## Configuration & Context Management

### Context Management

<!-- quick: kubectl config current-context -->

| Command | Task |
| --- | --- |
| `kubectl config current-context` | View current context |
| `kubectl config get-contexts` | List all contexts |
| `kubectl config use-context my-cluster` | Switch context |
| `kubectl config set-context dev-context --cluster=dev-cluster --user=dev-user --namespace=development` | Create new context |

### Kubeconfig Management

| Command | Task |
| --- | --- |
| `kubectl config view` | Configure kubectl to work with multiple clusters. |

```bash
# View merged kubeconfig
kubectl config view
# Set cluster information
kubectl config set-cluster dev-cluster --server=https://cluster-api-url --certificate-authority=/path/to/ca.crt
# Set user credentials
kubectl config set-credentials dev-user --client-certificate=/path/to/client.crt --client-key=/path/to/client.key
# Merge kubeconfig files
KUBECONFIG=~/.kube/config:~/.
kube/config2 kubectl config
view --merge --flatten >
~/.kube/merged-config
```

### Default Settings

| Command | Task |
| --- | --- |
| `kubectl config current-context` | Set default namespaces and preferences for kubectl operations. |

```bash
# Set default namespace for
current context
kubectl config set-context --current --namespace=
# View configuration details
kubectl config view -o jsonpath='{.users[*].name}'
kubectl config view --raw
```

## Best Practices & Tips

### Command Efficiency

| Command | Task |
| --- | --- |
| `alias k=kubectl` | Shortcuts and aliases to speed up daily operations. |

```bash
# Common kubectl aliases
alias k=kubectl
alias kgp='kubectl get pods'
alias kgs='kubectl get services'
alias kgd='kubectl get deployments'
# Use short names for resources
kubectl get po        # pods
kubectl get svc       # services
kubectl get deploy    # deployments
kubectl get ns        # namespaces
kubectl get no        # nodes
# Watch resources for changes
kubectl get pods --watch
kubectl get events --watch
```

### Resource Selection

| Command | Task |
| --- | --- |
| `kubectl get pods -l app=web` | Efficient ways to select and filter resources. |

```bash
# Select by labels
kubectl get pods -l app=nginx
kubectl get pods -l 'environment in (prod,staging)'
kubectl get pods -l app=nginx,version!=v1.0
# Select by field
kubectl get pods --field-selector=status.phase=Running
kubectl get pods --field-selector=spec.nodeName=worker-node-1
# Combine selectors
kubectl get pods -l app=nginx --field-selector=status.phase=Running
```

### Output Formatting

| Command | Task |
| --- | --- |
| `kubectl get pods -o wide` | Customize command output for better readability and processing. |

```bash
# Different output formats
kubectl get pods -o wide
kubectl get pods -o yaml
kubectl get pods -o json
kubectl get pods -o name
# Custom columns
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase,NODE:.spec.nodeName
# JSONPath queries
kubectl get pods -o jsonpath='{.items[*].metadata.name}'
kubectl get pods -o jsonpath='{.items[*].spec.containers[*].image}'
```

### Safety & Validation

| Command | Task |
| --- | --- |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | Dry run to preview changes |
| `kubectl apply -f deployment.yaml --validate=true --dry-run=client` | Validate configuration |
| `kubectl diff -f deployment.yaml` | Show differences before applying |
| `kubectl delete pod web --grace-period=0 --force` | Force delete with grace period |

## Relevant Links

- [Docker Commands Cheat Sheet](./docker.md)
- [Ubuntu Commands Cheat Sheet](./ubuntu.md)
- [Bash Commands Cheat Sheet](./shell.md)
- [DevOps Cheat Sheet](./devops.md)
- [Ansible Cheat Sheet](./ansible.md)
- [Git Commands Cheat Sheet](./git.md)
- [Red Hat Enterprise Linux Cheat Sheet](./rhel.md)
- [Cybersecurity Cheat Sheet](./cybersecurity.md)
- [jq Cheat Sheet](./jq.md)
