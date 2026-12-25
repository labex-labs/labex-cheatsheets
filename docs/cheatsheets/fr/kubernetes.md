---
reference: commands
title: 'Aide-mémoire des commandes Kubernetes | LabEx'
description: 'Vérifiez le contexte de kubectl, cherchez les pods dans tous les espaces de noms et consultez les déploiements, services et événements récents.'
pdfUrl: '/cheatsheets/pdf/kubernetes-cheatsheet.pdf'
---

# Aide-mémoire des commandes Kubernetes

> [Pratiquer les commandes Kubernetes avec des labs](https://labex.io/fr/learn/kubernetes)
>
> Utilisez cet aide-mémoire des commandes Kubernetes comme référence rapide pour les workflows kubectl : accès cluster, pods, deployments, services, ingress, namespaces, config maps, secrets, logs, exec, scaling, rollouts, inspection des ressources et dépannage.

## Installation et Configuration

### Installer kubectl

| Commande | Action |
| --- | --- |
| `brew install kubectl` | macOS avec Homebrew |
| `choco install kubernetes-cli` | Windows avec Chocolatey |

```bash
# macOS avec Homebrew
brew install kubectl
# Linux (binaire officiel)
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
chmod +x kubectl
sudo mv kubectl /usr/local/bin/
# Windows avec Chocolatey
choco install kubernetes-cli
```

### Vérifier l'Installation

| Commande | Action |
| --- | --- |
| `kubectl version --client` | Vérifier la version de kubectl |
| `kubectl version` | Vérifier les versions client et serveur |
| `kubectl cluster-info` | Obtenir les informations du cluster |

### Configurer kubectl

| Commande | Action |
| --- | --- |
| `kubectl config view` | Voir la configuration actuelle |
| `kubectl config get-contexts` | Lister tous les contextes |
| `kubectl config use-context my-cluster` | Basculer vers un contexte |
| `kubectl config set-context --current --namespace=my-namespace` | Définir l'espace de noms par défaut |

### Configuration Minikube

| Commande | Action |
| --- | --- |
| `minikube start` | Démarrer Minikube |
| `minikube status` | Vérifier le statut |
| `minikube dashboard` | Accéder au tableau de bord |
| `minikube stop` | Arrêter le cluster |

## Commandes de Base et Informations sur le Cluster

### Informations sur le Cluster : `kubectl cluster-info`

<!-- quick: kubectl cluster-info -->

| Commande | Action |
| --- | --- |
| `kubectl cluster-info` | Obtenir les informations du cluster |
| `kubectl config view` | Obtenir la configuration du cluster |
| `kubectl api-resources` | Vérifier les ressources API disponibles |
| `kubectl api-versions` | Afficher les versions API supportées |

### Gestion des Nœuds : `kubectl get nodes`

<!-- quick: kubectl get nodes -->

| Commande | Action |
| --- | --- |
| `kubectl get nodes` | Lister tous les nœuds |
| `kubectl get nodes -o wide` | Informations détaillées sur les nœuds |
| `kubectl describe node worker-1` | Décrire un nœud spécifique |
| `kubectl top nodes` | Obtenir l'utilisation des ressources du nœud |

### Opérations sur les Espaces de Noms : `kubectl get namespaces`

<!-- quick: kubectl get namespaces -->

| Commande | Action |
| --- | --- |
| `kubectl get namespaces` | Lister tous les espaces de noms |
| `kubectl create namespace my-namespace` | Créer un espace de noms |
| `kubectl delete namespace my-namespace` | Supprimer un espace de noms |
| `kubectl get all -n my-namespace` | Obtenir les ressources dans un espace de noms spécifique |

:::quiz kubernetes-namespace-1
Quel est l'objectif principal des espaces de noms Kubernetes ?

- [ ] Améliorer les performances du cluster
- [x] Organiser et isoler les ressources au sein d'un cluster
- [ ] Connecter les clusters entre eux
- [ ] Stocker les images de conteneurs

Les espaces de noms fournissent un moyen de diviser les ressources du cluster entre plusieurs utilisateurs ou équipes. Ils aident à organiser les ressources et fournissent une portée pour les noms, vous permettant d'avoir des ressources portant le même nom dans différents espaces de noms.
:::

## Gestion des Pods

### Créer et Exécuter des Pods : `kubectl run` / `kubectl create`

| Commande | Action |
| --- | --- |
| `kubectl run nginx --image=nginx` | Exécuter un pod simple |
| `kubectl create -f pod.yaml` | Créer un pod à partir d'un fichier YAML |
| `kubectl run busybox --image=busybox -- echo "Hello World"` | Exécuter un pod avec une commande |
| `kubectl create job hello --image=busybox:1.28 -- echo "Hello World"` | Créer un job |

### Voir les Informations sur les Pods : `kubectl get pods`

<!-- quick: kubectl get pods -A -->

| Commande | Action |
| --- | --- |
| `kubectl get pods` | Lister tous les pods dans l'espace de noms par défaut |
| `kubectl get pods -o wide` | Lister les pods avec plus de détails |
| `kubectl get pods --all-namespaces` | Lister les pods dans tous les espaces de noms |
| `kubectl get pods --watch` | Surveiller les changements d'état des pods |

:::quiz kubernetes-pods-1
Que fait `kubectl get pods --all-namespaces` ?

- [ ] Liste uniquement les pods en cours d'exécution
- [ ] Liste les pods dans l'espace de noms par défaut
- [x] Liste les pods dans tous les espaces de noms du cluster
- [ ] Supprime tous les pods

Le drapeau `--all-namespaces` (ou `-A`) affiche les pods de tous les espaces de noms, pas seulement de l'espace de noms par défaut. Ceci est utile pour une visibilité à l'échelle du cluster.
:::

### Détails des Pods : `kubectl describe pod`

| Commande | Action |
| --- | --- |
| `kubectl describe pod web` | Décrire un pod spécifique |
| `kubectl describe pod web -n default` | Décrire un pod dans un espace de noms spécifique |

### Opérations sur les Pods : `kubectl exec` / `kubectl delete`

| Commande | Action |
| --- | --- |
| `kubectl logs web` | Obtenir les logs du pod |
| `kubectl logs -f web` | Suivre les logs en temps réel |
| `kubectl exec -it web -- /bin/bash` | Exécuter une commande dans le pod |
| `kubectl exec -it web -c nginx -- sh` | Exécuter une commande dans un conteneur spécifique |
| `kubectl delete pod web` | Supprimer un pod |
| `kubectl delete pod web --grace-period=0 --force` | Supprimer un pod de force |

## Déploiements et ReplicaSets

### Créer des Déploiements : `kubectl create deployment`

| Commande | Action |
| --- | --- |
| `kubectl create deployment nginx --image=nginx` | Créer un déploiement |
| `kubectl create deployment webapp --image=nginx --replicas=3` | Créer un déploiement avec des réplicas |
| `kubectl apply -f deployment.yaml` | Créer à partir d'un fichier YAML |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | Exposer le déploiement comme service |

:::quiz kubernetes-deployment-1
Quel est l'objectif principal d'un Déploiement Kubernetes ?

- [x] Gérer et maintenir un nombre souhaité de réplicas de pods
- [ ] Exposer les pods au trafic externe
- [ ] Stocker des données de configuration
- [ ] Gérer les nœuds du cluster

Un Déploiement gère un ReplicaSet, qui assure qu'un nombre spécifié de réplicas de pods est en cours d'exécution. Il fournit des mises à jour déclaratives, des mises à jour progressives et des capacités de retour en arrière.
:::

### Gérer les Déploiements : `kubectl get deployments`

<!-- quick: kubectl get deployments -->

| Commande | Action |
| --- | --- |
| `kubectl get deployments` | Lister les déploiements |
| `kubectl describe deployment nginx` | Décrire le déploiement |
| `kubectl edit deployment nginx` | Éditer le déploiement |
| `kubectl delete deployment nginx` | Supprimer le déploiement |

### Mise à l'Échelle : `kubectl scale`

| Commande | Action |
| --- | --- |
| `kubectl scale deployment nginx --replicas=5` | Mettre à l'échelle le déploiement |
| `kubectl scale rs web-rs --replicas=3` | Mettre à l'échelle le ReplicaSet |
| `kubectl autoscale deployment nginx --min=2 --max=10 --cpu-percent=80` | Mise à l'échelle automatique du déploiement |

:::quiz kubernetes-scale-1
Que fait `kubectl scale deployment nginx --replicas=5` ?

- [ ] Crée 5 nouveaux déploiements
- [x] Met à l'échelle le déploiement nginx pour exécuter 5 réplicas de pods
- [ ] Supprime 5 pods du déploiement
- [ ] Met à jour l'image du déploiement

La commande `scale` ajuste le nombre de réplicas pour un déploiement. Cette commande garantit que le déploiement nginx exécute exactement 5 réplicas de pods, en créant ou supprimant des pods si nécessaire.
:::

### Mises à Jour Progressives : `kubectl rollout`

| Commande | Action |
| --- | --- |
| `kubectl rollout status deployment/nginx` | Vérifier le statut du déploiement progressif |
| `kubectl rollout history deployment/nginx` | Voir l'historique des déploiements progressifs |
| `kubectl rollout undo deployment/nginx` | Retour en arrière vers la version précédente |
| `kubectl rollout undo deployment/nginx --to-revision=2` | Retour en arrière vers une révision spécifique |

## Services et Réseau

### Exposer des Services : `kubectl expose`

| Commande | Action |
| --- | --- |
| `kubectl expose deployment nginx --port=80` | Exposer le déploiement comme service ClusterIP |
| `kubectl expose deployment nginx --port=80 --type=NodePort` | Exposer comme service NodePort |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | Exposer comme LoadBalancer |
| `kubectl apply -f service.yaml` | Créer un service à partir de YAML |

:::quiz kubernetes-service-1
Quel est le type de service par défaut lors de l'utilisation de `kubectl expose` ?

- [x] ClusterIP
- [ ] NodePort
- [ ] LoadBalancer
- [ ] ExternalName

ClusterIP est le type de service par défaut. Il expose le service sur une IP interne au cluster, le rendant accessible uniquement à l'intérieur du cluster. Les types NodePort et LoadBalancer fournissent un accès externe.
:::

### Découverte de Services : `kubectl get services`

<!-- quick: kubectl get services -->

| Commande | Action |
| --- | --- |
| `kubectl get services` | Lister tous les services |
| `kubectl get svc -o wide` | Lister les services avec plus de détails |
| `kubectl describe service nginx` | Décrire un service spécifique |
| `kubectl get endpoints` | Obtenir les points d'accès du service |

### Transfert de Ports : `kubectl port-forward`

| Commande | Action |
| --- | --- |
| `kubectl port-forward pod/web 8080:80` | Transférer le port du pod vers la machine locale |
| `kubectl port-forward svc/web 8080:80` | Transférer le port du service |
| `kubectl port-forward deployment/web 8080:80` | Transférer le port du déploiement |
| `kubectl port-forward pod/web 8080:80 8443:443` | Transférer plusieurs ports |

### Gestion d'Ingress

| Commande | Action |
| --- | --- |
| `kubectl get ingress` | Lister les ressources Ingress |
| `kubectl describe ingress web` | Décrire l'Ingress |
| `kubectl apply -f ingress.yaml` | Créer l'Ingress à partir de YAML |

## ConfigMaps et Secrets

### ConfigMaps : `kubectl create configmap`

| Commande | Action |
| --- | --- |
| `kubectl create configmap app-config --from-literal=database_url=localhost --from-literal=debug=true` | Créer un ConfigMap à partir de littéraux |
| `kubectl create configmap app-config --from-file=app.properties` | Créer à partir d'un fichier |
| `kubectl create configmap app-config --from-file=config/` | Créer à partir d'un répertoire |

### Utilisation de ConfigMap

| Commande | Action |
| --- | --- |
| `kubectl get configmap app-config -o yaml` | Obtenir le YAML du ConfigMap |
| `kubectl edit configmap app-config` | Éditer le ConfigMap |
| `kubectl delete configmap app-config` | Supprimer le ConfigMap |

```bash
# Voir le ConfigMap
kubectl get configmaps
kubectl describe configmap app-config
# Obtenir le YAML du ConfigMap
kubectl get configmap app-config -o yaml
# Éditer le ConfigMap
kubectl edit configmap app-config
# Supprimer le ConfigMap
kubectl delete configmap app-config
```

### Secrets : `kubectl create secret`

| Commande | Action |
| --- | --- |
| `kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123` | Créer un secret générique |
| `kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key` | Créer un secret à partir d'un fichier |

```bash
# Créer un secret générique
kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123
# Créer un secret à partir d'un fichier
kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key
# Créer un secret de registre docker
kubectl create secret docker-registry my-registry --docker-server=myregistry.com --docker-username=user --docker-password=pass
```

### Gestion des Secrets

| Commande | Action |
| --- | --- |
| `kubectl get secrets` | Lister les secrets |
| `kubectl describe secret db-secret` | Décrire le secret (les valeurs sont masquées) |
| `kubectl get secret db-secret -o jsonpath='{.data.password}' \| base64 -d` | Décoder les valeurs de secret |
| `kubectl delete secret db-secret` | Supprimer le secret |

## Stockage et Volumes

### Volumes Persistants : `kubectl get pv`

| Commande | Action |
| --- | --- |
| `kubectl get pv` | Lister les volumes persistants |
| `kubectl describe pv my-pv` | Décrire le volume persistant |
| `kubectl apply -f persistent-volume.yaml` | Créer un PV à partir de YAML |
| `kubectl delete pv my-pv` | Supprimer le volume persistant |

### Demandes de Volume Persistant : `kubectl get pvc`

| Commande | Action |
| --- | --- |
| `kubectl get pvc` | Lister les PVC |
| `kubectl describe pvc my-pvc` | Décrire le PVC |
| `kubectl apply -f pvc.yaml` | Créer un PVC à partir de YAML |
| `kubectl delete pvc my-pvc` | Supprimer le PVC |

### Classes de Stockage : `kubectl get storageclass`

| Commande | Action |
| --- | --- |
| `kubectl get storageclass` | Lister les classes de stockage |
| `kubectl describe storageclass standard` | Décrire la classe de stockage |

```bash
# Lister les classes de stockage
kubectl get storageclass
# Décrire la classe de stockage
kubectl describe storageclass standard
# Définir la classe de stockage par défaut
kubectl patch storageclass standard -p '{"metadata": {"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}'
```

### Opérations sur les Volumes

| Commande | Action |
| --- | --- |
| `kubectl describe pod web \| grep -A5 "Mounts:"` | Vérifier les montages de volume dans le pod |
| `kubectl get pod web -o yaml \| grep -A10 "volumes:"` | Lister les volumes dans le pod |

## Dépannage et Débogage

### Logs et Événements : `kubectl logs` / `kubectl get events`

<!-- quick: kubectl get events -->

| Commande | Action |
| --- | --- |
| `kubectl logs web` | Voir les logs du pod |
| `kubectl logs -f web` | Suivre les logs en temps réel |
| `kubectl logs web --previous` | Voir les logs du conteneur précédent |
| `kubectl logs web -c nginx` | Voir les logs d'un conteneur spécifique |
| `kubectl get events --sort-by=.metadata.creationTimestamp` | Voir les événements du cluster |

### Inspection des Ressources : `kubectl describe`

| Commande | Action |
| --- | --- |
| `kubectl describe pod web` | Décrire le pod |
| `kubectl describe deployment nginx` | Décrire le déploiement |
| `kubectl describe service nginx` | Décrire le service |
| `kubectl describe node worker-1` | Décrire le nœud |

### Utilisation des Ressources : `kubectl top`

| Commande | Action |
| --- | --- |
| `kubectl top nodes` | Voir l'utilisation des ressources des nœuds |
| `kubectl top pods` | Voir l'utilisation des ressources des pods |
| `kubectl top pods -n default` | Voir l'utilisation des ressources des pods dans un espace de noms |
| `kubectl top pods --sort-by=cpu` | Trier les pods par utilisation de CPU |

### Débogage Interactif : `kubectl exec` / `kubectl debug`

| Commande | Action |
| --- | --- |
| `kubectl exec -it web -- /bin/bash` | Exécuter un shell interactif |
| `kubectl debug web -it --image=busybox` | Déboguer avec un conteneur éphémère (K8s 1.23+) |
| `kubectl cp web:/path/to/file ./local-file` | Copier des fichiers depuis le pod |
| `kubectl cp ./local-file web:/path/to/destination` | Copier des fichiers vers le pod |

## Gestion des Ressources

### Appliquer des Ressources : `kubectl apply`

| Commande | Action |
| --- | --- |
| `kubectl apply -f deployment.yaml` | Appliquer un seul fichier |
| `kubectl apply -f deployment.yaml -f service.yaml` | Appliquer plusieurs fichiers |
| `kubectl apply -f ./k8s-configs/` | Appliquer un répertoire entier |
| `kubectl apply -f https://example.com/manifest.yaml` | Appliquer depuis une URL |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | Montrer ce qui serait appliqué (essai à blanc) |

### Opérations sur les Ressources : `kubectl get` / `kubectl delete`

| Commande | Action |
| --- | --- |
| `kubectl get all` | Obtenir toutes les ressources dans l'espace de noms |
| `kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase` | Obtenir les ressources avec des colonnes personnalisées |

```bash
# Obtenir toutes les ressources dans l'espace de noms
kubectl get all
# Obtenir les ressources avec des colonnes personnalisées
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase
# Obtenir les ressources au format JSON/YAML
kubectl get deployment nginx -o yaml
kubectl get pod web -o json
# Supprimer des ressources
kubectl delete -f deployment.yaml
kubectl delete pod,service -l app=nginx
```

### Édition des Ressources : `kubectl edit` / `kubectl patch`

| Commande | Action |
| --- | --- |
| `kubectl edit deployment nginx` | Éditer la ressource interactivement |
| `kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'` | Patch de la ressource avec fusion stratégique |
| `kubectl replace -f updated-deployment.yaml` | Remplacer entièrement la ressource |

```bash
# Éditer la ressource interactivement
kubectl edit deployment nginx
# Patch de la ressource avec fusion stratégique
kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'
# Patch avec fusion JSON
kubectl patch pod web --type='json' -p='[{"op": "replace", "path": "/metadata/labels/env", "value": "prod"}]'
# Remplacer entièrement la ressource
kubectl replace -f updated-deployment.yaml
```

### Validation des Ressources : `kubectl diff` / `kubectl explain`

| Commande | Action |
| --- | --- |
| `kubectl diff -f deployment.yaml` | Afficher les différences avant d'appliquer |
| `kubectl explain pod.spec.containers` | Expliquer la structure de la ressource |
| `kubectl explain deployment --recursive` | Expliquer avec des exemples |
| `kubectl apply -f deployment.yaml --dry-run=client --validate=true` | Valider la ressource sans appliquer |

## Opérations Avancées

### Gestion des Nœuds : `kubectl cordon` / `kubectl drain`

| Commande | Action |
| --- | --- |
| `kubectl cordon worker-1` | Marquer le nœud comme non planifiable |
| `kubectl uncordon worker-1` | Marquer le nœud comme planifiable |
| `kubectl drain worker-1 --ignore-daemonsets --delete-emptydir-data` | Vider le nœud pour maintenance |
| `kubectl taint nodes worker-1 key=value:NoSchedule` | Ajouter un "taint" au nœud |
| `kubectl taint nodes worker-1 key:NoSchedule-` | Supprimer un "taint" du nœud |

### Étiquetage et Annotations : `kubectl label` / `kubectl annotate`

| Commande | Action |
| --- | --- |
| `kubectl label pod web environment=production` | Ajouter une étiquette à la ressource |
| `kubectl label pod web environment-` | Supprimer une étiquette de la ressource |
| `kubectl annotate pod web description="Frontend web server"` | Ajouter une annotation à la ressource |

```bash
# Ajouter une étiquette à la ressource
kubectl label pod web environment=production
# Supprimer une étiquette de la ressource
kubectl label pod web environment-
# Ajouter une annotation à la ressource
kubectl annotate pod web description="Frontend web server"
# Sélectionner des ressources par étiquette
kubectl get pods -l environment=production
kubectl get pods -l 'environment in (production,staging)'
```

### Proxy et Authentification : `kubectl proxy` / `kubectl auth`

| Commande | Action |
| --- | --- |
| `kubectl proxy --port=8080` | Démarrer un proxy vers l'API Kubernetes |
| `kubectl get pods --as=system:serviceaccount:default:my-sa` | Usurper l'identité de l'utilisateur |
| `kubectl config view --raw -o jsonpath='{.users[*].name}'` | Voir les informations d'authentification de l'utilisateur |

```bash
# Démarrer un proxy vers l'API Kubernetes
kubectl proxy --port=8080
# Vérifier si l'utilisateur peut effectuer une action
kubectl auth can-i create pods
kubectl auth can-i '*' '*' --as=system:serviceaccount:default:my-sa
# Usurper l'identité de l'utilisateur
kubectl get pods --as=system:serviceaccount:default:my-sa
# Voir les informations d'authentification de l'utilisateur
kubectl config view --raw -o jsonpath='{.users[*].name}'
```

### Commandes Utilitaires

| Commande | Action |
| --- | --- |
| `kubectl wait --for=condition=Ready pod/web --timeout=300s` | Attendre une condition |
| `kubectl run tmp-pod --rm -i --tty --image=busybox -- /bin/sh` | Exécuter un pod temporaire pour le test |
| `kubectl create deployment nginx --image=nginx --dry-run=client -o yaml` | Générer le YAML de la ressource sans la créer |
| `kubectl get pods --sort-by=.metadata.creationTimestamp` | Trier les ressources par date de création |

## Performance et Surveillance

### Métriques des Ressources : `kubectl top`

| Commande | Action |
| --- | --- |
| `kubectl top pods --containers=true` | Utilisation des ressources des conteneurs |

```bash
# Utilisation des ressources des nœuds
kubectl top nodes --sort-by=cpu
kubectl top nodes --sort-by=memory
# Utilisation des ressources des pods
kubectl top pods --sort-by=cpu
kubectl top pods --sort-by=memory -A
# Utilisation des ressources des conteneurs
kubectl top pods --containers=true
```

### Vérifications d'État

| Commande | Action |
| --- | --- |
| `kubectl rollout status deployment/web` | Vérifier le statut du déploiement progressif |
| `kubectl get pods --field-selector=status.phase=Running` | Vérifier la préparation des pods |
| `kubectl get componentstatuses` | Vérifier l'état des composants du cluster |

```bash
# Vérifier le statut du déploiement progressif
kubectl rollout status deployment/web
# Vérifier la préparation des pods
kubectl get pods --field-selector=status.phase=Running
# Surveiller les quotas de ressources
kubectl get resourcequota
kubectl describe resourcequota
# Vérifier l'état des composants du cluster
kubectl get componentstatuses
```

### Optimisation des Performances

| Commande | Action |
| --- | --- |
| `kubectl describe node worker-1 \| grep -A5 "Allocated resources:"` | Voir les demandes et limites de ressources |
| `kubectl get pdb` | Vérifier les budgets de perturbation des pods |
| `kubectl get hpa` | Voir les autoscalers de pods horizontaux |
| `kubectl get networkpolicy` | Vérifier les politiques réseau |

### Sauvegarde et Récupération

| Commande | Action |
| --- | --- |
| `kubectl get all -o yaml -n default > backup.yaml` | Sauvegarder toutes les ressources dans l'espace de noms |
| `kubectl get deployment nginx -o yaml > deployment-backup.yaml` | Exporter une ressource spécifique |

```bash
# Sauvegarder toutes les ressources dans l'espace de noms
kubectl get all -o yaml -n default > backup.yaml
# Exporter une ressource spécifique
kubectl get deployment nginx -o yaml > deployment-backup.yaml
# Lister toutes les ressources pour la sauvegarde
kubectl api-resources --verbs=list --namespaced -o name | xargs -n 1 kubectl get --show-kind --ignore-not-found -n default
```

## Gestion de la Configuration et du Contexte

### Gestion des Contextes

<!-- quick: kubectl config current-context -->

| Commande | Action |
| --- | --- |
| `kubectl config current-context` | Voir le contexte actuel |
| `kubectl config get-contexts` | Lister tous les contextes |
| `kubectl config use-context my-cluster` | Changer de contexte |
| `kubectl config set-context dev-context --cluster=dev-cluster --user=dev-user --namespace=development` | Créer un nouveau contexte |

### Gestion Kubeconfig

| Commande | Action |
| --- | --- |
| `kubectl config view` | Configurer kubectl pour fonctionner avec plusieurs clusters. |

```bash
# Voir le kubeconfig fusionné
kubectl config view
# Définir les informations du cluster
kubectl config set-cluster dev-cluster --server=https://cluster-api-url --certificate-authority=/path/to/ca.crt
# Définir les informations d'identification de l'utilisateur
kubectl config set-credentials dev-user --client-certificate=/path/to/client.crt --client-key=/path/to/client.key
# Fusionner les fichiers kubeconfig
KUBECONFIG=~/.kube/config:~/.
kube/config2 kubectl config
view --merge --flatten >
~/.kube/merged-config
```

### Paramètres par Défaut

| Commande | Action |
| --- | --- |
| `kubectl config current-context` | Définir les espaces de noms et les préférences par défaut pour les opérations kubectl. |

```bash
# Définir l'espace de noms par défaut pour le contexte actuel
kubectl config set-context --current --namespace=
# Voir les détails de configuration
kubectl config view -o jsonpath='{.users[*].name}'
kubectl config view --raw
```

## Bonnes Pratiques et Astuces

### Efficacité des Commandes

| Commande | Action |
| --- | --- |
| `alias k=kubectl` | Raccourcis et alias pour accélérer les opérations quotidiennes. |

```bash
# Alias kubectl courants
alias k=kubectl
alias kgp='kubectl get pods'
alias kgs='kubectl get services'
alias kgd='kubectl get deployments'
# Utiliser des noms courts pour les ressources
kubectl get po        # pods
kubectl get svc       # services
kubectl get deploy    # deployments
kubectl get ns        # namespaces
kubectl get no        # nodes
# Surveiller les ressources pour les changements
kubectl get pods --watch
kubectl get events --watch
```

### Sélection des Ressources

| Commande | Action |
| --- | --- |
| `kubectl get pods -l app=web` | Manières efficaces de sélectionner et filtrer les ressources. |

```bash
# Sélectionner par étiquettes
kubectl get pods -l app=nginx
kubectl get pods -l 'environment in (prod,staging)'
kubectl get pods -l app=nginx,version!=v1.0
# Sélectionner par champ
kubectl get pods --field-selector=status.phase=Running
kubectl get pods --field-selector=spec.nodeName=worker-node-1
# Combiner les sélecteurs
kubectl get pods -l app=nginx --field-selector=status.phase=Running
```

### Formatage de la Sortie

| Commande | Action |
| --- | --- |
| `kubectl get pods -o wide` | Personnaliser la sortie des commandes pour une meilleure lisibilité et un meilleur traitement. |

```bash
# Différents formats de sortie
kubectl get pods -o wide
kubectl get pods -o yaml
kubectl get pods -o json
kubectl get pods -o name
# Colonnes personnalisées
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase,NODE:.spec.nodeName
# Requêtes JSONPath
kubectl get pods -o jsonpath='{.items[*].metadata.name}'
kubectl get pods -o jsonpath='{.items[*].spec.containers[*].image}'
```

### Sécurité et Validation

| Commande | Action |
| --- | --- |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | Essai à blanc pour prévisualiser les changements |
| `kubectl apply -f deployment.yaml --validate=true --dry-run=client` | Valider la configuration |
| `kubectl diff -f deployment.yaml` | Afficher les différences avant d'appliquer |
| `kubectl delete pod web --grace-period=0 --force` | Suppression forcée avec période de grâce |

## Liens Pertinents

- [Feuille de triche Docker](./docker.md)
- [Aide-mémoire des commandes Linux](https://linux-commands.labex.io/fr)
- [Feuille de triche Shell](./shell.md)
- [Feuille de triche DevOps](./devops.md)
- [Feuille de triche Ansible](./ansible.md)
- [Feuille de triche Git](./git.md)
- [Feuille de triche Red Hat Enterprise Linux](./rhel.md)
- [Feuille de triche Cybersécurité](./cybersecurity.md)
- [Aide-mémoire jq](./jq.md)
