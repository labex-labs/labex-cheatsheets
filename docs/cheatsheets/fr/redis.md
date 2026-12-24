---
reference: commands
title: 'Fiche de Référence Redis | LabEx'
description: 'Apprenez le magasin de données en mémoire Redis avec cette fiche de référence complète. Référence rapide des commandes Redis, structures de données, mise en cache, pub/sub, persistance et solutions de mise en cache haute performance.'
pdfUrl: '/cheatsheets/pdf/redis-cheatsheet.pdf'
---

# Feuille de triche Redis

> [Apprenez Redis avec des Labs Pratiques](https://labex.io/fr/learn/redis)
>
> Apprenez les opérations de structure de données en mémoire de Redis grâce à des laboratoires pratiques et des scénarios réels. LabEx propose des cours complets sur Redis couvrant les commandes essentielles, les structures de données, les stratégies de mise en cache, la messagerie pub/sub et l'optimisation des performances. Maîtrisez la mise en cache haute performance et le traitement des données en temps réel.

## Installation et Configuration de Redis

### Docker : `docker run redis`

| Commande | Action |
| --- | --- |
| `docker run --name my-redis -p 6379:6379 -d redis` | Exécuter Redis dans Docker |
| `docker exec -it my-redis redis-cli` | Se connecter à l'interface de ligne de commande Redis |
| `docker run --name redis-persistent -p 6379:6379 -v redis-data:/data -d redis` | Exécuter avec stockage persistant |

### Linux : `sudo apt install redis`

| Commande | Action |
| --- | --- |
| `sudo systemctl start redis-server` | Démarrer le service Redis |
| `sudo systemctl enable redis-server` | Activer le démarrage automatique au démarrage |
| `sudo systemctl status redis` | Vérifier l'état |

```bash
# Installer Redis
sudo apt update
sudo apt install redis-server
# Démarrer le service Redis
sudo systemctl start redis-server
# Activer le démarrage automatique au démarrage
sudo systemctl enable redis-server
# Vérifier l'état
sudo systemctl status redis
```

### Connexion et Test : `redis-cli`

<!-- quick: PING -->

| Commande | Action |
| --- | --- |
| `redis-cli` | Se connecter à Redis local |
| `redis-cli PING` | Tester la connexion |
| `redis-cli -h hostname -p 6379 -a password` | Se connecter à Redis distant |
| `redis-cli SET mykey "Hello Redis"` | Exécuter une seule commande |

## Opérations de Base sur les Chaînes (Strings)

### Définir et Obtenir : `SET` / `GET`

<!-- quick: GET name -->

| Commande | Action |
| --- | --- |
| `SET mykey "Hello World"` | Définir une paire clé-valeur |
| `GET mykey` | Obtenir la valeur par clé |
| `SET session:123 "user_data" EX 3600` | Définir avec expiration (en secondes) |
| `SET mykey "new_value" NX` | Définir seulement si la clé n'existe pas |

:::quiz redis-set-get-1
Que fait `SET mykey "value" EX 3600` ?

- [ ] Définit la clé avec une valeur de 3600 octets
- [ ] Définit la clé seulement si elle existe
- [x] Définit la clé avec une valeur qui expire après 3600 secondes
- [ ] Définit la clé avec 3600 valeurs différentes

L'option `EX` définit un temps d'expiration en secondes. `SET mykey "value" EX 3600` stocke la valeur et la supprime automatiquement après 3600 secondes (1 heure).
:::

### Manipulation de Chaînes : `APPEND` / `STRLEN`

| Commande | Action |
| --- | --- |
| `APPEND mykey " - Welcome!"` | Ajouter à la chaîne existante |
| `STRLEN mykey` | Obtenir la longueur de la chaîne |
| `GETRANGE mykey 0 4` | Obtenir une sous-chaîne |
| `SETRANGE mykey 6 "Redis"` | Définir une sous-chaîne |

### Opérations Numériques : `INCR` / `DECR`

| Commande | Action |
| --- | --- |
| `INCR counter` | Incrémenter de 1 |
| `DECR counter` | Décrémenter de 1 |
| `INCRBY counter 5` | Incrémenter d'un montant spécifique |
| `INCRBYFLOAT price 0.1` | Incrémenter un flottant |

:::quiz redis-incr-1
Que se passe-t-il si vous utilisez `INCR` sur une clé qui n'existe pas ?

- [x] Redis crée la clé avec la valeur 1
- [ ] Redis renvoie une erreur
- [ ] Redis crée la clé avec la valeur 0
- [ ] Rien ne se passe

Si une clé n'existe pas, `INCR` la traite comme si elle avait une valeur de 0, l'incrémente à 1 et crée la clé. Cela rend `INCR` utile pour initialiser des compteurs.
:::

### Opérations Multiples : `MSET` / `MGET`

| Commande | Action |
| --- | --- |
| `MSET key1 "value1" key2 "value2" key3 "value3"` | Définir plusieurs clés à la fois |
| `MGET key1 key2 key3` | Obtenir plusieurs valeurs |
| `MSETNX key1 "val1" key2 "val2"` | Définir plusieurs seulement si aucune n'existe |

## Opérations sur les Listes (Lists)

Les listes sont des séquences ordonnées de chaînes, utiles comme files d'attente ou piles.

### Ajouter des Éléments : `LPUSH` / `RPUSH`

| Commande | Action |
| --- | --- |
| `LPUSH mylist "first"` | Ajouter à la tête (gauche) |
| `RPUSH mylist "last"` | Ajouter à la queue (droite) |
| `LPUSH mylist "item1" "item2" "item3"` | Ajouter plusieurs éléments |

### Supprimer des Éléments : `LPOP` / `RPOP`

| Commande | Action |
| --- | --- |
| `LPOP mylist` | Supprimer de la tête |
| `RPOP mylist` | Supprimer de la queue |
| `BLPOP mylist 10` | Pop bloquant (attend un élément) |

### Accéder aux Éléments : `LRANGE` / `LINDEX`

<!-- quick: LRANGE queue 0 9 -->

| Commande | Action |
| --- | --- |
| `LRANGE mylist 0 -1` | Obtenir la liste entière |
| `LRANGE mylist 0 2` | Obtenir les 3 premiers éléments |
| `LINDEX mylist 0` | Obtenir un élément spécifique par index |
| `LLEN mylist` | Obtenir la longueur de la liste |

:::quiz redis-list-1
Que retourne `LRANGE mylist 0 -1` ?

- [ ] Seulement le premier élément
- [x] Tous les éléments de la liste
- [ ] Seulement le dernier élément
- [ ] Une erreur

`LRANGE` avec `0 -1` retourne tous les éléments de la liste. Le `0` est l'index de départ et `-1` représente le dernier élément, donc cela récupère tout du premier au dernier élément.
:::

### Utilitaires de Liste : `LSET` / `LTRIM`

| Commande | Action |
| --- | --- |
| `LSET mylist 0 "new_value"` | Définir un élément à un index |
| `LTRIM mylist 0 99` | Tronquer la liste à une plage |
| `LPOS mylist "search_value"` | Trouver la position d'un élément |

## Opérations sur les Ensembles (Sets)

Les ensembles sont des collections d'éléments de chaîne uniques et non ordonnés.

### Opérations de Base sur les Ensembles : `SADD` / `SMEMBERS`

| Commande | Action |
| --- | --- |
| `SADD myset "apple" "banana" "cherry"` | Ajouter des éléments à l'ensemble |
| `SMEMBERS myset` | Obtenir tous les membres de l'ensemble |
| `SISMEMBER myset "apple"` | Vérifier si l'élément existe |
| `SCARD myset` | Obtenir la taille de l'ensemble |

:::quiz redis-set-1
Que se passe-t-il si vous essayez d'ajouter un élément en double à un ensemble Redis ?

- [ ] Cela crée une erreur
- [ ] Cela remplace l'élément existant
- [x] Le doublon est ignoré et l'ensemble reste inchangé
- [ ] Cela crée une liste à la place

Les ensembles Redis ne contiennent que des éléments uniques. Si vous essayez d'ajouter un élément qui existe déjà, Redis l'ignore et retourne 0 (indiquant qu'aucun élément n'a été ajouté). L'ensemble reste inchangé.
:::

### Modifications d'Ensemble : `SREM` / `SPOP`

| Commande | Action |
| --- | --- |
| `SREM myset "banana"` | Supprimer des éléments spécifiques |
| `SPOP myset` | Supprimer et retourner un élément aléatoire |
| `SRANDMEMBER myset` | Obtenir un élément aléatoire sans le supprimer |

### Opérations d'Ensemble : `SINTER` / `SUNION`

| Commande | Action |
| --- | --- |
| `SINTER set1 set2` | Intersection des ensembles |
| `SUNION set1 set2` | Union des ensembles |
| `SDIFF set1 set2` | Différence des ensembles |
| `SINTERSTORE result set1 set2` | Stocker le résultat dans un nouvel ensemble |

### Utilitaires d'Ensemble : `SMOVE` / `SSCAN`

| Commande | Action |
| --- | --- |
| `SMOVE source_set dest_set "element"` | Déplacer un élément entre ensembles |
| `SSCAN myset 0 MATCH "a*" COUNT 10` | Balayer l'ensemble par incréments |

## Opérations sur les Hachages (Hashes)

Les hachages stockent des paires champ-valeur, comme de mini objets JSON ou des dictionnaires.

### Opérations de Hachage de Base : `HSET` / `HGET`

| Commande | Action |
| --- | --- |
| `HSET user:123 name "John Doe" age 30` | Définir un champ de hachage |
| `HGET user:123 name` | Obtenir un champ de hachage |
| `HMSET user:123 email "john@example.com" city "NYC"` | Définir plusieurs champs |
| `HMGET user:123 name age email` | Obtenir plusieurs champs |

### Inspection de Hachage : `HKEYS` / `HVALS`

<!-- quick: HKEYS user:1 -->

| Commande | Action |
| --- | --- |
| `HKEYS user:123` | Obtenir tous les noms de champs |
| `HVALS user:123` | Obtenir toutes les valeurs |
| `HGETALL user:123` | Obtenir tous les champs et valeurs |
| `HLEN user:123` | Obtenir le nombre de champs |

### Utilitaires de Hachage : `HEXISTS` / `HDEL`

| Commande | Action |
| --- | --- |
| `HEXISTS user:123 email` | Vérifier si le champ existe |
| `HDEL user:123 age city` | Supprimer des champs |
| `HINCRBY user:123 age 1` | Incrémenter un champ de hachage |
| `HINCRBYFLOAT user:123 balance 10.50` | Incrémenter par flottant |

### Balayage de Hachage : `HSCAN`

| Commande | Action |
| --- | --- |
| `HSCAN user:123 0` | Balayer les champs du hachage |
| `HSCAN user:123 0 MATCH "addr*" COUNT 10` | Balayer avec correspondance de motif |

## Opérations sur les Ensembles Ordonnés (Sorted Sets)

Les ensembles ordonnés combinent l'unicité des ensembles avec un classement basé sur des scores.

### Opérations de Base : `ZADD` / `ZRANGE`

| Commande | Action |
| --- | --- |
| `ZADD leaderboard 100 "player1" 200 "player2"` | Ajouter des membres avec des scores |
| `ZRANGE leaderboard 0 -1` | Obtenir les membres par rang (indexé à 0) |
| `ZRANGE leaderboard 0 -1 WITHSCORES` | Obtenir avec les scores |
| `ZRANGEBYSCORE leaderboard 100 200` | Obtenir par plage de score |

### Informations sur l'Ensemble Ordonné : `ZCARD` / `ZSCORE`

| Commande | Action |
| --- | --- |
| `ZCARD leaderboard` | Obtenir la taille de l'ensemble |
| `ZSCORE leaderboard "player1"` | Obtenir le score du membre |
| `ZRANK leaderboard "player1"` | Obtenir le rang du membre |
| `ZCOUNT leaderboard 100 200` | Compter les membres dans la plage de score |

### Modifications : `ZREM` / `ZINCRBY`

| Commande | Action |
| --- | --- |
| `ZREM leaderboard "player1"` | Supprimer des membres |
| `ZINCRBY leaderboard 10 "player2"` | Incrémenter le score du membre |
| `ZREMRANGEBYRANK leaderboard 0 2` | Supprimer par rang |
| `ZREMRANGEBYSCORE leaderboard 0 100` | Supprimer par score |

### Avancé : `ZUNIONSTORE` / `ZINTERSTORE`

| Commande | Action |
| --- | --- |
| `ZUNIONSTORE result 2 set1 set2` | Union des ensembles ordonnés |
| `ZINTERSTORE result 2 set1 set2 WEIGHTS 1 2` | Intersection avec des poids |
| `ZUNIONSTORE result 2 set1 set2 AGGREGATE MAX` | Avec fonction d'agrégation |

## Gestion des Clés

### Inspection des Clés : `KEYS` / `EXISTS`

<!-- quick: TYPE name -->

| Commande | Action |
| --- | --- |
| `KEYS *` | Obtenir toutes les clés (à utiliser avec prudence en production) |
| `KEYS user:*` | Clés avec motif |
| `KEYS *:profile` | Clés se terminant par un motif |
| `KEYS order:?` | Caractère générique pour un seul caractère |
| `EXISTS mykey` | Vérifier si la clé existe |

### Informations sur les Clés : `TYPE` / `TTL`

| Commande | Action |
| --- | --- |
| `TYPE mykey` | Obtenir le type de données de la clé |
| `TTL mykey` | Obtenir le temps de vie (secondes) |
| `PTTL mykey` | Obtenir le TTL en millisecondes |
| `PERSIST mykey` | Supprimer l'expiration |

### Opérations sur les Clés : `RENAME` / `DEL`

| Commande | Action |
| --- | --- |
| `RENAME oldkey newkey` | Renommer la clé |
| `RENAMENX oldkey newkey` | Renommer seulement si la nouvelle clé n'existe pas |
| `DEL key1 key2 key3` | Supprimer des clés |
| `MOVE mykey 1` | Déplacer la clé vers une base de données différente |

### Expiration : `EXPIRE` / `EXPIREAT`

<!-- quick: TTL name -->

| Commande | Action |
| --- | --- |
| `EXPIRE mykey 3600` | Définir l'expiration en secondes |
| `EXPIREAT mykey 1609459200` | Définir l'expiration à un horodatage spécifique |
| `PEXPIRE mykey 60000` | Définir l'expiration en millisecondes |

## Gestion des Bases de Données

### Sélection de Base de Données : `SELECT` / `FLUSHDB`

| Commande | Action |
| --- | --- |
| `SELECT 0` | Sélectionner la base de données (0-15 par défaut) |
| `FLUSHDB` | Vider la base de données actuelle |
| `FLUSHALL` | Vider toutes les bases de données |
| `DBSIZE` | Obtenir la taille de la base de données actuelle |

### Informations sur le Serveur : `INFO` / `PING`

| Commande | Action |
| --- | --- |
| `PING` | Tester la connexion au serveur |
| `INFO` | Obtenir les informations du serveur |
| `TIME` | Obtenir l'heure du serveur |

```redis
# Tester la connexion au serveur
PING
# Obtenir les informations du serveur
INFO
# Obtenir une section d'information spécifique
INFO memory
INFO replication
# Obtenir l'heure du serveur
TIME
```

### Persistance : `SAVE` / `BGSAVE`

| Commande | Action |
| --- | --- |
| `SAVE` | Sauvegarde synchrone (bloque le serveur) |
| `BGSAVE` | Sauvegarde en arrière-plan (non bloquante) |
| `LASTSAVE` | Obtenir l'heure de la dernière sauvegarde |
| `BGREWRITEAOF` | Réécrire le fichier AOF |

### Configuration : `CONFIG GET` / `CONFIG SET`

| Commande | Action |
| --- | --- |
| `CONFIG GET *` | Obtenir toute la configuration |
| `CONFIG GET maxmemory` | Obtenir une configuration spécifique |
| `CONFIG SET timeout 300` | Définir la configuration |
| `CONFIG RESETSTAT` | Réinitialiser les statistiques |

## Surveillance des Performances

### Surveillance en Temps Réel : `MONITOR` / `SLOWLOG`

| Commande | Action |
| --- | --- |
| `MONITOR` | Surveiller toutes les commandes en temps réel |
| `SLOWLOG GET 10` | Obtenir le journal des requêtes lentes |
| `SLOWLOG LEN` | Obtenir la longueur du journal lent |
| `SLOWLOG RESET` | Réinitialiser le journal lent |

### Analyse de la Mémoire : `MEMORY USAGE` / `MEMORY STATS`

| Commande | Action |
| --- | --- |
| `MEMORY USAGE mykey` | Obtenir l'utilisation de la mémoire d'une clé |
| `MEMORY STATS` | Obtenir les statistiques de mémoire |
| `MEMORY DOCTOR` | Obtenir le rapport du docteur de la mémoire |
| `MEMORY PURGE` | Purger la mémoire |

### Informations Client : `CLIENT LIST`

| Commande | Action |
| --- | --- |
| `CLIENT LIST` | Lister tous les clients |
| `CLIENT INFO` | Obtenir les informations du client |
| `CLIENT KILL ip:port` | Tuer la connexion client |
| `CLIENT SETNAME "my-app"` | Définir le nom du client |

### Étalonnage (Benchmarking) : `redis-benchmark`

| Commande | Action |
| --- | --- |
| `redis-benchmark` | Étalonnage de base |
| `redis-benchmark -t SET,GET -n 100000` | Opérations spécifiques |
| `redis-benchmark -d 1024 -t SET -n 10000` | Taille de charge utile personnalisée |

## Fonctionnalités Avancées

### Transactions : `MULTI` / `EXEC`

| Commande | Action |
| --- | --- |
| `EXEC` | Exécuter toutes les commandes |
| `DISCARD` | Annuler la transaction |
| `WATCH mykey` | Surveiller les clés pour les changements |

```redis
# Démarrer la transaction
MULTI
SET key1 "value1"
INCR counter
# Exécuter toutes les commandes
EXEC
# Annuler la transaction
DISCARD
# Surveiller les clés pour les changements
WATCH mykey
```

### Pub/Sub : `PUBLISH` / `SUBSCRIBE`

| Commande | Action |
| --- | --- |
| `SUBSCRIBE news sports` | S'abonner à un canal |
| `PUBLISH news "Breaking: Redis 7.0 released!"` | Publier un message |
| `PSUBSCRIBE news:*` | Abonnement par motif |
| `UNSUBSCRIBE news` | Se désabonner |

### Scripting Lua : `EVAL` / `SCRIPT`

| Commande | Action |
| --- | --- |
| `EVAL "return redis.call('SET', 'key', 'value')" 0` | Exécuter un script Lua |
| `SCRIPT LOAD "return redis.call('GET', KEYS[1])"` | Charger le script et obtenir le SHA |
| `EVALSHA sha1 1 mykey` | Exécuter par SHA |
| `SCRIPT EXISTS sha1` | Vérifier l'existence du script |

### Flux (Streams) : `XADD` / `XREAD`

| Commande | Action |
| --- | --- |
| `XADD mystream * field1 value1 field2 value2` | Ajouter une entrée au flux |
| `XREAD STREAMS mystream 0` | Lire depuis le flux |
| `XLEN mystream` | Obtenir la longueur du flux |
| `XGROUP CREATE mystream mygroup 0` | Créer un groupe de consommateurs |

## Aperçu des Types de Données

### Chaînes (Strings) : Le type le plus polyvalent

| Commande | Action |
| --- | --- |
| `SET greeting "Hello"` | Peut stocker du texte, des nombres, du JSON, des données binaires. Taille max : 512 Mo. Utiliser pour : mise en cache, compteurs, drapeaux (flags). |

```redis
SET user:123:name "John"
GET user:123:name
INCR page:views
```

### Listes (Lists) : Collections ordonnées

| Commande | Action |
| --- | --- |
| `LPUSH queue item` | Listes chaînées de chaînes. Utiliser pour : files d'attente, piles, flux d'activité, éléments récents. |

```redis
LPUSH queue:jobs "job1"
RPOP queue:jobs
LRANGE recent:posts 0 9
```

### Ensembles (Sets) : Collections uniques

| Commande | Action |
| --- | --- |
| `SADD tags redis` | Collections non ordonnées de chaînes uniques. Utiliser pour : étiquettes (tags), visiteurs uniques, relations. |

```redis
SADD post:123:tags "redis" "database"
SISMEMBER post:123:tags "redis"
SINTER user:123:friends user:456:friends
```

## Conseils de Configuration Redis

### Gestion de la Mémoire

| Commande | Action |
| --- | --- |
| `CONFIG SET maxmemory 2gb` | Définir la limite de mémoire |
| `CONFIG SET maxmemory-policy allkeys-lru` | Définir la politique d'éviction |
| `INFO memory` | Vérifier l'utilisation de la mémoire |

### Paramètres de Persistance

| Commande | Action |
| --- | --- |
| `CONFIG SET appendonly yes` | Activer AOF |
| `CONFIG SET save "900 1 300 10 60 10000"` | Définir les intervalles de sauvegarde |
| `CONFIG SET auto-aof-rewrite-percentage 100` | Paramètres de réécriture AOF |

### Paramètres de Sécurité

| Commande | Action |
| --- | --- |
| `CONFIG SET requirepass mypassword` | Définir le mot de passe |
| `AUTH mypassword` | Authentification |
| `CONFIG SET rename-command FLUSHALL ""` | Désactiver les commandes dangereuses |
| `CONFIG SET timeout 300` | Définir le délai d'attente |
| `CONFIG SET tcp-keepalive 60` | Maintien de la connexion TCP |
| `CONFIG SET maxclients 10000` | Clients maximum |

### Optimisation des Performances

| Commande | Action |
| --- | --- |
| `INFO memory` | Optimiser Redis pour de meilleures performances. |

```redis
# Activer le pipelining pour plusieurs commandes
# Utiliser le pool de connexions
# Configurer la politique maxmemory appropriée
# Surveiller régulièrement les requêtes lentes
# Utiliser les structures de données appropriées pour les cas d'utilisation
```

## Liens Pertinents

- [Feuille de triche Bases de données](./database.md)
- [Feuille de triche MySQL](./mysql.md)
- [Feuille de triche PostgreSQL](./postgresql.md)
- [Feuille de triche MongoDB](./mongodb.md)
- [Feuille de triche SQLite](./sqlite.md)
- [Feuille de triche Python](https://labex.io/pythoncheatsheet/fr)
- [Feuille de triche JavaScript](./javascript.md)
- [Feuille de triche DevOps](./devops.md)
