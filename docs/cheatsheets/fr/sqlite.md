---
reference: syntax
title: 'Fiche de Référence SQLite | LabEx'
description: 'Apprenez SQLite avec cette fiche de référence complète. Référence rapide pour la syntaxe SQL SQLite, les transactions, les déclencheurs, les vues et la gestion de bases de données légères pour applications.'
pdfUrl: '/cheatsheets/pdf/sqlite-cheatsheet.pdf'
---

# Feuille de triche SQLite

> [Apprenez SQLite avec des Labs Pratiques](https://labex.io/fr/learn/sqlite)
>
> Apprenez la gestion de bases de données SQLite grâce à des laboratoires pratiques et des scénarios du monde réel. LabEx propose des cours complets sur SQLite couvrant les opérations SQL essentielles, la manipulation de données, l'optimisation des requêtes, la conception de bases de données et le réglage des performances. Maîtrisez le développement de bases de données légères et la gestion efficace des données.

## Création de Base de Données et Connexion

### Créer une Base de Données : `sqlite3 database.db`

| Action | Syntaxe |
| --- | --- |
| Créer ou ouvrir une base de données | `sqlite3 mydata.db` |
| Créer une base de données en mémoire (temporaire) | `sqlite3 :memory:` |
| Créer une base de données avec une commande | `.open mydata.db` |
| Afficher toutes les bases de données | `.databases` |
| Afficher le schéma de toutes les tables | `.schema` |
| Afficher la liste des tables | `.tables` |
| Quitter SQLite | `.exit` |
| Commande de sortie alternative | `.quit` |

### Informations sur la Base de Données : `.databases`

<!-- quick: .databases -->

| Action | Syntaxe |
| --- | --- |
| Attacher une autre base de données | `ATTACH DATABASE 'backup.db' AS backup;` |
| Interroger la base de données attachée | `SELECT * FROM backup.users;` |
| Détacher la base de données | `DETACH DATABASE backup;` |

### Quitter SQLite : `.exit` ou `.quit`

| Action | Syntaxe |
| --- | --- |
| Fermer l'interface en ligne de commande SQLite. | `.quit` |

```bash
.exit
.quit
```

### Sauvegarde de la Base de Données : `.backup`

| Action | Syntaxe |
| --- | --- |
| Sauvegarde vers un fichier | `.backup backup.db` |
| Restaurer à partir de la sauvegarde | `.restore backup.db` |
| Importer un script SQL | `.read backup.sql` |

```bash
# Sauvegarde vers un fichier
.backup backup.db
# Restaurer à partir de la sauvegarde
.restore backup.db
# Exporter vers un fichier SQL
.output backup.sql
.dump
# Importer un script SQL
.read backup.sql
```

## Création de Table et Schéma

### Créer une Table : `CREATE TABLE`

| Action | Syntaxe |
| --- | --- |
| Créer une nouvelle table dans la base de données avec des colonnes et des contraintes. | `CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);` |

```sql
-- Création de table de base
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE,
    age INTEGER,
    created_date DATE DEFAULT CURRENT_TIMESTAMP
);

-- Table avec clé étrangère
CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    user_id INTEGER,
    amount REAL,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
```

:::quiz sqlite-create-table-1
Que fait `INTEGER PRIMARY KEY AUTOINCREMENT` dans SQLite ?

- [x] Crée une clé primaire entière à incrémentation automatique
- [ ] Crée une clé primaire de type texte
- [ ] Crée une contrainte de clé étrangère
- [ ] Crée un index unique

`INTEGER PRIMARY KEY AUTOINCREMENT` crée une colonne entière qui s'incrémente automatiquement pour chaque nouvelle ligne et sert de clé primaire. Cela garantit que chaque ligne possède un identifiant unique.
:::

### Types de Données : `INTEGER`, `TEXT`, `REAL`, `BLOB`

| Action | Syntaxe |
| --- | --- |
| SQLite utilise le typage dynamique avec des classes de stockage pour un stockage de données flexible. | `SELECT typeof(42), typeof('text');` |

```sql
-- Types de données courants
CREATE TABLE products (
    id INTEGER,           -- Nombres entiers
    name TEXT,           -- Chaînes de caractères
    price REAL,          -- Nombres à virgule flottante
    image BLOB,          -- Données binaires
    active BOOLEAN,      -- Booléen (stocké comme INTEGER)
    created_at DATETIME  -- Date et heure
);
```

### Contraintes : `PRIMARY KEY`, `NOT NULL`, `UNIQUE`

| Action | Syntaxe |
| --- | --- |
| Définir des contraintes pour garantir l'intégrité des données et les relations entre les tables. | `CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL);` |

```sql
CREATE TABLE employees (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    department TEXT NOT NULL,
    salary REAL CHECK(salary > 0),
    manager_id INTEGER REFERENCES employees(id)
);
```

## Insertion et Modification des Données

### Insérer des Données : `INSERT INTO`

| Action | Syntaxe |
| --- | --- |
| Insérer un enregistrement unique | `INSERT INTO users (name, email, age) VALUES ('John Doe', 'john@email.com', 30);` |
| Insérer avec toutes les colonnes | `INSERT INTO users VALUES (NULL, 'Alice Brown', 'alice@email.com', 28, datetime('now'));` |

```sql
-- Insérer un enregistrement unique
INSERT INTO users (name, email, age)
VALUES ('John Doe', 'john@email.com', 30);

-- Insérer plusieurs enregistrements
INSERT INTO users (name, email, age) VALUES
    ('Jane Smith', 'jane@email.com', 25),
    ('Bob Wilson', 'bob@email.com', 35);

-- Insérer avec toutes les colonnes
INSERT INTO users VALUES
    (NULL, 'Alice Brown', 'alice@email.com', 28, datetime('now'));
```

### Mettre à Jour les Données : `UPDATE SET`

| Action | Syntaxe |
| --- | --- |
| Mettre à jour une seule colonne | `UPDATE users SET age = 31 WHERE name = 'John Doe';` |
| Mettre à jour plusieurs colonnes | `UPDATE users SET email = 'newemail@example.com', age = age + 1 WHERE id = 1;` |
| Mettre à jour avec sous-requête | `UPDATE products SET price = price * 1.1 WHERE category = 'Electronics';` |

:::quiz sqlite-update-1
Que se passe-t-il si vous oubliez la clause WHERE dans une instruction UPDATE ?

- [ ] La mise à jour échoue
- [ ] Seule la première ligne est mise à jour
- [ ] Rien ne se passe
- [x] Toutes les lignes de la table sont mises à jour

Sans clause WHERE, l'instruction UPDATE modifiera toutes les lignes de la table. Utilisez toujours WHERE pour spécifier quelles lignes doivent être mises à jour afin d'éviter de modifier accidentellement des données non désirées.
:::

### Supprimer des Données : `DELETE FROM`

| Action | Syntaxe |
| --- | --- |
| Supprimer tous les enregistrements (conserver la structure de la table) | `DELETE FROM users;` |
| Supprimer avec sous-requête | `DELETE FROM orders WHERE user_id IN (SELECT id FROM users WHERE active = 0);` |

```sql
-- Supprimer des enregistrements spécifiques
DELETE FROM users WHERE age < 18;

-- Supprimer tous les enregistrements (conserver la structure de la table)
DELETE FROM users;

-- Supprimer avec sous-requête
DELETE FROM orders
WHERE user_id IN (SELECT id FROM users WHERE active = 0);
```

### Upsert : `INSERT OR REPLACE`

| Action | Syntaxe |
| --- | --- |
| Insérer ou remplacer en cas de conflit | `INSERT OR REPLACE INTO users (id, name, email) VALUES (1, 'Updated Name', 'updated@email.com');` |
| Insérer ou ignorer les doublons | `INSERT OR IGNORE INTO users (name, email) VALUES ('Duplicate', 'existing@email.com');` |

:::quiz sqlite-upsert-1
Quelle est la différence entre `INSERT OR REPLACE` et `INSERT OR IGNORE` ?

- [x] REPLACE met à jour les lignes existantes, IGNORE ignore les doublons
- [ ] Il n'y a pas de différence
- [ ] REPLACE supprime la ligne, IGNORE la met à jour
- [ ] REPLACE fonctionne avec les tables, IGNORE fonctionne avec les vues

`INSERT OR REPLACE` remplacera une ligne existante en cas de conflit (par exemple, clé primaire en double). `INSERT OR IGNORE` ignorera simplement l'insertion en cas de conflit, laissant la ligne existante inchangée.
:::

## Requêtes et Sélection de Données

### Requêtes de Base : `SELECT`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| Action | Syntaxe |
| --- | --- |
| Sélectionner toutes les colonnes | `SELECT * FROM users;` |
| Sélectionner des colonnes spécifiques | `SELECT name, email FROM users;` |
| Sélectionner avec alias | `SELECT name AS full_name, age AS years_old FROM users;` |
| Sélectionner des valeurs uniques | `SELECT DISTINCT department FROM employees;` |

:::quiz sqlite-select-1
Que fait `SELECT DISTINCT` ?

- [ ] Sélectionne toutes les lignes
- [x] Retourne uniquement les valeurs uniques, supprimant les doublons
- [ ] Sélectionne uniquement la première ligne
- [ ] Ordonne les résultats

`SELECT DISTINCT` élimine les lignes dupliquées de l'ensemble de résultats, ne retournant que les valeurs uniques. Ceci est utile lorsque vous souhaitez voir toutes les valeurs uniques d'une colonne.
:::

### Filtrage : `WHERE`

| Action | Syntaxe |
| --- | --- |
| Filtrer les lignes en utilisant diverses conditions et opérateurs de comparaison. | `SELECT * FROM users WHERE age >= 18;` |

```sql
-- Conditions simples
SELECT * FROM users WHERE age > 25;
SELECT * FROM users WHERE name = 'John Doe';

-- Conditions multiples
SELECT * FROM users WHERE age > 18 AND age < 65;
SELECT * FROM users WHERE department = 'IT' OR salary > 50000;

-- Correspondance de motifs
SELECT * FROM users WHERE email LIKE '%@gmail.com';
SELECT * FROM users WHERE name GLOB 'J*';
```

### Tri et Limitation : `ORDER BY` / `LIMIT`

| Action | Syntaxe |
| --- | --- |
| Trier par ordre croissant (par défaut) | `SELECT * FROM users ORDER BY age;` |
| Trier par ordre décroissant | `SELECT * FROM users ORDER BY age DESC;` |
| Colonnes de tri multiples | `SELECT * FROM users ORDER BY department, salary DESC;` |
| Limiter les résultats | `SELECT * FROM users LIMIT 10;` |
| Limiter avec décalage (pagination) | `SELECT * FROM users LIMIT 10 OFFSET 20;` |

### Fonctions d'Agrégation : `COUNT`, `SUM`, `AVG`

<!-- quick: SELECT COUNT(*) FROM users; -->

| Action | Syntaxe |
| --- | --- |
| Somme et moyenne | `SELECT SUM(salary), AVG(salary) FROM employees;` |
| Valeurs min et max | `SELECT MIN(age), MAX(age) FROM users;` |

```sql
-- Compter les enregistrements
SELECT COUNT(*) FROM users;
SELECT COUNT(DISTINCT department) FROM employees;

-- Somme et moyenne
SELECT SUM(salary), AVG(salary) FROM employees;

-- Valeurs min et max
SELECT MIN(age), MAX(age) FROM users;
```

## Requêtes Avancées

### Regroupement : `GROUP BY` / `HAVING`

| Action | Syntaxe |
| --- | --- |
| Grouper par une seule colonne | `SELECT department, COUNT(*) FROM employees GROUP BY department;` |
| Grouper par plusieurs colonnes | `SELECT department, job_title, AVG(salary) FROM employees GROUP BY department, job_title;` |
| Filtrer les groupes avec HAVING | `SELECT department, AVG(salary) as avg_salary FROM employees GROUP BY department HAVING avg_salary > 60000;` |

### Sous-requêtes

| Action | Syntaxe |
| --- | --- |
| Sous-requête dans la clause WHERE | `SELECT name FROM users WHERE age > (SELECT AVG(age) FROM users);` |
| Sous-requête EXISTS | `SELECT * FROM users u WHERE EXISTS ( SELECT 1 FROM orders o WHERE o.user_id = u.id );` |

```sql
-- Sous-requête dans la clause WHERE
SELECT name FROM users
WHERE age > (SELECT AVG(age) FROM users);

-- Sous-requête dans la clause FROM
SELECT dept, avg_salary FROM (
    SELECT department as dept, AVG(salary) as avg_salary
    FROM employees
    GROUP BY department
) WHERE avg_salary > 50000;

-- Sous-requête EXISTS
SELECT * FROM users u
WHERE EXISTS (
    SELECT 1 FROM orders o WHERE o.user_id = u.id
);
```

### Jointures : `INNER`, `LEFT`, `RIGHT`

| Action | Syntaxe |
| --- | --- |
| Combiner des données provenant de plusieurs tables en utilisant différents types de jointures pour des requêtes relationnelles. | `SELECT u.name, o.id FROM users u JOIN orders o ON o.user_id = u.id;` |

```sql
-- Jointure interne (Inner join)
SELECT u.name, o.amount
FROM users u
INNER JOIN orders o ON u.id = o.user_id;

-- Jointure gauche (Left join) (afficher tous les utilisateurs)
SELECT u.name, COUNT(o.id) as order_count
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
GROUP BY u.id, u.name;

-- Jointure réflexive (Self join)
SELECT e1.name as employee, e2.name as manager
FROM employees e1
LEFT JOIN employees e2 ON e1.manager_id = e2.id;
```

### Opérations d'Ensemble : `UNION` / `INTERSECT`

| Action | Syntaxe |
| --- | --- |
| Union (combiner les résultats) | `SELECT name FROM customers UNION SELECT name FROM suppliers;` |
| Intersect (résultats communs) | `SELECT email FROM users INTERSECT SELECT email FROM newsletter_subscribers;` |
| Except (différence) | `SELECT email FROM users EXCEPT SELECT email FROM unsubscribed;` |

## Index et Performances

### Créer des Index : `CREATE INDEX`

| Action | Syntaxe |
| --- | --- |
| Index sur une seule colonne | `CREATE INDEX idx_user_email ON users(email);` |
| Index multi-colonnes | `CREATE INDEX idx_order_user_date ON orders(user_id, order_date);` |
| Index unique | `CREATE UNIQUE INDEX idx_product_sku ON products(sku);` |
| Index partiel (avec condition) | `CREATE INDEX idx_active_users ON users(name) WHERE active = 1;` |

### Analyse de Requête : `EXPLAIN QUERY PLAN`

| Action | Syntaxe |
| --- | --- |
| Analyser la performance de la requête | `EXPLAIN QUERY PLAN SELECT * FROM users WHERE email = 'test@example.com';` |
| Vérifier si l'index est utilisé | `EXPLAIN QUERY PLAN SELECT * FROM orders WHERE user_id = 123;` |

### Optimisation de la Base de Données : `VACUUM` / `ANALYZE`

| Action | Syntaxe |
| --- | --- |
| Reconstruire la base de données pour récupérer de l'espace | `VACUUM;` |
| Mettre à jour les statistiques des index | `ANALYZE;` |
| Vérifier l'intégrité de la base de données | `PRAGMA integrity_check;` |

### Paramètres de Performance : `PRAGMA`

| Action | Syntaxe |
| --- | --- |
| Définir le mode journal pour de meilleures performances | `PRAGMA journal_mode = WAL;` |
| Définir le mode synchrone | `PRAGMA synchronous = NORMAL;` |
| Activer les contraintes de clé étrangère | `PRAGMA foreign_keys = ON;` |
| Définir la taille du cache (en pages) | `PRAGMA cache_size = 10000;` |

## Vues et Déclencheurs

### Vues : `CREATE VIEW`

| Action | Syntaxe |
| --- | --- |
| Créer une vue simple | `CREATE VIEW active_users AS SELECT id, name, email FROM users WHERE active = 1;` |
| Interroger une vue | `SELECT * FROM active_users WHERE name LIKE 'J%';` |
| Supprimer une vue | `DROP VIEW IF EXISTS order_summary;` |

```sql
-- Créer une vue simple
CREATE VIEW active_users AS
SELECT id, name, email
FROM users
WHERE active = 1;

-- Vue complexe avec jointures
CREATE VIEW order_summary AS
SELECT
    u.name,
    COUNT(o.id) as total_orders,
    SUM(o.amount) as total_spent
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
GROUP BY u.id, u.name;

-- Interroger une vue
SELECT * FROM active_users WHERE name LIKE 'J%';

-- Supprimer une vue
DROP VIEW IF EXISTS order_summary;
```

### Utilisation des Vues

| Action | Syntaxe |
| --- | --- |
| Interroger les vues comme des tables régulières pour simplifier l'accès aux données. | `CREATE VIEW names AS SELECT name FROM users;` |

```sql
SELECT * FROM active_users;
SELECT * FROM order_summary WHERE total_spent > 1000;
```

### Déclencheurs : `CREATE TRIGGER`

| Action | Syntaxe |
| --- | --- |
| Exécuter automatiquement du code en réponse à des événements de base de données. | `SELECT name FROM sqlite_schema WHERE type = 'trigger';` |

```sql
-- Déclencheur sur INSERT
CREATE TRIGGER update_user_count
AFTER INSERT ON users
BEGIN
    UPDATE stats SET user_count = user_count + 1;
END;

-- Déclencheur sur UPDATE
CREATE TRIGGER log_salary_changes
AFTER UPDATE OF salary ON employees
BEGIN
    INSERT INTO audit_log (table_name, action, old_value, new_value)
    VALUES ('employees', 'salary_update', OLD.salary, NEW.salary);
END;

-- Supprimer un déclencheur
DROP TRIGGER IF EXISTS update_user_count;
```

## Types de Données et Fonctions

### Fonctions de Date et Heure

<!-- quick: SELECT date('now'); -->

| Action | Syntaxe |
| --- | --- |
| Gérer les opérations de date et d'heure avec les fonctions intégrées de SQLite. | `SELECT date('now');` |

```sql
-- Date/heure actuelles
SELECT datetime('now');
SELECT date('now');
SELECT time('now');

-- Arithmétique des dates
SELECT date('now', '+1 day');
SELECT datetime('now', '-1 hour');
SELECT date('now', 'start of month');

-- Formater les dates
SELECT strftime('%Y-%m-%d %H:%M', 'now');
SELECT strftime('%w', 'now'); -- jour de la semaine
```

### Fonctions de Chaîne

| Action | Syntaxe |
| --- | --- |
| Manipuler des données textuelles avec diverses opérations sur les chaînes. | `SELECT upper(name) FROM users;` |

```sql
-- Manipulation de chaînes
SELECT upper(name) FROM users;
SELECT lower(email) FROM users;
SELECT length(name) FROM users;
SELECT substr(name, 1, 3) FROM users;

-- Concaténation de chaînes
SELECT name || ' - ' || email as display FROM users;
SELECT printf('%s (%d)', name, age) FROM users;

-- Remplacement de chaîne
SELECT replace(phone, '-', '') FROM users;
```

### Fonctions Numériques

| Action | Syntaxe |
| --- | --- |
| Effectuer des opérations mathématiques et des calculs. | `SELECT round(3.14159, 2);` |

```sql
-- Fonctions mathématiques
SELECT abs(-15);
SELECT round(price, 2) FROM products;
SELECT random(); -- nombre aléatoire

-- Agrégation avec mathématiques
SELECT department, round(AVG(salary), 2) as avg_salary
FROM employees
GROUP BY department;
```

### Logique Conditionnelle : `CASE`

| Action | Syntaxe |
| --- | --- |
| Implémenter une logique conditionnelle dans les requêtes SQL. | `SELECT coalesce(name, 'Guest') FROM users;` |

```sql
-- Instruction CASE simple
SELECT name,
    CASE
        WHEN age < 18 THEN 'Minor'
        WHEN age < 65 THEN 'Adult'
        ELSE 'Senior'
    END as age_category
FROM users;

-- CASE dans la clause WHERE
SELECT * FROM products
WHERE CASE WHEN category = 'Electronics' THEN price < 1000
          ELSE price < 100 END;
```

## Transactions et Concurrence

### Contrôle des Transactions

| Action | Syntaxe |
| --- | --- |
| Les transactions SQLite sont entièrement conformes ACID pour des opérations de données fiables. | `BEGIN TRANSACTION;` |

```sql
-- Transaction de base
BEGIN TRANSACTION;
INSERT INTO users (name, email) VALUES ('Test User', 'test@example.com');
UPDATE users SET age = 25 WHERE name = 'Test User';
COMMIT;

-- Transaction avec annulation (rollback)
BEGIN;
DELETE FROM orders WHERE amount < 10;
-- Vérifier les résultats, annuler si nécessaire
ROLLBACK;

-- Points de sauvegarde pour les transactions imbriquées
BEGIN;
SAVEPOINT sp1;
INSERT INTO products (name) VALUES ('Product A');
ROLLBACK TO sp1;
COMMIT;
```

### Verrouillage et Concurrence

| Action | Syntaxe |
| --- | --- |
| Vérifier l'état du verrouillage | `PRAGMA locking_mode;` |
| Définir le mode WAL pour une meilleure concurrence | `PRAGMA journal_mode = WAL;` |
| Délai d'attente en cas d'occupation pour les verrous | `PRAGMA busy_timeout = 5000;` |
| Vérifier les connexions de base de données actuelles | `.databases` |

## Outils en Ligne de Commande SQLite

### Commandes de Base de Données : `.help`

<!-- quick: .tables -->

| Action | Syntaxe |
| --- | --- |
| Afficher toutes les commandes disponibles | `.help` |
| Afficher les paramètres actuels | `.show` |

```bash
# Afficher toutes les commandes disponibles
.help
# Afficher les paramètres actuels
.show
# Définir le format de sortie
.mode csv
.headers on
```

### Importation/Exportation : `.import` / `.export`

| Action | Syntaxe |
| --- | --- |
| Transférer des données entre SQLite et des fichiers externes dans divers formats. | `.import --csv data.csv users` |

```bash
# Importer un fichier CSV
.mode csv
.import data.csv users

# Exporter vers CSV
.headers on
.mode csv
.output users.csv
SELECT * FROM users;
```

### Gestion du Schéma : `.schema` / `.tables`

<!-- quick: .schema users -->

| Action | Syntaxe |
| --- | --- |
| Afficher toutes les tables | `.tables` |
| Afficher le schéma pour une table spécifique | `.schema users` |
| Afficher tous les schémas | `.schema` |

```bash
# Afficher toutes les tables
.tables
# Afficher le schéma pour une table spécifique
.schema users
# Afficher tous les schémas
.schema
# Afficher les informations de la table
.mode column
.headers on
PRAGMA table_info(users);
```

### Formatage de la Sortie : `.mode`

| Action | Syntaxe |
| --- | --- |
| Définir la largeur des colonnes | `.width 10 15 20` |
| Lire le SQL à partir d'un fichier | `.read script.sql` |
| Changer de fichier de base de données | `.open another_database.db` |

```bash
# Différents modes de sortie
.mode csv        # Valeurs séparées par des virgules
.mode column     # Colonnes alignées
.mode html       # Format de table HTML
.mode json       # Format JSON
.mode list       # Format liste
.mode table      # Format tableau (par défaut)

# Définir la largeur des colonnes
.width 10 15 20

# Enregistrer la sortie dans un fichier
.output results.txt
SELECT * FROM users;
.output stdout

# Lire le SQL à partir d'un fichier
.read script.sql

# Changer de fichier de base de données
.open another_database.db
```

## Configuration et Paramètres

### Paramètres de Base de Données : `PRAGMA`

| Action | Syntaxe |
| --- | --- |
| Activer les contraintes de clé étrangère | `PRAGMA foreign_keys = ON;` |
| Définir le mode de suppression sécurisée | `PRAGMA secure_delete = ON;` |
| Vérifier les contraintes | `PRAGMA foreign_key_check;` |

```sql
-- Informations sur la base de données
PRAGMA database_list;
PRAGMA table_info(users);
PRAGMA foreign_key_list(orders);

-- Paramètres de performance
PRAGMA cache_size = 10000;
PRAGMA temp_store = memory;
PRAGMA mmap_size = 268435456;

-- Activer les contraintes de clé étrangère
PRAGMA foreign_keys = ON;

-- Définir le mode de suppression sécurisée
PRAGMA secure_delete = ON;

-- Vérifier les contraintes
PRAGMA foreign_key_check;
```

### Paramètres de Sécurité

| Action | Syntaxe |
| --- | --- |
| Activer les contraintes de clé étrangère | `PRAGMA foreign_keys = ON;` |
| Mode de suppression sécurisée | `PRAGMA secure_delete = ON;` |
| Vérifier l'intégrité | `PRAGMA integrity_check;` |

## Installation et Configuration

### Téléchargement et Installation

| Action | Syntaxe |
| --- | --- |
| Ubuntu/Debian | `sudo apt-get install sqlite3` |
| macOS avec Homebrew | `brew install sqlite` |
| Vérifier l'installation | `sqlite3 --version` |

```bash
# Télécharger depuis sqlite.org
# Pour Windows : sqlite-tools-win32-x86-*.zip
# Pour Linux/Mac : Utiliser le gestionnaire de paquets

# Ubuntu/Debian
sudo apt-get install sqlite3

# macOS avec Homebrew
brew install sqlite

# Vérifier l'installation
sqlite3 --version
```

### Créer Votre Première Base de Données

| Action | Syntaxe |
| --- | --- |
| Créer des fichiers de base de données SQLite et commencer à travailler avec des données en utilisant des commandes simples. | `sqlite3 myapp.db` |

```bash
# Créer une nouvelle base de données
sqlite3 myapp.db

# Créer une table et ajouter des données
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE
);

INSERT INTO users (name, email)
VALUES ('John Doe', 'john@example.com');
```

### Intégration des Langages de Programmation

| Action | Syntaxe |
| --- | --- |
| Utiliser SQLite avec divers langages de programmation via des bibliothèques intégrées ou tierces. | `sqlite3.connect("myapp.db")` |

```python
# Python (module sqlite3 intégré)
import sqlite3
conn = sqlite3.connect('mydb.db')
cursor = conn.cursor()
cursor.execute('SELECT * FROM users')
```

```javascript
// Node.js (nécessite le paquet sqlite3)
const sqlite3 = require('sqlite3')
const db = new sqlite3.Database('mydb.db')
db.all('SELECT * FROM users', (err, rows) => {
  console.log(rows)
})
```

```php
// PHP (PDO SQLite intégré)
$pdo = new PDO('sqlite:mydb.db');
$stmt = $pdo->query('SELECT * FROM users');
```

## Liens Pertinents

- [Feuille de triche Base de Données](./database.md)
- [Feuille de triche MySQL](./mysql.md)
- [Feuille de triche PostgreSQL](./postgresql.md)
- [Feuille de triche MongoDB](./mongodb.md)
- [Feuille de triche Redis](./redis.md)
- [Feuille de triche Python](https://labex.io/pythoncheatsheet/fr)
- [Feuille de triche JavaScript](./javascript.md)
- [Feuille de triche DevOps](./devops.md)
