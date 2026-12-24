---
reference: syntax
title: 'SQLite Spickzettel | LabEx'
description: 'Lernen Sie SQLite-Datenbanken mit diesem umfassenden Spickzettel. Schnelle Referenz für SQLite SQL-Syntax, Transaktionen, Trigger, Views und leichtgewichtige Datenbankverwaltung für Anwendungen.'
pdfUrl: '/cheatsheets/pdf/sqlite-cheatsheet.pdf'
---

# SQLite Spickzettel

> [Lernen Sie SQLite mit praktischen Übungen](https://labex.io/de/learn/sqlite)
>
> Lernen Sie das SQLite-Datenbankmanagement durch praktische Übungen und reale Szenarien. LabEx bietet umfassende SQLite-Kurse, die wesentliche SQL-Operationen, Datenmanipulation, Abfrageoptimierung, Datenbankdesign und Leistungsabstimmung abdecken. Meistern Sie die Entwicklung von leichtgewichtigen Datenbanken und effizientes Datenmanagement.

## Datenbankerstellung & Verbindung

### Datenbank erstellen: `sqlite3 database.db`

| Aufgabe | Syntax |
| --- | --- |
| Datenbank erstellen oder öffnen | `sqlite3 mydata.db` |
| Im-Speicher-Datenbank erstellen (temporär) | `sqlite3 :memory:` |
| Datenbank mit Befehl erstellen | `.open mydata.db` |
| Alle Datenbanken anzeigen | `.databases` |
| Schema aller Tabellen anzeigen | `.schema` |
| Tabellenliste anzeigen | `.tables` |
| SQLite beenden | `.exit` |
| Alternativer Beendigungsbefehl | `.quit` |

### Datenbankinformationen: `.databases`

<!-- quick: .databases -->

| Aufgabe | Syntax |
| --- | --- |
| Eine weitere Datenbank anhängen | `ATTACH DATABASE 'backup.db' AS backup;` |
| Aus angehängter Datenbank abfragen | `SELECT * FROM backup.users;` |
| Datenbank trennen | `DETACH DATABASE backup;` |

### SQLite beenden: `.exit` oder `.quit`

| Aufgabe | Syntax |
| --- | --- |
| Schließt die SQLite-Kommandozeilenschnittstelle. | `.quit` |

```bash
.exit
.quit
```

### Datenbank sichern: `.backup`

| Aufgabe | Syntax |
| --- | --- |
| Sicherung in Datei | `.backup backup.db` |
| Aus Sicherung wiederherstellen | `.restore backup.db` |
| SQL-Skript importieren | `.read backup.sql` |

```bash
# Sicherung in Datei
.backup backup.db
# Aus Sicherung wiederherstellen
.restore backup.db
# In SQL-Datei exportieren
.output backup.sql
.dump
# SQL-Skript importieren
.read backup.sql
```

## Tabellenerstellung & Schema

### Tabelle erstellen: `CREATE TABLE`

| Aufgabe | Syntax |
| --- | --- |
| Erstellt eine neue Tabelle in der Datenbank mit Spalten und Einschränkungen. | `CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);` |

```sql
-- Grundlegende Tabellenerstellung
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE,
    age INTEGER,
    created_date DATE DEFAULT CURRENT_TIMESTAMP
);

-- Tabelle mit Fremdschlüssel
CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    user_id INTEGER,
    amount REAL,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
```

:::quiz sqlite-create-table-1
Was bewirkt `INTEGER PRIMARY KEY AUTOINCREMENT` in SQLite?

- [x] Erstellt einen automatisch inkrementierenden Integer-Primärschlüssel
- [ ] Erstellt einen Text-Primärschlüssel
- [ ] Erstellt eine Fremdschlüsseleinschränkung
- [ ] Erstellt einen eindeutigen Index

`INTEGER PRIMARY KEY AUTOINCREMENT` erstellt eine Integer-Spalte, die für jede neue Zeile automatisch hochgezählt wird und als Primärschlüssel dient. Dies stellt sicher, dass jede Zeile eine eindeutige Kennung hat.
:::

### Datentypen: `INTEGER`, `TEXT`, `REAL`, `BLOB`

| Aufgabe | Syntax |
| --- | --- |
| SQLite verwendet dynamische Typisierung mit Speicherkategorien für flexible Datenspeicherung. | `SELECT typeof(42), typeof('text');` |

```sql
-- Häufige Datentypen
CREATE TABLE products (
    id INTEGER,           -- Ganze Zahlen
    name TEXT,           -- Textzeichenketten
    price REAL,          -- Gleitkommazahlen
    image BLOB,          -- Binärdaten
    active BOOLEAN,      -- Boolean (als INTEGER gespeichert)
    created_at DATETIME  -- Datum und Uhrzeit
);
```

### Einschränkungen: `PRIMARY KEY`, `NOT NULL`, `UNIQUE`

| Aufgabe | Syntax |
| --- | --- |
| Definieren Sie Einschränkungen, um die Datenintegrität und Tabellenbeziehungen zu gewährleisten. | `CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL);` |

```sql
CREATE TABLE employees (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    department TEXT NOT NULL,
    salary REAL CHECK(salary > 0),
    manager_id INTEGER REFERENCES employees(id)
);
```

## Dateneinfügung & -änderung

### Daten einfügen: `INSERT INTO`

| Aufgabe | Syntax |
| --- | --- |
| Einzelnen Datensatz einfügen | `INSERT INTO users (name, email, age) VALUES ('John Doe', 'john@email.com', 30);` |
| Mit allen Spalten einfügen | `INSERT INTO users VALUES (NULL, 'Alice Brown', 'alice@email.com', 28, datetime('now'));` |

```sql
-- Einzelnen Datensatz einfügen
INSERT INTO users (name, email, age)
VALUES ('John Doe', 'john@email.com', 30);

-- Mehrere Datensätze einfügen
INSERT INTO users (name, email, age) VALUES
    ('Jane Smith', 'jane@email.com', 25),
    ('Bob Wilson', 'bob@email.com', 35);

-- Mit allen Spalten einfügen
INSERT INTO users VALUES
    (NULL, 'Alice Brown', 'alice@email.com', 28, datetime('now'));
```

### Daten aktualisieren: `UPDATE SET`

| Aufgabe | Syntax |
| --- | --- |
| Einzelne Spalte aktualisieren | `UPDATE users SET age = 31 WHERE name = 'John Doe';` |
| Mehrere Spalten aktualisieren | `UPDATE users SET email = 'newemail@example.com', age = age + 1 WHERE id = 1;` |
| Mit Unterabfrage aktualisieren | `UPDATE products SET price = price * 1.1 WHERE category = 'Electronics';` |

:::quiz sqlite-update-1
Was passiert, wenn Sie die WHERE-Klausel in einer UPDATE-Anweisung vergessen?

- [ ] Das Update schlägt fehl
- [ ] Nur die erste Zeile wird aktualisiert
- [ ] Es passiert nichts
- [x] Alle Zeilen in der Tabelle werden aktualisiert

Ohne eine WHERE-Klausel aktualisiert die UPDATE-Anweisung alle Zeilen in der Tabelle. Verwenden Sie immer WHERE, um anzugeben, welche Zeilen aktualisiert werden sollen, um versehentliche Änderungen an unbeabsichtigten Daten zu vermeiden.
:::

### Daten löschen: `DELETE FROM`

| Aufgabe | Syntax |
| --- | --- |
| Alle Datensätze löschen (Tabellenstruktur beibehalten) | `DELETE FROM users;` |
| Mit Unterabfrage löschen | `DELETE FROM orders WHERE user_id IN (SELECT id FROM users WHERE active = 0);` |

```sql
-- Spezifische Datensätze löschen
DELETE FROM users WHERE age < 18;

-- Alle Datensätze löschen (Tabellenstruktur beibehalten)
DELETE FROM users;

-- Mit Unterabfrage löschen
DELETE FROM orders
WHERE user_id IN (SELECT id FROM users WHERE active = 0);
```

### Upsert: `INSERT OR REPLACE`

| Aufgabe | Syntax |
| --- | --- |
| Einfügen oder ersetzen bei Konflikt | `INSERT OR REPLACE INTO users (id, name, email) VALUES (1, 'Updated Name', 'updated@email.com');` |
| Bei Duplikaten ignorieren | `INSERT OR IGNORE INTO users (name, email) VALUES ('Duplicate', 'existing@email.com');` |

:::quiz sqlite-upsert-1
Was ist der Unterschied zwischen `INSERT OR REPLACE` und `INSERT OR IGNORE`?

- [x] REPLACE aktualisiert bestehende Zeilen, IGNORE überspringt Duplikate
- [ ] Es gibt keinen Unterschied
- [ ] REPLACE löscht die Zeile, IGNORE aktualisiert sie
- [ ] REPLACE funktioniert mit Tabellen, IGNORE funktioniert mit Views

`INSERT OR REPLACE` ersetzt eine bestehende Zeile, wenn ein Konflikt vorliegt (z. B. doppelter Primärschlüssel). `INSERT OR IGNORE` überspringt das Einfügen einfach, wenn ein Konflikt vorliegt, und lässt die bestehende Zeile unverändert.
:::

## Datenabfrage & Auswahl

### Grundlegende Abfragen: `SELECT`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| Aufgabe | Syntax |
| --- | --- |
| Alle Spalten auswählen | `SELECT * FROM users;` |
| Spezifische Spalten auswählen | `SELECT name, email FROM users;` |
| Mit Alias auswählen | `SELECT name AS full_name, age AS years_old FROM users;` |
| Eindeutige Werte auswählen | `SELECT DISTINCT department FROM employees;` |

:::quiz sqlite-select-1
Was bewirkt `SELECT DISTINCT`?

- [ ] Wählt alle Zeilen aus
- [x] Gibt nur eindeutige Werte zurück und entfernt Duplikate
- [ ] Wählt nur die erste Zeile aus
- [ ] Sortiert die Ergebnisse

`SELECT DISTINCT` eliminiert doppelte Zeilen aus dem Ergebnis-Set und gibt nur eindeutige Werte zurück. Dies ist nützlich, wenn Sie alle eindeutigen Werte in einer Spalte sehen möchten.
:::

### Filtern: `WHERE`

| Aufgabe | Syntax |
| --- | --- |
| Filtert Zeilen mithilfe verschiedener Bedingungen und Vergleichsoperatoren. | `SELECT * FROM users WHERE age >= 18;` |

```sql
-- Einfache Bedingungen
SELECT * FROM users WHERE age > 25;
SELECT * FROM users WHERE name = 'John Doe';

-- Mehrere Bedingungen
SELECT * FROM users WHERE age > 18 AND age < 65;
SELECT * FROM users WHERE department = 'IT' OR salary > 50000;

-- Musterabgleich
SELECT * FROM users WHERE email LIKE '%@gmail.com';
SELECT * FROM users WHERE name GLOB 'J*';
```

### Sortieren & Begrenzen: `ORDER BY` / `LIMIT`

| Aufgabe | Syntax |
| --- | --- |
| Aufsteigend sortieren (Standard) | `SELECT * FROM users ORDER BY age;` |
| Absteigend sortieren | `SELECT * FROM users ORDER BY age DESC;` |
| Mehrere Sortierspalten | `SELECT * FROM users ORDER BY department, salary DESC;` |
| Ergebnisse begrenzen | `SELECT * FROM users LIMIT 10;` |
| Limit mit Offset (Paginierung) | `SELECT * FROM users LIMIT 10 OFFSET 20;` |

### Aggregatfunktionen: `COUNT`, `SUM`, `AVG`

<!-- quick: SELECT COUNT(*) FROM users; -->

| Aufgabe | Syntax |
| --- | --- |
| Summe und Durchschnitt | `SELECT SUM(salary), AVG(salary) FROM employees;` |
| Min- und Max-Werte | `SELECT MIN(age), MAX(age) FROM users;` |

```sql
-- Datensätze zählen
SELECT COUNT(*) FROM users;
SELECT COUNT(DISTINCT department) FROM employees;

-- Summe und Durchschnitt
SELECT SUM(salary), AVG(salary) FROM employees;

-- Min- und Max-Werte
SELECT MIN(age), MAX(age) FROM users;
```

## Erweiterte Abfragen

### Gruppierung: `GROUP BY` / `HAVING`

| Aufgabe | Syntax |
| --- | --- |
| Nach einer einzelnen Spalte gruppieren | `SELECT department, COUNT(*) FROM employees GROUP BY department;` |
| Nach mehreren Spalten gruppieren | `SELECT department, job_title, AVG(salary) FROM employees GROUP BY department, job_title;` |
| Gruppen mit HAVING filtern | `SELECT department, AVG(salary) as avg_salary FROM employees GROUP BY department HAVING avg_salary > 60000;` |

### Unterabfragen

| Aufgabe | Syntax |
| --- | --- |
| Unterabfrage in der WHERE-Klausel | `SELECT name FROM users WHERE age > (SELECT AVG(age) FROM users);` |
| EXISTS Unterabfrage | `SELECT * FROM users u WHERE EXISTS ( SELECT 1 FROM orders o WHERE o.user_id = u.id );` |

```sql
-- Unterabfrage in der WHERE-Klausel
SELECT name FROM users
WHERE age > (SELECT AVG(age) FROM users);

-- Unterabfrage in der FROM-Klausel
SELECT dept, avg_salary FROM (
    SELECT department as dept, AVG(salary) as avg_salary
    FROM employees
    GROUP BY department
) WHERE avg_salary > 50000;

-- EXISTS Unterabfrage
SELECT * FROM users u
WHERE EXISTS (
    SELECT 1 FROM orders o WHERE o.user_id = u.id
);
```

### Joins: `INNER`, `LEFT`, `RIGHT`

| Aufgabe | Syntax |
| --- | --- |
| Kombiniert Daten aus mehreren Tabellen mithilfe verschiedener Join-Typen für relationale Abfragen. | `SELECT u.name, o.id FROM users u JOIN orders o ON o.user_id = u.id;` |

```sql
-- Inner Join
SELECT u.name, o.amount
FROM users u
INNER JOIN orders o ON u.id = o.user_id;

-- Left Join (alle Benutzer anzeigen)
SELECT u.name, COUNT(o.id) as order_count
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
GROUP BY u.id, u.name;

-- Self Join
SELECT e1.name as employee, e2.name as manager
FROM employees e1
LEFT JOIN employees e2 ON e1.manager_id = e2.id;
```

### Set-Operationen: `UNION` / `INTERSECT`

| Aufgabe | Syntax |
| --- | --- |
| Union (Ergebnisse kombinieren) | `SELECT name FROM customers UNION SELECT name FROM suppliers;` |
| Intersect (gemeinsame Ergebnisse) | `SELECT email FROM users INTERSECT SELECT email FROM newsletter_subscribers;` |
| Except (Differenz) | `SELECT email FROM users EXCEPT SELECT email FROM unsubscribed;` |

## Indizes & Performance

### Index erstellen: `CREATE INDEX`

| Aufgabe | Syntax |
| --- | --- |
| Einzelspaltenindex | `CREATE INDEX idx_user_email ON users(email);` |
| Mehrspaltenindex | `CREATE INDEX idx_order_user_date ON orders(user_id, order_date);` |
| Eindeutiger Index | `CREATE UNIQUE INDEX idx_product_sku ON products(sku);` |
| Partieller Index (mit Bedingung) | `CREATE INDEX idx_active_users ON users(name) WHERE active = 1;` |

### Abfrageanalyse: `EXPLAIN QUERY PLAN`

| Aufgabe | Syntax |
| --- | --- |
| Abfrageleistung analysieren | `EXPLAIN QUERY PLAN SELECT * FROM users WHERE email = 'test@example.com';` |
| Prüfen, ob ein Index verwendet wird | `EXPLAIN QUERY PLAN SELECT * FROM orders WHERE user_id = 123;` |

### Datenbankoptimierung: `VACUUM` / `ANALYZE`

Optimiert Datenbankdateien und aktualisiert Statistiken für bessere Leistung.

```bash
# Datenbank neu erstellen, um Speicherplatz zurückzugewinnen
VACUUM;

-- Indexstatistiken aktualisieren
ANALYZE;

-- Datenbankintegrität prüfen
PRAGMA integrity_check;
```

### Leistungseinstellungen: `PRAGMA`

| Aufgabe | Syntax |
| --- | --- |
| Journalmodus für bessere Leistung einstellen | `PRAGMA journal_mode = WAL;` |
| Synchronisationsmodus einstellen | `PRAGMA synchronous = NORMAL;` |
| Fremdschlüsseleinschränkungen aktivieren | `PRAGMA foreign_keys = ON;` |
| Cache-Größe einstellen (in Seiten) | `PRAGMA cache_size = 10000;` |

## Views & Trigger

### Views: `CREATE VIEW`

| Aufgabe | Syntax |
| --- | --- |
| Eine einfache View erstellen | `CREATE VIEW active_users AS SELECT id, name, email FROM users WHERE active = 1;` |
| Eine View abfragen | `SELECT * FROM active_users WHERE name LIKE 'J%';` |
| Eine View löschen | `DROP VIEW IF EXISTS order_summary;` |

```sql
-- Eine einfache View erstellen
CREATE VIEW active_users AS
SELECT id, name, email
FROM users
WHERE active = 1;

-- Komplexe View mit Joins
CREATE VIEW order_summary AS
SELECT
    u.name,
    COUNT(o.id) as total_orders,
    SUM(o.amount) as total_spent
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
GROUP BY u.id, u.name;

-- Eine View abfragen
SELECT * FROM active_users WHERE name LIKE 'J%';

-- Eine View löschen
DROP VIEW IF EXISTS order_summary;
```

### Views verwenden

| Aufgabe | Syntax |
| --- | --- |
| Fragt Views wie reguläre Tabellen für vereinfachten Datenzugriff ab. | `CREATE VIEW names AS SELECT name FROM users;` |

```sql
SELECT * FROM active_users;
SELECT * FROM order_summary WHERE total_spent > 1000;
```

### Trigger: `CREATE TRIGGER`

| Aufgabe | Syntax |
| --- | --- |
| Führt automatisch Code als Reaktion auf Datenbankereignisse aus. | `SELECT name FROM sqlite_schema WHERE type = 'trigger';` |

```sql
-- Trigger bei INSERT
CREATE TRIGGER update_user_count
AFTER INSERT ON users
BEGIN
    UPDATE stats SET user_count = user_count + 1;
END;

-- Trigger bei UPDATE
CREATE TRIGGER log_salary_changes
AFTER UPDATE OF salary ON employees
BEGIN
    INSERT INTO audit_log (table_name, action, old_value, new_value)
    VALUES ('employees', 'salary_update', OLD.salary, NEW.salary);
END;

-- Trigger löschen
DROP TRIGGER IF EXISTS update_user_count;
```

## Datentypen & Funktionen

### Datums- & Zeitfunktionen

<!-- quick: SELECT date('now'); -->

| Aufgabe | Syntax |
| --- | --- |
| Verarbeitet Datums- und Zeitoperationen mit den integrierten Funktionen von SQLite. | `SELECT date('now');` |

```sql
-- Aktuelles Datum/Uhrzeit
SELECT datetime('now');
SELECT date('now');
SELECT time('now');

-- Datumsarithmetik
SELECT date('now', '+1 day');
SELECT datetime('now', '-1 hour');
SELECT date('now', 'start of month');

-- Datum formatieren
SELECT strftime('%Y-%m-%d %H:%M', 'now');
SELECT strftime('%w', 'now'); -- Wochentag
```

### Stringfunktionen

| Aufgabe | Syntax |
| --- | --- |
| Manipuliert Textdaten mit verschiedenen Stringoperationen. | `SELECT upper(name) FROM users;` |

```sql
-- Stringmanipulation
SELECT upper(name) FROM users;
SELECT lower(email) FROM users;
SELECT length(name) FROM users;
SELECT substr(name, 1, 3) FROM users;

-- Stringverkettung
SELECT name || ' - ' || email as display FROM users;
SELECT printf('%s (%d)', name, age) FROM users;

-- Stringersetzung
SELECT replace(phone, '-', '') FROM users;
```

### Numerische Funktionen

| Aufgabe | Syntax |
| --- | --- |
| Führt mathematische Operationen und Berechnungen durch. | `SELECT round(3.14159, 2);` |

```sql
-- Mathematische Funktionen
SELECT abs(-15);
SELECT round(price, 2) FROM products;
SELECT random(); -- Zufallszahl

-- Aggregation mit Mathematik
SELECT department, round(AVG(salary), 2) as avg_salary
FROM employees
GROUP BY department;
```

### Bedingte Logik: `CASE`

| Aufgabe | Syntax |
| --- | --- |
| Implementiert bedingte Logik innerhalb von SQL-Abfragen. | `SELECT coalesce(name, 'Guest') FROM users;` |

```sql
-- Einfache CASE-Anweisung
SELECT name,
    CASE
        WHEN age < 18 THEN 'Minor'
        WHEN age < 65 THEN 'Adult'
        ELSE 'Senior'
    END as age_category
FROM users;

-- CASE in der WHERE-Klausel
SELECT * FROM products
WHERE CASE WHEN category = 'Electronics' THEN price < 1000
          ELSE price < 100 END;
```

## Transaktionen & Nebenläufigkeit

### Transaktionssteuerung

| Aufgabe | Syntax |
| --- | --- |
| SQLite-Transaktionen sind vollständig ACID-konform für zuverlässige Datenoperationen. | `BEGIN TRANSACTION;` |

```sql
-- Grundlegende Transaktion
BEGIN TRANSACTION;
INSERT INTO users (name, email) VALUES ('Test User', 'test@example.com');
UPDATE users SET age = 25 WHERE name = 'Test User';
COMMIT;

-- Transaktion mit Rollback
BEGIN;
DELETE FROM orders WHERE amount < 10;
-- Ergebnisse prüfen, bei Bedarf Rollback
ROLLBACK;

-- Savepoints für verschachtelte Transaktionen
BEGIN;
SAVEPOINT sp1;
INSERT INTO products (name) VALUES ('Product A');
ROLLBACK TO sp1;
COMMIT;
```

### Sperrung & Nebenläufigkeit

| Aufgabe | Syntax |
| --- | --- |
| Sperrstatus prüfen | `PRAGMA locking_mode;` |
| WAL-Modus für bessere Nebenläufigkeit einstellen | `PRAGMA journal_mode = WAL;` |
| Busy Timeout für Wartezeiten bei Sperren | `PRAGMA busy_timeout = 5000;` |
| Aktuelle Datenbankverbindungen prüfen | `.databases` |

## SQLite Kommandozeilen-Tools

### Datenbankbefehle: `.help`

<!-- quick: .tables -->

| Aufgabe | Syntax |
| --- | --- |
| Alle verfügbaren Befehle anzeigen | `.help` |
| Aktuelle Einstellungen anzeigen | `.show` |

```bash
# Alle verfügbaren Befehle anzeigen
.help
# Aktuelle Einstellungen anzeigen
.show
# Ausgabeformat einstellen
.mode csv
.headers on
```

### Import/Export: `.import` / `.export`

| Aufgabe | Syntax |
| --- | --- |
| Überträgt Daten zwischen SQLite und externen Dateien in verschiedenen Formaten. | `.import --csv data.csv users` |

```bash
# CSV-Datei importieren
.mode csv
.import data.csv users

# Export nach CSV
.headers on
.mode csv
.output users.csv
SELECT * FROM users;
```

### Schemaverwaltung: `.schema` / `.tables`

<!-- quick: .schema users -->

| Aufgabe | Syntax |
| --- | --- |
| Alle Tabellen anzeigen | `.tables` |
| Schema für spezifische Tabelle anzeigen | `.schema users` |
| Alle Schemata anzeigen | `.schema` |

```bash
# Alle Tabellen anzeigen
.tables
# Schema für spezifische Tabelle anzeigen
.schema users
# Alle Schemata anzeigen
.schema
# Tabelleninformationen anzeigen
.mode column
.headers on
PRAGMA table_info(users);
```

### Ausgabeformatierung: `.mode`

| Aufgabe | Syntax |
| --- | --- |
| Spaltenbreite einstellen | `.width 10 15 20` |
| SQL aus Datei lesen | `.read script.sql` |
| Datenbankdatei wechseln | `.open another_database.db` |

```bash
# Verschiedene Ausgabeformate
.mode csv        # Kommagetrennte Werte
.mode column     # Ausgerichtete Spalten
.mode html       # HTML-Tabellenformat
.mode json       # JSON-Format
.mode list       # Listenformat
.mode table      # Tabellenformat (Standard)

# Spaltenbreite einstellen
.width 10 15 20

# Ausgabe in Datei speichern
.output results.txt
SELECT * FROM users;
.output stdout

# SQL aus Datei lesen
.read script.sql

# Datenbankdatei wechseln
.open another_database.db
```

## Konfiguration & Einstellungen

### Datenbankeinstellungen: `PRAGMA`

| Aufgabe | Syntax |
| --- | --- |
| Fremdschlüsseleinschränkungen aktivieren | `PRAGMA foreign_keys = ON;` |
| Sicheren Löschmodus einstellen | `PRAGMA secure_delete = ON;` |
| Integrität prüfen | `PRAGMA foreign_key_check;` |

```sql
-- Datenbankinformationen
PRAGMA database_list;
PRAGMA table_info(users);
PRAGMA foreign_key_list(orders);

-- Leistungseinstellungen
PRAGMA cache_size = 10000;
PRAGMA temp_store = memory;
PRAGMA mmap_size = 268435456;

-- Fremdschlüsseleinschränkungen aktivieren
PRAGMA foreign_keys = ON;

-- Sicheren Löschmodus einstellen
PRAGMA secure_delete = ON;

-- Integrität prüfen
PRAGMA foreign_key_check;
```

### Sicherheitseinstellungen

| Aufgabe | Syntax |
| --- | --- |
| Fremdschlüsseleinschränkungen aktivieren | `PRAGMA foreign_keys = ON;` |
| Sicherer Löschmodus | `PRAGMA secure_delete = ON;` |
| Integrität prüfen | `PRAGMA integrity_check;` |

## Installation & Einrichtung

### Herunterladen & Installieren

| Aufgabe | Syntax |
| --- | --- |
| Ubuntu/Debian | `sudo apt-get install sqlite3` |
| macOS mit Homebrew | `brew install sqlite` |
| Installation überprüfen | `sqlite3 --version` |

```bash
# Von sqlite.org herunterladen
# Für Windows: sqlite-tools-win32-x86-*.zip
# Für Linux/Mac: Paketmanager verwenden

# Ubuntu/Debian
sudo apt-get install sqlite3

# macOS mit Homebrew
brew install sqlite

# Installation überprüfen
sqlite3 --version
```

### Erstellen Ihrer ersten Datenbank

| Aufgabe | Syntax |
| --- | --- |
| Erstellen Sie SQLite-Datenbankdateien und beginnen Sie mit der Arbeit mit Daten mithilfe einfacher Befehle. | `sqlite3 myapp.db` |

```bash
# Neue Datenbank erstellen
sqlite3 myapp.db

# Tabelle erstellen und Daten hinzufügen
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE
);

INSERT INTO users (name, email)
VALUES ('John Doe', 'john@example.com');
```

### Integration in Programmiersprachen

| Aufgabe | Syntax |
| --- | --- |
| Verwenden Sie SQLite mit verschiedenen Programmiersprachen über integrierte oder Drittanbieterbibliotheken. | `sqlite3.connect("myapp.db")` |

```python
# Python (integriertes sqlite3-Modul)
import sqlite3
conn = sqlite3.connect('mydb.db')
cursor = conn.cursor()
cursor.execute('SELECT * FROM users')
```

```javascript
// Node.js (erfordert sqlite3-Paket)
const sqlite3 = require('sqlite3')
const db = new sqlite3.Database('mydb.db')
db.all('SELECT * FROM users', (err, rows) => {
  console.log(rows)
})
```

```php
// PHP (integriertes PDO SQLite)
$pdo = new PDO('sqlite:mydb.db');
$stmt = $pdo->query('SELECT * FROM users');
```

## Relevante Links

- [Datenbank Spickzettel](./database.md)
- [MySQL Spickzettel](./mysql.md)
- [PostgreSQL Spickzettel](./postgresql.md)
- [MongoDB Spickzettel](./mongodb.md)
- [Redis Spickzettel](./redis.md)
- [Python Spickzettel](https://labex.io/pythoncheatsheet/de)
- [JavaScript Spickzettel](./javascript.md)
- [DevOps Spickzettel](./devops.md)
