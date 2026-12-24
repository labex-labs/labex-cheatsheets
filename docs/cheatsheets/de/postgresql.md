---
reference: syntax
title: 'PostgreSQL Spickzettel | LabEx'
description: 'Lernen Sie PostgreSQL-Datenbankverwaltung mit diesem umfassenden Spickzettel. Schnelle Referenz für SQL-Abfragen, erweiterte Funktionen, JSON-Unterstützung, Volltextsuche und Enterprise-Datenbankadministration.'
pdfUrl: '/cheatsheets/pdf/postgresql-cheatsheet.pdf'
---

# PostgreSQL Spickzettel

> [Lernen Sie PostgreSQL mit praktischen Übungen](https://labex.io/de/learn/postgresql)
>
> Lernen Sie das PostgreSQL-Datenbankmanagement durch praktische Übungen und reale Szenarien. LabEx bietet umfassende PostgreSQL-Kurse, die wesentliche SQL-Operationen, erweiterte Abfragen, Leistungsoptimierung, Datenbankadministration und Sicherheit abdecken. Meistern Sie die Entwicklung und Administration von relationalen Datenbanken auf Unternehmensniveau.

## Verbindung & Datenbank-Setup

### Mit PostgreSQL verbinden: `psql`

| Aufgabe | Syntax |
| --- | --- |
| Verbindung zur lokalen Datenbank herstellen | `psql -U benutzername -d datenbankname` |
| Verbindung zur entfernten Datenbank herstellen | `psql -h hostname -p 5432 -U benutzername -d datenbankname` |
| Verbindung mit Passwortabfrage | `psql -U postgres -W` |
| Verbindung über Verbindungszeichenfolge | `psql "host=localhost port=5432 dbname=mydb user=myuser"` |

### Datenbank erstellen: `CREATE DATABASE`

| Aufgabe | Syntax |
| --- | --- |
| Eine neue Datenbank erstellen | `CREATE DATABASE mydatabase;` |
| Datenbank mit Besitzer erstellen | `CREATE DATABASE mydatabase OWNER myuser;` |
| Datenbank mit Kodierung erstellen | `CREATE DATABASE mydatabase WITH ENCODING 'UTF8' LC_COLLATE='en_US.UTF-8' LC_CTYPE='en_US.UTF-8';` |

### Datenbanken auflisten: `\l`

<!-- quick: \l -->

| Aufgabe | Syntax |
| --- | --- |
| Alle Datenbanken auflisten | `\l` |
| Datenbanken mit detaillierten Informationen auflisten | `\l+` |
| Zu einer anderen Datenbank wechseln | `\c datenbankname` |

### Grundlegende psql-Befehle

<!-- quick: \dt -->

| Aufgabe | Syntax |
| --- | --- |
| psql beenden | `\q` |
| Hilfe für SQL-Befehle erhalten | `\help CREATE TABLE` |
| Hilfe für psql-Befehle erhalten | `\?` |
| Aktuelle Datenbank und Benutzer anzeigen | `\conninfo` |
| Systembefehle ausführen | `\! ls` |
| Alle Tabellen auflisten | `\dt` |
| Alle Tabellen mit Details auflisten | `\dt+` |
| Spezifische Tabelle beschreiben | `\d tabellenname` |
| Alle Schemata auflisten | `\dn` |
| Alle Benutzer/Rollen auflisten | `\du` |

### Version & Einstellungen

<!-- quick: SELECT version(); -->

| Aufgabe | Syntax |
| --- | --- |
| PostgreSQL-Version prüfen | `SELECT version();` |
| Alle Einstellungen anzeigen | `SHOW ALL;` |
| Spezifische Einstellung anzeigen | `SHOW max_connections;` |
| Konfigurationsparameter setzen | `SET work_mem = '256MB';` |

## Tabellenerstellung & -verwaltung

### Tabelle erstellen: `CREATE TABLE`

| Aufgabe | Syntax |
| --- | --- |
| Definieren Sie neue Tabellen mit Spalten, Datentypen und Einschränkungen. | `CREATE TABLE users (id SERIAL PRIMARY KEY, name TEXT);` |

```sql
# Grundlegende Tabellenerstellung
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(100) NOT NULL,
    created_at TIMESTAMP DEFAULT NOW()
);

# Tabelle mit Fremdschlüssel
CREATE TABLE orders (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    total DECIMAL(10,2) NOT NULL,
    status VARCHAR(20) DEFAULT 'pending'
);
```

:::quiz postgresql-create-table-1
Was bewirkt `SERIAL PRIMARY KEY` in PostgreSQL?

- [x] Erstellt eine automatisch inkrementierende Ganzzahlspalte, die als Primärschlüssel dient
- [ ] Erstellt eine Textspalte
- [ ] Erstellt eine Fremdschlüsseleinschränkung
- [ ] Erstellt einen eindeutigen Index

`SERIAL` ist ein PostgreSQL-spezifischer Datentyp, der eine automatisch inkrementierende Ganzzahl erzeugt. In Kombination mit `PRIMARY KEY` wird ein eindeutiger Bezeichner für jede Zeile erstellt, der automatisch hochgezählt wird.
:::

### Tabellen ändern: `ALTER TABLE`

| Aufgabe | Syntax |
| --- | --- |
| Neue Spalte hinzufügen | `ALTER TABLE users ADD COLUMN phone VARCHAR(15);` |
| Spaltentyp ändern | `ALTER TABLE users ALTER COLUMN phone TYPE VARCHAR(20);` |
| Spalte löschen | `ALTER TABLE users DROP COLUMN phone;` |
| Einschränkung hinzufügen | `ALTER TABLE users ADD CONSTRAINT unique_email UNIQUE (email);` |

### Löschen & Leeren: `DROP/TRUNCATE`

| Aufgabe | Syntax |
| --- | --- |
| Tabelle vollständig löschen | `DROP TABLE IF EXISTS old_table;` |
| Alle Daten löschen, aber Struktur beibehalten | `TRUNCATE TABLE users;` |
| Leeren mit Neustart der Identität | `TRUNCATE TABLE users RESTART IDENTITY;` |

### Datentypen & Einschränkungen

| Aufgabe | Syntax |
| --- | --- |
| Zeichentypen | `CHAR(n), VARCHAR(n), TEXT` |
| Primärschlüssel | `id SERIAL PRIMARY KEY` |
| Fremdschlüssel | `user_id INTEGER REFERENCES users(id)` |
| Eindeutige Einschränkung | `email VARCHAR(100) UNIQUE` |
| Prüfeinschränkung | `age INTEGER CHECK (age >= 0)` |

```sql
# Numerische Typen
INTEGER, BIGINT, SMALLINT
DECIMAL(10,2), NUMERIC(10,2)
REAL, DOUBLE PRECISION

# Zeichentypen
CHAR(n), VARCHAR(n), TEXT

# Datums-/Zeit-Typen
DATE, TIME, TIMESTAMP
TIMESTAMPTZ (mit Zeitzone)

# Boolean und andere
BOOLEAN
JSON, JSONB
UUID
ARRAY (z.B. INTEGER[])

# Primärschlüssel
id SERIAL PRIMARY KEY

# Fremdschlüssel
user_id INTEGER REFERENCES users(id)

# Eindeutige Einschränkung
email VARCHAR(100) UNIQUE

# Prüfeinschränkung
age INTEGER CHECK (age >= 0)

# Nicht null
name VARCHAR(50) NOT NULL
```

### Indizes: `CREATE INDEX`

| Aufgabe | Syntax |
| --- | --- |
| Grundlegender Index | `CREATE INDEX idx_username ON users(username);` |
| Eindeutiger Index | `CREATE UNIQUE INDEX idx_unique_email ON users(email);` |
| Zusammengesetzter Index | `CREATE INDEX idx_user_date ON orders(user_id, created_at);` |
| Partieller Index | `CREATE INDEX idx_active_users ON users(username) WHERE active = true;` |
| Index löschen | `DROP INDEX IF EXISTS idx_username;` |

:::quiz postgresql-index-1
Was ist der Hauptzweck der Erstellung eines Index in PostgreSQL?

- [x] Zur Verbesserung der Abfrageleistung durch Beschleunigung der Datenabfrage
- [ ] Zur Reduzierung der Datenbankgröße
- [ ] Zur Verschlüsselung von Daten
- [ ] Zur Verhinderung doppelter Einträge

Indizes erstellen eine Datenstruktur, die es der Datenbank ermöglicht, Zeilen schnell zu finden, ohne die gesamte Tabelle durchsuchen zu müssen. Dies beschleunigt SELECT-Abfragen erheblich, insbesondere bei großen Tabellen.
:::

### Sequenzen: `CREATE SEQUENCE`

| Aufgabe | Syntax |
| --- | --- |
| Sequenz erstellen | `CREATE SEQUENCE user_id_seq;` |
| Sequenz in Tabelle verwenden | `CREATE TABLE users ( id INTEGER DEFAULT nextval('user_id_seq'), username VARCHAR(50) );` |
| Sequenz zurücksetzen | `ALTER SEQUENCE user_id_seq RESTART WITH 1000;` |

## CRUD-Operationen

### Daten einfügen: `INSERT`

| Aufgabe | Syntax |
| --- | --- |
| Einzelnen Datensatz einfügen | `INSERT INTO users (username, email) VALUES ('john_doe', 'john@example.com');` |
| Mehrere Datensätze einfügen | `INSERT INTO users (username, email) VALUES ('alice', 'alice@example.com'), ('bob', 'bob@example.com');` |
| Einfügen mit Rückgabe | `INSERT INTO users (username, email) VALUES ('jane', 'jane@example.com') RETURNING id, created_at;` |
| Einfügen aus Auswahl | `INSERT INTO archive_users SELECT * FROM users WHERE active = false;` |

:::quiz postgresql-insert-1
Was bewirkt `RETURNING` in einer PostgreSQL INSERT-Anweisung?

- [ ] Es macht den Einfügevorgang rückgängig
- [ ] Es verhindert das Einfügen
- [x] Es gibt die eingefügten Zeilendaten zurück
- [ ] Es aktualisiert vorhandene Zeilen

Die Klausel `RETURNING` in PostgreSQL ermöglicht es Ihnen, die eingefügten Zeilendaten (oder bestimmte Spalten) unmittelbar nach dem Einfügen abzurufen, was nützlich ist, um automatisch generierte IDs oder Zeitstempel zu erhalten.
:::

### Daten aktualisieren: `UPDATE`

| Aufgabe | Syntax |
| --- | --- |
| Spezifische Datensätze aktualisieren | `UPDATE users SET email = 'newemail@example.com' WHERE username = 'john_doe';` |
| Mehrere Spalten aktualisieren | `UPDATE users SET email = 'new@example.com', updated_at = NOW() WHERE id = 1;` |
| Aktualisieren mit Unterabfrage | `UPDATE orders SET total = (SELECT SUM(price) FROM order_items WHERE order_id = orders.id);` |

### Daten auswählen: `SELECT`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| Aufgabe | Syntax |
| --- | --- |
| Grundlegende Auswahl | `SELECT * FROM users;` |
| Spezifische Spalten auswählen | `SELECT id, username, email FROM users;` |
| Auswahl mit Bedingungen | `SELECT * FROM users WHERE active = true AND created_at > '2024-01-01';` |
| Auswahl mit Sortierung und Begrenzung | `SELECT * FROM users ORDER BY created_at DESC LIMIT 10 OFFSET 20;` |

### Daten löschen: `DELETE`

| Aufgabe | Syntax |
| --- | --- |
| Spezifische Datensätze löschen | `DELETE FROM users WHERE active = false;` |
| Löschen mit Unterabfrage | `DELETE FROM orders WHERE user_id IN ( SELECT id FROM users WHERE active = false );` |
| Alle Datensätze löschen | `DELETE FROM temp_table;` |
| Löschen mit Rückgabe | `DELETE FROM users WHERE id = 5 RETURNING *;` |

## Erweiterte Abfragen

### Joins: `INNER/LEFT/RIGHT JOIN`

| Aufgabe | Syntax |
| --- | --- |
| Inner Join | `SELECT u.username, o.total FROM users u INNER JOIN orders o ON u.id = o.user_id;` |
| Left Join | `SELECT u.username, o.total FROM users u LEFT JOIN orders o ON u.id = o.user_id;` |

```sql
# Inner Join
SELECT u.username, o.total
FROM users u
INNER JOIN orders o ON u.id = o.user_id;
# Left Join
SELECT u.username, o.total
FROM users u
LEFT JOIN orders o ON u.id = o.user_id;
# Mehrere Joins
SELECT u.username, o.total, p.name
FROM users u
JOIN orders o ON u.id = o.user_id
JOIN products p ON o.product_id = p.id;
```

### Subqueries & CTEs

| Aufgabe | Syntax |
| --- | --- |
| Verwenden Sie verschachtelte Abfragen und Common Table Expressions für komplexe Operationen. | `WITH recent AS (SELECT * FROM logs LIMIT 10) SELECT * FROM recent;` |

```sql
# Unterabfrage in WHERE
SELECT * FROM users
WHERE id IN (SELECT user_id FROM orders);
# Common Table Expression (CTE)
WITH active_users AS (
    SELECT * FROM users WHERE active = true
)
SELECT au.username, COUNT(o.id) as order_count
FROM active_users au
LEFT JOIN orders o ON au.id = o.user_id
GROUP BY au.username;
```

### Aggregation: `GROUP BY`

<!-- quick: SELECT COUNT(*) FROM users; -->

| Aufgabe | Syntax |
| --- | --- |
| Gruppieren Sie Daten und wenden Sie Aggregatfunktionen für die Analyse an. | `SELECT COUNT(*) FROM users;` |

```sql
# Grundlegende Gruppierung
SELECT status, COUNT(*) as count
FROM orders
GROUP BY status;
# Mehrere Aggregationen
SELECT user_id,
       COUNT(*) as order_count,
       SUM(total) as total_spent,
       AVG(total) as avg_order
FROM orders
GROUP BY user_id
HAVING COUNT(*) > 5;
```

### Fensterfunktionen

| Aufgabe | Syntax |
| --- | --- |
| Zeilennummerierung | `SELECT username, email, ROW_NUMBER() OVER (ORDER BY created_at) as row_num FROM users;` |
| Laufende Summen | `SELECT date, amount, SUM(amount) OVER (ORDER BY date) as running_total FROM sales;` |
| Rangfolge | `SELECT username, score, RANK() OVER (ORDER BY score DESC) as rank FROM user_scores;` |

## Datenimport & -export

### CSV-Import: `COPY`

| Aufgabe | Syntax |
| --- | --- |
| Import aus CSV-Datei | `COPY users(username, email, age) FROM '/path/to/users.csv' DELIMITER ',' CSV HEADER;` |
| Import von stdin | `\copy users(username, email) FROM STDIN WITH CSV;` |

```sql
# Import aus CSV-Datei
COPY users(username, email, age)
FROM '/path/to/users.csv'
DELIMITER ',' CSV HEADER;
# Import mit spezifischen Optionen
COPY products
FROM '/path/to/products.csv'
WITH (FORMAT csv, HEADER true, DELIMITER ';');
# Import von stdin
\copy users(username, email) FROM STDIN WITH CSV;
```

### CSV-Export: `COPY TO`

| Aufgabe | Syntax |
| --- | --- |
| Export in CSV-Datei | `COPY users TO '/path/to/users_export.csv' WITH (FORMAT csv, HEADER true);` |
| Abfrageergebnisse exportieren | `COPY (SELECT username, email FROM users WHERE active = true) TO '/path/to/active_users.csv' CSV HEADER;` |
| Export nach stdout | `\copy (SELECT * FROM orders) TO STDOUT WITH CSV HEADER;` |

### Backup & Wiederherstellung: `pg_dump`

| Aufgabe | Syntax |
| --- | --- |
| Gesamte Datenbank sichern | `pg_dump -U benutzername -h hostname datenbankname > backup.sql` |
| Spezifische Tabelle sichern | `pg_dump -U benutzername -t tabellenname datenbankname > table_backup.sql` |
| Komprimiertes Backup | `pg_dump -U benutzername -Fc datenbankname > backup.dump` |
| Komprimiertes Backup wiederherstellen | `pg_restore -U benutzername -d datenbankname backup.dump` |

```bash
# Gesamte Datenbank sichern
pg_dump -U benutzername -h hostname datenbankname > backup.sql
# Spezifische Tabelle sichern
pg_dump -U benutzername -t tabellenname datenbankname > table_backup.sql
# Komprimiertes Backup
pg_dump -U benutzername -Fc datenbankname > backup.dump
# Aus Backup wiederherstellen
psql -U benutzername -d datenbankname < backup.sql
# Komprimiertes Backup wiederherstellen
pg_restore -U benutzername -d datenbankname backup.dump
```

### JSON-Datenoperationen

| Aufgabe | Syntax |
| --- | --- |
| JSON-Daten einfügen | `INSERT INTO products (name, metadata) VALUES ('Laptop', '{"brand": "Dell", "price": 999.99}');` |
| JSON-Felder abfragen | `SELECT name, metadata->>'brand' as brand FROM products WHERE metadata->>'price'::numeric > 500;` |
| JSON-Array-Operationen | `SELECT name FROM products WHERE metadata->'features' ? 'wireless';` |

## Benutzerverwaltung & Sicherheit

### Benutzer & Rollen erstellen

| Aufgabe | Syntax |
| --- | --- |
| Benutzer erstellen | `CREATE USER myuser WITH PASSWORD 'secretpassword';` |
| Rolle erstellen | `CREATE ROLE readonly_user;` |
| Benutzer mit spezifischen Berechtigungen erstellen | `CREATE USER admin_user WITH CREATEDB CREATEROLE PASSWORD 'adminpass';` |
| Rolle einem Benutzer zuweisen | `GRANT readonly_user TO myuser;` |

### Berechtigungen: `GRANT/REVOKE`

| Aufgabe | Syntax |
| --- | --- |
| Tabellenberechtigungen erteilen | `GRANT SELECT, INSERT ON users TO myuser;` |
| Alle Berechtigungen für Tabelle erteilen | `GRANT ALL ON orders TO admin_user;` |
| Datenbankberechtigungen erteilen | `GRANT CONNECT ON DATABASE mydb TO myuser;` |
| Berechtigungen entziehen | `REVOKE INSERT ON users FROM myuser;` |

### Benutzerinformationen anzeigen

| Aufgabe | Syntax |
| --- | --- |
| Alle Benutzer auflisten | `\du` |
| Aktuellen Benutzer anzeigen | `SELECT current_user;` |

```bash
# Alle Benutzer auflisten
\du
# Tabellenberechtigungen anzeigen
SELECT table_name, privilege_type, grantee
FROM information_schema.table_privileges
WHERE table_schema = 'public';
# Aktuellen Benutzer anzeigen
SELECT current_user;
# Rollenzugehörigkeiten anzeigen
SELECT r.rolname, r.rolsuper, r.rolcreaterole
FROM pg_roles r;
```

### Passwort & Sicherheit

| Aufgabe | Syntax |
| --- | --- |
| Benutzerpasswort ändern | `ALTER USER myuser PASSWORD 'newpassword';` |
| Passwortablauf festlegen | `ALTER USER myuser VALID UNTIL '2025-12-31';` |
| Benutzer ohne Login erstellen | `CREATE ROLE reporting_role NOLOGIN;` |

```sql
# Benutzerpasswort ändern
ALTER USER myuser PASSWORD 'newpassword';
# Passwortablauf festlegen
ALTER USER myuser VALID UNTIL '2025-12-31';
# Benutzer ohne Login erstellen
CREATE ROLE reporting_role NOLOGIN;
# Benutzer aktivieren/deaktivieren
ALTER USER myuser WITH NOLOGIN;
ALTER USER myuser WITH LOGIN;
```

## Leistung & Überwachung

### Abfrageanalyse: `EXPLAIN`

<!-- quick: EXPLAIN SELECT * FROM users WHERE id = 1; -->

| Aufgabe | Syntax |
| --- | --- |
| Abfrageausführungsplan anzeigen | `EXPLAIN SELECT * FROM users WHERE active = true;` |
| Detaillierte Ausführungsinformationen | `EXPLAIN (ANALYZE, BUFFERS, VERBOSE) SELECT * FROM large_table WHERE indexed_col = 'value';` |

```sql
# Abfrageausführungsplan anzeigen
EXPLAIN SELECT * FROM users WHERE active = true;
# Analysieren mit tatsächlichen Ausführungsstatistiken
EXPLAIN ANALYZE
SELECT u.username, COUNT(o.id)
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
GROUP BY u.username;
# Detaillierte Ausführungsinformationen
EXPLAIN (ANALYZE, BUFFERS, VERBOSE)
SELECT * FROM large_table WHERE indexed_col = 'value';
```

### Datenbankwartung: `VACUUM`

| Aufgabe | Syntax |
| --- | --- |
| Grundlegendes Vacuum | `VACUUM users;` |
| Full Vacuum mit Analyse | `VACUUM FULL ANALYZE users;` |
| Auto-Vacuum-Status | `SELECT schemaname, tablename, last_vacuum, last_autovacuum FROM pg_stat_user_tables;` |
| Tabelle neu indizieren | `REINDEX TABLE users;` |

### Abfragen überwachen

| Aufgabe | Syntax |
| --- | --- |
| Aktuelle Aktivität | `SELECT pid, usename, query, state FROM pg_stat_activity WHERE state != 'idle';` |
| Spezifische Abfrage beenden | `SELECT pg_terminate_backend(pid) WHERE pid = 12345;` |

```sql
# Aktuelle Aktivität
SELECT pid, usename, query, state
FROM pg_stat_activity
WHERE state != 'idle';
# Lang laufende Abfragen
SELECT pid, now() - query_start as duration, query
FROM pg_stat_activity
WHERE state != 'idle'
ORDER BY duration DESC;
# Spezifische Abfrage beenden
SELECT pg_terminate_backend(pid) WHERE pid = 12345;
```

### Datenbankstatistiken

| Aufgabe | Syntax |
| --- | --- |
| Tabellenstatistiken | `SELECT schemaname, tablename, n_tup_ins, n_tup_upd, n_tup_del FROM pg_stat_user_tables;` |
| Indexnutzungsstatistiken | `SELECT schemaname, tablename, indexname, idx_tup_read, idx_tup_fetch FROM pg_stat_user_indexes;` |
| Datenbankgröße | `SELECT pg_size_pretty(pg_database_size('mydatabase'));` |

## Erweiterte Funktionen

### Views: `CREATE VIEW`

| Aufgabe | Syntax |
| --- | --- |
| Einfache View erstellen | `CREATE VIEW active_users AS SELECT id, username, email FROM users WHERE active = true;` |
| View löschen | `DROP VIEW IF EXISTS order_summary;` |

```sql
# Einfache View erstellen
CREATE VIEW active_users AS
SELECT id, username, email
FROM users WHERE active = true;
# View mit Joins erstellen
CREATE OR REPLACE VIEW order_summary AS
SELECT u.username, COUNT(o.id) as total_orders,
       SUM(o.total) as total_spent
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
GROUP BY u.id, u.username;
# View löschen
DROP VIEW IF EXISTS order_summary;
```

### Trigger & Funktionen

| Aufgabe | Syntax |
| --- | --- |
| Automatisieren Sie Datenbankoperationen mit gespeicherten Prozeduren und Triggern. | `SELECT trigger_name FROM information_schema.triggers;` |

```sql
# Funktion erstellen
CREATE OR REPLACE FUNCTION update_timestamp()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
# Trigger erstellen
CREATE TRIGGER update_user_timestamp
    BEFORE UPDATE ON users
    FOR EACH ROW
    EXECUTE FUNCTION update_timestamp();
```

### Transaktionen

| Aufgabe | Syntax |
| --- | --- |
| Transaktion bestätigen | `COMMIT;` |
| Bei Bedarf zurückrollen | `ROLLBACK;` |

```sql
# Transaktion beginnen
BEGIN;
UPDATE accounts SET balance = balance - 100
WHERE id = 1;
UPDATE accounts SET balance = balance + 100
WHERE id = 2;
# Transaktion bestätigen
COMMIT;
# Bei Bedarf zurückrollen
ROLLBACK;
# Speicherpunkte
SAVEPOINT my_savepoint;
ROLLBACK TO my_savepoint;
```

### Konfiguration & Tuning

| Aufgabe | Syntax |
| --- | --- |
| Konfiguration neu laden | `SELECT pg_reload_conf();` |
| Speicherort der Konfigurationsdatei anzeigen | `SHOW config_file;` |

```sql
# Aktuelle Konfiguration anzeigen
SHOW shared_buffers;
SHOW max_connections;
# Konfigurationsparameter setzen
SET work_mem = '256MB';
SET random_page_cost = 1.1;
# Konfiguration neu laden
SELECT pg_reload_conf();
# Speicherort der Konfigurationsdatei anzeigen
SHOW config_file;
```

## psql Konfiguration & Tipps

### Verbindungsdateien: `.pgpass`

| Aufgabe | Syntax |
| --- | --- |
| .pgpass Datei erstellen (Format: hostname:port:datenbank:benutzername:passwort) | `echo "localhost:5432:mydatabase:myuser:mypassword" >> ~/.pgpass` |
| Korrekte Berechtigungen festlegen | `chmod 600 ~/.pgpass` |

```bash
# .pgpass Datei erstellen (Format: hostname:port:datenbank:benutzername:passwort)
echo "localhost:5432:mydatabase:myuser:mypassword" >> ~/.pgpass
# Korrekte Berechtigungen festlegen
chmod 600 ~/.pgpass
# Verbindungsdienstdatei verwenden
# ~/.pg_service.conf
[mydb]
host=localhost
port=5432
dbname=mydatabase
user=myuser
```

### psql Konfiguration: `.psqlrc`

| Aufgabe | Syntax |
| --- | --- |
| Passen Sie die psql-Starteinstellungen und das Verhalten an. | `\pset null '(null)'` |

```bash
# Erstellen Sie die ~/.psqlrc Datei mit benutzerdefinierten Einstellungen
\set QUIET on
\timing on
\set PROMPT1 '%n@%M:%> %`date` %R%# '
\set HISTSIZE 5000
\set COMP_KEYWORD_CASE upper
\x auto
\set QUIET off
# Benutzerdefinierte Aliase
\set show_slow_queries 'SELECT query, mean_time, calls FROM pg_stat_statements ORDER BY mean_time DESC LIMIT 10;'
```

### Umgebungsvariablen

| Aufgabe | Syntax |
| --- | --- |
| Dann einfach mit psql verbinden | `psql` |
| Oder spezifische Umgebung verwenden | `PGDATABASE=testdb psql` |

```bash
# In Ihrem Shell-Profil festlegen
export PGHOST=localhost
export PGPORT=5432
export PGDATABASE=mydatabase
export PGUSER=myuser
# Dann einfach mit psql verbinden
psql
# Oder spezifische Umgebung verwenden
PGDATABASE=testdb psql
```

### Datenbankinformationen

| Aufgabe | Syntax |
| --- | --- |
| Datenbanken auflisten | `\l, \l+` |
| Tabellen in der aktuellen Datenbank auflisten | `\dt, \dt+` |
| Views auflisten | `\dv, \dv+` |
| Indizes auflisten | `\di, \di+` |
| Funktionen auflisten | `\df, \df+` |

```bash
# Datenbanken auflisten
\l, \l+
# Tabellen in der aktuellen Datenbank auflisten
\dt, \dt+
# Views auflisten
\dv, \dv+
# Indizes auflisten
\di, \di+
# Funktionen auflisten
\df, \df+
# Sequenzen auflisten
\ds, \ds+
# Tabellenstruktur beschreiben
\d tabellenname
\d+ tabellenname
# Tabellenbeschränkungen anzeigen
\d+ tabellenname
# Tabellenberechtigungen anzeigen
\dp tabellenname
\z tabellenname
# Fremdschlüssel auflisten
SELECT * FROM information_schema.table_constraints
WHERE constraint_type = 'FOREIGN KEY';
```

### Ausgabe & Formatierung

| Aufgabe | Syntax |
| --- | --- |
| Erweiterten Modus umschalten | `\x` |
| SQL aus Datei ausführen | `\i script.sql` |
| Abfrage im externen Editor bearbeiten | `\e` |

```bash
# Erweiterten Modus umschalten
\x
# Ausgabeformat ändern
\H  -- HTML-Ausgabe
\t  -- Nur Tupel (keine Header)
# Ausgabe in Datei umleiten
\o dateiname.txt
SELECT * FROM users;
\o  -- Ausgabe in Datei stoppen
# SQL aus Datei ausführen
\i script.sql
# Abfrage im externen Editor bearbeiten
\e
```

### Timing & Verlauf

| Aufgabe | Syntax |
| --- | --- |
| Zeitanzeige umschalten | `\timing` |
| Befehlsverlauf anzeigen | `\s` |
| Verlauf in Datei speichern | `\s dateiname.txt` |
| Letzten Fehler anzeigen | `\errverbose` |

```bash
# Zeitanzeige umschalten
\timing
# Befehlsverlauf anzeigen
\s
# Verlauf in Datei speichern
\s dateiname.txt
# Bildschirm löschen
\! clear  -- Linux/Mac
\! cls   -- Windows
# Letzten Fehler anzeigen
\errverbose
```

## Relevante Links

- [Datenbank Spickzettel](./database.md)
- [MySQL Spickzettel](./mysql.md)
- [SQLite Spickzettel](./sqlite.md)
- [MongoDB Spickzettel](./mongodb.md)
- [Redis Spickzettel](./redis.md)
- [Python Spickzettel](https://labex.io/pythoncheatsheet/de)
- [JavaScript Spickzettel](./javascript.md)
- [DevOps Spickzettel](./devops.md)
