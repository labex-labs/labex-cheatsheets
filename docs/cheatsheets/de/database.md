---
reference: syntax
title: 'SQL Befehle Spickzettel | LabEx'
description: 'SQL Befehle Spickzettel für Datenbankarbeit. Schnelle Referenz für CREATE, SELECT, INSERT, UPDATE, DELETE, JOIN, GROUP BY, Indizes, Transaktionen, Benutzer, Backups und SQL Best Practices.'
pdfUrl: '/cheatsheets/pdf/database-cheatsheet.pdf'
---

# SQL Befehle Spickzettel

> [SQL-Befehle mit praktischen Labs üben](https://labex.io/de/learn/database)
>
> Nutzen Sie diesen SQL Befehle Spickzettel als praktische Referenz für Datenbankerstellung, Tabellendesign, Abfragen, Joins, Aggregationen, Indizes, Transaktionen, Benutzerrechte, Backups und Abfrageoptimierung in relationalen Datenbanksystemen.

## Datenbankerstellung & -verwaltung

### Datenbank erstellen: `CREATE DATABASE`

| Aufgabe | Syntax |
| --- | --- |
| Neue Datenbank erstellen | `CREATE DATABASE company_db;` |
| Datenbank mit Zeichensatz erstellen | `CREATE DATABASE company_db CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;` |
| Datenbank verwenden | `USE company_db;` |

:::quiz database-create-1
Was bewirkt `CREATE DATABASE company_db`?

- [x] Erstellt eine neue, leere Datenbank namens company_db
- [ ] Erstellt eine Tabelle in der Datenbank
- [ ] Löscht die Datenbank
- [ ] Sichert die Datenbank

`CREATE DATABASE` erstellt eine neue, leere Datenbank. Nach der Erstellung müssen Sie `USE` verwenden, um sie auszuwählen, und dann Tabellen darin erstellen.
:::

### Datenbanken anzeigen: `SHOW DATABASES`

| Aufgabe | Syntax |
| --- | --- |
| Alle Datenbanken auflisten | `SHOW DATABASES;` |
| Datenbankinformationen anzeigen | `SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA;` |
| Aktuelle Datenbank anzeigen | `SELECT DATABASE();` |

### Datenbank löschen: `DROP DATABASE`

| Aufgabe | Syntax |
| --- | --- |
| Datenbank löschen (Vorsicht!) | `DROP DATABASE old_company_db;` |
| Datenbank löschen, falls sie existiert | `DROP DATABASE IF EXISTS old_company_db;` |

### Datenbank sichern: `mysqldump`

| Aufgabe | Syntax |
| --- | --- |
| Erstellt Sicherungskopien Ihrer Datenbank. | `mysqldump -u root -p mydb > backup.sql` |

```sql
-- Kommandozeilen-Sicherung
mysqldump -u username -p database_name > backup.sql
-- Wiederherstellen aus Sicherung
mysql -u username -p database_name < backup.sql
```

### Datenbankbenutzer: `CREATE USER`

| Aufgabe | Syntax |
| --- | --- |
| Neuen Benutzer erstellen | `CREATE USER 'newuser'@'localhost' IDENTIFIED BY 'password';` |
| Berechtigungen erteilen | `GRANT SELECT, INSERT ON company_db.* TO 'newuser'@'localhost';` |
| Benutzerberechtigungen anzeigen | `SHOW GRANTS FOR 'newuser'@'localhost';` |

### Datenbankinformationen: `INFORMATION_SCHEMA`

| Aufgabe | Syntax |
| --- | --- |
| Alle Tabellen anzeigen | `SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = 'company_db';` |
| Tabellenspalten anzeigen | `DESCRIBE employees;` |

## Tabellenstruktur & Infos

### Tabelle erstellen: `CREATE TABLE`

| Aufgabe | Syntax |
| --- | --- |
| Definiert neue Tabellen mit Spalten und Datentypen. | `CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(80));` |

```sql
-- Grundlegende Tabellenerstellung
CREATE TABLE employees (
    id INT AUTO_INCREMENT PRIMARY
KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) UNIQUE,
    salary DECIMAL(10,2),
    hire_date DATE,
    department VARCHAR(50)
);
-- Tabellenstruktur anzeigen
DESCRIBE employees;
SHOW COLUMNS FROM employees;
```

### Tabelle ändern: `ALTER TABLE`

| Aufgabe | Syntax |
| --- | --- |
| Neue Spalte hinzufügen | `ALTER TABLE employees ADD COLUMN phone VARCHAR(15);` |
| Spaltentyp ändern | `ALTER TABLE employees MODIFY COLUMN salary DECIMAL(12,2);` |
| Spalte löschen | `ALTER TABLE employees DROP COLUMN phone;` |
| Tabelle umbenennen | `RENAME TABLE employees TO staff;` |

:::quiz database-alter-1
Was bewirkt `ALTER TABLE employees ADD COLUMN phone VARCHAR(15)`?

- [ ] Löscht die Spalte phone
- [ ] Modifiziert die Spalte phone
- [x] Fügt der Tabelle employees eine neue Spalte namens phone hinzu
- [ ] Benennt die Tabelle um

`ALTER TABLE ... ADD COLUMN` fügt einer bestehenden Tabelle eine neue Spalte hinzu. Die neue Spalte wird mit dem angegebenen Datentyp hinzugefügt und ist für vorhandene Zeilen NULL, sofern kein Standardwert angegeben wird.
:::

### Tabelleninformationen: `SHOW`

| Aufgabe | Syntax |
| --- | --- |
| Alle Tabellen anzeigen | `SHOW TABLES;` |
| Tabellenstruktur anzeigen | `SHOW CREATE TABLE employees;` |
| Tabellenstatus anzeigen | `SHOW TABLE STATUS LIKE 'employees';` |
| Zeilen in Tabelle zählen | `SELECT COUNT(*) FROM employees;` |

## Datenmanipulation & CRUD-Operationen

### Daten einfügen: `INSERT INTO`

| Aufgabe | Syntax |
| --- | --- |
| Fügt neue Datensätze in Ihre Tabellen ein. | `INSERT INTO users (id, name) VALUES (1, 'Ada');` |

```sql
-- Einzelnen Datensatz einfügen
INSERT INTO employees (name, email, salary, hire_date,
department)
VALUES ('John Doe', 'john@company.com', 75000.00,
'2024-01-15', 'Engineering');
-- Mehrere Datensätze einfügen
INSERT INTO employees (name, email, salary,
department) VALUES
('Jane Smith', 'jane@company.com', 80000.00,
'Marketing'),
('Bob Johnson', 'bob@company.com', 65000.00, 'Sales');
-- Aus einer anderen Tabelle einfügen
INSERT INTO backup_employees
SELECT * FROM employees WHERE department =
'Engineering';
```

### Daten aktualisieren: `UPDATE`

| Aufgabe | Syntax |
| --- | --- |
| Einzelnen Datensatz aktualisieren | `UPDATE employees SET salary = 85000.00, department = 'Senior Engineering' WHERE id = 1;` |
| Aktualisieren mit JOIN | `UPDATE employees e JOIN departments d ON e.department = d.name SET e.salary = e.salary + d.bonus;` |

```sql
-- Einzelnen Datensatz aktualisieren
UPDATE employees
SET salary = 85000.00, department = 'Senior Engineering'
WHERE id = 1;
-- Mehrere Datensätze aktualisieren
UPDATE employees
SET salary = salary * 1.05
WHERE hire_date < '2024-01-01';
-- Aktualisieren mit JOIN
UPDATE employees e
JOIN departments d ON e.department = d.name
SET e.salary = e.salary + d.bonus;
```

### Daten löschen: `DELETE FROM`

| Aufgabe | Syntax |
| --- | --- |
| Spezifische Datensätze löschen | `DELETE FROM employees WHERE department = 'Temporary';` |
| Tabelle leeren (schneller für alle Datensätze) | `TRUNCATE TABLE temp_employees;` |

```sql
-- Spezifische Datensätze löschen
DELETE FROM employees
WHERE department = 'Temporary';
-- Löschen mit Bedingungen
DELETE FROM employees
WHERE hire_date < '2020-01-01' AND salary < 50000;
-- Tabelle leeren (schneller für alle Datensätze)
TRUNCATE TABLE temp_employees;
```

### Daten ersetzen: `REPLACE INTO`

| Aufgabe | Syntax |
| --- | --- |
| Fügt Datensätze ein oder aktualisiert sie basierend auf dem Primärschlüssel. | `REPLACE INTO users (id, name) VALUES (1, 'Ada');` |

```sql
-- Datensatz ersetzen (einfügen oder aktualisieren)
REPLACE INTO employees (id, name, email, salary)
VALUES (1, 'John Doe Updated',
'john.new@company.com', 90000);
-- Bei doppelter Schlüsselverletzung aktualisieren
INSERT INTO employees (id, name, salary)
VALUES (1, 'John Doe', 85000)
ON DUPLICATE KEY UPDATE salary = VALUES(salary);
```

## Datenabfrage & Auswahl

### Basis-SELECT: `SELECT`

<!-- quick: SELECT id, name FROM users; -->

| Aufgabe | Syntax |
| --- | --- |
| Alle Spalten auswählen | `SELECT * FROM employees;` |
| Spezifische Spalten auswählen | `SELECT name, email, salary FROM employees;` |
| Auswahl mit Alias | `SELECT name AS employee_name, salary AS annual_salary FROM employees;` |
| Eindeutige Werte auswählen | `SELECT DISTINCT department FROM employees;` |

### Daten filtern: `WHERE`

<!-- quick: SELECT * FROM users WHERE id = 1; -->

| Aufgabe | Syntax |
| --- | --- |
| Grundlegende Bedingungen | `SELECT * FROM employees WHERE salary > 70000;` |
| Mehrere Bedingungen | `SELECT * FROM employees WHERE department = 'Engineering' AND salary > 75000;` |
| Musterabgleich | `SELECT * FROM employees WHERE name LIKE 'John%';` |
| Bereichsabfragen | `SELECT * FROM employees WHERE hire_date BETWEEN '2023-01-01' AND '2023-12-31';` |

:::quiz database-where-1
Was entspricht `LIKE 'John%'` in einer WHERE-Klausel?

- [ ] Nur exakte Übereinstimmungen mit "John"
- [ ] Werte, die mit "John" enden
- [x] Werte, die mit "John" beginnen
- [ ] Werte, die irgendwo "John" enthalten

Das `%`-Platzhalterzeichen in SQL steht für eine beliebige Zeichenfolge. `LIKE 'John%'` passt auf jeden Wert, der mit "John" beginnt, wie z.B. "John", "Johnny", "Johnson" usw.
:::

### Daten sortieren: `ORDER BY`

<!-- quick: SELECT * FROM users ORDER BY name; -->

| Aufgabe | Syntax |
| --- | --- |
| Nach einer einzelnen Spalte sortieren | `SELECT * FROM employees ORDER BY salary DESC;` |
| Nach mehreren Spalten sortieren | `SELECT * FROM employees ORDER BY department ASC, salary DESC;` |
| Sortieren mit LIMIT | `SELECT * FROM employees ORDER BY hire_date DESC LIMIT 10;` |

### Ergebnisse begrenzen: `LIMIT`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| Aufgabe | Syntax |
| --- | --- |
| Anzahl der Ergebnisse begrenzen | `SELECT * FROM employees LIMIT 5;` |
| Paginierung mit OFFSET | `SELECT * FROM employees ORDER BY id LIMIT 10 OFFSET 20;` |
| Top N Ergebnisse | `SELECT * FROM employees ORDER BY salary DESC LIMIT 5;` |

## Erweiterte Abfragen

### Aggregatfunktionen: `COUNT`, `SUM`, `AVG`

<!-- quick: SELECT COUNT(*) FROM users; -->

| Aufgabe | Syntax |
| --- | --- |
| Datensätze zählen | `SELECT COUNT(*) FROM employees;` |
| Summe und Durchschnitt | `SELECT SUM(salary) as total_payroll, AVG(salary) as avg_salary FROM employees;` |
| Gruppenstatistiken | `SELECT department, COUNT(*) as employee_count, AVG(salary) as avg_salary FROM employees GROUP BY department;` |
| Having-Klausel zur Gruppenfilterung | `SELECT department, COUNT(*) as count FROM employees GROUP BY department HAVING COUNT(*) > 5;` |

### Unterabfragen: Geschachtelte Abfragen

| Aufgabe | Syntax |
| --- | --- |
| Unterabfrage in der WHERE-Klausel | `SELECT * FROM employees WHERE salary > (SELECT AVG(salary) FROM employees);` |
| Unterabfrage mit IN | `SELECT * FROM employees WHERE department IN ( SELECT name FROM departments WHERE budget > 100000 );` |

```sql
-- Unterabfrage in der WHERE-Klausel
SELECT * FROM employees
WHERE salary > (SELECT AVG(salary) FROM employees);
-- Unterabfrage mit IN
SELECT * FROM employees
WHERE department IN (
    SELECT name FROM departments WHERE budget >
100000
);
-- Korrelierte Unterabfrage
SELECT * FROM employees e1
WHERE salary > (
    SELECT AVG(salary) FROM employees e2
    WHERE e2.department = e1.department
);
```

### Tabellen-Joins: `JOIN`

<!-- quick: SELECT u.name FROM users u JOIN orders o ON u.id = o.user_id; -->

| Aufgabe | Syntax |
| --- | --- |
| Inner Join | `SELECT e.name, e.salary, d.department_name FROM employees e INNER JOIN departments d ON e.department = d.id;` |
| Left Join | `SELECT e.name, d.department_name FROM employees e LEFT JOIN departments d ON e.department = d.id;` |

```sql
-- Inner Join
SELECT e.name, e.salary, d.department_name
FROM employees e
INNER JOIN departments d ON e.department = d.id;
-- Left Join
SELECT e.name, d.department_name
FROM employees e
LEFT JOIN departments d ON e.department = d.id;
-- Mehrere Joins
SELECT e.name, d.department_name, p.project_name
FROM employees e
LEFT JOIN departments d ON e.department = d.id
LEFT JOIN projects p ON e.id = p.employee_id;
```

### Fensterfunktionen: Erweiterte Analysen

| Aufgabe | Syntax |
| --- | --- |
| Zeilennummerierung | `SELECT name, salary, ROW_NUMBER() OVER (ORDER BY salary DESC) as rank FROM employees;` |
| Laufende Summen | `SELECT name, salary, SUM(salary) OVER (ORDER BY hire_date) as running_total FROM employees;` |
| Partitionierung nach Gruppen | `SELECT name, department, salary, AVG(salary) OVER (PARTITION BY department) as dept_avg FROM employees;` |

## Datenbank-Constraints & Integrität

### Primärschlüssel: `PRIMARY KEY`

| Aufgabe | Syntax |
| --- | --- |
| Primärschlüssel mit einer Spalte | `CREATE TABLE employees ( id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100) );` |
| Zusammengesetzter Primärschlüssel | `CREATE TABLE order_items ( order_id INT, product_id INT, quantity INT, PRIMARY KEY (order_id, product_id) );` |

### Fremdschlüssel: `FOREIGN KEY`

| Aufgabe | Syntax |
| --- | --- |
| Erhält die referentielle Integrität zwischen Tabellen. | `FOREIGN KEY (user_id) REFERENCES users(id)` |

```sql
-- Fremdschlüssel-Constraint hinzufügen
CREATE TABLE orders (
    id INT PRIMARY KEY,
    customer_id INT,
    FOREIGN KEY (customer_id) REFERENCES customers(id)
);
-- Fremdschlüssel zu bestehender Tabelle hinzufügen
ALTER TABLE employees
ADD CONSTRAINT fk_department
FOREIGN KEY (department_id) REFERENCES
departments(id);
```

### Eindeutigkeits-Constraints: `UNIQUE`

| Aufgabe | Syntax |
| --- | --- |
| Eindeutigkeits-Constraint für eine einzelne Spalte | `ALTER TABLE employees ADD CONSTRAINT unique_email UNIQUE (email);` |
| Zusammengesetzter Eindeutigkeits-Constraint | `ALTER TABLE employees ADD CONSTRAINT unique_name_dept UNIQUE (name, department);` |

### Check-Constraints: `CHECK`

| Aufgabe | Syntax |
| --- | --- |
| Einfacher Check-Constraint | `ALTER TABLE employees ADD CONSTRAINT check_salary CHECK (salary > 0);` |
| Komplexer Check-Constraint | `ALTER TABLE employees ADD CONSTRAINT check_age CHECK (YEAR(CURDATE()) - YEAR(birth_date) >= 18);` |

## Datenbankleistung & Optimierung

### Indizes: `CREATE INDEX`

| Aufgabe | Syntax |
| --- | --- |
| Index für eine einzelne Spalte erstellen | `CREATE INDEX idx_employee_name ON employees(name);` |
| Zusammengesetzter Index | `CREATE INDEX idx_dept_salary ON employees(department, salary);` |
| Eindeutiger Index | `CREATE UNIQUE INDEX idx_employee_email ON employees(email);` |
| Tabellenindizes anzeigen | `SHOW INDEX FROM employees;` |

### Abfrageoptimierung: `EXPLAIN`

| Aufgabe | Syntax |
| --- | --- |
| Analyse des Abfrageausführungsplans | `EXPLAIN SELECT * FROM employees WHERE salary > 75000;` |
| Detaillierte Analyse | `EXPLAIN ANALYZE SELECT e.name, d.department_name FROM employees e JOIN departments d ON e.department = d.id;` |

### Leistungsüberwachung

| Aufgabe | Syntax |
| --- | --- |
| Laufende Prozesse anzeigen | `SHOW PROCESSLIST;` |
| Datenbankstatus anzeigen | `SHOW STATUS LIKE 'Slow_queries';` |
| Informationen zum Abfrage-Cache | `SHOW STATUS LIKE 'Qcache%';` |

### Datenbankwartung

| Aufgabe | Syntax |
| --- | --- |
| Tabellenoptimierung | `OPTIMIZE TABLE employees;` |
| Tabellenstatistiken analysieren | `ANALYZE TABLE employees;` |
| Tabellenintegrität prüfen | `CHECK TABLE employees;` |
| Tabelle bei Bedarf reparieren | `REPAIR TABLE employees;` |

## Datenimport/Export

### Daten importieren: `LOAD DATA`

| Aufgabe | Syntax |
| --- | --- |
| Importiert Daten aus externen Dateien in Datenbanktabellen. | `LOAD DATA LOCAL INFILE 'data.csv' INTO TABLE users FIELDS TERMINATED BY ',';` |

```sql
-- Aus CSV-Datei importieren
LOAD DATA INFILE 'employees.csv'
INTO TABLE employees
FIELDS TERMINATED BY ','
LINES TERMINATED BY '\n'
IGNORE 1 ROWS;
-- Import mit Spaltenzuordnung
LOAD DATA INFILE 'data.csv'
INTO TABLE employees (name, email, salary);
```

### Daten exportieren: `SELECT INTO`

| Aufgabe | Syntax |
| --- | --- |
| Exportiert Abfrageergebnisse in externe Dateien. | `SELECT * FROM users INTO OUTFILE '/tmp/users.csv' FIELDS TERMINATED BY ',';` |

```sql
-- Export in CSV-Datei
SELECT name, email, salary
INTO OUTFILE 'employee_export.csv'
FIELDS TERMINATED BY ','
LINES TERMINATED BY '\n'
FROM employees;
-- Export mit mysqldump
mysqldump -u username -p --tab=/path/to/export
database_name table_name
```

### Datenmigration: Zwischen Datenbanken

| Aufgabe | Syntax |
| --- | --- |
| Tabelle aus bestehender Struktur erstellen | `CREATE TABLE employees_backup LIKE employees;` |
| Daten zwischen Tabellen kopieren | `INSERT INTO employees_backup SELECT * FROM employees;` |
| Migration mit Bedingungen | `INSERT INTO new_employees SELECT * FROM old_employees WHERE active = 1;` |

### Massenoperationen

| Aufgabe | Syntax |
| --- | --- |
| Effiziente Handhabung von groß angelegten Datenoperationen. | `INSERT INTO users (id, name) VALUES (1, 'Ada'), (2, 'Sam');` |

```sql
-- Masseneinfügung mit INSERT IGNORE
INSERT IGNORE INTO employees (name, email) VALUES
('John Doe', 'john@email.com'),
('Jane Smith', 'jane@email.com');
-- Stapelaktualisierungen
UPDATE employees SET salary = salary * 1.1 WHERE
department = 'Sales';
```

## Datenbank-Sicherheit & Zugriffskontrolle

### Benutzerverwaltung: `CREATE USER`

| Aufgabe | Syntax |
| --- | --- |
| Benutzer mit Passwort erstellen | `CREATE USER 'app_user'@'localhost' IDENTIFIED BY 'secure_password';` |
| Benutzer für spezifischen Host erstellen | `CREATE USER 'remote_user'@'192.168.1.%' IDENTIFIED BY 'password';` |
| Benutzer löschen | `DROP USER 'old_user'@'localhost';` |

### Berechtigungen: `GRANT` & `REVOKE`

| Aufgabe | Syntax |
| --- | --- |
| Spezifische Berechtigungen erteilen | `GRANT SELECT, INSERT ON company_db.employees TO 'app_user'@'localhost';` |
| Alle Berechtigungen erteilen | `GRANT ALL PRIVILEGES ON company_db.* TO 'admin_user'@'localhost';` |
| Berechtigungen entziehen | `REVOKE INSERT ON company_db.employees FROM 'app_user'@'localhost';` |
| Benutzerberechtigungen anzeigen | `SHOW GRANTS FOR 'app_user'@'localhost';` |

### Datenbankrollen

| Aufgabe | Syntax |
| --- | --- |
| Rolle erstellen (MySQL 8.0+) | `CREATE ROLE 'app_read_role', 'app_write_role';` |
| Rolle dem Benutzer zuweisen | `GRANT 'app_read_role' TO 'readonly_user'@'localhost';` |

```sql
-- Rolle erstellen (MySQL 8.0+)
CREATE ROLE 'app_read_role', 'app_write_role';
-- Berechtigungen der Rolle erteilen
GRANT SELECT ON company_db.* TO 'app_read_role';
GRANT INSERT, UPDATE, DELETE ON company_db.* TO
'app_write_role';
-- Rolle dem Benutzer zuweisen
GRANT 'app_read_role' TO 'readonly_user'@'localhost';
```

### Schutz vor SQL-Injection

| Aufgabe | Syntax |
| --- | --- |
| Schutz vor gängigen Sicherheitslücken. | `SELECT * FROM users WHERE id = ?;` |

```sql
-- Prepared Statements verwenden (Anwendungsebene)
-- Schlecht: SELECT * FROM users WHERE id = ' + userInput
-- Gut: Parameterisierte Abfragen verwenden
-- Eingabedaten typvalidieren
-- Gespeicherte Prozeduren verwenden, wenn möglich
-- Prinzip der geringsten Rechte anwenden
```

## Datenbankinstallation & Einrichtung

### MySQL-Installation

| Aufgabe | Syntax |
| --- | --- |
| Beliebte Open-Source relationale Datenbank. | `sudo apt install mysql-server` |

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install mysql-server
# MySQL-Dienst starten
sudo systemctl start mysql
sudo systemctl enable mysql
# Installation absichern
sudo mysql_secure_installation
```

### PostgreSQL-Installation

| Aufgabe | Syntax |
| --- | --- |
| Fortschrittliche Open-Source relationale Datenbank. | `sudo apt install postgresql` |

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install postgresql
postgresql-contrib
# Zum postgres-Benutzer wechseln
sudo -u postgres psql
# Datenbank und Benutzer erstellen
CREATE DATABASE myapp;
CREATE USER myuser WITH
PASSWORD 'mypassword';
```

### SQLite-Einrichtung

| Aufgabe | Syntax |
| --- | --- |
| SQLite installieren | `sudo apt install sqlite3` |
| Datenbankdatei erstellen | `sqlite3 mydatabase.db` |

```bash
# SQLite installieren
sudo apt install sqlite3
# Datenbankdatei erstellen
sqlite3 mydatabase.db
# Grundlegende SQLite-Befehle
.help
.tables
.schema tablename
.quit
```

## Datenbankkonfiguration & Tuning

### MySQL-Konfiguration

| Aufgabe | Syntax |
| --- | --- |
| Wichtige MySQL-Konfigurationsparameter. | `SHOW VARIABLES LIKE 'max_connections';` |

```sql
-- my.cnf Konfigurationsdatei
[mysqld]
innodb_buffer_pool_size = 1G
max_connections = 200
query_cache_size = 64M
tmp_table_size = 64M
max_heap_table_size = 64M
-- Aktuelle Einstellungen anzeigen
SHOW VARIABLES LIKE 'innodb_buffer_pool_size';
SHOW STATUS LIKE 'Connections';
```

### Verbindungsverwaltung

| Aufgabe | Syntax |
| --- | --- |
| Aktuelle Verbindungen anzeigen | `SHOW PROCESSLIST;` |
| Spezifische Verbindung beenden | `KILL CONNECTION 123;` |

```sql
-- Aktuelle Verbindungen anzeigen
SHOW PROCESSLIST;
-- Spezifische Verbindung beenden
KILL CONNECTION 123;
-- Timeout-Einstellungen für Verbindungen
SET SESSION wait_timeout = 600;
SET SESSION interactive_timeout = 600;
```

### Backup-Konfiguration

| Aufgabe | Syntax |
| --- | --- |
| Einrichtung automatisierter Datenbank-Backups. | `mysqldump --single-transaction -u root -p mydb > backup.sql` |

```bash
# Automatisiertes Backup-Skript
#!/bin/bash
DATE=$(date +%Y%m%d_%H%M%S)
mysqldump -u backup_user -p mydatabase >
backup_$DATE.sql
# Planung mit Cron
0 2 * * * /path/to/backup_script.sh
```

### Überwachung & Protokollierung

| Aufgabe | Syntax |
| --- | --- |
| Überwachung der Datenbankaktivität und Leistung. | `SHOW PROCESSLIST;` |

```sql
-- Point-in-Time Recovery Einrichtung
SET GLOBAL log_bin = ON;
-- Slow Query Log aktivieren
SET GLOBAL slow_query_log = 'ON';
SET GLOBAL long_query_time = 2;
-- Datenbankgröße anzeigen
SELECT
    table_schema AS 'Database',
    SUM(data_length + index_length) / 1024 / 1024 AS 'Size
(MB)'
FROM information_schema.tables
GROUP BY table_schema;
```

## SQL Best Practices

### Best Practices für das Schreiben von Abfragen

| Aufgabe | Syntax |
| --- | --- |
| Aussagekräftige Tabellenaliase verwenden | `SELECT e.name, d.department_name FROM employees e JOIN departments d ON e.dept_id = d.id;` |
| Spaltennamen anstelle von SELECT * angeben | `SELECT name, email, salary FROM employees;` |

```sql
-- Aussagekräftige Tabellenaliase verwenden
SELECT e.name, d.department_name
FROM employees e
JOIN departments d ON e.dept_id = d.id;
-- Spaltennamen anstelle von SELECT * angeben
SELECT name, email, salary FROM employees;
-- Angemessene Datentypen verwenden
CREATE TABLE products (
    id INT PRIMARY KEY,
    price DECIMAL(10,2) NOT NULL,
    created_at TIMESTAMP DEFAULT
CURRENT_TIMESTAMP
);
```

### Tipps zur Leistungsoptimierung

| Aufgabe | Syntax |
| --- | --- |
| Indizes für häufig abgefragte Spalten verwenden | `CREATE INDEX idx_employee_dept ON employees(department);` |
| Ergebnissets begrenzen, wenn möglich | `SELECT name FROM employees WHERE active = 1 LIMIT 100;` |
| EXISTS anstelle von IN für Unterabfragen verwenden | `SELECT * FROM customers c WHERE EXISTS (SELECT 1 FROM orders o WHERE o.customer_id = c.id);` |

## Relevante Links

- [MySQL Spickzettel](./mysql.md)
- [PostgreSQL Spickzettel](./postgresql.md)
- [SQLite Spickzettel](./sqlite.md)
- [MongoDB Spickzettel](./mongodb.md)
- [Redis Spickzettel](./redis.md)
- [Python Spickzettel](https://labex.io/pythoncheatsheet/de)
- [JavaScript Spickzettel](./javascript.md)
- [DevOps Spickzettel](./devops.md)
