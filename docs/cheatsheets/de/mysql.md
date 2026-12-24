---
reference: syntax
title: 'MySQL Spickzettel | LabEx'
description: 'Erlernen Sie die MySQL-Datenbankverwaltung mit diesem umfassenden Spickzettel. Schnelle Referenz für SQL-Abfragen, Joins, Indizes, Transaktionen, gespeicherte Prozeduren und Datenbankadministration.'
pdfUrl: '/cheatsheets/pdf/mysql-cheatsheet.pdf'
---

# MySQL Spickzettel

> [MySQL mit praktischen Übungen lernen](https://labex.io/de/learn/mysql)
>
> Lernen Sie das Management von MySQL-Datenbanken durch praktische Übungen und reale Szenarien. LabEx bietet umfassende MySQL-Kurse, die wesentliche SQL-Operationen, Datenbankadministration, Leistungsoptimierung und fortgeschrittene Abfragetechniken abdecken. Meistern Sie eines der weltweit beliebtesten relationalen Datenbanksysteme.

## Datenbankverbindung & -verwaltung

### Mit Server verbinden: `mysql -u benutzername -p`

| Aufgabe | Syntax |
| --- | --- |
| Mit Benutzername und Passwortabfrage verbinden | `mysql -u root -p` |
| Mit spezifischer Datenbank verbinden | `mysql -u benutzername -p datenbankname` |
| Mit Remote-Server verbinden | `mysql -h hostname -u benutzername -p` |
| Verbindung mit Port-Spezifikation | `mysql -h hostname -P 3306 -u benutzername -p datenbankname` |

### Datenbankoperationen: `CREATE` / `DROP` / `USE`

<!-- quick: SHOW DATABASES; -->

| Aufgabe | Syntax |
| --- | --- |
| Neue Datenbank erstellen | `CREATE DATABASE firmen_db;` |
| Alle Datenbanken auflisten | `SHOW DATABASES;` |
| Eine Datenbank zur Verwendung auswählen | `USE firmen_db;` |
| Eine Datenbank löschen (dauerhaft entfernen) | `DROP DATABASE alte_datenbank;` |

:::quiz mysql-database-1
Was bewirkt `USE datenbankname`?

- [ ] Erstellt eine neue Datenbank
- [ ] Löscht die Datenbank
- [x] Wählt die Datenbank für nachfolgende Operationen aus
- [ ] Zeigt alle Tabellen in der Datenbank an

Die `USE`-Anweisung wählt eine Datenbank aus und macht sie zur aktiven Datenbank für alle nachfolgenden SQL-Anweisungen. Dies entspricht der Auswahl einer Datenbank bei der Verbindung mit `mysql -u benutzer -p datenbankname`.
:::

### Daten exportieren: `mysqldump`

| Aufgabe | Syntax |
| --- | --- |
| Gesamte Datenbank exportieren | `mysqldump -u benutzername -p datenbankname > backup.sql` |
| Spezifische Tabelle exportieren | `mysqldump -u benutzername -p datenbankname tabellenname > tabellen_backup.sql` |
| Nur Struktur exportieren | `mysqldump -u benutzername -p --no-data datenbankname > struktur.sql` |
| Vollständiges Datenbank-Backup mit Routinen und Triggern | `mysqldump -u benutzername -p --routines --triggers datenbankname > backup.sql` |

### Daten importieren: `mysql < datei.sql`

| Aufgabe | Syntax |
| --- | --- |
| SQL-Datei in eine MySQL-Datenbank importieren. | `mysql -u root -p mydb < backup.sql` |

```bash
# SQL-Datei in Datenbank importieren
mysql -u benutzername -p datenbankname < backup.sql
# Importieren ohne Datenbankangabe (falls in Datei enthalten)
mysql -u benutzername -p < voll_backup.sql
```

### Benutzerverwaltung: `CREATE USER` / `GRANT`

| Aufgabe | Syntax |
| --- | --- |
| Neuen Benutzer erstellen | `CREATE USER 'neueruser'@'localhost' IDENTIFIED BY 'passwort';` |
| Alle Privilegien gewähren | `GRANT ALL PRIVILEGES ON datenbankname.* TO 'user'@'localhost';` |
| Spezifische Privilegien gewähren | `GRANT SELECT, INSERT, UPDATE ON tabellenname TO 'user'@'localhost';` |
| Berechtigungsänderungen anwenden | `FLUSH PRIVILEGES;` |

### Serverinformationen anzeigen: `SHOW STATUS` / `SHOW VARIABLES`

<!-- quick: SELECT VERSION(); -->

| Aufgabe | Syntax |
| --- | --- |
| Serverstatus anzeigen | `SHOW STATUS;` |
| Konfigurationsvariablen anzeigen | `SHOW VARIABLES;` |
| Aktuelle Prozesse anzeigen | `SHOW PROCESSLIST;` |

## Tabellenstruktur & Schema

### Tabelle erstellen: `CREATE TABLE`

| Aufgabe | Syntax |
| --- | --- |
| Neue Tabellen mit angegebenen Spalten und Datentypen erstellen. | `CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(80));` |

```sql
# Tabelle mit verschiedenen Datentypen erstellen
CREATE TABLE benutzer (
    id INT AUTO_INCREMENT PRIMARY KEY,
    benutzername VARCHAR(50) NOT NULL,
    email VARCHAR(100) UNIQUE,
    alter INT,
    erstellt_am TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

# Tabelle mit Fremdschlüssel erstellen
CREATE TABLE bestellungen (
    bestell_id INT AUTO_INCREMENT PRIMARY KEY,
    benutzer_id INT,
    FOREIGN KEY (benutzer_id) REFERENCES benutzer(id)
);
```

### Tabelleninformationen: `DESCRIBE` / `SHOW`

<!-- quick: DESCRIBE users; -->

| Aufgabe | Syntax |
| --- | --- |
| Tabellenstruktur anzeigen | `DESCRIBE benutzer;` |
| Alternative Syntax | `SHOW COLUMNS FROM benutzer;` |
| Alle Tabellen auflisten | `SHOW TABLES;` |
| CREATE-Anweisung für Tabelle anzeigen | `SHOW CREATE TABLE benutzer;` |

### Tabellen ändern: `ALTER TABLE`

| Aufgabe | Syntax |
| --- | --- |
| Neue Spalte hinzufügen | `ALTER TABLE benutzer ADD COLUMN telefon VARCHAR(20);` |
| Spalte löschen | `ALTER TABLE benutzer DROP COLUMN alter;` |
| Spaltentyp ändern | `ALTER TABLE benutzer MODIFY COLUMN benutzername VARCHAR(100);` |
| Spalte umbenennen | `ALTER TABLE benutzer CHANGE alter_name neuer_name VARCHAR(50);` |

## Datenmanipulation & CRUD-Operationen

### Daten einfügen: `INSERT INTO`

| Aufgabe | Syntax |
| --- | --- |
| Einzelnen Datensatz einfügen | `INSERT INTO benutzer (benutzername, email, alter) VALUES ('max_mustermann', 'max@email.de', 25);` |
| Aus einer anderen Tabelle einfügen | `INSERT INTO benutzer_backup SELECT * FROM benutzer;` |

```sql
# Einzelnen Datensatz einfügen
INSERT INTO benutzer (benutzername, email, alter)
VALUES ('max_mustermann', 'max@email.de', 25);
# Mehrere Datensätze einfügen
INSERT INTO benutzer (benutzername, email, alter) VALUES
('anna', 'anna@email.de', 30),
('bernd', 'bernd@email.de', 28);
# Aus einer anderen Tabelle einfügen
INSERT INTO benutzer_backup SELECT * FROM benutzer;
```

:::quiz mysql-insert-1
Wie lautet die korrekte Syntax zum Einfügen eines einzelnen Datensatzes?

- [x] `INSERT INTO tabellenname (spalte1, spalte2) VALUES (wert1, wert2);`
- [ ] `INSERT tabellenname VALUES (wert1, wert2);`
- [ ] `ADD INTO tabellenname (spalte1, spalte2) VALUES (wert1, wert2);`
- [ ] `INSERT tabellenname (spalte1, spalte2) = (wert1, wert2);`

Die korrekte Syntax lautet `INSERT INTO tabellenname (spalten) VALUES (werte)`. Das Schlüsselwort `INTO` ist erforderlich, und Sie müssen sowohl die Spaltennamen als auch die entsprechenden Werte angeben.
:::

### Daten aktualisieren: `UPDATE`

| Aufgabe | Syntax |
| --- | --- |
| Spezifischen Datensatz aktualisieren | `UPDATE benutzer SET alter = 26 WHERE benutzername = 'max_mustermann';` |
| Mehrere Spalten aktualisieren | `UPDATE benutzer SET alter = 31, email = 'anna_neu@email.de' WHERE benutzername = 'anna';` |
| Mit Berechnung aktualisieren | `UPDATE produkte SET preis = preis * 1.1 WHERE kategorie = 'elektronik';` |

### Daten löschen: `DELETE` / `TRUNCATE`

| Aufgabe | Syntax |
| --- | --- |
| Alle Datensätze löschen (Struktur beibehalten) | `DELETE FROM benutzer;` |
| Alle Datensätze löschen (schneller, setzt AUTO_INCREMENT zurück) | `TRUNCATE TABLE benutzer;` |
| Löschen mit JOIN | `DELETE b FROM benutzer b JOIN inaktive_konten i ON b.id = i.benutzer_id;` |

```sql
# Spezifische Datensätze löschen
DELETE FROM benutzer WHERE alter < 18;
# Alle Datensätze löschen (Struktur beibehalten)
DELETE FROM benutzer;
# Alle Datensätze löschen (schneller, setzt AUTO_INCREMENT zurück)
TRUNCATE TABLE benutzer;
# Löschen mit JOIN
DELETE b FROM benutzer b
JOIN inaktive_konten i ON b.id = i.benutzer_id;
```

### Daten ersetzen: `REPLACE` / `INSERT ... ON DUPLICATE KEY`

| Aufgabe | Syntax |
| --- | --- |
| Umgang mit doppelten Schlüsselwerten beim Einfügen. | `REPLACE INTO users (id, name) VALUES (1, 'Ada');` |

```sql
# Vorhandenen ersetzen oder neu einfügen
REPLACE INTO benutzer (id, benutzername, email)
VALUES (1, 'aktualisierter_user', 'neu@email.de');
# Einfügen oder Aktualisieren bei doppeltem Schlüssel
INSERT INTO benutzer (benutzername, email)
VALUES ('max', 'max@email.de')
ON DUPLICATE KEY UPDATE email = VALUES(email);
```

## Datenabfrage & Auswahl

### Basis-SELECT: `SELECT * FROM`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| Aufgabe | Syntax |
| --- | --- |
| Alle Spalten auswählen | `SELECT * FROM benutzer;` |
| Spezifische Spalten auswählen | `SELECT benutzername, email FROM benutzer;` |
| Mit WHERE-Bedingung auswählen | `SELECT * FROM benutzer WHERE alter > 25;` |
| Mit mehreren Bedingungen auswählen | `SELECT * FROM benutzer WHERE alter > 20 AND email LIKE '%gmail.com';` |

:::quiz mysql-select-1
Was gibt `SELECT * FROM benutzer` zurück?

- [ ] Nur die erste Zeile aus der Benutzer-Tabelle
- [ ] Nur die Spalte benutzername
- [ ] Die Tabellenstruktur
- [x] Alle Spalten und alle Zeilen aus der Benutzer-Tabelle

Das `*`-Wildcard wählt alle Spalten aus, und ohne eine WHERE-Klausel werden alle Zeilen zurückgegeben. Dies ist nützlich, um alle Daten anzuzeigen, sollte aber bei großen Tabellen mit Vorsicht verwendet werden.
:::

### Sortieren & Begrenzen: `ORDER BY` / `LIMIT`

| Aufgabe | Syntax |
| --- | --- |
| Ergebnisse sortieren | `SELECT * FROM benutzer ORDER BY alter DESC;` |
| Nach mehreren Spalten sortieren | `SELECT * FROM benutzer ORDER BY alter DESC, benutzername ASC;` |
| Ergebnisse begrenzen | `SELECT * FROM benutzer LIMIT 10;` |
| Paginierung (die ersten 10 überspringen, die nächsten 10 nehmen) | `SELECT * FROM benutzer LIMIT 10 OFFSET 10;` |

### Filtern: `WHERE` / `LIKE` / `IN`

| Aufgabe | Syntax |
| --- | --- |
| Musterabgleich | `SELECT * FROM benutzer WHERE benutzername LIKE 'max%';` |
| Mehrere Werte | `SELECT * FROM benutzer WHERE alter IN (25, 30, 35);` |
| Bereichsfilterung | `SELECT * FROM benutzer WHERE alter BETWEEN 20 AND 30;` |
| NULL-Prüfungen | `SELECT * FROM benutzer WHERE email IS NOT NULL;` |

### Gruppieren: `GROUP BY` / `HAVING`

<!-- quick: SELECT city, COUNT(*) FROM users GROUP BY city; -->

| Aufgabe | Syntax |
| --- | --- |
| Nach Spalte gruppieren | `SELECT alter, COUNT(*) FROM benutzer GROUP BY alter;` |
| Gruppierung mit Bedingung für Gruppen | `SELECT alter, COUNT(*) as anzahl FROM benutzer GROUP BY alter HAVING anzahl > 1;` |
| Mehrere Gruppierungsspalten | `SELECT alter, geschlecht, COUNT(*) FROM benutzer GROUP BY alter, geschlecht;` |

## Erweiterte Abfragen

### JOIN-Operationen: `INNER` / `LEFT` / `RIGHT`

Daten aus mehreren Tabellen kombinieren.

```sql
# Inner Join (nur übereinstimmende Datensätze)
SELECT b.benutzername, bst.bestelldatum
FROM benutzer b
INNER JOIN bestellungen bst ON b.id = bst.benutzer_id;
# Left Join (alle Benutzer, übereinstimmende Bestellungen)
SELECT b.benutzername, bst.bestelldatum
FROM benutzer b
LEFT JOIN bestellungen bst ON b.id = bst.benutzer_id;
# Mehrere Joins
SELECT b.benutzername, bst.bestelldatum, p.produktname
FROM benutzer b
JOIN bestellungen bst ON b.id = bst.benutzer_id
JOIN produkte p ON bst.produkt_id = p.id;
```

:::quiz mysql-join-1
Was ist der Unterschied zwischen INNER JOIN und LEFT JOIN?

- [ ] Es gibt keinen Unterschied
- [x] INNER JOIN gibt nur übereinstimmende Zeilen zurück, LEFT JOIN gibt alle Zeilen aus der linken Tabelle zurück
- [ ] INNER JOIN ist schneller
- [ ] LEFT JOIN funktioniert nur mit zwei Tabellen

INNER JOIN gibt nur Zeilen zurück, für die es eine Übereinstimmung in beiden Tabellen gibt. LEFT JOIN gibt alle Zeilen aus der linken Tabelle und übereinstimmende Zeilen aus der rechten Tabelle zurück, wobei für nicht übereinstimmende Zeilen der rechten Tabelle NULL-Werte verwendet werden.
:::

### Subqueries: `SELECT` innerhalb von `SELECT`

| Aufgabe | Syntax |
| --- | --- |
| Subquery in WHERE-Klausel | `SELECT * FROM benutzer WHERE id IN (SELECT benutzer_id FROM bestellungen WHERE gesamt > 100);` |
| Korrelierte Subquery | `SELECT benutzername FROM benutzer b1 WHERE alter > (SELECT AVG(alter) FROM benutzer b2);` |

```sql
# Subquery in WHERE-Klausel
SELECT * FROM benutzer
WHERE id IN (SELECT benutzer_id FROM bestellungen WHERE gesamt > 100);
# Korrelierte Subquery
SELECT benutzername FROM benutzer b1
WHERE alter > (SELECT AVG(alter) FROM benutzer b2);
# Subquery in SELECT
SELECT benutzername,
(SELECT COUNT(*) FROM bestellungen WHERE benutzer_id = benutzer.id) as anzahl_bestellungen
FROM benutzer;
```

### Aggregatfunktionen: `COUNT` / `SUM` / `AVG`

| Aufgabe | Syntax |
| --- | --- |
| Aggregat mit Gruppierung | `SELECT abteilung, AVG(gehalt) FROM mitarbeiter GROUP BY abteilung;` |

```sql
# Basis-Aggregate
SELECT COUNT(*) FROM benutzer;
SELECT AVG(alter), MIN(alter), MAX(alter) FROM benutzer;
SELECT SUM(gesamt) FROM bestellungen;
# Aggregat mit Gruppierung
SELECT abteilung, AVG(gehalt)
FROM mitarbeiter GROUP BY abteilung;
# Mehrere Aggregate
SELECT
    COUNT(*) as gesamt_benutzer,
    AVG(alter) as durchschnitts_alter,
    MAX(erstellt_am) as neueste_anmeldung
FROM benutzer;
```

### Window Functions: `OVER` / `PARTITION BY`

| Aufgabe | Syntax |
| --- | --- |
| Ranking-Funktionen | `SELECT benutzername, alter, RANK() OVER (ORDER BY alter DESC) as alter_rang FROM benutzer;` |
| Laufende Summen | `SELECT bestelldatum, gesamt, SUM(gesamt) OVER (ORDER BY bestelldatum) as laufende_summe FROM bestellungen;` |

```sql
# Ranking-Funktionen
SELECT benutzername, alter,
RANK() OVER (ORDER BY alter DESC) as alter_rang
FROM benutzer;
# Partitionierung nach Gruppe
SELECT benutzername, abteilung, gehalt,
AVG(gehalt) OVER (PARTITION BY abteilung) as abt_durchschnitt
FROM mitarbeiter;
# Laufende Summen
SELECT bestelldatum, gesamt,
SUM(gesamt) OVER (ORDER BY bestelldatum) as laufende_summe
FROM bestellungen;
```

## Indizes & Leistung

### Index erstellen: `CREATE INDEX`

| Aufgabe | Syntax |
| --- | --- |
| Regulären Index erstellen | `CREATE INDEX idx_benutzername ON benutzer(benutzername);` |
| Zusammengesetzten Index erstellen | `CREATE INDEX idx_benutzer_alter ON benutzer(benutzername, alter);` |
| Eindeutigen Index erstellen | `CREATE UNIQUE INDEX idx_email ON benutzer(email);` |
| Indizes für Tabelle anzeigen | `SHOW INDEXES FROM benutzer;` |

### Abfrageanalyse: `EXPLAIN`

<!-- quick: EXPLAIN SELECT * FROM users WHERE id = 1; -->

| Aufgabe | Syntax |
| --- | --- |
| Abfrageausführungsplan anzeigen | `EXPLAIN SELECT * FROM benutzer WHERE alter > 25;` |
| Detaillierte Analyse | `EXPLAIN FORMAT=JSON SELECT b.*, bst.gesamt FROM benutzer b JOIN bestellungen bst ON b.id = bst.benutzer_id;` |

```sql
# Abfrageausführungsplan anzeigen
EXPLAIN SELECT * FROM benutzer WHERE alter > 25;
# Detaillierte Analyse
EXPLAIN FORMAT=JSON SELECT b.*, bst.gesamt
FROM benutzer b JOIN bestellungen bst ON b.id = bst.benutzer_id;
# Abfrageleistung anzeigen
SHOW PROFILES;
SET profiling = 1;
```

### Abfragen optimieren: Best Practices

| Aufgabe | Syntax |
| --- | --- |
| Spezifische Spalten anstelle von * verwenden | `SELECT benutzername, email FROM benutzer WHERE id = 1;` |
| LIMIT für große Datensätze verwenden | `SELECT * FROM protokolle ORDER BY erstellt_am DESC LIMIT 1000;` |
| Korrekte WHERE-Bedingungen verwenden | `SELECT * FROM bestellungen WHERE benutzer_id = 123 AND status = 'ausstehend';` |

```sql
# Spezifische Spalten anstelle von * verwenden
SELECT benutzername, email FROM benutzer WHERE id = 1;
# LIMIT für große Datensätze verwenden
SELECT * FROM protokolle ORDER BY erstellt_am DESC LIMIT 1000;
# Korrekte WHERE-Bedingungen verwenden
SELECT * FROM bestellungen WHERE benutzer_id = 123 AND status = 'ausstehend';
-- Covering Indexes verwenden, wenn möglich
```

### Tabellenwartung: `OPTIMIZE` / `ANALYZE`

| Aufgabe | Syntax |
| --- | --- |
| Tabellenspeicher optimieren | `OPTIMIZE TABLE benutzer;` |
| Tabellenstatistiken aktualisieren | `ANALYZE TABLE benutzer;` |
| Tabellenintegrität prüfen | `CHECK TABLE benutzer;` |
| Tabelle bei Bedarf reparieren | `REPAIR TABLE benutzer;` |

## Datenimport/Export

### Daten laden: `LOAD DATA INFILE`

| Aufgabe | Syntax |
| --- | --- |
| Daten aus CSV- und Textdateien importieren. | `LOAD DATA LOCAL INFILE 'data.csv' INTO TABLE users FIELDS TERMINATED BY ',';` |

```sql
# CSV-Datei laden
LOAD DATA INFILE '/pfad/zu/daten.csv'
INTO TABLE benutzer
FIELDS TERMINATED BY ','
ENCLOSED BY '"'
LINES TERMINATED BY '\n'
IGNORE 1 ROWS;
# Mit spezifischen Spalten laden
LOAD DATA INFILE '/pfad/zu/daten.csv'
INTO TABLE benutzer (benutzername, email, alter);
```

### Daten exportieren: `SELECT INTO OUTFILE`

| Aufgabe | Syntax |
| --- | --- |
| Abfrageergebnisse in Dateien exportieren. | `SELECT * FROM users INTO OUTFILE '/tmp/users.csv' FIELDS TERMINATED BY ',';` |

```sql
# In CSV-Datei exportieren
SELECT benutzername, email, alter
FROM benutzer
INTO OUTFILE '/pfad/zu/export.csv'
FIELDS TERMINATED BY ','
ENCLOSED BY '"'
LINES TERMINATED BY '\n';
```

### Backup & Wiederherstellung: `mysqldump` / `mysql`

| Aufgabe | Syntax |
| --- | --- |
| Spezifische Tabellen sichern | `mysqldump -u benutzername -p datenbankname tabelle1 tabelle2 > tabellen_backup.sql` |
| Von Remote-Server exportieren | `mysqldump -h remote_host -u benutzername -p datenbankname > remote_backup.sql` |
| Direkte Datenkopie zwischen Servern | `mysqldump -h quelle_host -u user -p db_name \| mysql -h ziel_host -u user -p db_name` |

```bash
# Spezifische Tabellen sichern
mysqldump -u benutzername -p datenbankname tabelle1 tabelle2 > tabellen_backup.sql
# Aus Backup wiederherstellen
mysql -u benutzername -p datenbankname < backup.sql
# Von Remote-Server exportieren
mysqldump -h remote_host -u benutzername -p datenbankname > remote_backup.sql
# In lokale Datenbank importieren
mysql -u lokaler_user -p lokale_datenbank < remote_backup.sql
# Direkte Datenkopie zwischen Servern
mysqldump -h quelle_host -u user -p db_name | mysql -h ziel_host -u user -p db_name
```

## Datentypen & Funktionen

### Häufige Datentypen: Zahlen, Text, Daten

| Aufgabe | Syntax |
| --- | --- |
| Numerische Typen | `INT, BIGINT, DECIMAL(10,2), FLOAT, DOUBLE` |
| String-Typen | `VARCHAR(255), TEXT, CHAR(10), MEDIUMTEXT, LONGTEXT` |
| Datums- und Uhrzeittypen | `DATE, TIME, DATETIME, TIMESTAMP, YEAR` |
| Boolean und Binär | `BOOLEAN, BLOB, VARBINARY` |

```sql
# Numerische Typen
INT, BIGINT, DECIMAL(10,2), FLOAT, DOUBLE
# String-Typen
VARCHAR(255), TEXT, CHAR(10), MEDIUMTEXT, LONGTEXT
# Datums- und Uhrzeittypen
DATE, TIME, DATETIME, TIMESTAMP, YEAR
# Boolean und Binär
BOOLEAN, BLOB, VARBINARY

# Beispiel Tabellenerstellung
CREATE TABLE produkte (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    preis DECIMAL(10,2),
    erstellt_am TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
```

### String-Funktionen: `CONCAT` / `SUBSTRING` / `LENGTH`

| Aufgabe | Syntax |
| --- | --- |
| String-Verkettung | `SELECT CONCAT(vorname, ' ', nachname) as vollname FROM benutzer;` |
| Musterabgleich und Ersetzung | `SELECT REPLACE(telefon, '-', '.') FROM benutzer WHERE telefon LIKE '___-___-____';` |

```sql
# String-Verkettung
SELECT CONCAT(vorname, ' ', nachname) as vollname FROM benutzer;
# String-Operationen
SELECT SUBSTRING(email, 1, LOCATE('@', email)-1) as benutzername FROM benutzer;
SELECT LENGTH(benutzername), UPPER(benutzername) FROM benutzer;
# Musterabgleich und Ersetzung
SELECT REPLACE(telefon, '-', '.') FROM benutzer WHERE telefon LIKE '___-___-____';
```

### Datumsfunktionen: `NOW()` / `DATE_ADD` / `DATEDIFF`

| Aufgabe | Syntax |
| --- | --- |
| Aktuelles Datum und Uhrzeit | `SELECT NOW(), CURDATE(), CURTIME();` |
| Datumsformatierung | `SELECT DATE_FORMAT(erstellt_am, '%Y-%m-%d %H:%i') as formatiertes_datum FROM bestellungen;` |

```sql
# Aktuelles Datum und Uhrzeit
SELECT NOW(), CURDATE(), CURTIME();
# Datumsarithmetik
SELECT DATE_ADD(erstellt_am, INTERVAL 30 DAY) as ablaufdatum FROM benutzer;
SELECT DATEDIFF(NOW(), erstellt_am) as tage_seit_anmeldung FROM benutzer;
# Datumsformatierung
SELECT DATE_FORMAT(erstellt_am, '%Y-%m-%d %H:%i') as formatiertes_datum FROM bestellungen;
```

### Numerische Funktionen: `ROUND` / `ABS` / `RAND`

| Aufgabe | Syntax |
| --- | --- |
| Mathematische Funktionen | `SELECT ROUND(preis, 2), ABS(gewinn_verlust), SQRT(flaeche) FROM produkte;` |
| Zufall und Statistik | `SELECT RAND(), FLOOR(preis), CEIL(bewertung) FROM produkte;` |
| Aggregierte Mathematik | `SELECT AVG(preis), STDDEV(preis), VARIANCE(preis) FROM produkte;` |

## Transaktionsverwaltung

### Transaktionssteuerung: `BEGIN` / `COMMIT` / `ROLLBACK`

| Aufgabe | Syntax |
| --- | --- |
| Transaktion starten | `BEGIN;` |
| oder | `START TRANSACTION;` |
| Änderungen übernehmen | `COMMIT;` |
| Oder bei Fehler zurückrollen | `ROLLBACK;` |

```sql
# Transaktion starten
BEGIN;
# oder
START TRANSACTION;
# Operationen durchführen
UPDATE konten SET saldo = saldo - 100 WHERE id = 1;
UPDATE konten SET saldo = saldo + 100 WHERE id = 2;
# Änderungen übernehmen
COMMIT;
# Oder bei Fehler zurückrollen
ROLLBACK;
```

### Transaktionsisolation: `SET TRANSACTION ISOLATION`

| Aufgabe | Syntax |
| --- | --- |
| Steuern, wie Transaktionen miteinander interagieren. | `SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED;` |

```sql
# Isolationsstufe festlegen
SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
SET TRANSACTION ISOLATION LEVEL REPEATABLE READ;
SET TRANSACTION ISOLATION LEVEL SERIALIZABLE;
# Aktuelle Isolationsstufe anzeigen
SELECT @@transaction_isolation;
```

### Sperren: `LOCK TABLES` / `SELECT FOR UPDATE`

| Aufgabe | Syntax |
| --- | --- |
| Gleichzeitigen Zugriff auf Daten steuern. | `SELECT * FROM users WHERE id = 1 FOR UPDATE;` |

```sql
# Tabellen für exklusiven Zugriff sperren
LOCK TABLES benutzer WRITE, bestellungen READ;
# Operationen durchführen
# ...
UNLOCK TABLES;
# Zeilensperrung in Transaktionen
BEGIN;
SELECT * FROM konten WHERE id = 1 FOR UPDATE;
UPDATE konten SET saldo = saldo - 100 WHERE id = 1;
COMMIT;
```

### Savepoints: `SAVEPOINT` / `ROLLBACK TO`

| Aufgabe | Syntax |
| --- | --- |
| Rücksetzpunkte innerhalb von Transaktionen erstellen. | `SAVEPOINT before_edit;` |

```sql
BEGIN;
INSERT INTO benutzer (benutzername) VALUES ('user1');
SAVEPOINT sp1;
INSERT INTO benutzer (benutzername) VALUES ('user2');
SAVEPOINT sp2;
INSERT INTO benutzer (benutzername) VALUES ('user3');
# Zurückrollen zum Savepoint
ROLLBACK TO sp1;
COMMIT;
```

## Erweiterte SQL-Techniken

### Common Table Expressions (CTEs): `WITH`

| Aufgabe | Syntax |
| --- | --- |
| Temporäre Ergebnismengen für komplexe Abfragen erstellen. | `WITH active AS (SELECT * FROM users WHERE active = 1) SELECT * FROM active;` |

```sql
# Einfache CTE
WITH benutzer_bestellungen AS (
    SELECT benutzer_id, COUNT(*) as anzahl_bestellungen,
           SUM(gesamt) as gesamtbetrag
    FROM bestellungen
    GROUP BY benutzer_id
)
SELECT b.benutzername, uo.anzahl_bestellungen, uo.gesamtbetrag
FROM benutzer b
JOIN benutzer_bestellungen uo ON b.id = uo.benutzer_id
WHERE uo.gesamtbetrag > 1000;
```

### Stored Procedures: `CREATE PROCEDURE`

| Aufgabe | Syntax |
| --- | --- |
| Wiederverwendbare Prozeduren für die Datenbank erstellen. | `CREATE PROCEDURE list_users() SELECT * FROM users;` |

```sql
# Stored Procedure erstellen
DELIMITER //
CREATE PROCEDURE HoleBenutzerBestellungen(IN benutzer_id INT)
BEGIN
    SELECT bst.*, p.produktname
    FROM bestellungen bst
    JOIN produkte p ON bst.produkt_id = p.id
    WHERE bst.benutzer_id = benutzer_id;
END //
DELIMITER ;
# Prozedur aufrufen
CALL HoleBenutzerBestellungen(123);
```

### Trigger: `CREATE TRIGGER`

| Aufgabe | Syntax |
| --- | --- |
| Code automatisch als Reaktion auf Datenbankereignisse ausführen. | `SHOW TRIGGERS;` |

```sql
# Trigger für Audit-Protokollierung erstellen
CREATE TRIGGER benutzer_update_audit
AFTER UPDATE ON benutzer
FOR EACH ROW
BEGIN
    INSERT INTO benutzer_audit (benutzer_id, alte_email, neue_email, geaendert_am)
    VALUES (NEW.id, OLD.email, NEW.email, NOW());
END;
# Trigger anzeigen
SHOW TRIGGERS;
```

### Views: `CREATE VIEW`

| Aufgabe | Syntax |
| --- | --- |
| View wie eine Tabelle verwenden | `SELECT * FROM aktive_benutzer WHERE benutzername LIKE 'john%';` |
| View löschen | `DROP VIEW aktive_benutzer;` |

```sql
# View erstellen
CREATE VIEW aktive_benutzer AS
SELECT id, benutzername, email, erstellt_am
FROM benutzer
WHERE status = 'aktiv' AND letzte_anmeldung > DATE_SUB(NOW(), INTERVAL 30 DAY);
# View wie eine Tabelle verwenden
SELECT * FROM aktive_benutzer WHERE benutzername LIKE 'john%';
# View löschen
DROP VIEW aktive_benutzer;
```

## MySQL Installation & Einrichtung

### Installation: Paketmanager

| Aufgabe | Syntax |
| --- | --- |
| CentOS/RHEL | `sudo yum install mysql-server` |
| macOS mit Homebrew | `brew install mysql` |
| MySQL-Dienst starten | `sudo systemctl start mysql` |

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install mysql-server
# CentOS/RHEL
sudo yum install mysql-server
# macOS mit Homebrew
brew install mysql
# MySQL-Dienst starten
sudo systemctl start mysql
```

### Docker: `docker run mysql`

| Aufgabe | Syntax |
| --- | --- |
| MySQL-Container ausführen | `docker run --name mysql-dev -e MYSQL_ROOT_PASSWORD=passwort -p 3306:3306 -d mysql:8.0` |
| Mit dem containerisierten MySQL verbinden | `docker exec -it mysql-dev mysql -u root -p` |
| Datenbank im Container erstellen | `docker exec -it mysql-dev mysql -u root -p -e "CREATE DATABASE testdb;"` |

### Ersteinrichtung & Sicherheit

| Aufgabe | Syntax |
| --- | --- |
| Sicherheits-Skript ausführen | `sudo mysql_secure_installation` |
| Mit MySQL verbinden | `mysql -u root -p` |
| MySQL-Version anzeigen | `SELECT VERSION();` |
| Verbindungsstatus prüfen | `STATUS;` |
| Root-Passwort festlegen | `ALTER USER 'root'@'localhost' IDENTIFIED BY 'neues_passwort';` |

## Konfiguration & Einstellungen

### Konfigurationsdateien: `my.cnf`

| Aufgabe | Syntax |
| --- | --- |
| MySQL-Serverkonfigurationseinstellungen ändern. | `mysql --help` |

```ini
# Häufige Speicherorte
# Linux: /etc/mysql/my.cnf
# Windows: C:\ProgramData\MySQL\MySQL Server\my.ini
# macOS: /usr/local/etc/my.cnf

[mysqld]
max_connections = 200
innodb_buffer_pool_size = 1G
query_cache_size = 64M
slow_query_log = 1
long_query_time = 2
```

### Laufzeitkonfiguration: `SET GLOBAL`

| Aufgabe | Syntax |
| --- | --- |
| Einstellungen ändern, während MySQL läuft. | `SHOW GLOBAL VARIABLES;` |

```sql
# Globale Variablen festlegen
SET GLOBAL max_connections = 500;
SET GLOBAL slow_query_log = ON;
# Aktuelle Einstellungen anzeigen
SHOW VARIABLES LIKE 'max_connections';
SHOW GLOBAL STATUS LIKE 'Slow_queries';
```

### Leistungsoptimierung: Speicher & Cache

| Aufgabe | Syntax |
| --- | --- |
| MySQL-Leistungseinstellungen optimieren. | `EXPLAIN SELECT * FROM users WHERE id = 1;` |

```sql
# Speichernutzung anzeigen
SHOW VARIABLES LIKE '%buffer_pool_size%';
SHOW VARIABLES LIKE '%query_cache%';
# Leistung überwachen
SHOW STATUS LIKE 'Qcache%';
SHOW STATUS LIKE 'Created_tmp%';
# InnoDB-Einstellungen
SET GLOBAL innodb_buffer_pool_size = 2147483648; -- 2GB
```

### Protokollkonfiguration: Fehler- & Abfrageprotokolle

| Aufgabe | Syntax |
| --- | --- |
| MySQL-Protokollierung zur Überwachung und Fehlerbehebung konfigurieren. | `SHOW VARIABLES LIKE 'slow_query_log';` |

```sql
# Abfrageprotokollierung aktivieren
SET GLOBAL general_log = 'ON';
SET GLOBAL general_log_file = '/var/log/mysql/query.log';
# Slow Query Log
SET GLOBAL slow_query_log = 'ON';
SET GLOBAL long_query_time = 1;
# Protokolleinstellungen anzeigen
SHOW VARIABLES LIKE '%log%';
```

## Relevante Links

- [Datenbank Spickzettel](./database.md)
- [PostgreSQL Spickzettel](./postgresql.md)
- [SQLite Spickzettel](./sqlite.md)
- [MongoDB Spickzettel](./mongodb.md)
- [Redis Spickzettel](./redis.md)
- [Python Spickzettel](https://labex.io/pythoncheatsheet/de)
- [JavaScript Spickzettel](./javascript.md)
- [DevOps Spickzettel](./devops.md)
