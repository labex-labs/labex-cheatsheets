---
reference: syntax
title: 'MongoDB Spickzettel | LabEx'
description: 'Lernen Sie die MongoDB NoSQL-Datenbank mit diesem umfassenden Spickzettel. Schnelle Referenz für MongoDB-Abfragen, Aggregation, Indizierung, Sharding, Replikation und Dokumentendatenbankverwaltung.'
pdfUrl: '/cheatsheets/pdf/mongodb-cheatsheet.pdf'
---

# MongoDB Spickzettel

> [Lernen Sie MongoDB mit Hands-On-Labs](https://labex.io/de/learn/mongodb)
>
> Lernen Sie das NoSQL-Datenbankmanagement von MongoDB durch praktische Labs und reale Szenarien. LabEx bietet umfassende MongoDB-Kurse, die wesentliche Operationen, Dokumentabfragen, Aggregations-Pipelines, Indexierungsstrategien und fortgeschrittene Techniken abdecken. Meistern Sie das dokumentenbasierte Datenmodell von MongoDB, um skalierbare und flexible Datenbankanwendungen zu erstellen.

## Datenbank- & Collection-Verwaltung

### Datenbanken anzeigen: `show dbs`

<!-- quick: show dbs -->

| Aufgabe | Syntax |
| --- | --- |
| Alle Datenbanken anzeigen | `show dbs` |
| Aktuelle Datenbank anzeigen | `db` |
| Datenbank-Statistiken abrufen | `db.stats()` |
| Datenbank-Hilfe abrufen | `db.help()` |

### Datenbank verwenden: `use database_name`

| Aufgabe | Syntax |
| --- | --- |
| Wechselt zu einer bestimmten Datenbank (wird erstellt, falls sie nicht existiert). | `use mydb` |

```javascript
// Zu myapp Datenbank wechseln
use myapp
// Datenbank durch Einfügen von Daten erstellen
use newdb
db.users.insertOne({name: "John"})
```

:::quiz mongodb-use-1
Was passiert, wenn Sie in MongoDB `use newdb` ausführen?

- [ ] Es erstellt die Datenbank sofort
- [x] Es wechselt zur Datenbank (erstellt sie, wenn Sie zum ersten Mal Daten einfügen)
- [ ] Es löscht die Datenbank
- [ ] Es zeigt alle Collections in der Datenbank an

Der Befehl `use` wechselt zu einer Datenbank, aber MongoDB erstellt die Datenbank erst, wenn das erste Dokument eingefügt wird. Dies ist ein Ansatz der "faulen" Erstellung.
:::

### Datenbank löschen: `db.dropDatabase()`

| Aufgabe | Syntax |
| --- | --- |
| Löscht die aktuelle Datenbank und alle ihre Collections. | `db.dropDatabase()` |

```javascript
// Aktuelle Datenbank löschen
db.dropDatabase()
// Mit Datenbanknamen bestätigen
use myapp
db.dropDatabase()
```

### Collections anzeigen: `show collections`

<!-- quick: show collections -->

| Aufgabe | Syntax |
| --- | --- |
| Alle Collections anzeigen | `show collections` |
| Alternative Methode | `db.runCommand("listCollections")` |

### Collection erstellen: `db.createCollection()`

| Aufgabe | Syntax |
| --- | --- |
| Erstellt eine neue Collection mit optionaler Konfiguration. | `db.createCollection("users")` |

```javascript
// Einfache Collection erstellen
db.createCollection('users')
// Mit Optionen erstellen
db.createCollection('logs', {
  capped: true,
  size: 1000000,
  max: 1000,
})
```

### Collection löschen: `db.collection.drop()`

| Aufgabe | Syntax |
| --- | --- |
| Users Collection löschen | `db.users.drop()` |
| Prüfen, ob die Collection gelöscht wurde | `show collections` |

## Dokumentstruktur & Infos

### Collection-Statistiken: `db.collection.stats()`

<!-- quick: db.users.stats() -->

| Aufgabe | Syntax |
| --- | --- |
| Collection-Statistiken | `db.users.stats()` |
| Dokumente zählen | `db.users.countDocuments()` |
| Geschätzte Anzahl (schneller) | `db.users.estimatedDocumentCount()` |
| Collection-Indizes prüfen | `db.users.getIndexes()` |

### Beispiel-Dokumente: `db.collection.findOne()`

| Aufgabe | Syntax |
| --- | --- |
| Ein Dokument abrufen | `db.users.findOne()` |
| Spezifisches Dokument abrufen | `db.users.findOne({ name: 'John' })` |
| Dokument mit allen angezeigten Feldern abrufen | `db.users.findOne({}, { _id: 0 })` |

### Daten durchsuchen: `db.collection.find().limit()`

| Aufgabe | Syntax |
| --- | --- |
| Erste 5 Dokumente | `db.users.find().limit(5)` |
| Überspringen und Limitieren (Paginierung) | `db.users.find().skip(10).limit(5)` |
| Pretty Format | `db.users.find().pretty()` |

## Dokumente einfügen (Erstellen)

### Ein Dokument einfügen: `db.collection.insertOne()`

| Aufgabe | Syntax |
| --- | --- |
| Fügt ein einzelnes Dokument in eine Collection ein. | `db.users.insertOne({ name: "Ada" })` |

```javascript
// Einzelnes Dokument einfügen
db.users.insertOne({
  name: 'John Doe',
  age: 30,
  email: 'john@example.com',
})
// Einfügen mit benutzerdefiniertem _id
db.users.insertOne({
  _id: 'custom_id_123',
  name: 'Jane Doe',
  status: 'active',
})
```

:::quiz mongodb-insert-1
Was gibt `db.users.insertOne()` zurück?

- [x] Ein Bestätigungsobjekt mit der _id des eingefügten Dokuments
- [ ] Das eingefügte Dokument
- [ ] Nichts
- [ ] Die Anzahl der eingefügten Dokumente

`insertOne()` gibt ein Bestätigungsobjekt zurück, das `acknowledged: true` und `insertedId` mit der `_id` des eingefügten Dokuments enthält (oder die benutzerdefinierte `_id`, falls angegeben).
:::

### Mehrere Dokumente einfügen: `db.collection.insertMany()`

| Aufgabe | Syntax |
| --- | --- |
| Fügt mehrere Dokumente in einer einzigen Operation hinzu. | `db.users.insertMany([{ name: "Ada" }, { name: "Sam" }])` |

```javascript
// Mehrere Dokumente einfügen
db.users.insertMany([
  { name: 'Alice', age: 25 },
  { name: 'Bob', age: 35 },
  { name: 'Charlie', age: 28 },
])
// Einfügen mit Optionen
db.users.insertMany(
  [
    { name: 'Dave', age: 40 },
    { name: 'Eve', age: 22 },
  ],
  { ordered: false },
)
```

### Mit Datum einfügen: `new Date()`

| Aufgabe | Syntax |
| --- | --- |
| Fügt Dokumente mit Zeitstempel-Feldern hinzu. | `db.logs.insertOne({ createdAt: new Date() })` |

```javascript
// Mit aktuellem Datum einfügen
db.posts.insertOne({
  title: 'Mein Blogbeitrag',
  content: 'Beitragsinhalt hier',
  createdAt: new Date(),
  publishDate: ISODate('2024-01-15'),
})
```

### Verschachtelte Dokumente einfügen

| Aufgabe | Syntax |
| --- | --- |
| Fügt Dokumente mit eingebetteten Objekten und Arrays hinzu. | `db.users.insertOne({ address: { city: "Paris" } })` |

```javascript
// Mit verschachtelten Objekten einfügen
db.users.insertOne({
  name: 'John Doe',
  address: {
    street: '123 Main St',
    city: 'New York',
    zip: '10001',
  },
  hobbies: ['reading', 'swimming', 'coding'],
})
```

## Dokumentabfrage (Lesen)

### Einfache Suche: `db.collection.find()`

<!-- quick: db.users.find().limit(10) -->

| Aufgabe | Syntax |
| --- | --- |
| Alle Dokumente finden | `db.users.find()` |
| Mit Bedingung finden | `db.users.find({ age: 30 })` |
| Mit mehreren Bedingungen finden (AND) | `db.users.find({ age: 30, status: 'active' })` |
| Mit OR-Bedingung finden | `db.users.find({ $or: [{ age: 25 }, { age: 30 }] })` |

### Projektion: `db.collection.find({}, {})`

<!-- quick: db.users.find({}, {name: 1, _id: 0}) -->

| Aufgabe | Syntax |
| --- | --- |
| Spezifische Felder einschließen | `db.users.find({}, { name: 1, age: 1 })` |
| Spezifische Felder ausschließen | `db.users.find({}, { password: 0, _id: 0 })` |
| Verschachtelte Feldprojektion | `db.users.find({}, { 'address.city': 1 })` |

### Abfrageoperatoren: `$gt`, `$lt`, `$in` usw.

| Aufgabe | Syntax |
| --- | --- |
| Größer als, kleiner als | `db.users.find({ age: { $gt: 25, $lt: 40 } })` |
| In Array | `db.users.find({ status: { $in: ['active', 'pending'] } })` |
| Nicht gleich | `db.users.find({ status: { $ne: 'inactive' } })` |
| Existiert | `db.users.find({ email: { $exists: true } })` |

:::quiz mongodb-query-1
Was bedeutet `$gt` in MongoDB-Abfragen?

- [ ] Größer oder gleich
- [x] Größer als
- [ ] Gruppieren nach
- [ ] Gesamtmenge abrufen

`$gt` ist ein Vergleichsoperator, der "größer als" bedeutet. Er wird in Abfragen wie `{ age: { $gt: 25 } }` verwendet, um Dokumente zu finden, bei denen das Feld `age` größer als 25 ist.
:::

### Textsuche: `$text`, `$regex`

| Aufgabe | Syntax |
| --- | --- |
| Textsuche (erfordert Textindex) | `db.posts.find({ $text: { $search: 'mongodb tutorial' } })` |
| Regex-Suche | `db.users.find({ name: { $regex: '^John', $options: 'i' } })` |
| Case-insensitive Suche | `db.users.find({ email: { $regex: '@gmail.com$' } })` |

## Dokumentaktualisierungen

### Ein Dokument aktualisieren: `db.collection.updateOne()`

| Aufgabe | Syntax |
| --- | --- |
| Ändert das erste Dokument, das mit der Abfrage übereinstimmt. | `db.users.updateOne({ id: 1 }, { $set: { active: true } })` |

```javascript
// Einzelnes Feld aktualisieren
db.users.updateOne({ name: 'John Doe' }, { $set: { age: 31 } })
// Mehrere Felder aktualisieren
db.users.updateOne(
  { _id: ObjectId('...') },
  { $set: { age: 31, status: 'updated' } },
)
// Upsert (einfügen, falls nicht gefunden)
db.users.updateOne(
  { name: 'New User' },
  { $set: { age: 25 } },
  { upsert: true },
)
```

### Mehrere Dokumente aktualisieren: `db.collection.updateMany()`

| Aufgabe | Syntax |
| --- | --- |
| Mehrere Dokumente aktualisieren | `db.users.updateMany({ status: 'inactive' }, { $set: { status: 'archived' } })` |
| Werte inkrementieren | `db.posts.updateMany({ category: 'tech' }, { $inc: { views: 1 } })` |

### Aktualisierungsoperatoren: `$set`, `$unset`, `$push`

| Aufgabe | Syntax |
| --- | --- |
| Zu Array hinzufügen | `db.users.updateOne({ name: 'John' }, { $push: { hobbies: 'gaming' } })` |
| Aus Array ziehen | `db.users.updateOne({ name: 'John' }, { $pull: { hobbies: 'reading' } })` |

```javascript
// Felder setzen und entfernen
db.users.updateOne(
  { name: 'John' },
  { $set: { lastLogin: new Date() }, $unset: { temp: '' } },
)
// Zu Array hinzufügen
db.users.updateOne({ name: 'John' }, { $push: { hobbies: 'gaming' } })
// Aus Array ziehen
db.users.updateOne({ name: 'John' }, { $pull: { hobbies: 'reading' } })
```

:::quiz mongodb-update-1
Was bewirkt `$set` bei MongoDB-Update-Operationen?

- [ ] Löscht ein Feld
- [ ] Fügt ein Element zu einem Array hinzu
- [x] Setzt den Wert eines Feldes
- [ ] Entfernt ein Element aus einem Array

Der `$set`-Operator setzt den Wert eines Feldes in einem Dokument. Wenn das Feld nicht existiert, wird es erstellt. Wenn es existiert, wird der Wert aktualisiert.
:::

### Dokument ersetzen: `db.collection.replaceOne()`

| Aufgabe | Syntax |
| --- | --- |
| Ersetzt ein gesamtes Dokument außer dem \_id-Feld. | `db.users.replaceOne({ id: 1 }, { id: 1, name: "Ada" })` |

```javascript
// Gesamtes Dokument ersetzen
db.users.replaceOne(
  { name: 'John Doe' },
  {
    name: 'John Smith',
    age: 35,
    email: 'johnsmith@example.com',
  },
)
```

## Datenaggregation

### Grundlegende Aggregation: `db.collection.aggregate()`

| Aufgabe | Syntax |
| --- | --- |
| Verarbeitet Daten durch Aggregations-Pipeline-Stufen. | `db.users.aggregate([{ $match: { active: true } }])` |

```javascript
// Gruppieren und zählen
db.users.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }])
// Filtern und gruppieren
db.orders.aggregate([
  { $match: { status: 'completed' } },
  { $group: { _id: '$customerId', total: { $sum: '$amount' } } },
])
```

### Häufige Stufen: `$match`, `$group`, `$sort`

| Aufgabe | Syntax |
| --- | --- |
| Verwenden Sie Pipeline-Stufen, um Daten zu transformieren und zu analysieren. | `db.users.aggregate([{ $sort: { age: 1 } }, { $limit: 10 }])` |

```javascript
// Komplexe Aggregations-Pipeline
db.sales.aggregate([
  { $match: { date: { $gte: ISODate('2024-01-01') } } },
  {
    $group: {
      _id: '$product',
      totalSales: { $sum: '$amount' },
      avgPrice: { $avg: '$price' },
    },
  },
  { $sort: { totalSales: -1 } },
  { $limit: 10 },
])
```

### Aggregationsoperatoren: `$sum`, `$avg`, `$max`

| Aufgabe | Syntax |
| --- | --- |
| Berechnen Sie statistische Werte und führen Sie mathematische Operationen durch. | `db.users.aggregate([{ $group: { _id: "$city", n: { $sum: 1 } } }])` |

```javascript
// Statistische Operationen
db.products.aggregate([
  {
    $group: {
      _id: '$category',
      maxPrice: { $max: '$price' },
      minPrice: { $min: '$price' },
      avgPrice: { $avg: '$price' },
      count: { $sum: 1 },
    },
  },
])
```

### Projektionsstufe: `$project`

| Aufgabe | Syntax |
| --- | --- |
| Transformiert die Dokumentstruktur und erstellt berechnete Felder. | `db.users.aggregate([{ $project: { name: 1, _id: 0 } }])` |

```javascript
// Felder projizieren und berechnen
db.users.aggregate([
  {
    $project: {
      name: 1,
      age: 1,
      isAdult: { $gte: ['$age', 18] },
      fullName: { $concat: ['$firstName', ' ', '$lastName'] },
    },
  },
])
```

## Dokumentenlöschung

### Ein Dokument löschen: `db.collection.deleteOne()`

| Aufgabe | Syntax |
| --- | --- |
| Einzelnes Dokument löschen | `db.users.deleteOne({ name: 'John Doe' })` |
| Nach ID löschen | `db.users.deleteOne({ _id: ObjectId('...') })` |
| Mit Bedingung löschen | `db.posts.deleteOne({ status: 'draft', author: 'unknown' })` |

### Mehrere Dokumente löschen: `db.collection.deleteMany()`

| Aufgabe | Syntax |
| --- | --- |
| Mehrere Dokumente löschen | `db.users.deleteMany({ status: 'inactive' })` |
| Alle Dokumente löschen (Vorsicht!) | `db.temp_collection.deleteMany({})` |

```javascript
// Mehrere Dokumente löschen
db.users.deleteMany({ status: 'inactive' })
// Alle Dokumente löschen (Vorsicht!)
db.temp_collection.deleteMany({})
// Mit Datumsbedingung löschen
db.logs.deleteMany({
  createdAt: { $lt: new Date('2024-01-01') },
})
```

### Finden und Löschen: `db.collection.findOneAndDelete()`

| Aufgabe | Syntax |
| --- | --- |
| Finden und löschen | `const deletedDoc = db.users.findOneAndDelete({ status: 'pending' })` |
| Finden und löschen mit Optionen | `db.queue.findOneAndDelete({ processed: false }, { sort: { priority: -1 } })` |

## Indizierung & Performance

### Index erstellen: `db.collection.createIndex()`

| Aufgabe | Syntax |
| --- | --- |
| Einzelnes Feld Index | `db.users.createIndex({ email: 1 })` |
| Zusammengesetzter Index | `db.users.createIndex({ status: 1, createdAt: -1 })` |
| Textindex für Suche | `db.posts.createIndex({ title: 'text', content: 'text' })` |
| Eindeutiger Index | `db.users.createIndex({ email: 1 }, { unique: true })` |

### Indexverwaltung: `getIndexes()`, `dropIndex()`

<!-- quick: db.users.getIndexes() -->

| Aufgabe | Syntax |
| --- | --- |
| Alle Indizes auflisten | `db.users.getIndexes()` |
| Spezifischen Index löschen | `db.users.dropIndex({ email: 1 })` |
| Index nach Namen löschen | `db.users.dropIndex('email_1')` |
| Alle Indizes außer _id löschen | `db.users.dropIndexes()` |

### Abfrage-Performance: `explain()`

| Aufgabe | Syntax |
| --- | --- |
| Abfrageausführung erklären | `db.users.find({ age: { $gt: 25 } }).explain('executionStats')` |
| Prüfen, ob ein Index verwendet wird | `db.users.find({ email: 'john@example.com' }).explain()` |

```javascript
// Abfrageausführung erklären
db.users.find({ age: { $gt: 25 } }).explain('executionStats')
// Prüfen, ob ein Index verwendet wird
db.users.find({ email: 'john@example.com' }).explain()
// Aggregations-Performance analysieren
db.users
  .aggregate([
    { $match: { status: 'active' } },
    { $group: { _id: '$department', count: { $sum: 1 } } },
  ])
  .explain('executionStats')
```

### Performance-Tipps

| Aufgabe | Syntax |
| --- | --- |
| Projektion verwenden, um die Datenübertragung zu begrenzen | `db.users.find({ status: 'active' }, { name: 1, email: 1 })` |
| Ergebnisse für bessere Leistung begrenzen | `db.posts.find().sort({ createdAt: -1 }).limit(10)` |
| Hint verwenden, um einen bestimmten Index zu erzwingen | `db.users.find({ age: 25 }).hint({ age: 1 })` |

## MongoDB Shell & Verbindung

### Mit MongoDB verbinden: `mongosh`

| Aufgabe | Syntax |
| --- | --- |
| Mit lokaler MongoDB verbinden | `mongosh` |
| Mit spezifischem Host und Port verbinden | `mongosh "mongodb://localhost:27017"` |
| Mit Remote-Server verbinden | `mongosh "mongodb://username:password@host:port/database"` |
| Mit Optionen verbinden | `mongosh --host localhost --port 27017` |

### Shell-Helfer: `help`, `exit`

| Aufgabe | Syntax |
| --- | --- |
| Allgemeine Hilfe | `help` |
| Datenbankspezifische Hilfe | `db.help()` |
| Collection-spezifische Hilfe | `db.users.help()` |
| Shell beenden | `exit` |

### Shell-Variablen und Einstellungen

| Aufgabe | Syntax |
| --- | --- |
| Anzeigeoptionen konfigurieren | `db.users.find().pretty()` |
| Ausführungszeit anzeigen | `db.users.find({ age: 25 }).explain('executionStats')` |

```javascript
// Variable setzen
var myQuery = { status: 'active' }
db.users.find(myQuery)
// Anzeigeoptionen konfigurieren
db.users.find().pretty()
// Ausführungszeit anzeigen
db.users.find({ age: 25 }).explain('executionStats')
// JavaScript in Shell verwenden
var user = db.users.findOne({ name: 'John' })
print('Alter des Benutzers: ' + user.age)
```

## Daten Import & Export

### Daten importieren: `mongoimport`

| Aufgabe | Syntax |
| --- | --- |
| Lädt Daten aus JSON-, CSV- oder TSV-Dateien in MongoDB. | `mongoimport --db mydb --collection users --file users.json` |

```bash
# JSON-Datei importieren
mongoimport --db myapp --collection users --file users.json
# CSV-Datei importieren
mongoimport --db myapp --collection products \
  --type csv --headerline --file products.csv
# Import mit Upsert
mongoimport --db myapp --collection users \
  --file users.json --mode upsert
```

### Daten exportieren: `mongoexport`

| Aufgabe | Syntax |
| --- | --- |
| Exportiert MongoDB-Daten in das JSON- oder CSV-Format. | `mongoexport --db mydb --collection users --out users.json` |

```bash
# Export nach JSON
mongoexport --db myapp --collection users \
  --out users.json
# Export nach CSV
mongoexport --db myapp --collection users \
  --type csv --fields name,email,age --out users.csv
# Export mit Abfrage
mongoexport --db myapp --collection users \
  --query '{"status":"active"}' --out active_users.json
```

### Backup: `mongodump`

| Aufgabe | Syntax |
| --- | --- |
| Gesamte Datenbank sichern | `mongodump --db myapp --out /backup/` |
| Spezifische Collection sichern | `mongodump --db myapp --collection users --out /backup/` |
| Backup mit Komprimierung | `mongodump --db myapp --gzip --out /backup/` |

### Wiederherstellen: `mongorestore`

| Aufgabe | Syntax |
| --- | --- |
| Datenbank wiederherstellen | `mongorestore --db myapp /backup/myapp/` |
| Wiederherstellen mit Löschen | `mongorestore --db myapp --drop /backup/myapp/` |
| Komprimiertes Backup wiederherstellen | `mongorestore --gzip --db myapp /backup/myapp/` |

## MongoDB Installation & Einrichtung

### MongoDB Community Server

| Aufgabe | Syntax |
| --- | --- |
| Ubuntu/Debian | `sudo apt-get install -y mongodb-org` |
| MongoDB-Dienst starten | `sudo systemctl start mongod` |
| Auto-Start aktivieren | `sudo systemctl enable mongod` |
| Status prüfen | `sudo systemctl status mongod` |

### Docker-Installation

| Aufgabe | Syntax |
| --- | --- |
| MongoDB Image ziehen | `docker pull mongo` |
| Mit Container verbinden | `docker exec -it mongodb mongosh` |

```bash
# MongoDB Image ziehen
docker pull mongo
# MongoDB Container ausführen
docker run --name mongodb -d \
  -p 27017:27017 \
  -v mongodb_data:/data/db \
  mongo
# Mit Container verbinden
docker exec -it mongodb mongosh
```

### MongoDB Compass (GUI)

| Aufgabe | Syntax |
| --- | --- |
| Installieren und verwenden Sie das offizielle GUI-Tool von MongoDB. | `mongodb://localhost:27017` |

```bash
# Von mongodb.com herunterladen
# Mit Verbindungszeichenfolge verbinden
mongodb://localhost:27017
# Verfügbare Funktionen:
# - Visueller Abfrage-Builder
# - Schema-Analyse
# - Leistungsüberwachung
# - Indexverwaltung
```

## Konfiguration & Sicherheit

### Authentifizierung: Benutzer erstellen

| Aufgabe | Syntax |
| --- | --- |
| Richten Sie Datenbankbenutzer mit den richtigen Rollen und Berechtigungen ein. | `mongosh --username user --authenticationDatabase admin` |

```javascript
// Admin-Benutzer erstellen
use admin
db.createUser({
  user: "admin",
  pwd: "securepassword",
  roles: [{role: "root", db: "admin"}]
})
// Datenbankbenutzer erstellen
use myapp
db.createUser({
  user: "appuser",
  pwd: "password123",
  roles: [{role: "readWrite", db: "myapp"}]
})
```

### Authentifizierung aktivieren

| Aufgabe | Syntax |
| --- | --- |
| MongoDB neu starten | `sudo systemctl restart mongod` |
| Mit Authentifizierung verbinden | `mongosh -u admin -p --authenticationDatabase admin` |

```bash
# /etc/mongod.conf bearbeiten
security:
  authorization: enabled
# MongoDB neu starten
sudo systemctl restart mongod
# Mit Authentifizierung verbinden
mongosh -u admin -p --authenticationDatabase admin
```

### Replica Sets: `rs.initiate()`

| Aufgabe | Syntax |
| --- | --- |
| Richten Sie Replica Sets für Hochverfügbarkeit ein. | `rs.status()` |

```javascript
// Replica Set initialisieren
rs.initiate({
  _id: 'myReplicaSet',
  members: [
    { _id: 0, host: 'mongodb1:27017' },
    { _id: 1, host: 'mongodb2:27017' },
    { _id: 2, host: 'mongodb3:27017' },
  ],
})
// Replica Set Status prüfen
rs.status()
```

### Konfigurationsoptionen

| Aufgabe | Syntax |
| --- | --- |
| Häufige MongoDB-Konfigurationseinstellungen. | `mongod --config /etc/mongod.conf` |

```yaml
# mongod.conf Beispiel
storage:
  dbPath: /var/lib/mongodb
systemLog:
  destination: file
  path: /var/log/mongodb/mongod.log
net:
  port: 27017
  bindIp: 127.0.0.1
processManagement:
  fork: true
```

## Fehlerbehandlung & Debugging

### Häufige Fehler und Lösungen

| Aufgabe | Syntax |
| --- | --- |
| Prüfen, ob MongoDB läuft | `sudo systemctl status mongod` |
| Verfügbarkeit des Ports prüfen | `netstat -tuln \| grep 27017` |

```javascript
// Verbindungsfehler
// Prüfen, ob MongoDB läuft
sudo systemctl status mongod
// Verfügbarkeit des Ports prüfen
netstat -tuln | grep 27017
// Behandlung von Duplikatsschlüssel-Fehlern
try {
  db.users.insertOne({email: "existing@example.com"})
} catch (e) {
  if (e.code === 11000) {
    print("E-Mail existiert bereits")
  }
}
```

### Überwachung: `db.currentOp()`, `db.serverStatus()`

| Aufgabe | Syntax |
| --- | --- |
| Aktuelle Operationen prüfen | `db.currentOp()` |
| Langlaufende Operation beenden | `db.killOp(operationId)` |
| Serverstatus | `db.serverStatus()` |
| Verbindungsstatistiken | `db.runCommand({ connPoolStats: 1 })` |

### Profiling: `db.setProfilingLevel()`

| Aufgabe | Syntax |
| --- | --- |
| Profiling für langsame Operationen (>100ms) aktivieren | `db.setProfilingLevel(1, { slowms: 100 })` |
| Profiling für alle Operationen aktivieren | `db.setProfilingLevel(2)` |
| Profildaten anzeigen | `db.system.profile.find().sort({ ts: -1 }).limit(5)` |
| Profiling deaktivieren | `db.setProfilingLevel(0)` |

## Fortgeschrittene Operationen

### Transaktionen: `session.startTransaction()`

| Aufgabe | Syntax |
| --- | --- |
| Verwenden Sie Multi-Dokument-Transaktionen für Datenkonsistenz. | `const session = db.getMongo().startSession()` |

```javascript
// Sitzung und Transaktion starten
const session = db.getMongo().startSession()
session.startTransaction()
try {
  const users = session.getDatabase('myapp').users
  const accounts = session.getDatabase('myapp').accounts

  users.insertOne({ name: 'John', balance: 100 })
  accounts.updateOne({ userId: 'john' }, { $inc: { balance: -100 } })

  session.commitTransaction()
} catch (error) {
  session.abortTransaction()
} finally {
  session.endSession()
}
```

### Change Streams: `db.collection.watch()`

| Aufgabe | Syntax |
| --- | --- |
| Überwachen Sie Änderungen an Collections in Echtzeit. | `db.users.watch()` |

```javascript
// Collection-Änderungen überwachen
const changeStream = db.users.watch()
changeStream.on('change', (change) => {
  console.log('Änderung erkannt:', change)
})
// Mit Filter überwachen
const pipeline = [{ $match: { operationType: 'insert' } }]
const changeStream = db.users.watch(pipeline)
```

## Relevante Links

- [Datenbank Spickzettel](./database.md)
- [MySQL Spickzettel](./mysql.md)
- [PostgreSQL Spickzettel](./postgresql.md)
- [Redis Spickzettel](./redis.md)
- [SQLite Spickzettel](./sqlite.md)
- [Python Spickzettel](https://labex.io/pythoncheatsheet/de)
- [JavaScript Spickzettel](./javascript.md)
- [Docker Spickzettel](./docker.md)
- [DevOps Spickzettel](./devops.md)
