---
reference: commands
title: 'Redis Spickzettel | LabEx'
description: 'Lernen Sie den In-Memory-Datenspeicher Redis mit diesem umfassenden Spickzettel. Schnelle Referenz für Redis-Befehle, Datenstrukturen, Caching, Pub/Sub, Persistenz und Hochleistungs-Caching-Lösungen.'
pdfUrl: '/cheatsheets/pdf/redis-cheatsheet.pdf'
---

# Redis Spickzettel

> [Lernen Sie Redis mit Hands-On Labs](https://labex.io/de/learn/redis)
>
> Lernen Sie Redis In-Memory-Datenstrukturoperationen durch praktische Labs und reale Szenarien. LabEx bietet umfassende Redis-Kurse, die wesentliche Befehle, Datenstrukturen, Caching-Strategien, Pub/Sub-Messaging und Leistungsoptimierung abdecken. Meistern Sie Hochleistungs-Caching und Echtzeit-Datenverarbeitung.

## Redis Installation & Einrichtung

### Docker: `docker run redis`

| Befehl | Aufgabe |
| --- | --- |
| `docker run --name my-redis -p 6379:6379 -d redis` | Redis in Docker ausführen |
| `docker exec -it my-redis redis-cli` | Mit Redis CLI verbinden |
| `docker run --name redis-persistent -p 6379:6379 -v redis-data:/data -d redis` | Mit persistenter Speicherung ausführen |

### Linux: `sudo apt install redis`

| Befehl | Aufgabe |
| --- | --- |
| `sudo systemctl start redis-server` | Redis-Dienst starten |
| `sudo systemctl enable redis-server` | Auto-Start beim Booten aktivieren |
| `sudo systemctl status redis` | Status prüfen |

```bash
# Redis installieren
sudo apt update
sudo apt install redis-server
# Redis-Dienst starten
sudo systemctl start redis-server
# Auto-Start beim Booten aktivieren
sudo systemctl enable redis-server
# Status prüfen
sudo systemctl status redis
```

### Verbinden & Testen: `redis-cli`

<!-- quick: PING -->

| Befehl | Aufgabe |
| --- | --- |
| `redis-cli` | Mit lokalem Redis verbinden |
| `redis-cli PING` | Verbindung testen |
| `redis-cli -h hostname -p 6379 -a password` | Mit Remote-Redis verbinden |
| `redis-cli SET mykey "Hello Redis"` | Einzelnen Befehl ausführen |

## Grundlegende String-Operationen

### Setzen & Abrufen: `SET` / `GET`

<!-- quick: GET name -->

| Befehl | Aufgabe |
| --- | --- |
| `SET mykey "Hello World"` | Schlüssel-Wert-Paar setzen |
| `GET mykey` | Wert nach Schlüssel abrufen |
| `SET session:123 "user_data" EX 3600` | Setzen mit Ablaufzeit (in Sekunden) |
| `SET mykey "new_value" NX` | Nur setzen, wenn Schlüssel nicht existiert |

:::quiz redis-set-get-1
Was bewirkt `SET mykey "value" EX 3600`?

- [ ] Setzt den Schlüssel mit einem 3600 Byte großen Wert
- [ ] Setzt den Schlüssel nur, wenn er existiert
- [x] Setzt den Schlüssel mit einem Wert, der nach 3600 Sekunden abläuft
- [ ] Setzt den Schlüssel mit 3600 verschiedenen Werten

Die Option `EX` legt eine Ablaufzeit in Sekunden fest. `SET mykey "value" EX 3600` speichert den Wert und löscht ihn automatisch nach 3600 Sekunden (1 Stunde).
:::

### String-Manipulation: `APPEND` / `STRLEN`

| Befehl | Aufgabe |
| --- | --- |
| `APPEND mykey " - Welcome!"` | An bestehenden String anhängen |
| `STRLEN mykey` | String-Länge abrufen |
| `GETRANGE mykey 0 4` | Teilstring abrufen |
| `SETRANGE mykey 6 "Redis"` | Teilstring setzen |

### Zahlenoperationen: `INCR` / `DECR`

| Befehl | Aufgabe |
| --- | --- |
| `INCR counter` | Um 1 inkrementieren |
| `DECR counter` | Um 1 dekrementieren |
| `INCRBY counter 5` | Um einen bestimmten Betrag inkrementieren |
| `INCRBYFLOAT price 0.1` | Float inkrementieren |

:::quiz redis-incr-1
Was passiert, wenn Sie `INCR` für einen Schlüssel verwenden, der nicht existiert?

- [x] Redis erstellt den Schlüssel mit dem Wert 1
- [ ] Redis gibt einen Fehler zurück
- [ ] Redis erstellt den Schlüssel mit dem Wert 0
- [ ] Es passiert nichts

Wenn ein Schlüssel nicht existiert, behandelt `INCR` ihn so, als hätte er den Wert 0, inkrementiert ihn auf 1 und erstellt den Schlüssel. Dies macht `INCR` nützlich für die Initialisierung von Zählern.
:::

### Mehrfachoperationen: `MSET` / `MGET`

| Befehl | Aufgabe |
| --- | --- |
| `MSET key1 "value1" key2 "value2" key3 "value3"` | Mehrere Schlüssel auf einmal setzen |
| `MGET key1 key2 key3` | Mehrere Werte abrufen |
| `MSETNX key1 "val1" key2 "val2"` | Nur setzen, wenn keiner existiert |

## Listen-Operationen

Listen sind geordnete Sequenzen von Strings, nützlich als Warteschlangen oder Stacks.

### Elemente hinzufügen: `LPUSH` / `RPUSH`

| Befehl | Aufgabe |
| --- | --- |
| `LPUSH mylist "first"` | Zum Kopf (links) hinzufügen |
| `RPUSH mylist "last"` | Zum Schwanz (rechts) hinzufügen |
| `LPUSH mylist "item1" "item2" "item3"` | Mehrere Elemente hinzufügen |

### Elemente entfernen: `LPOP` / `RPOP`

| Befehl | Aufgabe |
| --- | --- |
| `LPOP mylist` | Vom Kopf entfernen |
| `RPOP mylist` | Vom Schwanz entfernen |
| `BLPOP mylist 10` | Blockierendes Pop (auf Element warten) |

### Elemente abrufen: `LRANGE` / `LINDEX`

<!-- quick: LRANGE queue 0 9 -->

| Befehl | Aufgabe |
| --- | --- |
| `LRANGE mylist 0 -1` | Gesamte Liste abrufen |
| `LRANGE mylist 0 2` | Die ersten 3 Elemente abrufen |
| `LINDEX mylist 0` | Spezifisches Element nach Index abrufen |
| `LLEN mylist` | Listenlänge abrufen |

:::quiz redis-list-1
Was gibt `LRANGE mylist 0 -1` zurück?

- [ ] Nur das erste Element
- [x] Alle Elemente in der Liste
- [ ] Nur das letzte Element
- [ ] Einen Fehler

`LRANGE` mit `0 -1` gibt alle Elemente in der Liste zurück. Die `0` ist der Startindex und `-1` repräsentiert das letzte Element, sodass dies alles vom ersten bis zum letzten Element abruft.
:::

### Listen-Dienstprogramme: `LSET` / `LTRIM`

| Befehl | Aufgabe |
| --- | --- |
| `LSET mylist 0 "new_value"` | Element am Index setzen |
| `LTRIM mylist 0 99` | Liste auf Bereich kürzen |
| `LPOS mylist "search_value"` | Position des Elements finden |

## Set-Operationen

Sets sind Sammlungen einzigartiger, ungeordneter String-Elemente.

### Grundlegende Set-Operationen: `SADD` / `SMEMBERS`

| Befehl | Aufgabe |
| --- | --- |
| `SADD myset "apple" "banana" "cherry"` | Elemente zum Set hinzufügen |
| `SMEMBERS myset` | Alle Set-Mitglieder abrufen |
| `SISMEMBER myset "apple"` | Prüfen, ob Element existiert |
| `SCARD myset` | Set-Größe abrufen |

:::quiz redis-set-1
Was passiert, wenn Sie versuchen, ein doppeltes Element zu einem Redis-Set hinzuzufügen?

- [ ] Es wird ein Fehler erzeugt
- [ ] Es ersetzt das vorhandene Element
- [x] Das Duplikat wird ignoriert und das Set bleibt unverändert
- [ ] Es wird eine Liste erstellt

Redis-Sets enthalten nur eindeutige Elemente. Wenn Sie versuchen, ein Element hinzuzufügen, das bereits existiert, ignoriert Redis dies und gibt 0 zurück (was anzeigt, dass keine Elemente hinzugefügt wurden). Das Set bleibt unverändert.
:::

### Set-Modifikationen: `SREM` / `SPOP`

| Befehl | Aufgabe |
| --- | --- |
| `SREM myset "banana"` | Spezifische Elemente entfernen |
| `SPOP myset` | Zufälliges Element entfernen und zurückgeben |
| `SRANDMEMBER myset` | Zufälliges Element ohne Entfernen abrufen |

### Set-Operationen: `SINTER` / `SUNION`

| Befehl | Aufgabe |
| --- | --- |
| `SINTER set1 set2` | Schnittmenge von Mengen |
| `SUNION set1 set2` | Vereinigungsmenge von Mengen |
| `SDIFF set1 set2` | Differenzmenge von Mengen |
| `SINTERSTORE result set1 set2` | Ergebnis in neuem Set speichern |

### Set-Dienstprogramme: `SMOVE` / `SSCAN`

| Befehl | Aufgabe |
| --- | --- |
| `SMOVE source_set dest_set "element"` | Element zwischen Sets verschieben |
| `SSCAN myset 0 MATCH "a*" COUNT 10` | Set inkrementell durchlaufen |

## Hash-Operationen

Hashes speichern Feld-Wert-Paare, ähnlich wie Mini-JSON-Objekte oder Dictionaries.

### Grundlegende Hash-Operationen: `HSET` / `HGET`

| Befehl | Aufgabe |
| --- | --- |
| `HSET user:123 name "John Doe" age 30` | Hash-Feld setzen |
| `HGET user:123 name` | Hash-Feld abrufen |
| `HMSET user:123 email "john@example.com" city "NYC"` | Mehrere Felder setzen |
| `HMGET user:123 name age email` | Mehrere Felder abrufen |

### Hash-Inspektion: `HKEYS` / `HVALS`

<!-- quick: HKEYS user:1 -->

| Befehl | Aufgabe |
| --- | --- |
| `HKEYS user:123` | Alle Feldnamen abrufen |
| `HVALS user:123` | Alle Werte abrufen |
| `HGETALL user:123` | Alle Felder und Werte abrufen |
| `HLEN user:123` | Anzahl der Felder abrufen |

### Hash-Dienstprogramme: `HEXISTS` / `HDEL`

| Befehl | Aufgabe |
| --- | --- |
| `HEXISTS user:123 email` | Prüfen, ob Feld existiert |
| `HDEL user:123 age city` | Felder löschen |
| `HINCRBY user:123 age 1` | Feld inkrementieren |
| `HINCRBYFLOAT user:123 balance 10.50` | Inkrementieren um Float |

### Hash-Durchlauf: `HSCAN`

| Befehl | Aufgabe |
| --- | --- |
| `HSCAN user:123 0` | Hash-Felder durchlaufen |
| `HSCAN user:123 0 MATCH "addr*" COUNT 10` | Durchlauf mit Musterabgleich |

## Sortierte Set-Operationen

Sortierte Sets kombinieren die Einzigartigkeit von Sets mit der Reihenfolge basierend auf Scores.

### Grundlegende Operationen: `ZADD` / `ZRANGE`

| Befehl | Aufgabe |
| --- | --- |
| `ZADD leaderboard 100 "player1" 200 "player2"` | Mitglieder mit Scores hinzufügen |
| `ZRANGE leaderboard 0 -1` | Mitglieder nach Rang abrufen (0-basiert) |
| `ZRANGE leaderboard 0 -1 WITHSCORES` | Mit Scores abrufen |
| `ZRANGEBYSCORE leaderboard 100 200` | Nach Score-Bereich abrufen |

### Sortiertes Set Info: `ZCARD` / `ZSCORE`

| Befehl | Aufgabe |
| --- | --- |
| `ZCARD leaderboard` | Set-Größe abrufen |
| `ZSCORE leaderboard "player1"` | Mitglieds-Score abrufen |
| `ZRANK leaderboard "player1"` | Mitglieds-Rang abrufen |
| `ZCOUNT leaderboard 100 200` | Anzahl der Mitglieder im Score-Bereich |

### Modifikationen: `ZREM` / `ZINCRBY`

| Befehl | Aufgabe |
| --- | --- |
| `ZREM leaderboard "player1"` | Mitglieder entfernen |
| `ZINCRBY leaderboard 10 "player2"` | Mitglieds-Score inkrementieren |
| `ZREMRANGEBYRANK leaderboard 0 2` | Nach Rang entfernen |
| `ZREMRANGEBYSCORE leaderboard 0 100` | Nach Score entfernen |

### Erweitert: `ZUNIONSTORE` / `ZINTERSTORE`

| Befehl | Aufgabe |
| --- | --- |
| `ZUNIONSTORE result 2 set1 set2` | Vereinigung sortierter Sets |
| `ZINTERSTORE result 2 set1 set2 WEIGHTS 1 2` | Schnittmenge mit Gewichten |
| `ZUNIONSTORE result 2 set1 set2 AGGREGATE MAX` | Mit Aggregationsfunktion |

## Schlüsselverwaltung

### Schlüsselinspektion: `KEYS` / `EXISTS`

<!-- quick: TYPE name -->

| Befehl | Aufgabe |
| --- | --- |
| `KEYS *` | Alle Schlüssel abrufen (vorsichtig in Produktion verwenden) |
| `KEYS user:*` | Schlüssel mit Muster |
| `KEYS *:profile` | Schlüssel, die mit Muster enden |
| `KEYS order:?` | Einzelzeichen-Wildcard |
| `EXISTS mykey` | Prüfen, ob Schlüssel existiert |

### Schlüsselinformationen: `TYPE` / `TTL`

| Befehl | Aufgabe |
| --- | --- |
| `TYPE mykey` | Datentyp des Schlüssels abrufen |
| `TTL mykey` | Verbleibende Lebensdauer (Sekunden) abrufen |
| `PTTL mykey` | TTL in Millisekunden abrufen |
| `PERSIST mykey` | Ablauf entfernen |

### Schlüsseloperationen: `RENAME` / `DEL`

| Befehl | Aufgabe |
| --- | --- |
| `RENAME oldkey newkey` | Schlüssel umbenennen |
| `RENAMENX oldkey newkey` | Nur umbenennen, wenn neuer Schlüssel nicht existiert |
| `DEL key1 key2 key3` | Schlüssel löschen |
| `MOVE mykey 1` | Schlüssel in eine andere Datenbank verschieben |

### Ablaufzeit: `EXPIRE` / `EXPIREAT`

<!-- quick: TTL name -->

| Befehl | Aufgabe |
| --- | --- |
| `EXPIRE mykey 3600` | Ablaufzeit in Sekunden festlegen |
| `EXPIREAT mykey 1609459200` | Ablaufzeit zu einem bestimmten Zeitstempel festlegen |
| `PEXPIRE mykey 60000` | Ablaufzeit in Millisekunden festlegen |

## Datenbankverwaltung

### Datenbankauswahl: `SELECT` / `FLUSHDB`

| Befehl | Aufgabe |
| --- | --- |
| `SELECT 0` | Datenbank auswählen (standardmäßig 0-15) |
| `FLUSHDB` | Aktuelle Datenbank leeren |
| `FLUSHALL` | Alle Datenbanken leeren |
| `DBSIZE` | Aktuelle Datenbankgröße abrufen |

### Server-Infos: `INFO` / `PING`

| Befehl | Aufgabe |
| --- | --- |
| `PING` | Serververbindung testen |
| `INFO` | Serverinformationen abrufen |
| `TIME` | Serverzeit abrufen |

```redis
# Serververbindung testen
PING
# Serverinformationen abrufen
INFO
# Spezifischen Info-Abschnitt abrufen
INFO memory
INFO replication
# Serverzeit abrufen
TIME
```

### Persistenz: `SAVE` / `BGSAVE`

| Befehl | Aufgabe |
| --- | --- |
| `SAVE` | Synchrone Speicherung (blockiert Server) |
| `BGSAVE` | Hintergrundspeicherung (nicht blockierend) |
| `LASTSAVE` | Letzte Speicherzeit abrufen |
| `BGREWRITEAOF` | AOF-Datei neu schreiben |

### Konfiguration: `CONFIG GET` / `CONFIG SET`

| Befehl | Aufgabe |
| --- | --- |
| `CONFIG GET *` | Gesamte Konfiguration abrufen |
| `CONFIG GET maxmemory` | Spezifische Konfiguration abrufen |
| `CONFIG SET timeout 300` | Konfiguration setzen |
| `CONFIG RESETSTAT` | Statistik zurücksetzen |

## Leistungsüberwachung

### Echtzeitüberwachung: `MONITOR` / `SLOWLOG`

| Befehl | Aufgabe |
| --- | --- |
| `MONITOR` | Alle Befehle in Echtzeit überwachen |
| `SLOWLOG GET 10` | Langsame Abfrageprotokoll abrufen |
| `SLOWLOG LEN` | Länge des langsamen Protokolls abrufen |
| `SLOWLOG RESET` | Langsames Protokoll zurücksetzen |

### Speicheranalyse: `MEMORY USAGE` / `MEMORY STATS`

| Befehl | Aufgabe |
| --- | --- |
| `MEMORY USAGE mykey` | Speicherbelegung des Schlüssels abrufen |
| `MEMORY STATS` | Speicherstatistiken abrufen |
| `MEMORY DOCTOR` | Speicher-Doktorbericht abrufen |
| `MEMORY PURGE` | Speicher bereinigen |

### Client-Informationen: `CLIENT LIST`

| Befehl | Aufgabe |
| --- | --- |
| `CLIENT LIST` | Alle Clients auflisten |
| `CLIENT INFO` | Client-Infos abrufen |
| `CLIENT KILL ip:port` | Client-Verbindung beenden |
| `CLIENT SETNAME "my-app"` | Client-Namen setzen |

### Benchmarking: `redis-benchmark`

| Befehl | Aufgabe |
| --- | --- |
| `redis-benchmark` | Basis-Benchmark |
| `redis-benchmark -t SET,GET -n 100000` | Spezifische Operationen |
| `redis-benchmark -d 1024 -t SET -n 10000` | Benutzerdefinierte Payload-Größe |

## Erweiterte Funktionen

### Transaktionen: `MULTI` / `EXEC`

| Befehl | Aufgabe |
| --- | --- |
| `EXEC` | Alle Befehle ausführen |
| `DISCARD` | Transaktion verwerfen |
| `WATCH mykey` | Auf Änderungen an Schlüsseln warten |

```redis
# Transaktion starten
MULTI
SET key1 "value1"
INCR counter
# Alle Befehle ausführen
EXEC
# Transaktion verwerfen
DISCARD
# Auf Änderungen an Schlüsseln warten
WATCH mykey
```

### Pub/Sub: `PUBLISH` / `SUBSCRIBE`

| Befehl | Aufgabe |
| --- | --- |
| `SUBSCRIBE news sports` | Kanal abonnieren |
| `PUBLISH news "Breaking: Redis 7.0 released!"` | Nachricht veröffentlichen |
| `PSUBSCRIBE news:*` | Musterabonnement |
| `UNSUBSCRIBE news` | Abbestellen |

### Lua-Skripterstellung: `EVAL` / `SCRIPT`

| Befehl | Aufgabe |
| --- | --- |
| `EVAL "return redis.call('SET', 'key', 'value')" 0` | Lua-Skript ausführen |
| `SCRIPT LOAD "return redis.call('GET', KEYS[1])"` | Skript laden und SHA erhalten |
| `EVALSHA sha1 1 mykey` | Nach SHA ausführen |
| `SCRIPT EXISTS sha1` | Skript-Existenz prüfen |

### Streams: `XADD` / `XREAD`

| Befehl | Aufgabe |
| --- | --- |
| `XADD mystream * field1 value1 field2 value2` | Eintrag zum Stream hinzufügen |
| `XREAD STREAMS mystream 0` | Aus Stream lesen |
| `XLEN mystream` | Stream-Länge abrufen |
| `XGROUP CREATE mystream mygroup 0` | Konsumentengruppe erstellen |

## Datentypen Übersicht

### Strings: Vielseitigster Typ

| Befehl | Aufgabe |
| --- | --- |
| `SET greeting "Hello"` | Kann Text, Zahlen, JSON, Binärdaten speichern. Maximale Größe: 512MB. Verwendung für: Caching, Zähler, Flags. |

```redis
SET user:123:name "John"
GET user:123:name
INCR page:views
```

### Listen: Geordnete Sammlungen

| Befehl | Aufgabe |
| --- | --- |
| `LPUSH queue item` | Verkettete Listen von Strings. Verwendung für: Warteschlangen, Stacks, Aktivitäts-Feeds, aktuelle Elemente. |

```redis
LPUSH queue:jobs "job1"
RPOP queue:jobs
LRANGE recent:posts 0 9
```

### Sets: Eindeutige Sammlungen

| Befehl | Aufgabe |
| --- | --- |
| `SADD tags redis` | Ungeordnete Sammlungen eindeutiger Strings. Verwendung für: Tags, eindeutige Besucher, Beziehungen. |

```redis
SADD post:123:tags "redis" "database"
SISMEMBER post:123:tags "redis"
SINTER user:123:friends user:456:friends
```

## Redis Konfigurationstipps

### Speicherverwaltung

| Befehl | Aufgabe |
| --- | --- |
| `CONFIG SET maxmemory 2gb` | Speicherlimit setzen |
| `CONFIG SET maxmemory-policy allkeys-lru` | Eviction-Richtlinie setzen |
| `INFO memory` | Speicherbelegung prüfen |

### Persistenz-Einstellungen

| Befehl | Aufgabe |
| --- | --- |
| `CONFIG SET appendonly yes` | AOF aktivieren |
| `CONFIG SET save "900 1 300 10 60 10000"` | Speicherintervalle festlegen |
| `CONFIG SET auto-aof-rewrite-percentage 100` | AOF-Neuschreib-Einstellungen |

### Sicherheitseinstellungen

| Befehl | Aufgabe |
| --- | --- |
| `CONFIG SET requirepass mypassword` | Passwort setzen |
| `AUTH mypassword` | Authentifizieren |
| `CONFIG SET rename-command FLUSHALL ""` | Gefährliche Befehle deaktivieren |
| `CONFIG SET timeout 300` | Timeout setzen |
| `CONFIG SET tcp-keepalive 60` | TCP Keep Alive |
| `CONFIG SET maxclients 10000` | Maximale Clients |

### Leistungsoptimierung

| Befehl | Aufgabe |
| --- | --- |
| `INFO memory` | Redis für bessere Leistung optimieren. |

```redis
# Pipelining für mehrere Befehle aktivieren
# Verbindungspooling verwenden
# Geeignete maxmemory-policy konfigurieren
# Langsame Abfragen regelmäßig überwachen
# Geeignete Datenstrukturen für Anwendungsfälle verwenden
```

## Relevante Links

- [Datenbank Spickzettel](./database.md)
- [MySQL Spickzettel](./mysql.md)
- [PostgreSQL Spickzettel](./postgresql.md)
- [MongoDB Spickzettel](./mongodb.md)
- [SQLite Spickzettel](./sqlite.md)
- [Python Spickzettel](https://labex.io/pythoncheatsheet/de)
- [JavaScript Spickzettel](./javascript.md)
- [DevOps Spickzettel](./devops.md)
