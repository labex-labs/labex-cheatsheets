---
reference: commands
title: 'Hoja de Trucos de Redis | LabEx'
description: 'Aprenda el almacén de datos en memoria Redis con esta hoja de trucos completa. Referencia rápida para comandos de Redis, estructuras de datos, caché, pub/sub, persistencia y soluciones de caché de alto rendimiento.'
pdfUrl: '/cheatsheets/pdf/redis-cheatsheet.pdf'
---

# Hoja de Trucos de Redis

> [Aprende Redis con Laboratorios Prácticos](https://labex.io/es/learn/redis)
>
> Aprenda las operaciones de estructuras de datos en memoria de Redis a través de laboratorios prácticos y escenarios del mundo real. LabEx ofrece cursos completos de Redis que cubren comandos esenciales, estructuras de datos, estrategias de almacenamiento en caché, mensajería pub/sub y optimización del rendimiento. Domine el almacenamiento en caché de alto rendimiento y el procesamiento de datos en tiempo real.

## Instalación y Configuración de Redis

### Docker: `docker run redis`

| Comando | Acción |
| --- | --- |
| `docker run --name my-redis -p 6379:6379 -d redis` | Ejecutar Redis en Docker |
| `docker exec -it my-redis redis-cli` | Conectarse a la CLI de Redis |
| `docker run --name redis-persistent -p 6379:6379 -v redis-data:/data -d redis` | Ejecutar con almacenamiento persistente |

### Linux: `sudo apt install redis`

| Comando | Acción |
| --- | --- |
| `sudo systemctl start redis-server` | Iniciar el servicio Redis |
| `sudo systemctl enable redis-server` | Habilitar el autoarranque al iniciar |
| `sudo systemctl status redis` | Verificar estado |

```bash
# Instalar Redis
sudo apt update
sudo apt install redis-server
# Iniciar el servicio Redis
sudo systemctl start redis-server
# Habilitar el autoarranque al iniciar
sudo systemctl enable redis-server
# Verificar estado
sudo systemctl status redis
```

### Conectar y Probar: `redis-cli`

<!-- quick: PING -->

| Comando | Acción |
| --- | --- |
| `redis-cli` | Conectarse a Redis local |
| `redis-cli PING` | Probar conexión |
| `redis-cli -h hostname -p 6379 -a password` | Conectarse a Redis remoto |
| `redis-cli SET mykey "Hello Redis"` | Ejecutar comando único |

## Operaciones Básicas de Cadenas (Strings)

### Establecer y Obtener: `SET` / `GET`

<!-- quick: GET name -->

| Comando | Acción |
| --- | --- |
| `SET mykey "Hello World"` | Establecer un par clave-valor |
| `GET mykey` | Obtener valor por clave |
| `SET session:123 "user_data" EX 3600` | Establecer con expiración (en segundos) |
| `SET mykey "new_value" NX` | Establecer solo si la clave no existe |

:::quiz redis-set-get-1
¿Qué hace `SET mykey "value" EX 3600`?

- [ ] Establece la clave con un valor de 3600 bytes
- [ ] Establece la clave solo si ya existe
- [x] Establece la clave con un valor que expira después de 3600 segundos
- [ ] Establece la clave con 3600 valores diferentes

La opción `EX` establece un tiempo de expiración en segundos. `SET mykey "value" EX 3600` almacena el valor y lo elimina automáticamente después de 3600 segundos (1 hora).
:::

### Manipulación de Cadenas: `APPEND` / `STRLEN`

| Comando | Acción |
| --- | --- |
| `APPEND mykey " - Welcome!"` | Añadir al final de la cadena existente |
| `STRLEN mykey` | Obtener longitud de la cadena |
| `GETRANGE mykey 0 4` | Obtener subcadena |
| `SETRANGE mykey 6 "Redis"` | Establecer subcadena |

### Operaciones Numéricas: `INCR` / `DECR`

| Comando | Acción |
| --- | --- |
| `INCR counter` | Incrementar en 1 |
| `DECR counter` | Decrementar en 1 |
| `INCRBY counter 5` | Incrementar por cantidad específica |
| `INCRBYFLOAT price 0.1` | Incrementar flotante |

:::quiz redis-incr-1
¿Qué sucede si usa `INCR` en una clave que no existe?

- [x] Redis crea la clave con valor 1
- [ ] Redis devuelve un error
- [ ] Redis crea la clave con valor 0
- [ ] No sucede nada

Si una clave no existe, `INCR` la trata como si tuviera un valor de 0, la incrementa a 1 y crea la clave. Esto hace que `INCR` sea útil para inicializar contadores.
:::

### Operaciones Múltiples: `MSET` / `MGET`

| Comando | Acción |
| --- | --- |
| `MSET key1 "value1" key2 "value2" key3 "value3"` | Establecer múltiples claves a la vez |
| `MGET key1 key2 key3` | Obtener múltiples valores |
| `MSETNX key1 "val1" key2 "val2"` | Establecer múltiples solo si ninguna existe |

## Operaciones de Lista (List)

Las listas son secuencias ordenadas de cadenas, útiles como colas (queues) o pilas (stacks).

### Añadir Elementos: `LPUSH` / `RPUSH`

| Comando | Acción |
| --- | --- |
| `LPUSH mylist "first"` | Añadir a la cabeza (izquierda) |
| `RPUSH mylist "last"` | Añadir a la cola (derecha) |
| `LPUSH mylist "item1" "item2" "item3"` | Añadir múltiples elementos |

### Eliminar Elementos: `LPOP` / `RPOP`

| Comando | Acción |
| --- | --- |
| `LPOP mylist` | Eliminar de la cabeza |
| `RPOP mylist` | Eliminar de la cola |
| `BLPOP mylist 10` | Pop bloqueante (espera por un elemento) |

### Acceder a Elementos: `LRANGE` / `LINDEX`

<!-- quick: LRANGE queue 0 9 -->

| Comando | Acción |
| --- | --- |
| `LRANGE mylist 0 -1` | Obtener la lista completa |
| `LRANGE mylist 0 2` | Obtener los primeros 3 elementos |
| `LINDEX mylist 0` | Obtener elemento específico por índice |
| `LLEN mylist` | Obtener longitud de la lista |

:::quiz redis-list-1
¿Qué devuelve `LRANGE mylist 0 -1`?

- [ ] Solo el primer elemento
- [x] Todos los elementos de la lista
- [ ] Solo el último elemento
- [ ] Un error

`LRANGE` con `0 -1` devuelve todos los elementos de la lista. El `0` es el índice de inicio y `-1` representa el último elemento, por lo que recupera todo desde el primero hasta el último elemento.
:::

### Utilidades de Lista: `LSET` / `LTRIM`

| Comando | Acción |
| --- | --- |
| `LSET mylist 0 "new_value"` | Establecer elemento en un índice |
| `LTRIM mylist 0 99` | Recortar lista a un rango |
| `LPOS mylist "search_value"` | Encontrar posición de un elemento |

## Operaciones de Conjunto (Set)

Los conjuntos son colecciones de elementos de cadena únicos y no ordenados.

### Operaciones Básicas de Conjunto: `SADD` / `SMEMBERS`

| Comando | Acción |
| --- | --- |
| `SADD myset "apple" "banana" "cherry"` | Añadir elementos al conjunto |
| `SMEMBERS myset` | Obtener todos los miembros del conjunto |
| `SISMEMBER myset "apple"` | Verificar si el elemento existe |
| `SCARD myset` | Obtener tamaño del conjunto |

:::quiz redis-set-1
¿Qué sucede si intenta añadir un elemento duplicado a un conjunto de Redis?

- [ ] Crea un error
- [ ] Reemplaza el elemento existente
- [x] El duplicado es ignorado y el conjunto permanece sin cambios
- [ ] Crea una lista en su lugar

Los conjuntos de Redis solo contienen elementos únicos. Si intenta añadir un elemento que ya existe, Redis lo ignora y devuelve 0 (indicando que no se añadió ningún elemento). El conjunto permanece sin cambios.
:::

### Modificaciones de Conjunto: `SREM` / `SPOP`

| Comando | Acción |
| --- | --- |
| `SREM myset "banana"` | Eliminar elementos específicos |
| `SPOP myset` | Eliminar y devolver un elemento aleatorio |
| `SRANDMEMBER myset` | Obtener elemento aleatorio sin eliminar |

### Operaciones de Conjunto: `SINTER` / `SUNION`

| Comando | Acción |
| --- | --- |
| `SINTER set1 set2` | Intersección de conjuntos |
| `SUNION set1 set2` | Unión de conjuntos |
| `SDIFF set1 set2` | Diferencia de conjuntos |
| `SINTERSTORE result set1 set2` | Almacenar resultado en un nuevo conjunto |

### Utilidades de Conjunto: `SMOVE` / `SSCAN`

| Comando | Acción |
| --- | --- |
| `SMOVE source_set dest_set "element"` | Mover elemento entre conjuntos |
| `SSCAN myset 0 MATCH "a*" COUNT 10` | Escanear conjunto incrementalmente |

## Operaciones de Hash

Los hashes almacenan pares campo-valor, como objetos JSON pequeños o diccionarios.

### Operaciones Básicas de Hash: `HSET` / `HGET`

| Comando | Acción |
| --- | --- |
| `HSET user:123 name "John Doe" age 30` | Establecer campo de hash |
| `HGET user:123 name` | Obtener campo de hash |
| `HMSET user:123 email "john@example.com" city "NYC"` | Establecer múltiples campos |
| `HMGET user:123 name age email` | Obtener múltiples campos |

### Inspección de Hash: `HKEYS` / `HVALS`

<!-- quick: HKEYS user:1 -->

| Comando | Acción |
| --- | --- |
| `HKEYS user:123` | Obtener todos los nombres de campo |
| `HVALS user:123` | Obtener todos los valores |
| `HGETALL user:123` | Obtener todos los campos y valores |
| `HLEN user:123` | Obtener número de campos |

### Utilidades de Hash: `HEXISTS` / `HDEL`

| Comando | Acción |
| --- | --- |
| `HEXISTS user:123 email` | Verificar si el campo existe |
| `HDEL user:123 age city` | Eliminar campos |
| `HINCRBY user:123 age 1` | Incrementar campo de hash |
| `HINCRBYFLOAT user:123 balance 10.50` | Incrementar por flotante |

### Escaneo de Hash: `HSCAN`

| Comando | Acción |
| --- | --- |
| `HSCAN user:123 0` | Escanear campos del hash |
| `HSCAN user:123 0 MATCH "addr*" COUNT 10` | Escanear con coincidencia de patrón |

## Operaciones de Conjunto Ordenado (Sorted Set)

Los conjuntos ordenados combinan la unicidad de los conjuntos con el orden basado en puntuaciones (scores).

### Operaciones Básicas: `ZADD` / `ZRANGE`

| Comando | Acción |
| --- | --- |
| `ZADD leaderboard 100 "player1" 200 "player2"` | Añadir miembros con puntuaciones |
| `ZRANGE leaderboard 0 -1` | Obtener miembros por rango (índice 0-based) |
| `ZRANGE leaderboard 0 -1 WITHSCORES` | Obtener con puntuaciones |
| `ZRANGEBYSCORE leaderboard 100 200` | Obtener por rango de puntuación |

### Información del Conjunto Ordenado: `ZCARD` / `ZSCORE`

| Comando | Acción |
| --- | --- |
| `ZCARD leaderboard` | Obtener tamaño del conjunto |
| `ZSCORE leaderboard "player1"` | Obtener puntuación del miembro |
| `ZRANK leaderboard "player1"` | Obtener rango del miembro |
| `ZCOUNT leaderboard 100 200` | Contar miembros en rango de puntuación |

### Modificaciones: `ZREM` / `ZINCRBY`

| Comando | Acción |
| --- | --- |
| `ZREM leaderboard "player1"` | Eliminar miembros |
| `ZINCRBY leaderboard 10 "player2"` | Incrementar puntuación del miembro |
| `ZREMRANGEBYRANK leaderboard 0 2` | Eliminar por rango |
| `ZREMRANGEBYSCORE leaderboard 0 100` | Eliminar por puntuación |

### Avanzado: `ZUNIONSTORE` / `ZINTERSTORE`

| Comando | Acción |
| --- | --- |
| `ZUNIONSTORE result 2 set1 set2` | Unión de conjuntos ordenados |
| `ZINTERSTORE result 2 set1 set2 WEIGHTS 1 2` | Intersección con pesos |
| `ZUNIONSTORE result 2 set1 set2 AGGREGATE MAX` | Con función de agregación |

## Gestión de Claves (Key Management)

### Inspección de Claves: `KEYS` / `EXISTS`

<!-- quick: TYPE name -->

| Comando | Acción |
| --- | --- |
| `KEYS *` | Obtener todas las claves (usar con cuidado en producción) |
| `KEYS user:*` | Claves con patrón |
| `KEYS *:profile` | Claves que terminan con patrón |
| `KEYS order:?` | Comodín de un solo carácter |
| `EXISTS mykey` | Verificar si la clave existe |

### Información de Clave: `TYPE` / `TTL`

| Comando | Acción |
| --- | --- |
| `TYPE mykey` | Obtener tipo de datos de la clave |
| `TTL mykey` | Obtener tiempo de vida (segundos) |
| `PTTL mykey` | Obtener TTL en milisegundos |
| `PERSIST mykey` | Eliminar expiración |

### Operaciones de Clave: `RENAME` / `DEL`

| Comando | Acción |
| --- | --- |
| `RENAME oldkey newkey` | Renombrar clave |
| `RENAMENX oldkey newkey` | Renombrar solo si la nueva clave no existe |
| `DEL key1 key2 key3` | Eliminar claves |
| `MOVE mykey 1` | Mover clave a base de datos diferente |

### Expiración: `EXPIRE` / `EXPIREAT`

<!-- quick: TTL name -->

| Comando | Acción |
| --- | --- |
| `EXPIRE mykey 3600` | Establecer expiración en segundos |
| `EXPIREAT mykey 1609459200` | Establecer expiración en marca de tiempo específica |
| `PEXPIRE mykey 60000` | Establecer expiración en milisegundos |

## Gestión de Bases de Datos

### Selección de Base de Datos: `SELECT` / `FLUSHDB`

| Comando | Acción |
| --- | --- |
| `SELECT 0` | Seleccionar base de datos (0-15 por defecto) |
| `FLUSHDB` | Limpiar base de datos actual |
| `FLUSHALL` | Limpiar todas las bases de datos |
| `DBSIZE` | Obtener tamaño de la base de datos actual |

### Información del Servidor: `INFO` / `PING`

| Comando | Acción |
| --- | --- |
| `PING` | Probar conexión al servidor |
| `INFO` | Obtener información del servidor |
| `TIME` | Obtener tiempo del servidor |

```redis
# Probar conexión al servidor
PING
# Obtener información del servidor
INFO
# Obtener sección de información específica
INFO memory
INFO replication
# Obtener tiempo del servidor
TIME
```

### Persistencia: `SAVE` / `BGSAVE`

| Comando | Acción |
| --- | --- |
| `SAVE` | Guardado síncrono (bloquea el servidor) |
| `BGSAVE` | Guardado en segundo plano (no bloqueante) |
| `LASTSAVE` | Obtener tiempo del último guardado |
| `BGREWRITEAOF` | Reescribir archivo AOF |

### Configuración: `CONFIG GET` / `CONFIG SET`

| Comando | Acción |
| --- | --- |
| `CONFIG GET *` | Obtener toda la configuración |
| `CONFIG GET maxmemory` | Obtener configuración específica |
| `CONFIG SET timeout 300` | Establecer configuración |
| `CONFIG RESETSTAT` | Restablecer estadísticas |

## Monitoreo del Rendimiento

### Monitoreo en Tiempo Real: `MONITOR` / `SLOWLOG`

| Comando | Acción |
| --- | --- |
| `MONITOR` | Monitorear todos los comandos en tiempo real |
| `SLOWLOG GET 10` | Obtener registro de consultas lentas |
| `SLOWLOG LEN` | Obtener longitud del registro lento |
| `SLOWLOG RESET` | Restablecer registro lento |

### Análisis de Memoria: `MEMORY USAGE` / `MEMORY STATS`

| Comando | Acción |
| --- | --- |
| `MEMORY USAGE mykey` | Obtener uso de memoria de la clave |
| `MEMORY STATS` | Obtener estadísticas de memoria |
| `MEMORY DOCTOR` | Obtener informe de diagnóstico de memoria |
| `MEMORY PURGE` | Purgar memoria |

### Información del Cliente: `CLIENT LIST`

| Comando | Acción |
| --- | --- |
| `CLIENT LIST` | Listar todos los clientes |
| `CLIENT INFO` | Obtener información del cliente |
| `CLIENT KILL ip:port` | Matar conexión de cliente |
| `CLIENT SETNAME "my-app"` | Establecer nombre del cliente |

### Benchmarking: `redis-benchmark`

| Comando | Acción |
| --- | --- |
| `redis-benchmark` | Benchmark básico |
| `redis-benchmark -t SET,GET -n 100000` | Operaciones específicas |
| `redis-benchmark -d 1024 -t SET -n 10000` | Tamaño de carga útil personalizado |

## Características Avanzadas

### Transacciones: `MULTI` / `EXEC`

| Comando | Acción |
| --- | --- |
| `EXEC` | Ejecutar todos los comandos |
| `DISCARD` | Descartar transacción |
| `WATCH mykey` | Vigilar claves en busca de cambios |

```redis
# Iniciar transacción
MULTI
SET key1 "value1"
INCR counter
# Ejecutar todos los comandos
EXEC
# Descartar transacción
DISCARD
# Vigilar claves en busca de cambios
WATCH mykey
```

### Pub/Sub: `PUBLISH` / `SUBSCRIBE`

| Comando | Acción |
| --- | --- |
| `SUBSCRIBE news sports` | Suscribirse a un canal |
| `PUBLISH news "Breaking: Redis 7.0 released!"` | Publicar mensaje |
| `PSUBSCRIBE news:*` | Suscripción por patrón |
| `UNSUBSCRIBE news` | Desuscribirse |

### Scripting Lua: `EVAL` / `SCRIPT`

| Comando | Acción |
| --- | --- |
| `EVAL "return redis.call('SET', 'key', 'value')" 0` | Ejecutar script Lua |
| `SCRIPT LOAD "return redis.call('GET', KEYS[1])"` | Cargar script y obtener SHA |
| `EVALSHA sha1 1 mykey` | Ejecutar por SHA |
| `SCRIPT EXISTS sha1` | Verificar existencia del script |

### Streams: `XADD` / `XREAD`

| Comando | Acción |
| --- | --- |
| `XADD mystream * field1 value1 field2 value2` | Añadir entrada al stream |
| `XREAD STREAMS mystream 0` | Leer del stream |
| `XLEN mystream` | Obtener longitud del stream |
| `XGROUP CREATE mystream mygroup 0` | Crear grupo de consumidores |

## Resumen de Tipos de Datos

### Cadenas (Strings): El tipo más versátil

| Comando | Acción |
| --- | --- |
| `SET greeting "Hello"` | Puede almacenar texto, números, JSON, datos binarios. Tamaño máximo: 512MB. Usar para: almacenamiento en caché, contadores, indicadores (flags). |

```redis
SET user:123:name "John"
GET user:123:name
INCR page:views
```

### Listas (Lists): Colecciones ordenadas

| Comando | Acción |
| --- | --- |
| `LPUSH queue item` | Listas enlazadas de cadenas. Usar para: colas (queues), pilas (stacks), feeds de actividad, elementos recientes. |

```redis
LPUSH queue:jobs "job1"
RPOP queue:jobs
LRANGE recent:posts 0 9
```

### Conjuntos (Sets): Colecciones únicas

| Comando | Acción |
| --- | --- |
| `SADD tags redis` | Colecciones no ordenadas de cadenas únicas. Usar para: etiquetas (tags), visitantes únicos, relaciones. |

```redis
SADD post:123:tags "redis" "database"
SISMEMBER post:123:tags "redis"
SINTER user:123:friends user:456:friends
```

## Consejos de Configuración de Redis

### Gestión de Memoria

| Comando | Acción |
| --- | --- |
| `CONFIG SET maxmemory 2gb` | Establecer límite de memoria |
| `CONFIG SET maxmemory-policy allkeys-lru` | Establecer política de desalojo |
| `INFO memory` | Verificar uso de memoria |

### Configuración de Persistencia

| Comando | Acción |
| --- | --- |
| `CONFIG SET appendonly yes` | Habilitar AOF |
| `CONFIG SET save "900 1 300 10 60 10000"` | Establecer intervalos de guardado |
| `CONFIG SET auto-aof-rewrite-percentage 100` | Configuración de reescritura AOF |

### Configuración de Seguridad

| Comando | Acción |
| --- | --- |
| `CONFIG SET requirepass mypassword` | Establecer contraseña |
| `AUTH mypassword` | Autenticar |
| `CONFIG SET rename-command FLUSHALL ""` | Deshabilitar comandos peligrosos |
| `CONFIG SET timeout 300` | Establecer tiempo de espera |
| `CONFIG SET tcp-keepalive 60` | Keep alive de TCP |
| `CONFIG SET maxclients 10000` | Máximo de clientes |

### Ajuste de Rendimiento

| Comando | Acción |
| --- | --- |
| `INFO memory` | Optimizar Redis para un mejor rendimiento. |

```redis
# Habilitar pipelining para múltiples comandos
# Usar agrupación de conexiones (connection pooling)
# Configurar la política maxmemory apropiada
# Monitorear consultas lentas regularmente
# Usar estructuras de datos apropiadas para los casos de uso
```

## Enlaces Relevantes

- [Hoja de Trucos de Bases de Datos](./database.md)
- [Hoja de Trucos de MySQL](./mysql.md)
- [Hoja de Trucos de PostgreSQL](./postgresql.md)
- [Hoja de Trucos de MongoDB](./mongodb.md)
- [Hoja de Trucos de SQLite](./sqlite.md)
- [Hoja de Trucos de Python](https://labex.io/pythoncheatsheet/es)
- [Hoja de Trucos de JavaScript](./javascript.md)
- [Hoja de Trucos de DevOps](./devops.md)
