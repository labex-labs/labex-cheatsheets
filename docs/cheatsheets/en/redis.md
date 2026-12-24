---
reference: commands
title: 'Redis Cheat Sheet | LabEx'
description: 'Check a Redis connection, inspect a key’s type and expiration time, and read strings, lists and hashes from redis-cli.'
pdfUrl: '/cheatsheets/pdf/redis-cheatsheet.pdf'
---

# Redis Cheat Sheet

> [Learn Redis with Hands-On Labs](https://labex.io/learn/redis)
>
> Learn Redis in-memory data structure operations through hands-on labs and real-world scenarios. LabEx provides comprehensive Redis courses covering essential commands, data structures, caching strategies, pub/sub messaging, and performance optimization. Master high-performance caching and real-time data processing.

## Redis Installation & Setup

### Docker: `docker run redis`

| Command | Task |
| --- | --- |
| `docker run --name my-redis -p 6379:6379 -d redis` | Run Redis in Docker |
| `docker exec -it my-redis redis-cli` | Connect to Redis CLI |
| `docker run --name redis-persistent -p 6379:6379 -v redis-data:/data -d redis` | Run with persistent storage |

### Linux: `sudo apt install redis`

| Command | Task |
| --- | --- |
| `sudo systemctl start redis-server` | Start Redis service |
| `sudo systemctl enable redis-server` | Enable auto-start on boot |
| `sudo systemctl status redis` | Check status |

```bash
# Install Redis
sudo apt update
sudo apt install redis-server
# Start Redis service
sudo systemctl start redis-server
# Enable auto-start on boot
sudo systemctl enable redis-server
# Check status
sudo systemctl status redis
```

### Connect & Test: `redis-cli`

<!-- quick: PING -->

| Command | Task |
| --- | --- |
| `redis-cli` | Connect to local Redis |
| `redis-cli PING` | Test connection |
| `redis-cli -h hostname -p 6379 -a password` | Connect to remote Redis |
| `redis-cli SET mykey "Hello Redis"` | Execute single command |

## Basic String Operations

### Set & Get: `SET` / `GET`

<!-- quick: GET name -->

| Command | Task |
| --- | --- |
| `SET mykey "Hello World"` | Set a key-value pair |
| `GET mykey` | Get value by key |
| `SET session:123 "user_data" EX 3600` | Set with expiration (in seconds) |
| `SET mykey "new_value" NX` | Set only if key doesn't exist |

:::quiz redis-set-get-1
What does `SET mykey "value" EX 3600` do?

- [ ] Sets the key with a 3600-byte value
- [ ] Sets the key only if it exists
- [x] Sets the key with a value that expires after 3600 seconds
- [ ] Sets the key with 3600 different values

The `EX` option sets an expiration time in seconds. `SET mykey "value" EX 3600` stores the value and automatically deletes it after 3600 seconds (1 hour).
:::

### String Manipulation: `APPEND` / `STRLEN`

| Command | Task |
| --- | --- |
| `APPEND mykey " - Welcome!"` | Append to existing string |
| `STRLEN mykey` | Get string length |
| `GETRANGE mykey 0 4` | Get substring |
| `SETRANGE mykey 6 "Redis"` | Set substring |

### Number Operations: `INCR` / `DECR`

| Command | Task |
| --- | --- |
| `INCR counter` | Increment by 1 |
| `DECR counter` | Decrement by 1 |
| `INCRBY counter 5` | Increment by specific amount |
| `INCRBYFLOAT price 0.1` | Increment float |

:::quiz redis-incr-1
What happens if you use `INCR` on a key that doesn't exist?

- [x] Redis creates the key with value 1
- [ ] Redis returns an error
- [ ] Redis creates the key with value 0
- [ ] Nothing happens

If a key doesn't exist, `INCR` treats it as if it had a value of 0, increments it to 1, and creates the key. This makes `INCR` useful for initializing counters.
:::

### Multiple Operations: `MSET` / `MGET`

| Command | Task |
| --- | --- |
| `MSET key1 "value1" key2 "value2" key3 "value3"` | Set multiple keys at once |
| `MGET key1 key2 key3` | Get multiple values |
| `MSETNX key1 "val1" key2 "val2"` | Set multiple only if none exist |

## List Operations

Lists are ordered sequences of strings, useful as queues or stacks.

### Add Elements: `LPUSH` / `RPUSH`

| Command | Task |
| --- | --- |
| `LPUSH mylist "first"` | Add to head (left) |
| `RPUSH mylist "last"` | Add to tail (right) |
| `LPUSH mylist "item1" "item2" "item3"` | Add multiple elements |

### Remove Elements: `LPOP` / `RPOP`

| Command | Task |
| --- | --- |
| `LPOP mylist` | Remove from head |
| `RPOP mylist` | Remove from tail |
| `BLPOP mylist 10` | Blocking pop (wait for element) |

### Access Elements: `LRANGE` / `LINDEX`

<!-- quick: LRANGE queue 0 9 -->

| Command | Task |
| --- | --- |
| `LRANGE mylist 0 -1` | Get entire list |
| `LRANGE mylist 0 2` | Get first 3 elements |
| `LINDEX mylist 0` | Get specific element by index |
| `LLEN mylist` | Get list length |

:::quiz redis-list-1
What does `LRANGE mylist 0 -1` return?

- [ ] Only the first element
- [x] All elements in the list
- [ ] Only the last element
- [ ] An error

`LRANGE` with `0 -1` returns all elements in the list. The `0` is the start index and `-1` represents the last element, so this retrieves everything from the first to the last element.
:::

### List Utilities: `LSET` / `LTRIM`

| Command | Task |
| --- | --- |
| `LSET mylist 0 "new_value"` | Set element at index |
| `LTRIM mylist 0 99` | Trim list to range |
| `LPOS mylist "search_value"` | Find position of element |

## Set Operations

Sets are collections of unique, unordered string elements.

### Basic Set Operations: `SADD` / `SMEMBERS`

| Command | Task |
| --- | --- |
| `SADD myset "apple" "banana" "cherry"` | Add elements to set |
| `SMEMBERS myset` | Get all set members |
| `SISMEMBER myset "apple"` | Check if element exists |
| `SCARD myset` | Get set size |

:::quiz redis-set-1
What happens if you try to add a duplicate element to a Redis set?

- [ ] It creates an error
- [ ] It replaces the existing element
- [x] The duplicate is ignored, and the set remains unchanged
- [ ] It creates a list instead

Redis sets only contain unique elements. If you try to add an element that already exists, Redis ignores it and returns 0 (indicating no elements were added). The set remains unchanged.
:::

### Set Modifications: `SREM` / `SPOP`

| Command | Task |
| --- | --- |
| `SREM myset "banana"` | Remove specific elements |
| `SPOP myset` | Remove and return random element |
| `SRANDMEMBER myset` | Get random element without removing |

### Set Operations: `SINTER` / `SUNION`

| Command | Task |
| --- | --- |
| `SINTER set1 set2` | Intersection of sets |
| `SUNION set1 set2` | Union of sets |
| `SDIFF set1 set2` | Difference of sets |
| `SINTERSTORE result set1 set2` | Store result in new set |

### Set Utilities: `SMOVE` / `SSCAN`

| Command | Task |
| --- | --- |
| `SMOVE source_set dest_set "element"` | Move element between sets |
| `SSCAN myset 0 MATCH "a*" COUNT 10` | Scan set incrementally |

## Hash Operations

Hashes store field-value pairs, like mini JSON objects or dictionaries.

### Basic Hash Operations: `HSET` / `HGET`

| Command | Task |
| --- | --- |
| `HSET user:123 name "John Doe" age 30` | Set hash field |
| `HGET user:123 name` | Get hash field |
| `HMSET user:123 email "john@example.com" city "NYC"` | Set multiple fields |
| `HMGET user:123 name age email` | Get multiple fields |

### Hash Inspection: `HKEYS` / `HVALS`

<!-- quick: HKEYS user:1 -->

| Command | Task |
| --- | --- |
| `HKEYS user:123` | Get all field names |
| `HVALS user:123` | Get all values |
| `HGETALL user:123` | Get all fields and values |
| `HLEN user:123` | Get number of fields |

### Hash Utilities: `HEXISTS` / `HDEL`

| Command | Task |
| --- | --- |
| `HEXISTS user:123 email` | Check if field exists |
| `HDEL user:123 age city` | Delete fields |
| `HINCRBY user:123 age 1` | Increment hash field |
| `HINCRBYFLOAT user:123 balance 10.50` | Increment by float |

### Hash Scanning: `HSCAN`

| Command | Task |
| --- | --- |
| `HSCAN user:123 0` | Scan hash fields |
| `HSCAN user:123 0 MATCH "addr*" COUNT 10` | Scan with pattern matching |

## Sorted Set Operations

Sorted sets combine uniqueness of sets with ordering based on scores.

### Basic Operations: `ZADD` / `ZRANGE`

| Command | Task |
| --- | --- |
| `ZADD leaderboard 100 "player1" 200 "player2"` | Add members with scores |
| `ZRANGE leaderboard 0 -1` | Get members by rank (0-based) |
| `ZRANGE leaderboard 0 -1 WITHSCORES` | Get with scores |
| `ZRANGEBYSCORE leaderboard 100 200` | Get by score range |

### Sorted Set Info: `ZCARD` / `ZSCORE`

| Command | Task |
| --- | --- |
| `ZCARD leaderboard` | Get set size |
| `ZSCORE leaderboard "player1"` | Get member score |
| `ZRANK leaderboard "player1"` | Get member rank |
| `ZCOUNT leaderboard 100 200` | Count members in score range |

### Modifications: `ZREM` / `ZINCRBY`

| Command | Task |
| --- | --- |
| `ZREM leaderboard "player1"` | Remove members |
| `ZINCRBY leaderboard 10 "player2"` | Increment member score |
| `ZREMRANGEBYRANK leaderboard 0 2` | Remove by rank |
| `ZREMRANGEBYSCORE leaderboard 0 100` | Remove by score |

### Advanced: `ZUNIONSTORE` / `ZINTERSTORE`

| Command | Task |
| --- | --- |
| `ZUNIONSTORE result 2 set1 set2` | Union of sorted sets |
| `ZINTERSTORE result 2 set1 set2 WEIGHTS 1 2` | Intersection with weights |
| `ZUNIONSTORE result 2 set1 set2 AGGREGATE MAX` | With aggregation function |

## Key Management

### Key Inspection: `KEYS` / `EXISTS`

<!-- quick: TYPE name -->

| Command | Task |
| --- | --- |
| `KEYS *` | Get all keys (use carefully in production) |
| `KEYS user:*` | Keys with pattern |
| `KEYS *:profile` | Keys ending with pattern |
| `KEYS order:?` | Single character wildcard |
| `EXISTS mykey` | Check if key exists |

### Key Information: `TYPE` / `TTL`

| Command | Task |
| --- | --- |
| `TYPE mykey` | Get key data type |
| `TTL mykey` | Get time to live (seconds) |
| `PTTL mykey` | Get TTL in milliseconds |
| `PERSIST mykey` | Remove expiration |

### Key Operations: `RENAME` / `DEL`

| Command | Task |
| --- | --- |
| `RENAME oldkey newkey` | Rename key |
| `RENAMENX oldkey newkey` | Rename only if new key doesn't exist |
| `DEL key1 key2 key3` | Delete keys |
| `MOVE mykey 1` | Move key to different database |

### Expiration: `EXPIRE` / `EXPIREAT`

<!-- quick: TTL name -->

| Command | Task |
| --- | --- |
| `EXPIRE mykey 3600` | Set expiration in seconds |
| `EXPIREAT mykey 1609459200` | Set expiration at specific timestamp |
| `PEXPIRE mykey 60000` | Set expiration in milliseconds |

## Database Management

### Database Selection: `SELECT` / `FLUSHDB`

| Command | Task |
| --- | --- |
| `SELECT 0` | Select database (0-15 by default) |
| `FLUSHDB` | Clear current database |
| `FLUSHALL` | Clear all databases |
| `DBSIZE` | Get current database size |

### Server Info: `INFO` / `PING`

| Command | Task |
| --- | --- |
| `PING` | Test server connection |
| `INFO` | Get server information |
| `TIME` | Get server time |

```redis
# Test server connection
PING
# Get server information
INFO
# Get specific info section
INFO memory
INFO replication
# Get server time
TIME
```

### Persistence: `SAVE` / `BGSAVE`

| Command | Task |
| --- | --- |
| `SAVE` | Synchronous save (blocks server) |
| `BGSAVE` | Background save (non-blocking) |
| `LASTSAVE` | Get last save time |
| `BGREWRITEAOF` | Rewrite AOF file |

### Configuration: `CONFIG GET` / `CONFIG SET`

| Command | Task |
| --- | --- |
| `CONFIG GET *` | Get all configuration |
| `CONFIG GET maxmemory` | Get specific config |
| `CONFIG SET timeout 300` | Set configuration |
| `CONFIG RESETSTAT` | Reset configuration |

## Performance Monitoring

### Real-time Monitoring: `MONITOR` / `SLOWLOG`

| Command | Task |
| --- | --- |
| `MONITOR` | Monitor all commands in real-time |
| `SLOWLOG GET 10` | Get slow query log |
| `SLOWLOG LEN` | Get slow log length |
| `SLOWLOG RESET` | Reset slow log |

### Memory Analysis: `MEMORY USAGE` / `MEMORY STATS`

| Command | Task |
| --- | --- |
| `MEMORY USAGE mykey` | Get key memory usage |
| `MEMORY STATS` | Get memory statistics |
| `MEMORY DOCTOR` | Get memory doctor report |
| `MEMORY PURGE` | Purge memory |

### Client Information: `CLIENT LIST`

| Command | Task |
| --- | --- |
| `CLIENT LIST` | List all clients |
| `CLIENT INFO` | Get client info |
| `CLIENT KILL ip:port` | Kill client connection |
| `CLIENT SETNAME "my-app"` | Set client name |

### Benchmarking: `redis-benchmark`

| Command | Task |
| --- | --- |
| `redis-benchmark` | Basic benchmark |
| `redis-benchmark -t SET,GET -n 100000` | Specific operations |
| `redis-benchmark -d 1024 -t SET -n 10000` | Custom payload size |

## Advanced Features

### Transactions: `MULTI` / `EXEC`

| Command | Task |
| --- | --- |
| `EXEC` | Execute all commands |
| `DISCARD` | Discard transaction |
| `WATCH mykey` | Watch keys for changes |

```redis
# Start transaction
MULTI
SET key1 "value1"
INCR counter
# Execute all commands
EXEC
# Discard transaction
DISCARD
# Watch keys for changes
WATCH mykey
```

### Pub/Sub: `PUBLISH` / `SUBSCRIBE`

| Command | Task |
| --- | --- |
| `SUBSCRIBE news sports` | Subscribe to channel |
| `PUBLISH news "Breaking: Redis 7.0 released!"` | Publish message |
| `PSUBSCRIBE news:*` | Pattern subscription |
| `UNSUBSCRIBE news` | Unsubscribe |

### Lua Scripting: `EVAL` / `SCRIPT`

| Command | Task |
| --- | --- |
| `EVAL "return redis.call('SET', 'key', 'value')" 0` | Execute Lua script |
| `SCRIPT LOAD "return redis.call('GET', KEYS[1])"` | Load script and get SHA |
| `EVALSHA sha1 1 mykey` | Execute by SHA |
| `SCRIPT EXISTS sha1` | Check script existence |

### Streams: `XADD` / `XREAD`

| Command | Task |
| --- | --- |
| `XADD mystream * field1 value1 field2 value2` | Add entry to stream |
| `XREAD STREAMS mystream 0` | Read from stream |
| `XLEN mystream` | Get stream length |
| `XGROUP CREATE mystream mygroup 0` | Create consumer group |

## Data Types Overview

### Strings: Most versatile type

| Command | Task |
| --- | --- |
| `SET greeting "Hello"` | Can store text, numbers, JSON, binary data. Max size: 512MB. Use for: caching, counters, flags. |

```redis
SET user:123:name "John"
GET user:123:name
INCR page:views
```

### Lists: Ordered collections

| Command | Task |
| --- | --- |
| `LPUSH queue item` | Linked lists of strings. Use for: queues, stacks, activity feeds, recent items. |

```redis
LPUSH queue:jobs "job1"
RPOP queue:jobs
LRANGE recent:posts 0 9
```

### Sets: Unique collections

| Command | Task |
| --- | --- |
| `SADD tags redis` | Unordered collections of unique strings. Use for: tags, unique visitors, relationships. |

```redis
SADD post:123:tags "redis" "database"
SISMEMBER post:123:tags "redis"
SINTER user:123:friends user:456:friends
```

## Redis Configuration Tips

### Memory Management

| Command | Task |
| --- | --- |
| `CONFIG SET maxmemory 2gb` | Set memory limit |
| `CONFIG SET maxmemory-policy allkeys-lru` | Set eviction policy |
| `INFO memory` | Check memory usage |

### Persistence Settings

| Command | Task |
| --- | --- |
| `CONFIG SET appendonly yes` | Enable AOF |
| `CONFIG SET save "900 1 300 10 60 10000"` | Set save intervals |
| `CONFIG SET auto-aof-rewrite-percentage 100` | AOF rewrite settings |

### Security Settings

| Command | Task |
| --- | --- |
| `CONFIG SET requirepass mypassword` | Set password |
| `AUTH mypassword` | Authenticate |
| `CONFIG SET rename-command FLUSHALL ""` | Disable dangerous commands |
| `CONFIG SET timeout 300` | Set timeout |
| `CONFIG SET tcp-keepalive 60` | TCP keep alive |
| `CONFIG SET maxclients 10000` | Max clients |

### Performance Tuning

| Command | Task |
| --- | --- |
| `INFO memory` | Optimize Redis for better performance. |

```redis
# Enable pipelining for multiple commands
# Use connection pooling
# Configure appropriate maxmemory-policy
# Monitor slow queries regularly
# Use appropriate data structures for use cases
```

## Relevant Links

- [Database Cheat Sheet](./database.md)
- [MySQL Cheat Sheet](./mysql.md)
- [PostgreSQL Cheat Sheet](./postgresql.md)
- [MongoDB Cheat Sheet](./mongodb.md)
- [SQLite Cheat Sheet](./sqlite.md)
- [Python Cheat Sheet](https://labex.io/pythoncheatsheet/)
- [JavaScript Cheat Sheet](./javascript.md)
- [DevOps Cheat Sheet](./devops.md)
