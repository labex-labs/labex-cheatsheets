---
reference: commands
title: 'Redis 速查表 | LabEx'
description: '在 redis-cli 中检查连接，查看键的类型与剩余有效期，读取字符串、列表和哈希字段。'
pdfUrl: '/cheatsheets/pdf/redis-cheatsheet.pdf'
---

# Redis 速查表

> [通过实践实验室学习 Redis](https://labex.io/zh/learn/redis)
>
> 通过实践实验室和真实场景学习 Redis in-memory 数据结构操作。LabEx 提供全面的 Redis 课程，涵盖基本命令、数据结构、缓存策略、pub/sub 消息传递和性能优化。掌握高性能缓存和实时数据处理。

## Redis 安装与设置

### Docker: `docker run redis`

| 命令 | 操作 |
| --- | --- |
| `docker run --name my-redis -p 6379:6379 -d redis` | 在 Docker 中运行 Redis |
| `docker exec -it my-redis redis-cli` | 连接到 Redis CLI |
| `docker run --name redis-persistent -p 6379:6379 -v redis-data:/data -d redis` | 使用持久化存储运行 |

### Linux: `sudo apt install redis`

| 命令 | 操作 |
| --- | --- |
| `sudo systemctl start redis-server` | 启动 Redis 服务 |
| `sudo systemctl enable redis-server` | 启用启动时自动启动 |
| `sudo systemctl status redis` | 检查状态 |

```bash
# 安装 Redis
sudo apt update
sudo apt install redis-server
# 启动 Redis 服务
sudo systemctl start redis-server
# 启用启动时自动启动
sudo systemctl enable redis-server
# 检查状态
sudo systemctl status redis
```

### 连接与测试：`redis-cli`

<!-- quick: PING -->

| 命令 | 操作 |
| --- | --- |
| `redis-cli` | 连接到本地 Redis |
| `redis-cli PING` | 测试连接 |
| `redis-cli -h hostname -p 6379 -a password` | 连接到远程 Redis |
| `redis-cli SET mykey "Hello Redis"` | 执行单个命令 |

## 基本字符串操作

### 设置与获取：`SET` / `GET`

<!-- quick: GET name -->

| 命令 | 操作 |
| --- | --- |
| `SET mykey "Hello World"` | 设置键值对 |
| `GET mykey` | 按键获取值 |
| `SET session:123 "user_data" EX 3600` | 设置带过期时间（秒） |
| `SET mykey "new_value" NX` | 仅在键不存在时设置 |

:::quiz redis-set-get-1
`SET mykey "value" EX 3600` 执行什么操作？

- [ ] 以 3600 字节的值设置键
- [ ] 仅在键存在时设置
- [x] 设置键的值，并在 3600 秒后过期
- [ ] 用 3600 个不同的值设置键

`EX` 选项以秒为单位设置过期时间。`SET mykey "value" EX 3600` 存储该值并在 3600 秒（1 小时）后自动删除它。
:::

### 字符串操作：`APPEND` / `STRLEN`

| 命令 | 操作 |
| --- | --- |
| `APPEND mykey " - Welcome!"` | 追加到现有字符串 |
| `STRLEN mykey` | 获取字符串长度 |
| `GETRANGE mykey 0 4` | 获取子字符串 |
| `SETRANGE mykey 6 "Redis"` | 设置子字符串 |

### 数字操作：`INCR` / `DECR`

| 命令 | 操作 |
| --- | --- |
| `INCR counter` | 递增 1 |
| `DECR counter` | 递减 1 |
| `INCRBY counter 5` | 按指定量递增 |
| `INCRBYFLOAT price 0.1` | 浮点数递增 |

:::quiz redis-incr-1
如果对一个不存在的键使用 `INCR` 会发生什么？

- [x] Redis 创建该键，值为 1
- [ ] Redis 返回一个错误
- [ ] Redis 创建该键，值为 0
- [ ] 什么也不发生

如果键不存在，`INCR` 会将其视为值为 0，递增到 1，并创建该键。这使得 `INCR` 对初始化计数器非常有用。
:::

### 多个操作：`MSET` / `MGET`

| 命令 | 操作 |
| --- | --- |
| `MSET key1 "value1" key2 "value2" key3 "value3"` | 一次设置多个键 |
| `MGET key1 key2 key3` | 获取多个值 |
| `MSETNX key1 "val1" key2 "val2"` | 仅在所有键都不存在时设置多个 |

## 列表操作

列表是字符串的有序序列，可用作队列或堆栈。

### 添加元素：`LPUSH` / `RPUSH`

| 命令 | 操作 |
| --- | --- |
| `LPUSH mylist "first"` | 添加到头部（左侧） |
| `RPUSH mylist "last"` | 添加到尾部（右侧） |
| `LPUSH mylist "item1" "item2" "item3"` | 添加多个元素 |

### 移除元素：`LPOP` / `RPOP`

| 命令 | 操作 |
| --- | --- |
| `LPOP mylist` | 从头部移除 |
| `RPOP mylist` | 从尾部移除 |
| `BLPOP mylist 10` | 阻塞式弹出（等待元素出现） |

### 访问元素：`LRANGE` / `LINDEX`

<!-- quick: LRANGE queue 0 9 -->

| 命令 | 操作 |
| --- | --- |
| `LRANGE mylist 0 -1` | 获取整个列表 |
| `LRANGE mylist 0 2` | 获取前 3 个元素 |
| `LINDEX mylist 0` | 按索引获取特定元素 |
| `LLEN mylist` | 获取列表长度 |

:::quiz redis-list-1
`LRANGE mylist 0 -1` 返回什么？

- [ ] 仅第一个元素
- [x] 列表中的所有元素
- [ ] 仅最后一个元素
- [ ] 一个错误

`LRANGE` 使用 `0 -1` 返回列表中的所有元素。`0` 是起始索引，`-1` 代表最后一个元素，因此检索从第一个到最后一个的所有内容。
:::

### 列表工具：`LSET` / `LTRIM`

| 命令 | 操作 |
| --- | --- |
| `LSET mylist 0 "new_value"` | 设置指定索引的元素 |
| `LTRIM mylist 0 99` | 修剪列表到指定范围 |
| `LPOS mylist "search_value"` | 查找元素位置 |

## 集合操作

集合是唯一的、无序的字符串元素集合。

### 基本集合操作：`SADD` / `SMEMBERS`

| 命令 | 操作 |
| --- | --- |
| `SADD myset "apple" "banana" "cherry"` | 向集合中添加元素 |
| `SMEMBERS myset` | 获取所有集合成员 |
| `SISMEMBER myset "apple"` | 检查元素是否存在 |
| `SCARD myset` | 获取集合大小 |

:::quiz redis-set-1
尝试向 Redis 集合中添加重复元素时会发生什么？

- [ ] 会产生一个错误
- [ ] 会替换现有元素
- [x] 重复项被忽略，集合保持不变
- [ ] 会创建一个列表

Redis 集合只包含唯一元素。如果尝试添加已存在的元素，Redis 会忽略它并返回 0（表示没有元素被添加）。集合保持不变。
:::

### 集合修改: `SREM` / `SPOP`

| 命令 | 操作 |
| --- | --- |
| `SREM myset "banana"` | 移除特定元素 |
| `SPOP myset` | 移除并返回一个随机元素 |
| `SRANDMEMBER myset` | 不移除地获取一个随机元素 |

### 集合运算: `SINTER` / `SUNION`

| 命令 | 操作 |
| --- | --- |
| `SINTER set1 set2` | 集合的交集 |
| `SUNION set1 set2` | 集合的并集 |
| `SDIFF set1 set2` | 集合的差集 |
| `SINTERSTORE result set1 set2` | 存储结果到新集合 |

### 集合工具: `SMOVE` / `SSCAN`

| 命令 | 操作 |
| --- | --- |
| `SMOVE source_set dest_set "element"` | 在集合间移动元素 |
| `SSCAN myset 0 MATCH "a*" COUNT 10` | 增量扫描集合 |

## 哈希操作

哈希存储字段-值对，类似于迷你 JSON 对象或字典。

### 基本哈希操作: `HSET` / `HGET`

| 命令 | 操作 |
| --- | --- |
| `HSET user:123 name "John Doe" age 30` | 设置哈希字段 |
| `HGET user:123 name` | 获取哈希字段 |
| `HMSET user:123 email "john@example.com" city "NYC"` | 设置多个字段 |
| `HMGET user:123 name age email` | 获取多个字段 |

### 哈希检查: `HKEYS` / `HVALS`

<!-- quick: HKEYS user:1 -->

| 命令 | 操作 |
| --- | --- |
| `HKEYS user:123` | 获取所有字段名 |
| `HVALS user:123` | 获取所有值 |
| `HGETALL user:123` | 获取所有字段和值 |
| `HLEN user:123` | 获取字段数量 |

### 哈希工具: `HEXISTS` / `HDEL`

| 命令 | 操作 |
| --- | --- |
| `HEXISTS user:123 email` | 检查字段是否存在 |
| `HDEL user:123 age city` | 删除字段 |
| `HINCRBY user:123 age 1` | 递增哈希字段 |
| `HINCRBYFLOAT user:123 balance 10.50` | 浮点数递增 |

### 哈希扫描: `HSCAN`

| 命令 | 操作 |
| --- | --- |
| `HSCAN user:123 0` | 扫描哈希字段 |
| `HSCAN user:123 0 MATCH "addr*" COUNT 10` | 带模式匹配的扫描 |

## 有序集合操作

有序集合结合了集合的唯一性和基于分数的排序。

### 基本操作: `ZADD` / `ZRANGE`

| 命令 | 操作 |
| --- | --- |
| `ZADD leaderboard 100 "player1" 200 "player2"` | 添加带分数的成员 |
| `ZRANGE leaderboard 0 -1` | 按排名获取成员 (0-based) |
| `ZRANGE leaderboard 0 -1 WITHSCORES` | 获取带分数的成员 |
| `ZRANGEBYSCORE leaderboard 100 200` | 按分数范围获取 |

### 有序集合信息: `ZCARD` / `ZSCORE`

| 命令 | 操作 |
| --- | --- |
| `ZCARD leaderboard` | 获取集合大小 |
| `ZSCORE leaderboard "player1"` | 获取成员分数 |
| `ZRANK leaderboard "player1"` | 获取成员排名 |
| `ZCOUNT leaderboard 100 200` | 计算分数范围内的成员数 |

### 修改: `ZREM` / `ZINCRBY`

| 命令 | 操作 |
| --- | --- |
| `ZREM leaderboard "player1"` | 移除成员 |
| `ZINCRBY leaderboard 10 "player2"` | 增加成员分数 |
| `ZREMRANGEBYRANK leaderboard 0 2` | 按排名范围移除 |
| `ZREMRANGEBYSCORE leaderboard 0 100` | 按分数范围移除 |

### 高级操作: `ZUNIONSTORE` / `ZINTERSTORE`

| 命令 | 操作 |
| --- | --- |
| `ZUNIONSTORE result 2 set1 set2` | 有序集合的并集 |
| `ZINTERSTORE result 2 set1 set2 WEIGHTS 1 2` | 带权重的交集 |
| `ZUNIONSTORE result 2 set1 set2 AGGREGATE MAX` | 带聚合函数的并集 |

## 键管理

### 键检查: `KEYS` / `EXISTS`

<!-- quick: TYPE name -->

| 命令 | 操作 |
| --- | --- |
| `KEYS *` | 获取所有键（生产环境谨慎使用） |
| `KEYS user:*` | 带模式的键 |
| `KEYS *:profile` | 以特定模式结尾的键 |
| `KEYS order:?` | 单字符通配符 |
| `EXISTS mykey` | 检查键是否存在 |

### 键信息: `TYPE` / `TTL`

| 命令 | 操作 |
| --- | --- |
| `TYPE mykey` | 获取键的数据类型 |
| `TTL mykey` | 获取剩余生存时间（秒） |
| `PTTL mykey` | 获取剩余生存时间（毫秒） |
| `PERSIST mykey` | 移除过期时间 |

### 键操作: `RENAME` / `DEL`

| 命令 | 操作 |
| --- | --- |
| `RENAME oldkey newkey` | 重命名键 |
| `RENAMENX oldkey newkey` | 仅在新键不存在时重命名 |
| `DEL key1 key2 key3` | 删除键 |
| `MOVE mykey 1` | 将键移动到不同数据库 |

### 过期时间: `EXPIRE` / `EXPIREAT`

<!-- quick: TTL name -->

| 命令 | 操作 |
| --- | --- |
| `EXPIRE mykey 3600` | 设置以秒为单位的过期时间 |
| `EXPIREAT mykey 1609459200` | 设置在特定时间戳过期 |
| `PEXPIRE mykey 60000` | 设置以毫秒为单位的过期时间 |

## 数据库管理

### 数据库选择: `SELECT` / `FLUSHDB`

| 命令 | 操作 |
| --- | --- |
| `SELECT 0` | 选择数据库 (默认 0-15) |
| `FLUSHDB` | 清空当前数据库 |
| `FLUSHALL` | 清空所有数据库 |
| `DBSIZE` | 获取当前数据库大小 |

### 服务器信息: `INFO` / `PING`

| 命令 | 操作 |
| --- | --- |
| `PING` | 测试服务器连接 |
| `INFO` | 获取服务器信息 |
| `TIME` | 获取服务器时间 |

```redis
# 测试服务器连接
PING
# 获取服务器信息
INFO
# 获取特定信息部分
INFO memory
INFO replication
# 获取服务器时间
TIME
```

### 持久化: `SAVE` / `BGSAVE`

| 命令 | 操作 |
| --- | --- |
| `SAVE` | 同步保存（阻塞服务器） |
| `BGSAVE` | 后台保存（非阻塞） |
| `LASTSAVE` | 获取上次保存时间 |
| `BGREWRITEAOF` | 重写 AOF 文件 |

### 配置: `CONFIG GET` / `CONFIG SET`

| 命令 | 操作 |
| --- | --- |
| `CONFIG GET *` | 获取所有配置 |
| `CONFIG GET maxmemory` | 获取特定配置 |
| `CONFIG SET timeout 300` | 设置配置 |
| `CONFIG RESETSTAT` | 重置统计信息 |

## 性能监控

### 实时监控: `MONITOR` / `SLOWLOG`

| 命令 | 操作 |
| --- | --- |
| `MONITOR` | 实时监控所有命令 |
| `SLOWLOG GET 10` | 获取慢查询日志 |
| `SLOWLOG LEN` | 获取慢日志长度 |
| `SLOWLOG RESET` | 重置慢日志 |

### 内存分析: `MEMORY USAGE` / `MEMORY STATS`

| 命令 | 操作 |
| --- | --- |
| `MEMORY USAGE mykey` | 获取键的内存使用情况 |
| `MEMORY STATS` | 获取内存统计信息 |
| `MEMORY DOCTOR` | 获取内存医生报告 |
| `MEMORY PURGE` | 释放内存 |

### 客户端信息: `CLIENT LIST`

| 命令 | 操作 |
| --- | --- |
| `CLIENT LIST` | 列出所有客户端 |
| `CLIENT INFO` | 获取客户端信息 |
| `CLIENT KILL ip:port` | 杀死客户端连接 |
| `CLIENT SETNAME "my-app"` | 设置客户端名称 |

### 基准测试: `redis-benchmark`

| 命令 | 操作 |
| --- | --- |
| `redis-benchmark` | 基本基准测试 |
| `redis-benchmark -t SET,GET -n 100000` | 特定操作 |
| `redis-benchmark -d 1024 -t SET -n 10000` | 自定义负载大小 |

## 高级特性

### 事务: `MULTI` / `EXEC`

| 命令 | 操作 |
| --- | --- |
| `EXEC` | 执行所有命令 |
| `DISCARD` | 放弃事务 |
| `WATCH mykey` | 监视键的变化 |

```redis
# 开始事务
MULTI
SET key1 "value1"
INCR counter
# 执行所有命令
EXEC
# 放弃事务
DISCARD
# 监视键的变化
WATCH mykey
```

### 发布/订阅: `PUBLISH` / `SUBSCRIBE`

| 命令 | 操作 |
| --- | --- |
| `SUBSCRIBE news sports` | 订阅频道 |
| `PUBLISH news "Breaking: Redis 7.0 released!"` | 发布消息 |
| `PSUBSCRIBE news:*` | 模式订阅 |
| `UNSUBSCRIBE news` | 取消订阅 |

### Lua 脚本: `EVAL` / `SCRIPT`

| 命令 | 操作 |
| --- | --- |
| `EVAL "return redis.call('SET', 'key', 'value')" 0` | 执行 Lua 脚本 |
| `SCRIPT LOAD "return redis.call('GET', KEYS[1])"` | 加载脚本并获取 SHA |
| `EVALSHA sha1 1 mykey` | 通过 SHA 执行 |
| `SCRIPT EXISTS sha1` | 检查脚本是否存在 |

### 流: `XADD` / `XREAD`

| 命令 | 操作 |
| --- | --- |
| `XADD mystream * field1 value1 field2 value2` | 向流中添加条目 |
| `XREAD STREAMS mystream 0` | 从流中读取 |
| `XLEN mystream` | 获取流长度 |
| `XGROUP CREATE mystream mygroup 0` | 创建消费者组 |

## 数据类型概述

### 字符串 (Strings): 最通用的类型

| 命令 | 操作 |
| --- | --- |
| `SET greeting "Hello"` | 可以存储文本、数字、JSON、二进制数据。最大尺寸：512MB。用途：缓存、计数器、标志。 |

```redis
SET user:123:name "John"
GET user:123:name
INCR page:views
```

### 列表 (Lists): 有序集合

| 命令 | 操作 |
| --- | --- |
| `LPUSH queue item` | 字符串的链表。用途：队列、堆栈、活动信息流、最近项目。 |

```redis
LPUSH queue:jobs "job1"
RPOP queue:jobs
LRANGE recent:posts 0 9
```

### 集合 (Sets): 唯一集合

| 命令 | 操作 |
| --- | --- |
| `SADD tags redis` | 唯一的字符串集合，无序。用途：标签、唯一访客、关系。 |

```redis
SADD post:123:tags "redis" "database"
SISMEMBER post:123:tags "redis"
SINTER user:123:friends user:456:friends
```

## Redis 配置提示

### 内存管理

| 命令 | 操作 |
| --- | --- |
| `CONFIG SET maxmemory 2gb` | 设置内存限制 |
| `CONFIG SET maxmemory-policy allkeys-lru` | 设置驱逐策略 |
| `INFO memory` | 检查内存使用情况 |

### 持久化设置

| 命令 | 操作 |
| --- | --- |
| `CONFIG SET appendonly yes` | 启用 AOF |
| `CONFIG SET save "900 1 300 10 60 10000"` | 设置保存时间间隔 |
| `CONFIG SET auto-aof-rewrite-percentage 100` | AOF 重写设置 |

### 安全设置

| 命令 | 操作 |
| --- | --- |
| `CONFIG SET requirepass mypassword` | 设置密码 |
| `AUTH mypassword` | 认证 |
| `CONFIG SET rename-command FLUSHALL ""` | 禁用危险命令 |
| `CONFIG SET timeout 300` | 设置超时时间 |
| `CONFIG SET tcp-keepalive 60` | TCP keep alive |
| `CONFIG SET maxclients 10000` | 最大客户端数 |

### 性能调优

| 命令 | 操作 |
| --- | --- |
| `INFO memory` | 优化 Redis 以获得更好的性能。 |

```redis
# 为多个命令启用管道 (pipelining)
# 使用连接池
# 为用例配置适当的 maxmemory-policy
# 定期监控慢查询
# 为用例使用适当的数据结构
```

## 相关链接

- [数据库速查表](./database.md)
- [MySQL 速查表](./mysql.md)
- [PostgreSQL 速查表](./postgresql.md)
- [MongoDB 速查表](./mongodb.md)
- [SQLite 速查表](./sqlite.md)
- [Python 速查表](https://labex.io/pythoncheatsheet/zh)
- [JavaScript 速查表](./javascript.md)
- [DevOps 速查表](./devops.md)
