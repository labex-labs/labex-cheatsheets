---
reference: commands
title: 'Redis チートシート | LabEx'
description: 'Redis インメモリデータストアを学ぶための包括的なチートシート。Redis コマンド、データ構造、キャッシング、Pub/Sub、永続化、高性能キャッシングソリューションのクイックリファレンス。'
pdfUrl: '/cheatsheets/pdf/redis-cheatsheet.pdf'
---

# Redis チートシート

> [ハンズオンラボで Redis を学ぶ](https://labex.io/ja/learn/redis)
>
> ハンズオンラボと実世界のシナリオを通じて、Redis のインメモリデータ構造操作を学びます。LabEx は、必須コマンド、データ構造、キャッシング戦略、pub/sub メッセージング、パフォーマンス最適化を網羅した包括的な Redis コースを提供します。高性能キャッシングとリアルタイムデータ処理を習得しましょう。

## Redis のインストールとセットアップ

### Docker: `docker run redis`

| コマンド | 操作 |
| --- | --- |
| `docker run --name my-redis -p 6379:6379 -d redis` | DockerでRedisを実行 |
| `docker exec -it my-redis redis-cli` | Redis CLIに接続 |
| `docker run --name redis-persistent -p 6379:6379 -v redis-data:/data -d redis` | 永続ストレージで実行 |

### Linux: `sudo apt install redis`

| コマンド | 操作 |
| --- | --- |
| `sudo systemctl start redis-server` | Redisサービスを開始 |
| `sudo systemctl enable redis-server` | ブート時の自動起動を有効化 |
| `sudo systemctl status redis` | ステータスを確認 |

```bash
# Redisをインストール
sudo apt update
sudo apt install redis-server
# Redisサービスを開始
sudo systemctl start redis-server
# ブート時の自動起動を有効化
sudo systemctl enable redis-server
# ステータスを確認
sudo systemctl status redis
```

### 接続とテスト：`redis-cli`

<!-- quick: PING -->

| コマンド | 操作 |
| --- | --- |
| `redis-cli` | ローカルRedisに接続 |
| `redis-cli PING` | 接続をテスト |
| `redis-cli -h hostname -p 6379 -a password` | リモートRedisに接続 |
| `redis-cli SET mykey "Hello Redis"` | 単一コマンドの実行 |

## 基本的な String 操作

### Set と Get: `SET` / `GET`

<!-- quick: GET name -->

| コマンド | 操作 |
| --- | --- |
| `SET mykey "Hello World"` | キーと値のペアを設定 |
| `GET mykey` | 値を取得 |
| `SET session:123 "user_data" EX 3600` | 有効期限付きで設定（秒単位） |
| `SET mykey "new_value" NX` | キーが存在しない場合のみ設定 |

:::quiz redis-set-get-1
`SET mykey "value" EX 3600`は何をしますか？

- [ ] 3600 バイトの値でキーを設定します
- [ ] キーが存在する場合にのみ設定します
- [x] 3600 秒後に有効期限が切れる値でキーを設定します
- [ ] 3600 個の異なる値でキーを設定します

`EX` オプションは秒単位で有効期限を設定します。`SET mykey "value" EX 3600`は値を保存し、3600 秒（1 時間）後に自動的に削除します。
:::

### String 操作：`APPEND` / `STRLEN`

| コマンド | 操作 |
| --- | --- |
| `APPEND mykey " - Welcome!"` | 既存の文字列に追加 |
| `STRLEN mykey` | 文字列の長さを取得 |
| `GETRANGE mykey 0 4` | 部分文字列を取得 |
| `SETRANGE mykey 6 "Redis"` | 部分文字列を設定 |

### 数値操作：`INCR` / `DECR`

| コマンド | 操作 |
| --- | --- |
| `INCR counter` | 1ずつインクリメント |
| `DECR counter` | 1ずつデクリメント |
| `INCRBY counter 5` | 指定した量だけインクリメント |
| `INCRBYFLOAT price 0.1` | 浮動小数点数をインクリメント |

:::quiz redis-incr-1
存在しないキーに対して `INCR` を使用するとどうなりますか？

- [x] Redis はキーを作成し、値を 1 にします
- [ ] Redis はエラーを返します
- [ ] Redis はキーを作成し、値を 0 にします
- [ ] 何も起こりません

キーが存在しない場合、`INCR`はそれを値が 0 であったかのように扱い、1 にインクリメントしてキーを作成します。これにより、`INCR` はカウンターの初期化に役立ちます。
:::

### 複数操作：`MSET` / `MGET`

| コマンド | 操作 |
| --- | --- |
| `MSET key1 "value1" key2 "value2" key3 "value3"` | 複数のキーを一度に設定 |
| `MGET key1 key2 key3` | 複数の値を取得 |
| `MSETNX key1 "val1" key2 "val2"` | すべて存在しない場合にのみ複数設定 |

## List 操作

リストは文字列の順序付きシーケンスであり、キューやスタックとして役立ちます。

### 要素の追加：`LPUSH` / `RPUSH`

| コマンド | 操作 |
| --- | --- |
| `LPUSH mylist "first"` | 先頭（左）に追加 |
| `RPUSH mylist "last"` | 末尾（右）に追加 |
| `LPUSH mylist "item1" "item2" "item3"` | 複数の要素を追加 |

### 要素の削除：`LPOP` / `RPOP`

| コマンド | 操作 |
| --- | --- |
| `LPOP mylist` | 先頭から削除 |
| `RPOP mylist` | 末尾から削除 |
| `BLPOP mylist 10` | ブロッキングポップ（要素を待機） |

### 要素へのアクセス：`LRANGE` / `LINDEX`

<!-- quick: LRANGE queue 0 9 -->

| コマンド | 操作 |
| --- | --- |
| `LRANGE mylist 0 -1` | リスト全体を取得 |
| `LRANGE mylist 0 2` | 最初の3つの要素を取得 |
| `LINDEX mylist 0` | インデックスで特定の要素を取得 |
| `LLEN mylist` | リストの長さを取得 |

:::quiz redis-list-1
`LRANGE mylist 0 -1`は何を返しますか？

- [ ] 最初の要素のみ
- [x] リスト内のすべての要素
- [ ] 最後の要素のみ
- [ ] エラー

`0 -1`を指定した `LRANGE`はリスト内のすべての要素を返します。`0`は開始インデックス、`-1` は最後の要素を表すため、最初から最後まで全てを取得します。
:::

### List ユーティリティ：`LSET` / `LTRIM`

| コマンド | 操作 |
| --- | --- |
| `LSET mylist 0 "new_value"` | インデックスの要素を設定 |
| `LTRIM mylist 0 99` | リストを指定範囲にトリム |
| `LPOS mylist "search_value"` | 要素の位置を検索 |

## Set 操作

Set は、順序付けられていない一意の文字列要素のコレクションです。

### 基本的な Set 操作：`SADD` / `SMEMBERS`

| コマンド | 操作 |
| --- | --- |
| `SADD myset "apple" "banana" "cherry"` | セットに要素を追加 |
| `SMEMBERS myset` | すべてのセットメンバーを取得 |
| `SISMEMBER myset "apple"` | 要素の存在を確認 |
| `SCARD myset` | セットのサイズを取得 |

:::quiz redis-set-1
Redis のセットに重複する要素を追加しようとするとどうなりますか？

- [ ] エラーが発生します
- [ ] 既存の要素が置き換えられます
- [x] 重複は無視され、セットは変更されません
- [ ] リストが作成されます

Redis のセットには一意の要素のみが含まれます。既に存在する要素を追加しようとすると、Redis はそれを無視し、0（追加された要素がないことを示す）を返します。セットは変更されません。
:::

### Setの変更: `SREM` / `SPOP`

| コマンド | 操作 |
| --- | --- |
| `SREM myset "banana"` | 特定の要素を削除 |
| `SPOP myset` | ランダムな要素を削除して返す |
| `SRANDMEMBER myset` | 削除せずにランダムな要素を取得 |

### Set演算: `SINTER` / `SUNION`

| コマンド | 操作 |
| --- | --- |
| `SINTER set1 set2` | セットの積集合 |
| `SUNION set1 set2` | セットの和集合 |
| `SDIFF set1 set2` | セットの差集合 |
| `SINTERSTORE result set1 set2` | 結果を新しいセットに保存 |

### Setユーティリティ: `SMOVE` / `SSCAN`

| コマンド | 操作 |
| --- | --- |
| `SMOVE source_set dest_set "element"` | セット間で要素を移動 |
| `SSCAN myset 0 MATCH "a*" COUNT 10` | セットをインクリメンタルにスキャン |

## Hash操作

ハッシュはフィールドと値のペアを格納し、ミニJSONオブジェクトや辞書のようなものです。

### 基本的なHash操作: `HSET` / `HGET`

| コマンド | 操作 |
| --- | --- |
| `HSET user:123 name "John Doe" age 30` | ハッシュフィールドを設定 |
| `HGET user:123 name` | ハッシュフィールドを取得 |
| `HMSET user:123 email "john@example.com" city "NYC"` | 複数のフィールドを設定 |
| `HMGET user:123 name age email` | 複数のフィールドを取得 |

### Hashの検査: `HKEYS` / `HVALS`

<!-- quick: HKEYS user:1 -->

| コマンド | 操作 |
| --- | --- |
| `HKEYS user:123` | すべてのフィールド名を取得 |
| `HVALS user:123` | すべての値を取得 |
| `HGETALL user:123` | すべてのフィールドと値を取得 |
| `HLEN user:123` | フィールド数を取得 |

### Hashユーティリティ: `HEXISTS` / `HDEL`

| コマンド | 操作 |
| --- | --- |
| `HEXISTS user:123 email` | フィールドの存在を確認 |
| `HDEL user:123 age city` | フィールドを削除 |
| `HINCRBY user:123 age 1` | ハッシュフィールドをインクリメント |
| `HINCRBYFLOAT user:123 balance 10.50` | 浮動小数点数をインクリメント |

### Hashスキャン: `HSCAN`

| コマンド | 操作 |
| --- | --- |
| `HSCAN user:123 0` | ハッシュフィールドをスキャン |
| `HSCAN user:123 0 MATCH "addr*" COUNT 10` | パターンマッチングでスキャン |

## Sorted Set操作

Sorted Setは、スコアに基づく順序付けとセットの一意性を組み合わせたものです。

### 基本操作: `ZADD` / `ZRANGE`

| コマンド | 操作 |
| --- | --- |
| `ZADD leaderboard 100 "player1" 200 "player2"` | スコア付きメンバーを追加 |
| `ZRANGE leaderboard 0 -1` | ランク順にメンバーを取得 (0 から始まる) |
| `ZRANGE leaderboard 0 -1 WITHSCORES` | スコア付きで取得 |
| `ZRANGEBYSCORE leaderboard 100 200` | スコア範囲で取得 |

### Sorted Set情報: `ZCARD` / `ZSCORE`

| コマンド | 操作 |
| --- | --- |
| `ZCARD leaderboard` | セットサイズを取得 |
| `ZSCORE leaderboard "player1"` | メンバーのスコアを取得 |
| `ZRANK leaderboard "player1"` | メンバーのランクを取得 |
| `ZCOUNT leaderboard 100 200` | スコア範囲内のメンバー数をカウント |

### 変更: `ZREM` / `ZINCRBY`

| コマンド | 操作 |
| --- | --- |
| `ZREM leaderboard "player1"` | メンバーを削除 |
| `ZINCRBY leaderboard 10 "player2"` | メンバーのスコアをインクリメント |
| `ZREMRANGEBYRANK leaderboard 0 2` | ランク順に範囲を削除 |
| `ZREMRANGEBYSCORE leaderboard 0 100` | スコア範囲で削除 |

### 高度な操作: `ZUNIONSTORE` / `ZINTERSTORE`

| コマンド | 操作 |
| --- | --- |
| `ZUNIONSTORE result 2 set1 set2` | Sorted Set の和集合 |
| `ZINTERSTORE result 2 set1 set2 WEIGHTS 1 2` | 重み付きの積集合 |
| `ZUNIONSTORE result 2 set1 set2 AGGREGATE MAX` | 集約関数付きの和集合 |

## Key管理

### Keyの検査: `KEYS` / `EXISTS`

<!-- quick: TYPE name -->

| コマンド | 操作 |
| --- | --- |
| `KEYS *` | すべてのキーを取得（本番環境では注意が必要） |
| `KEYS user:*` | パターンに一致するキー |
| `KEYS *:profile` | 末尾がパターンに一致するキー |
| `KEYS order:?` | 単一文字ワイルドカード |
| `EXISTS mykey` | キーの存在を確認 |

### Key情報: `TYPE` / `TTL`

| コマンド | 操作 |
| --- | --- |
| `TYPE mykey` | キーのデータ型を取得 |
| `TTL mykey` | 有効期限までの残り時間（秒）を取得 |
| `PTTL mykey` | 有効期限までの残り時間（ミリ秒）を取得 |
| `PERSIST mykey` | 有効期限を削除 |

### Key操作: `RENAME` / `DEL`

| コマンド | 操作 |
| --- | --- |
| `RENAME oldkey newkey` | キーの名前を変更 |
| `RENAMENX oldkey newkey` | 新しいキーが存在しない場合にのみ名前を変更 |
| `DEL key1 key2 key3` | キーを削除 |
| `MOVE mykey 1` | キーを別のデータベースに移動 |

### 有効期限: `EXPIRE` / `EXPIREAT`

<!-- quick: TTL name -->

| コマンド | 操作 |
| --- | --- |
| `EXPIRE mykey 3600` | 秒単位で有効期限を設定 |
| `EXPIREAT mykey 1609459200` | 特定のタイムスタンプで有効期限を設定 |
| `PEXPIRE mykey 60000` | ミリ秒単位で有効期限を設定 |

## データベース管理

### データベースの選択: `SELECT` / `FLUSHDB`

| コマンド | 操作 |
| --- | --- |
| `SELECT 0` | データベースを選択 (デフォルトでは 0-15) |
| `FLUSHDB` | 現在のデータベースをクリア |
| `FLUSHALL` | すべてのデータベースをクリア |
| `DBSIZE` | 現在のデータベースのサイズを取得 |

### サーバー情報: `INFO` / `PING`

| コマンド | 操作 |
| --- | --- |
| `PING` | サーバー接続をテスト |
| `INFO` | サーバー情報を取得 |
| `TIME` | サーバー時刻を取得 |

```redis
# サーバー接続をテスト
PING
# サーバー情報を取得
INFO
# 特定のインフォセクションを取得
INFO memory
INFO replication
# サーバー時刻を取得
TIME
```

### 永続化: `SAVE` / `BGSAVE`

| コマンド | 操作 |
| --- | --- |
| `SAVE` | 同期セーブ（サーバーをブロック） |
| `BGSAVE` | バックグラウンドセーブ（非ブロッキング） |
| `LASTSAVE` | 最終セーブ時刻を取得 |
| `BGREWRITEAOF` | AOF ファイルを書き直す |

### 設定: `CONFIG GET` / `CONFIG SET`

| コマンド | 操作 |
| --- | --- |
| `CONFIG GET *` | すべての設定を取得 |
| `CONFIG GET maxmemory` | 特定の設定を取得 |
| `CONFIG SET timeout 300` | 設定を変更 |
| `CONFIG RESETSTAT` | 統計情報をリセット |

## パフォーマンス監視

### リアルタイム監視: `MONITOR` / `SLOWLOG`

| コマンド | 操作 |
| --- | --- |
| `MONITOR` | すべてのコマンドをリアルタイムで監視 |
| `SLOWLOG GET 10` | スロークエリログを取得 |
| `SLOWLOG LEN` | スローログの長さを取得 |
| `SLOWLOG RESET` | スローログをリセット |

### メモリ分析: `MEMORY USAGE` / `MEMORY STATS`

| コマンド | 操作 |
| --- | --- |
| `MEMORY USAGE mykey` | キーのメモリ使用量を取得 |
| `MEMORY STATS` | メモリ統計情報を取得 |
| `MEMORY DOCTOR` | メモリドクターレポートを取得 |
| `MEMORY PURGE` | メモリをパージ |

### クライアント情報: `CLIENT LIST`

| コマンド | 操作 |
| --- | --- |
| `CLIENT LIST` | すべてのクライアントをリスト表示 |
| `CLIENT INFO` | クライアント情報を取得 |
| `CLIENT KILL ip:port` | クライアント接続をキル |
| `CLIENT SETNAME "my-app"` | クライアント名を設定 |

### ベンチマーク: `redis-benchmark`

| コマンド | 操作 |
| --- | --- |
| `redis-benchmark` | 基本的なベンチマーク |
| `redis-benchmark -t SET,GET -n 100000` | 特定の操作 |
| `redis-benchmark -d 1024 -t SET -n 10000` | カスタムペイロードサイズ |

## 高度な機能

### トランザクション: `MULTI` / `EXEC`

| コマンド | 操作 |
| --- | --- |
| `EXEC` | すべてのコマンドを実行 |
| `DISCARD` | トランザクションを破棄 |
| `WATCH mykey` | キーの変更を監視 |

```redis
# トランザクションを開始
MULTI
SET key1 "value1"
INCR counter
# すべてのコマンドを実行
EXEC
# トランザクションを破棄
DISCARD
# キーの変更を監視
WATCH mykey
```

### Pub/Sub: `PUBLISH` / `SUBSCRIBE`

| コマンド | 操作 |
| --- | --- |
| `SUBSCRIBE news sports` | チャンネルを購読 |
| `PUBLISH news "Breaking: Redis 7.0 released!"` | メッセージを公開 |
| `PSUBSCRIBE news:*` | パターン購読 |
| `UNSUBSCRIBE news` | 購読解除 |

### Luaスクリプティング: `EVAL` / `SCRIPT`

| コマンド | 操作 |
| --- | --- |
| `EVAL "return redis.call('SET', 'key', 'value')" 0` | Lua スクリプトを実行 |
| `SCRIPT LOAD "return redis.call('GET', KEYS[1])"` | スクリプトをロードし、SHA を取得 |
| `EVALSHA sha1 1 mykey` | SHA で実行 |
| `SCRIPT EXISTS sha1` | スクリプトの存在を確認 |

### Stream: `XADD` / `XREAD`

| コマンド | 操作 |
| --- | --- |
| `XADD mystream * field1 value1 field2 value2` | ストリームにエントリを追加 |
| `XREAD STREAMS mystream 0` | ストリームから読み取り |
| `XLEN mystream` | ストリームの長さを取得 |
| `XGROUP CREATE mystream mygroup 0` | コンシューマーグループを作成 |

## データ型概要

### Strings: 最も汎用的な型

| コマンド | 操作 |
| --- | --- |
| `SET greeting "Hello"` | テキスト、数値、JSON、バイナリデータを格納可能。最大サイズ: 512MB。用途: キャッシング、カウンター、フラグ。 |

```redis
SET user:123:name "John"
GET user:123:name
INCR page:views
```

### Lists: 順序付きコレクション

| コマンド | 操作 |
| --- | --- |
| `LPUSH queue item` | 文字列の連結リスト。用途: キュー、スタック、アクティビティフィード、最近のアイテム。 |

```redis
LPUSH queue:jobs "job1"
RPOP queue:jobs
LRANGE recent:posts 0 9
```

### Sets: 一意のコレクション

| コマンド | 操作 |
| --- | --- |
| `SADD tags redis` | 一意の文字列の順序付けられていないコレクション。用途: タグ、ユニークビジター、リレーションシップ。 |

```redis
SADD post:123:tags "redis" "database"
SISMEMBER post:123:tags "redis"
SINTER user:123:friends user:456:friends
```

## Redis設定のヒント

### メモリ管理

| コマンド | 操作 |
| --- | --- |
| `CONFIG SET maxmemory 2gb` | メモリ制限を設定 |
| `CONFIG SET maxmemory-policy allkeys-lru` | エビクションポリシーを設定 |
| `INFO memory` | メモリ使用量を確認 |

### 永続化設定

| コマンド | 操作 |
| --- | --- |
| `CONFIG SET appendonly yes` | AOF を有効化 |
| `CONFIG SET save "900 1 300 10 60 10000"` | 保存間隔を設定 |
| `CONFIG SET auto-aof-rewrite-percentage 100` | AOF 書き込み設定 |

### セキュリティ設定

| コマンド | 操作 |
| --- | --- |
| `CONFIG SET requirepass mypassword` | パスワードを設定 |
| `AUTH mypassword` | 認証 |
| `CONFIG SET rename-command FLUSHALL ""` | 危険なコマンドを無効化 |
| `CONFIG SET timeout 300` | タイムアウトを設定 |
| `CONFIG SET tcp-keepalive 60` | TCP キープアライブ |
| `CONFIG SET maxclients 10000` | 最大クライアント数 |

### パフォーマンスチューニング

| コマンド | 操作 |
| --- | --- |
| `INFO memory` | パフォーマンス向上のためにRedisを最適化します。 |

```redis
# 複数のコマンドのためのパイプラインを有効化
# コネクションプーリングを使用
# ユースケースに適した maxmemory-policy を設定
# 定期的にスロークエリを監視
# ユースケースに適したデータ構造を使用
```

## 関連リンク

- [データベース チートシート](./database.md)
- [MySQL チートシート](./mysql.md)
- [PostgreSQL チートシート](./postgresql.md)
- [MongoDB チートシート](./mongodb.md)
- [SQLite チートシート](./sqlite.md)
- [Python チートシート](https://labex.io/pythoncheatsheet/ja)
- [JavaScript チートシート](./javascript.md)
- [DevOps チートシート](./devops.md)
