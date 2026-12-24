---
reference: syntax
title: 'MongoDB チートシート | LabEx'
description: 'この包括的なチートシートで MongoDB NoSQL データベースを学習。MongoDB クエリ、集計、インデックス、シャーディング、レプリケーション、ドキュメントデータベース管理のクイックリファレンス。'
pdfUrl: '/cheatsheets/pdf/mongodb-cheatsheet.pdf'
---

# MongoDB チートシート

> [ハンズオンラボで MongoDB を学ぶ](https://labex.io/ja/learn/mongodb)
>
> LabEx では、ハンズオンラボと実世界のシナリオを通じて、MongoDB NoSQL データベース管理を学習できます。LabEx は、必須操作、ドキュメントクエリ、集計パイプライン、インデックス戦略、高度なテクニックを網羅した包括的な MongoDB コースを提供しています。MongoDB のドキュメントベースのデータモデルを習得し、スケーラブルで柔軟なデータベースアプリケーションを構築しましょう。

## データベースとコレクションの管理

### データベースの表示：`show dbs`

<!-- quick: show dbs -->

| 操作 | 構文 |
| --- | --- |
| すべてのデータベースを表示 | `show dbs` |
| 現在のデータベースを表示 | `db` |
| データベースの統計情報を取得 | `db.stats()` |
| データベースのヘルプを取得 | `db.help()` |

### データベースの使用：`use database_name`

| 操作 | 構文 |
| --- | --- |
| 特定のデータベースに切り替えます（存在しない場合は作成されます）。 | `use mydb` |

```javascript
// myapp データベースに切り替え
use myapp
// データを挿入してデータベースを作成
use newdb
db.users.insertOne({name: "John"})
```

:::quiz mongodb-use-1
MongoDB で`use newdb`を実行するとどうなりますか？

- [ ] データベースがすぐに作成される
- [x] データベースに切り替わる（最初にデータを挿入したときに作成される）
- [ ] データベースが削除される
- [ ] データベース内のすべてのコレクションが表示される

`use` コマンドはデータベースに切り替えますが、MongoDB は最初のドキュメントを挿入するまでデータベースを作成しません。これは遅延作成アプローチです。
:::

### データベースの削除：`db.dropDatabase()`

| 操作 | 構文 |
| --- | --- |
| 現在のデータベースとそのすべてのコレクションを削除します。 | `db.dropDatabase()` |

```javascript
// 現在のデータベースを削除
db.dropDatabase()
// データベース名で確認
use myapp
db.dropDatabase()
```

### コレクションの表示：`show collections`

<!-- quick: show collections -->

| 操作 | 構文 |
| --- | --- |
| すべてのコレクションを表示 | `show collections` |
| 代替メソッド | `db.runCommand("listCollections")` |

### コレクションの作成：`db.createCollection()`

| 操作 | 構文 |
| --- | --- |
| オプションの設定を指定して新しいコレクションを作成します。 | `db.createCollection("users")` |

```javascript
// シンプルなコレクションを作成
db.createCollection('users')
// オプション付きで作成
db.createCollection('logs', {
  capped: true,
  size: 1000000,
  max: 1000,
})
```

### コレクションの削除：`db.collection.drop()`

| 操作 | 構文 |
| --- | --- |
| users コレクションを削除 | `db.users.drop()` |
| コレクションが削除されたか確認 | `show collections` |

## ドキュメント構造と情報

### コレクションの統計情報：`db.collection.stats()`

<!-- quick: db.users.stats() -->

| 操作 | 構文 |
| --- | --- |
| コレクションの統計情報 | `db.users.stats()` |
| ドキュメント数をカウント | `db.users.countDocuments()` |
| 推定ドキュメント数（より高速） | `db.users.estimatedDocumentCount()` |
| コレクションのインデックスを確認 | `db.users.getIndexes()` |

### サンプルドキュメント：`db.collection.findOne()`

| 操作 | 構文 |
| --- | --- |
| ドキュメントを 1 つ取得 | `db.users.findOne()` |
| 特定のドキュメントを取得 | `db.users.findOne({ name: 'John' })` |
| すべてのフィールドを表示してドキュメントを取得 | `db.users.findOne({}, { _id: 0 })` |

### データの閲覧：`db.collection.find().limit()`

| 操作 | 構文 |
| --- | --- |
| 最初の 5 つのドキュメント | `db.users.find().limit(5)` |
| スキップとリミット（ページネーション） | `db.users.find().skip(10).limit(5)` |
| 読みやすい形式で表示 | `db.users.find().pretty()` |

## ドキュメントの挿入 (作成)

### 1 件挿入：`db.collection.insertOne()`

| 操作 | 構文 |
| --- | --- |
| コレクションに単一のドキュメントを追加します。 | `db.users.insertOne({ name: "Ada" })` |

```javascript
// 単一ドキュメントを挿入
db.users.insertOne({
  name: 'John Doe',
  age: 30,
  email: 'john@example.com',
})
// カスタム_id で挿入
db.users.insertOne({
  _id: 'custom_id_123',
  name: 'Jane Doe',
  status: 'active',
})
```

:::quiz mongodb-insert-1
`db.users.insertOne()` は何を返しますか？

- [x] 挿入されたドキュメントの_id を含む確認オブジェクト
- [ ] 挿入されたドキュメント
- [ ] 何も返さない
- [ ] 挿入されたドキュメント数

`insertOne()` は、`acknowledged: true`と、挿入されたドキュメントの `_id`（または提供されたカスタム`_id`）を含む`insertedId` を含む確認オブジェクトを返します。
:::

### 複数挿入：`db.collection.insertMany()`

| 操作 | 構文 |
| --- | --- |
| 単一の操作で複数のドキュメントを追加します。 | `db.users.insertMany([{ name: "Ada" }, { name: "Sam" }])` |

```javascript
// 複数のドキュメントを挿入
db.users.insertMany([
  { name: 'Alice', age: 25 },
  { name: 'Bob', age: 35 },
  { name: 'Charlie', age: 28 },
])
// オプション付きで挿入
db.users.insertMany(
  [
    { name: 'Dave', age: 40 },
    { name: 'Eve', age: 22 },
  ],
  { ordered: false },
)
```

### 日付付き挿入：`new Date()`

| 操作 | 構文 |
| --- | --- |
| タイムスタンプフィールドを持つドキュメントを追加します。 | `db.logs.insertOne({ createdAt: new Date() })` |

```javascript
// 現在の日付で挿入
db.posts.insertOne({
  title: 'My Blog Post',
  content: 'Post content here',
  createdAt: new Date(),
  publishDate: ISODate('2024-01-15'),
})
```

### ネストされたドキュメントの挿入

| 操作 | 構文 |
| --- | --- |
| 埋め込みオブジェクトと配列を持つドキュメントを追加します。 | `db.users.insertOne({ address: { city: "Paris" } })` |

```javascript
// ネストされたオブジェクトで挿入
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

## ドキュメントのクエリ (読み取り)

### 基本的な検索：`db.collection.find()`

<!-- quick: db.users.find().limit(10) -->

| 操作 | 構文 |
| --- | --- |
| すべてのドキュメントを検索 | `db.users.find()` |
| 条件を指定して検索 | `db.users.find({ age: 30 })` |
| 複数の条件（AND）で検索 | `db.users.find({ age: 30, status: 'active' })` |
| OR 条件で検索 | `db.users.find({ $or: [{ age: 25 }, { age: 30 }] })` |

### プロジェクション：`db.collection.find({}, {})`

<!-- quick: db.users.find({}, {name: 1, _id: 0}) -->

| 操作 | 構文 |
| --- | --- |
| 特定のフィールドを含める | `db.users.find({}, { name: 1, age: 1 })` |
| 特定のフィールドを除外する | `db.users.find({}, { password: 0, _id: 0 })` |
| ネストされたフィールドのプロジェクション | `db.users.find({}, { 'address.city': 1 })` |

### クエリ演算子：`$gt`, `$lt`, `$in`など

| 操作 | 構文 |
| --- | --- |
| より大きい、より小さい | `db.users.find({ age: { $gt: 25, $lt: 40 } })` |
| 配列内 | `db.users.find({ status: { $in: ['active', 'pending'] } })` |
| 等しくない | `db.users.find({ status: { $ne: 'inactive' } })` |
| 存在する | `db.users.find({ email: { $exists: true } })` |

:::quiz mongodb-query-1
MongoDB クエリにおける `$gt` は何を意味しますか？

- [ ] 以上
- [x] より大きい
- [ ] グループ化
- [ ] 合計を取得

`$gt` は「より大きい」を意味する比較演算子です。`{ age: { $gt: 25 } }`のようなクエリで使用され、age フィールドが 25 より大きいドキュメントを検索します。
:::

### テキスト検索：`$text`, `$regex`

| 操作 | 構文 |
| --- | --- |
| テキスト検索（テキストインデックスが必要） | `db.posts.find({ $text: { $search: 'mongodb tutorial' } })` |
| Regex 検索 | `db.users.find({ name: { $regex: '^John', $options: 'i' } })` |
| 大文字・小文字を区別しない検索 | `db.users.find({ email: { $regex: '@gmail.com$' } })` |

## ドキュメントの更新

### 1 件更新：`db.collection.updateOne()`

| 操作 | 構文 |
| --- | --- |
| クエリに一致する最初のドキュメントを変更します。 | `db.users.updateOne({ id: 1 }, { $set: { active: true } })` |

```javascript
// 単一フィールドを更新
db.users.updateOne({ name: 'John Doe' }, { $set: { age: 31 } })
// 複数のフィールドを更新
db.users.updateOne(
  { _id: ObjectId('...') },
  { $set: { age: 31, status: 'updated' } },
)
// Upsert（見つからない場合は挿入）
db.users.updateOne(
  { name: 'New User' },
  { $set: { age: 25 } },
  { upsert: true },
)
```

### 複数更新：`db.collection.updateMany()`

| 操作 | 構文 |
| --- | --- |
| 複数のドキュメントを更新 | `db.users.updateMany({ status: 'inactive' }, { $set: { status: 'archived' } })` |
| 値をインクリメント | `db.posts.updateMany({ category: 'tech' }, { $inc: { views: 1 } })` |

### 更新演算子：`$set`, `$unset`, `$push`

| 操作 | 構文 |
| --- | --- |
| 配列にプッシュ | `db.users.updateOne({ name: 'John' }, { $push: { hobbies: 'gaming' } })` |
| 配列からプル（削除） | `db.users.updateOne({ name: 'John' }, { $pull: { hobbies: 'reading' } })` |

```javascript
// フィールドの設定と削除
db.users.updateOne(
  { name: 'John' },
  { $set: { lastLogin: new Date() }, $unset: { temp: '' } },
)
// 配列にプッシュ
db.users.updateOne({ name: 'John' }, { $push: { hobbies: 'gaming' } })
// 配列からプル（削除）
db.users.updateOne({ name: 'John' }, { $pull: { hobbies: 'reading' } })
```

:::quiz mongodb-update-1
MongoDB の更新操作における `$set` は何をしますか？

- [ ] フィールドを削除する
- [ ] 配列に要素を追加する
- [x] フィールドの値を設定する
- [ ] 配列から要素を削除する

`$set` 演算子は、ドキュメント内のフィールドの値を設定します。フィールドが存在しない場合は作成され、存在する場合は値を更新します。
:::

### ドキュメントの置換：`db.collection.replaceOne()`

| 操作 | 構文 |
| --- | --- |
| \_id フィールドを除くドキュメント全体を置き換えます。 | `db.users.replaceOne({ id: 1 }, { id: 1, name: "Ada" })` |

```javascript
// ドキュメント全体を置換
db.users.replaceOne(
  { name: 'John Doe' },
  {
    name: 'John Smith',
    age: 35,
    email: 'johnsmith@example.com',
  },
)
```

## データ集計

### 基本的な集計：`db.collection.aggregate()`

| 操作 | 構文 |
| --- | --- |
| 集計パイプラインステージを通じてデータを処理します。 | `db.users.aggregate([{ $match: { active: true } }])` |

```javascript
// グループ化とカウント
db.users.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }])
// マッチングとグループ化
db.orders.aggregate([
  { $match: { status: 'completed' } },
  { $group: { _id: '$customerId', total: { $sum: '$amount' } } },
])
```

### 一般的なステージ：`$match`, `$group`, `$sort`

| 操作 | 構文 |
| --- | --- |
| パイプラインステージを使用してデータを変換および分析します。 | `db.users.aggregate([{ $sort: { age: 1 } }, { $limit: 10 }])` |

```javascript
// 複雑な集計パイプライン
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

### 集計演算子：`$sum`, `$avg`, `$max`

| 操作 | 構文 |
| --- | --- |
| 統計値を計算し、数学的演算を実行します。 | `db.users.aggregate([{ $group: { _id: "$city", n: { $sum: 1 } } }])` |

```javascript
// 統計演算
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

### プロジェクションステージ：`$project`

| 操作 | 構文 |
| --- | --- |
| ドキュメント構造を変換し、計算フィールドを作成します。 | `db.users.aggregate([{ $project: { name: 1, _id: 0 } }])` |

```javascript
// フィールドのプロジェクションと計算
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

## ドキュメントの削除

### 1 件削除：`db.collection.deleteOne()`

| 操作 | 構文 |
| --- | --- |
| 単一ドキュメントを削除 | `db.users.deleteOne({ name: 'John Doe' })` |
| ID で削除 | `db.users.deleteOne({ _id: ObjectId('...') })` |
| 条件付きで削除 | `db.posts.deleteOne({ status: 'draft', author: 'unknown' })` |

### 複数削除：`db.collection.deleteMany()`

| 操作 | 構文 |
| --- | --- |
| 複数のドキュメントを削除 | `db.users.deleteMany({ status: 'inactive' })` |
| すべてのドキュメントを削除（注意！） | `db.temp_collection.deleteMany({})` |

```javascript
// 複数のドキュメントを削除
db.users.deleteMany({ status: 'inactive' })
// すべてのドキュメントを削除（注意！）
db.temp_collection.deleteMany({})
// 日付条件で削除
db.logs.deleteMany({
  createdAt: { $lt: new Date('2024-01-01') },
})
```

### 検索して削除：`db.collection.findOneAndDelete()`

| 操作 | 構文 |
| --- | --- |
| 検索して削除 | `const deletedDoc = db.users.findOneAndDelete({ status: 'pending' })` |
| オプション付きで検索して削除 | `db.queue.findOneAndDelete({ processed: false }, { sort: { priority: -1 } })` |

## インデックスとパフォーマンス

### インデックスの作成：`db.collection.createIndex()`

| 操作 | 構文 |
| --- | --- |
| 単一フィールドインデックス | `db.users.createIndex({ email: 1 })` |
| 複合インデックス | `db.users.createIndex({ status: 1, createdAt: -1 })` |
| 検索用のテキストインデックス | `db.posts.createIndex({ title: 'text', content: 'text' })` |
| ユニークインデックス | `db.users.createIndex({ email: 1 }, { unique: true })` |

### インデックス管理：`getIndexes()`, `dropIndex()`

<!-- quick: db.users.getIndexes() -->

| 操作 | 構文 |
| --- | --- |
| すべてのインデックスを一覧表示 | `db.users.getIndexes()` |
| 特定のインデックスを削除 | `db.users.dropIndex({ email: 1 })` |
| インデックス名で削除 | `db.users.dropIndex('email_1')` |
| すべてのインデックスを削除（_id を除く） | `db.users.dropIndexes()` |

### クエリパフォーマンス：`explain()`

| 操作 | 構文 |
| --- | --- |
| クエリ実行を説明 | `db.users.find({ age: { $gt: 25 } }).explain('executionStats')` |
| インデックスが使用されているか確認 | `db.users.find({ email: 'john@example.com' }).explain()` |

```javascript
// クエリ実行を説明
db.users.find({ age: { $gt: 25 } }).explain('executionStats')
// インデックスが使用されているか確認
db.users.find({ email: 'john@example.com' }).explain()
// 集計パフォーマンスの分析
db.users
  .aggregate([
    { $match: { status: 'active' } },
    { $group: { _id: '$department', count: { $sum: 1 } } },
  ])
  .explain('executionStats')
```

### パフォーマンスのヒント

| 操作 | 構文 |
| --- | --- |
| データ転送量を制限するためにプロジェクションを使用 | `db.users.find({ status: 'active' }, { name: 1, email: 1 })` |
| パフォーマンス向上のために結果を制限 | `db.posts.find().sort({ createdAt: -1 }).limit(10)` |
| 特定のインデックスを強制的に使用するためにヒントを使用 | `db.users.find({ age: 25 }).hint({ age: 1 })` |

## MongoDB シェルと接続

### MongoDB への接続：`mongosh`

| 操作 | 構文 |
| --- | --- |
| ローカルMongoDBに接続 | `mongosh` |
| 特定のホストとポートに接続 | `mongosh "mongodb://localhost:27017"` |
| リモートサーバーに接続 | `mongosh "mongodb://username:password@host:port/database"` |
| オプション付きで接続 | `mongosh --host localhost --port 27017` |

### シェルヘルパー: `help`, `exit`

| 操作 | 構文 |
| --- | --- |
| 一般的なヘルプ | `help` |
| データベース固有のヘルプ | `db.help()` |
| コレクション固有のヘルプ | `db.users.help()` |
| シェルを終了 | `exit` |

### シェル変数と設定

| 操作 | 構文 |
| --- | --- |
| 表示オプションを設定 | `db.users.find().pretty()` |
| 実行時間を表示 | `db.users.find({ age: 25 }).explain('executionStats')` |

```javascript
// 変数を設定
var myQuery = { status: 'active' }
db.users.find(myQuery)
// 表示オプションを設定
db.users.find().pretty()
// 実行時間を表示
db.users.find({ age: 25 }).explain('executionStats')
// シェルで JavaScript を使用
var user = db.users.findOne({ name: 'John' })
print('User age: ' + user.age)
```

## データのエクスポートとインポート

### データのインポート：`mongoimport`

| 操作 | 構文 |
| --- | --- |
| JSON、CSV、または TSV ファイルから MongoDB にデータをロードします。 | `mongoimport --db mydb --collection users --file users.json` |

```bash
# JSONファイルをインポート
mongoimport --db myapp --collection users --file users.json
# CSVファイルをインポート
mongoimport --db myapp --collection products \
  --type csv --headerline --file products.csv
# Upsertモードでインポート
mongoimport --db myapp --collection users \
  --file users.json --mode upsert
```

### データの書き出し：`mongoexport`

| 操作 | 構文 |
| --- | --- |
| MongoDB のデータを JSON または CSV 形式でエクスポートします。 | `mongoexport --db mydb --collection users --out users.json` |

```bash
# JSONにエクスポート
mongoexport --db myapp --collection users \
  --out users.json
# CSVにエクスポート
mongoexport --db myapp --collection users \
  --type csv --fields name,email,age --out users.csv
# クエリ付きでエクスポート
mongoexport --db myapp --collection users \
  --query '{"status":"active"}' --out active_users.json
```

### バックアップ：`mongodump`

| 操作 | 構文 |
| --- | --- |
| データベース全体をバックアップ | `mongodump --db myapp --out /backup/` |
| 特定のコレクションをバックアップ | `mongodump --db myapp --collection users --out /backup/` |
| 圧縮付きでバックアップ | `mongodump --db myapp --gzip --out /backup/` |

### リストア：`mongorestore`

| 操作 | 構文 |
| --- | --- |
| データベースをリストア | `mongorestore --db myapp /backup/myapp/` |
| --dropオプション付きでリストア | `mongorestore --db myapp --drop /backup/myapp/` |
| 圧縮されたバックアップをリストア | `mongorestore --gzip --db myapp /backup/myapp/` |

## MongoDB のインストールとセットアップ

### MongoDB Community Server

| 操作 | 構文 |
| --- | --- |
| Ubuntu/Debian | `sudo apt-get install -y mongodb-org` |
| MongoDBサービスを開始 | `sudo systemctl start mongod` |
| 自動起動を有効化 | `sudo systemctl enable mongod` |
| ステータスを確認 | `sudo systemctl status mongod` |

### Docker インストール

| 操作 | 構文 |
| --- | --- |
| MongoDBイメージをプル | `docker pull mongo` |
| コンテナに接続 | `docker exec -it mongodb mongosh` |

```bash
# MongoDBイメージをプル
docker pull mongo
# MongoDBコンテナを実行
docker run --name mongodb -d \
  -p 27017:27017 \
  -v mongodb_data:/data/db \
  mongo
# コンテナに接続
docker exec -it mongodb mongosh
```

### MongoDB Compass (GUI)

| 操作 | 構文 |
| --- | --- |
| MongoDB の公式 GUI ツールのインストールと使用。 | `mongodb://localhost:27017` |

```bash
# mongodb.comからダウンロード
# 接続文字列を使用して接続
mongodb://localhost:27017
# 利用可能な機能:
# - ビジュアルクエリビルダー
# - スキーマ分析
# - パフォーマンス監視
# - インデックス管理
```

## 設定とセキュリティ

### 認証：ユーザーの作成

| 操作 | 構文 |
| --- | --- |
| 適切なロールと権限を持つデータベースユーザーを設定します。 | `mongosh --username user --authenticationDatabase admin` |

```javascript
// 管理者ユーザーの作成
use admin
db.createUser({
  user: "admin",
  pwd: "securepassword",
  roles: [{role: "root", db: "admin"}]
})
// データベースユーザーの作成
use myapp
db.createUser({
  user: "appuser",
  pwd: "password123",
  roles: [{role: "readWrite", db: "myapp"}]
})
```

### 認証の有効化

| 操作 | 構文 |
| --- | --- |
| MongoDBを再起動 | `sudo systemctl restart mongod` |
| 認証を使用して接続 | `mongosh -u admin -p --authenticationDatabase admin` |

```bash
# /etc/mongod.confを編集
security:
  authorization: enabled
# MongoDBを再起動
sudo systemctl restart mongod
# 認証を使用して接続
mongosh -u admin -p --authenticationDatabase admin
```

### レプリカセット：`rs.initiate()`

| 操作 | 構文 |
| --- | --- |
| 高可用性のためにレプリカセットを設定します。 | `rs.status()` |

```javascript
// レプリカセットの初期化
rs.initiate({
  _id: 'myReplicaSet',
  members: [
    { _id: 0, host: 'mongodb1:27017' },
    { _id: 1, host: 'mongodb2:27017' },
    { _id: 2, host: 'mongodb3:27017' },
  ],
})
// レプリカセットの状態を確認
rs.status()
```

### 設定オプション

| 操作 | 構文 |
| --- | --- |
| 一般的な MongoDB の設定項目。 | `mongod --config /etc/mongod.conf` |

```yaml
# mongod.conf の例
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

## エラー処理とデバッグ

### 一般的なエラーと解決策

| 操作 | 構文 |
| --- | --- |
| MongoDB が実行中か確認 | `sudo systemctl status mongod` |
| ポートの空き状況を確認 | `netstat -tuln \| grep 27017` |

```javascript
// 接続エラー
// MongoDB が実行中か確認
sudo systemctl status mongod
// ポートの空き状況を確認
netstat -tuln | grep 27017
// 重複キーエラーの処理
try {
  db.users.insertOne({email: "existing@example.com"})
} catch (e) {
  if (e.code === 11000) {
    print("Email already exists")
  }
}
```

### モニタリング：`db.currentOp()`, `db.serverStatus()`

| 操作 | 構文 |
| --- | --- |
| 現在の操作を確認 | `db.currentOp()` |
| 長時間実行中の操作をキル | `db.killOp(operationId)` |
| サーバーの状態 | `db.serverStatus()` |
| 接続統計 | `db.runCommand({ connPoolStats: 1 })` |

### プロファイリング：`db.setProfilingLevel()`

| 操作 | 構文 |
| --- | --- |
| 遅い操作（>100ms）のプロファイリングを有効化 | `db.setProfilingLevel(1, { slowms: 100 })` |
| すべての操作のプロファイリングを有効化 | `db.setProfilingLevel(2)` |
| プロファイラデータを表示 | `db.system.profile.find().sort({ ts: -1 }).limit(5)` |
| プロファイリングを無効化 | `db.setProfilingLevel(0)` |

## 高度な操作

### トランザクション：`session.startTransaction()`

| 操作 | 構文 |
| --- | --- |
| データの一貫性のためにマルチドキュメントトランザクションを使用します。 | `const session = db.getMongo().startSession()` |

```javascript
// セッションとトランザクションを開始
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

### 変更ストリーム：`db.collection.watch()`

| 操作 | 構文 |
| --- | --- |
| コレクションの変更をリアルタイムで監視します。 | `db.users.watch()` |

```javascript
// コレクションの変更を監視
const changeStream = db.users.watch()
changeStream.on('change', (change) => {
  console.log('Change detected:', change)
})
// フィルター付きで監視
const pipeline = [{ $match: { operationType: 'insert' } }]
const changeStream = db.users.watch(pipeline)
```

## 関連リンク

- [データベース チートシート](./database.md)
- [MySQL チートシート](./mysql.md)
- [PostgreSQL チートシート](./postgresql.md)
- [Redis チートシート](./redis.md)
- [SQLite チートシート](./sqlite.md)
- [Python チートシート](https://labex.io/pythoncheatsheet/ja)
- [JavaScript チートシート](./javascript.md)
- [Docker チートシート](./docker.md)
- [DevOps チートシート](./devops.md)
