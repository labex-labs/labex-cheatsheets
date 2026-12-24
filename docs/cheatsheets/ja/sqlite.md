---
reference: syntax
title: 'SQLite チートシート | LabEx'
description: 'この包括的なチートシートで SQLite データベースを学習。SQLite SQL 構文、トランザクション、トリガー、ビュー、およびアプリケーション向けの軽量データベース管理のクイックリファレンス。'
pdfUrl: '/cheatsheets/pdf/sqlite-cheatsheet.pdf'
---

# SQLite チートシート

> [ハンズオンラボで SQLite を学ぶ](https://labex.io/ja/learn/sqlite)
>
> ハンズオンラボと実世界のシナリオを通じて、SQLite データベース管理を学びます。LabEx は、必須の SQL 操作、データ操作、クエリ最適化、データベース設計、パフォーマンスチューニングを網羅した包括的な SQLite コースを提供します。軽量データベース開発と効率的なデータ管理を習得しましょう。

## データベースの作成と接続

### データベースの作成：`sqlite3 database.db`

| 操作 | 構文 |
| --- | --- |
| データベースの作成または開く | `sqlite3 mydata.db` |
| インメモリデータベースの作成（一時的） | `sqlite3 :memory:` |
| コマンドによるデータベースの作成 | `.open mydata.db` |
| すべてのデータベースを表示 | `.databases` |
| すべてのテーブルのスキーマを表示 | `.schema` |
| テーブルリストの表示 | `.tables` |
| SQLiteの終了 | `.exit` |
| 代替終了コマンド | `.quit` |

### データベース情報：`.databases`

<!-- quick: .databases -->

| 操作 | 構文 |
| --- | --- |
| 別のデータベースのアタッチ | `ATTACH DATABASE 'backup.db' AS backup;` |
| アタッチされたデータベースからのクエリ | `SELECT * FROM backup.users;` |
| データベースのデタッチ | `DETACH DATABASE backup;` |

### SQLite の終了：`.exit` または `.quit`

| 操作 | 構文 |
| --- | --- |
| SQLite コマンドラインインターフェースを閉じます。 | `.quit` |

```bash
.exit
.quit
```

### データベースのバックアップ：`.backup`

| 操作 | 構文 |
| --- | --- |
| ファイルへのバックアップ | `.backup backup.db` |
| バックアップからの復元 | `.restore backup.db` |
| SQLスクリプトのインポート | `.read backup.sql` |

```bash
# ファイルへのバックアップ
.backup backup.db
# バックアップからの復元
.restore backup.db
# SQLファイルへのエクスポート
.output backup.sql
.dump
# SQLスクリプトのインポート
.read backup.sql
```

## テーブルの作成とスキーマ

### テーブルの作成：`CREATE TABLE`

| 操作 | 構文 |
| --- | --- |
| 制約と列を指定して、データベース内に新しいテーブルを作成します。 | `CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);` |

```sql
-- 基本的なテーブル作成
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE,
    age INTEGER,
    created_date DATE DEFAULT CURRENT_TIMESTAMP
);

-- 外部キーを持つテーブル
CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    user_id INTEGER,
    amount REAL,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
```

:::quiz sqlite-create-table-1
SQLite で`INTEGER PRIMARY KEY AUTOINCREMENT`は何をしますか？

- [x] 自動インクリメントされる整数主キーを作成する
- [ ] テキスト主キーを作成する
- [ ] 外部キー制約を作成する
- [ ] 一意なインデックスを作成する

`INTEGER PRIMARY KEY AUTOINCREMENT`は、新しい行ごとに自動的にインクリメントされ、主キーとして機能する整数列を作成します。これにより、各行に一意の識別子が保証されます。
:::

### データ型：`INTEGER`, `TEXT`, `REAL`, `BLOB`

| 操作 | 構文 |
| --- | --- |
| SQLite は動的型付けを使用し、柔軟なデータ格納のためにストレージクラスを提供します。 | `SELECT typeof(42), typeof('text');` |

```sql
-- 一般的なデータ型
CREATE TABLE products (
    id INTEGER,           -- 整数
    name TEXT,           -- テキスト文字列
    price REAL,          -- 浮動小数点数
    image BLOB,          -- バイナリデータ
    active BOOLEAN,      -- ブール値（INTEGER として格納）
    created_at DATETIME  -- 日付と時刻
);
```

### 制約：`PRIMARY KEY`, `NOT NULL`, `UNIQUE`

| 操作 | 構文 |
| --- | --- |
| データ整合性とテーブル間の関係を強制するために制約を定義します。 | `CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL);` |

```sql
CREATE TABLE employees (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    department TEXT NOT NULL,
    salary REAL CHECK(salary > 0),
    manager_id INTEGER REFERENCES employees(id)
);
```

## データの挿入と変更

### データの挿入：`INSERT INTO`

| 操作 | 構文 |
| --- | --- |
| 単一レコードの挿入 | `INSERT INTO users (name, email, age) VALUES ('John Doe', 'john@email.com', 30);` |
| すべての列を指定した挿入 | `INSERT INTO users VALUES (NULL, 'Alice Brown', 'alice@email.com', 28, datetime('now'));` |

```sql
-- 単一レコードの挿入
INSERT INTO users (name, email, age)
VALUES ('John Doe', 'john@email.com', 30);

-- 複数レコードの挿入
INSERT INTO users (name, email, age) VALUES
    ('Jane Smith', 'jane@email.com', 25),
    ('Bob Wilson', 'bob@email.com', 35);

-- すべての列を指定した挿入
INSERT INTO users VALUES
    (NULL, 'Alice Brown', 'alice@email.com', 28, datetime('now'));
```

### データの更新：`UPDATE SET`

| 操作 | 構文 |
| --- | --- |
| 単一列の更新 | `UPDATE users SET age = 31 WHERE name = 'John Doe';` |
| 複数列の更新 | `UPDATE users SET email = 'newemail@example.com', age = age + 1 WHERE id = 1;` |
| サブクエリを使用した更新 | `UPDATE products SET price = price * 1.1 WHERE category = 'Electronics';` |

:::quiz sqlite-update-1
UPDATE ステートメントで WHERE 句を忘れた場合、どうなりますか？

- [ ] 更新は失敗する
- [ ] 最初の行のみが更新される
- [ ] 何も起こらない
- [x] テーブル内のすべての行が更新される

WHERE 句がない場合、UPDATE ステートメントはテーブル内のすべての行を変更します。意図しないデータを変更するのを避けるため、常に WHERE 句を使用して更新する行を指定する必要があります。
:::

### データの削除：`DELETE FROM`

| 操作 | 構文 |
| --- | --- |
| すべてのレコードの削除（テーブル構造は保持） | `DELETE FROM users;` |
| サブクエリを使用した削除 | `DELETE FROM orders WHERE user_id IN (SELECT id FROM users WHERE active = 0);` |

```sql
-- 特定のレコードの削除
DELETE FROM users WHERE age < 18;

-- すべてのレコードの削除（テーブル構造は保持）
DELETE FROM users;

-- サブクエリを使用した削除
DELETE FROM orders
WHERE user_id IN (SELECT id FROM users WHERE active = 0);
```

### Upsert: `INSERT OR REPLACE`

| 操作 | 構文 |
| --- | --- |
| 競合時の挿入または置換 | `INSERT OR REPLACE INTO users (id, name, email) VALUES (1, 'Updated Name', 'updated@email.com');` |
| 重複時の挿入または無視 | `INSERT OR IGNORE INTO users (name, email) VALUES ('Duplicate', 'existing@email.com');` |

:::quiz sqlite-upsert-1
`INSERT OR REPLACE`と`INSERT OR IGNORE`の違いは何ですか？

- [x] REPLACE は既存の行を更新し、IGNORE は重複をスキップする
- [ ] 違いはない
- [ ] REPLACE は行を削除し、IGNORE は更新する
- [ ] REPLACE はテーブルで機能し、IGNORE はビューで機能する

`INSERT OR REPLACE`は、競合（例：重複する主キー）がある場合に既存の行を置き換えます。`INSERT OR IGNORE`は、競合がある場合に挿入を単にスキップし、既存の行は変更されません。
:::

## データクエリと選択

### 基本的なクエリ：`SELECT`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| 操作 | 構文 |
| --- | --- |
| すべての列を選択 | `SELECT * FROM users;` |
| 特定の列を選択 | `SELECT name, email FROM users;` |
| エイリアス付きの選択 | `SELECT name AS full_name, age AS years_old FROM users;` |
| 一意な値の選択 | `SELECT DISTINCT department FROM employees;` |

:::quiz sqlite-select-1
`SELECT DISTINCT`は何をしますか？

- [ ] すべての行を選択する
- [x] 重複を削除して一意の値のみを返す
- [ ] 最初の行のみを選択する
- [ ] 結果を並べ替える

`SELECT DISTINCT`は、結果セットから重複する行を排除し、一意の値のみを返します。これは、列内のすべての一意の値を確認したい場合に役立ちます。
:::

### フィルタリング：`WHERE`

| 操作 | 構文 |
| --- | --- |
| さまざまな条件と比較演算子を使用して行をフィルタリングします。 | `SELECT * FROM users WHERE age >= 18;` |

```sql
-- 単純な条件
SELECT * FROM users WHERE age > 25;
SELECT * FROM users WHERE name = 'John Doe';

-- 複数の条件
SELECT * FROM users WHERE age > 18 AND age < 65;
SELECT * FROM users WHERE department = 'IT' OR salary > 50000;

-- パターンマッチング
SELECT * FROM users WHERE email LIKE '%@gmail.com';
SELECT * FROM users WHERE name GLOB 'J*';
```

### 並べ替えと制限：`ORDER BY` / `LIMIT`

| 操作 | 構文 |
| --- | --- |
| 昇順ソート（デフォルト） | `SELECT * FROM users ORDER BY age;` |
| 降順ソート | `SELECT * FROM users ORDER BY age DESC;` |
| 複数ソート列 | `SELECT * FROM users ORDER BY department, salary DESC;` |
| 結果の制限 | `SELECT * FROM users LIMIT 10;` |
| オフセット付きの制限（ページネーション） | `SELECT * FROM users LIMIT 10 OFFSET 20;` |

### 集計関数：`COUNT`, `SUM`, `AVG`

<!-- quick: SELECT COUNT(*) FROM users; -->

| 操作 | 構文 |
| --- | --- |
| 合計と平均 | `SELECT SUM(salary), AVG(salary) FROM employees;` |
| 最小値と最大値 | `SELECT MIN(age), MAX(age) FROM users;` |

```sql
-- レコードのカウント
SELECT COUNT(*) FROM users;
SELECT COUNT(DISTINCT department) FROM employees;

-- 合計と平均
SELECT SUM(salary), AVG(salary) FROM employees;

-- 最小値と最大値
SELECT MIN(age), MAX(age) FROM users;
```

## 高度なクエリ

### グループ化：`GROUP BY` / `HAVING`

| 操作 | 構文 |
| --- | --- |
| 単一列でのグループ化 | `SELECT department, COUNT(*) FROM employees GROUP BY department;` |
| 複数列でのグループ化 | `SELECT department, job_title, AVG(salary) FROM employees GROUP BY department, job_title;` |
| HAVING を使用したグループのフィルタリング | `SELECT department, AVG(salary) as avg_salary FROM employees GROUP BY department HAVING avg_salary > 60000;` |

### サブクエリ

| 操作 | 構文 |
| --- | --- |
| WHERE 句内のサブクエリ | `SELECT name FROM users WHERE age > (SELECT AVG(age) FROM users);` |
| EXISTS サブクエリ | `SELECT * FROM users u WHERE EXISTS ( SELECT 1 FROM orders o WHERE o.user_id = u.id );` |

```sql
-- WHERE 句内のサブクエリ
SELECT name FROM users
WHERE age > (SELECT AVG(age) FROM users);

-- FROM 句内のサブクエリ
SELECT dept, avg_salary FROM (
    SELECT department as dept, AVG(salary) as avg_salary
    FROM employees
    GROUP BY department
) WHERE avg_salary > 50000;

-- EXISTS サブクエリ
SELECT * FROM users u
WHERE EXISTS (
    SELECT 1 FROM orders o WHERE o.user_id = u.id
);
```

### ジョイン：`INNER`, `LEFT`, `RIGHT`

| 操作 | 構文 |
| --- | --- |
| リレーショナルクエリのために、さまざまな結合タイプを使用して複数のテーブルからのデータを結合します。 | `SELECT u.name, o.id FROM users u JOIN orders o ON o.user_id = u.id;` |

```sql
-- 内部結合
SELECT u.name, o.amount
FROM users u
INNER JOIN orders o ON u.id = o.user_id;

-- 左結合（すべてのユーザーを表示）
SELECT u.name, COUNT(o.id) as order_count
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
GROUP BY u.id, u.name;

-- 自己結合
SELECT e1.name as employee, e2.name as manager
FROM employees e1
LEFT JOIN employees e2 ON e1.manager_id = e2.id;
```

### セット演算：`UNION` / `INTERSECT`

| 操作 | 構文 |
| --- | --- |
| Union（結果の結合） | `SELECT name FROM customers UNION SELECT name FROM suppliers;` |
| Intersect（共通の結果） | `SELECT email FROM users INTERSECT SELECT email FROM newsletter_subscribers;` |
| Except（差分） | `SELECT email FROM users EXCEPT SELECT email FROM unsubscribed;` |

## インデックスとパフォーマンス

### インデックスの作成：`CREATE INDEX`

| 操作 | 構文 |
| --- | --- |
| 単一列インデックス | `CREATE INDEX idx_user_email ON users(email);` |
| 複数列インデックス | `CREATE INDEX idx_order_user_date ON orders(user_id, order_date);` |
| 一意インデックス | `CREATE UNIQUE INDEX idx_product_sku ON products(sku);` |
| 複合インデックス（条件付き） | `CREATE INDEX idx_active_users ON users(name) WHERE active = 1;` |

### クエリ分析：`EXPLAIN QUERY PLAN`

クエリ実行計画を分析し、パフォーマンスのボトルネックを特定します。

```bash
# クエリパフォーマンスの分析
EXPLAIN QUERY PLAN SELECT * FROM users WHERE email = 'test@example.com';

-- インデックスが使用されているか確認
EXPLAIN QUERY PLAN SELECT * FROM orders WHERE user_id = 123;
```

### データベースの最適化：`VACUUM` / `ANALYZE`

データベースファイルを最適化し、統計情報を更新してパフォーマンスを向上させます。

```bash
# スペースを回収するためにデータベースを再構築
VACUUM;

-- インデックス統計の更新
ANALYZE;

-- データベースの整合性チェック
PRAGMA integrity_check;
```

### パフォーマンス設定：`PRAGMA`

| 操作 | 構文 |
| --- | --- |
| パフォーマンス向上のためのジャーナルモード設定 | `PRAGMA journal_mode = WAL;` |
| 同期モードの設定 | `PRAGMA synchronous = NORMAL;` |
| 外部キー制約の有効化 | `PRAGMA foreign_keys = ON;` |
| キャッシュサイズの指定（ページ単位） | `PRAGMA cache_size = 10000;` |

## ビューとトリガー

### ビュー: `CREATE VIEW`

| 操作 | 構文 |
| --- | --- |
| 単純なビューの作成 | `CREATE VIEW active_users AS SELECT id, name, email FROM users WHERE active = 1;` |
| ビューのクエリ | `SELECT * FROM active_users WHERE name LIKE 'J%';` |
| ビューの削除 | `DROP VIEW IF EXISTS order_summary;` |

```sql
-- 単純なビューの作成
CREATE VIEW active_users AS
SELECT id, name, email
FROM users
WHERE active = 1;

-- 結合を含む複雑なビュー
CREATE VIEW order_summary AS
SELECT
    u.name,
    COUNT(o.id) as total_orders,
    SUM(o.amount) as total_spent
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
GROUP BY u.id, u.name;

-- ビューのクエリ
SELECT * FROM active_users WHERE name LIKE 'J%';

-- ビューの削除
DROP VIEW IF EXISTS order_summary;
```

### ビューの使用

| 操作 | 構文 |
| --- | --- |
| 通常のテーブルのようにビューをクエリして、データアクセスを簡素化します。 | `CREATE VIEW names AS SELECT name FROM users;` |

```sql
SELECT * FROM active_users;
SELECT * FROM order_summary WHERE total_spent > 1000;
```

### トリガー: `CREATE TRIGGER`

| 操作 | 構文 |
| --- | --- |
| データベースイベントに応答してコードを自動的に実行します。 | `SELECT name FROM sqlite_schema WHERE type = 'trigger';` |

```sql
-- INSERT 時のトリガー
CREATE TRIGGER update_user_count
AFTER INSERT ON users
BEGIN
    UPDATE stats SET user_count = user_count + 1;
END;

-- UPDATE 時のトリガー
CREATE TRIGGER log_salary_changes
AFTER UPDATE OF salary ON employees
BEGIN
    INSERT INTO audit_log (table_name, action, old_value, new_value)
    VALUES ('employees', 'salary_update', OLD.salary, NEW.salary);
END;

-- トリガーの削除
DROP TRIGGER IF EXISTS update_user_count;
```

## データ型と関数

### 日付と時刻の関数

<!-- quick: SELECT date('now'); -->

| 操作 | 構文 |
| --- | --- |
| 組み込みの SQLite 関数を使用して、日付と時刻の操作を処理します。 | `SELECT date('now');` |

```sql
-- 現在の日付/時刻
SELECT datetime('now');
SELECT date('now');
SELECT time('now');

-- 日付の算術演算
SELECT date('now', '+1 day');
SELECT datetime('now', '-1 hour');
SELECT date('now', 'start of month');

-- 日付のフォーマット
SELECT strftime('%Y-%m-%d %H:%M', 'now');
SELECT strftime('%w', 'now'); -- 曜日
```

### 文字列関数

| 操作 | 構文 |
| --- | --- |
| さまざまな文字列操作でテキストデータを操作します。 | `SELECT upper(name) FROM users;` |

```sql
-- 文字列操作
SELECT upper(name) FROM users;
SELECT lower(email) FROM users;
SELECT length(name) FROM users;
SELECT substr(name, 1, 3) FROM users;

-- 文字列の連結
SELECT name || ' - ' || email as display FROM users;
SELECT printf('%s (%d)', name, age) FROM users;

-- 文字列の置換
SELECT replace(phone, '-', '') FROM users;
```

### 数値関数

| 操作 | 構文 |
| --- | --- |
| 数学的な操作と計算を実行します。 | `SELECT round(3.14159, 2);` |

```sql
-- 数学関数
SELECT abs(-15);
SELECT round(price, 2) FROM products;
SELECT random(); -- 乱数

-- 算術演算を伴う集計
SELECT department, round(AVG(salary), 2) as avg_salary
FROM employees
GROUP BY department;
```

### 条件付きロジック：`CASE`

| 操作 | 構文 |
| --- | --- |
| SQL クエリ内で条件付きロジックを実装します。 | `SELECT coalesce(name, 'Guest') FROM users;` |

```sql
-- 単純な CASE ステートメント
SELECT name,
    CASE
        WHEN age < 18 THEN 'Minor'
        WHEN age < 65 THEN 'Adult'
        ELSE 'Senior'
    END as age_category
FROM users;

-- WHERE 句での CASE
SELECT * FROM products
WHERE CASE WHEN category = 'Electronics' THEN price < 1000
          ELSE price < 100 END;
```

## トランザクションと並行性

### トランザクション制御

| 操作 | 構文 |
| --- | --- |
| SQLite トランザクションは完全に ACID 準拠であり、信頼性の高いデータ操作を保証します。 | `BEGIN TRANSACTION;` |

```sql
-- 基本的なトランザクション
BEGIN TRANSACTION;
INSERT INTO users (name, email) VALUES ('Test User', 'test@example.com');
UPDATE users SET age = 25 WHERE name = 'Test User';
COMMIT;

-- ロールバックを伴うトランザクション
BEGIN;
DELETE FROM orders WHERE amount < 10;
-- 結果を確認し、必要に応じてロールバック
ROLLBACK;

-- ネストされたトランザクションのためのセーブポイント
BEGIN;
SAVEPOINT sp1;
INSERT INTO products (name) VALUES ('Product A');
ROLLBACK TO sp1;
COMMIT;
```

### ロックと並行性

| 操作 | 構文 |
| --- | --- |
| ロック状態の確認 | `PRAGMA locking_mode;` |
| より良い並行性のための WAL モードの設定 | `PRAGMA journal_mode = WAL;` |
| ロック待機のためのビジータイムアウト | `PRAGMA busy_timeout = 5000;` |
| 現在のデータベース接続の確認 | `.databases` |

## SQLite コマンドラインツール

### データベースコマンド：`.help`

<!-- quick: .tables -->

| 操作 | 構文 |
| --- | --- |
| 利用可能なすべてのコマンドを表示 | `.help` |
| 現在の設定を表示 | `.show` |

```bash
# 利用可能なすべてのコマンドを表示
.help
# 現在の設定を表示
.show
# 出力形式の設定
.mode csv
.headers on
```

### インポート/エクスポート：`.import` / `.export`

| 操作 | 構文 |
| --- | --- |
| SQLite と外部ファイル間でさまざまな形式でデータを転送します。 | `.import --csv data.csv users` |

```bash
# CSVファイルのインポート
.mode csv
.import data.csv users

# CSVへのエクスポート
.headers on
.mode csv
.output users.csv
SELECT * FROM users;
```

### スキーマ管理：`.schema` / `.tables`

<!-- quick: .schema users -->

| 操作 | 構文 |
| --- | --- |
| すべてのテーブルを表示 | `.tables` |
| 特定のテーブルのスキーマを表示 | `.schema users` |
| すべてのスキーマを表示 | `.schema` |

```bash
# すべてのテーブルを表示
.tables
# 特定のテーブルのスキーマを表示
.schema users
# すべてのスキーマを表示
.schema
# テーブル情報の表示
.mode column
.headers on
PRAGMA table_info(users);
```

### 出力フォーマット：`.mode`

| 操作 | 構文 |
| --- | --- |
| 列幅の設定 | `.width 10 15 20` |
| ファイルからSQLを読み込む | `.read script.sql` |
| データベースファイルの変更 | `.open another_database.db` |

```bash
# さまざまな出力モード
.mode csv        # カンマ区切り値
.mode column     # アライメントされた列
.mode html       # HTMLテーブル形式
.mode json       # JSON形式
.mode list       # リスト形式
.mode table      # テーブル形式（デフォルト）

# 列幅の設定
.width 10 15 20

# 結果をファイルに保存
.output results.txt
SELECT * FROM users;
.output stdout

# ファイルからSQLを読み込む
.read script.sql

# データベースファイルの変更
.open another_database.db
```

## 設定とオプション

### データベース設定：`PRAGMA`

| 操作 | 構文 |
| --- | --- |
| 外部キー制約の有効化 | `PRAGMA foreign_keys = ON;` |
| セキュア削除モードの設定 | `PRAGMA secure_delete = ON;` |
| 整合性のチェック | `PRAGMA foreign_key_check;` |

```sql
-- データベース情報
PRAGMA database_list;
PRAGMA table_info(users);
PRAGMA foreign_key_list(orders);

-- パフォーマンス設定
PRAGMA cache_size = 10000;
PRAGMA temp_store = memory;
PRAGMA mmap_size = 268435456;

-- 外部キー制約の有効化
PRAGMA foreign_keys = ON;

-- セキュア削除モードの設定
PRAGMA secure_delete = ON;

-- 整合性のチェック
PRAGMA foreign_key_check;
```

### セキュリティ設定

| 操作 | 構文 |
| --- | --- |
| 外部キー制約の有効化 | `PRAGMA foreign_keys = ON;` |
| セキュア削除モード | `PRAGMA secure_delete = ON;` |
| 整合性のチェック | `PRAGMA integrity_check;` |

## インストールとセットアップ

### ダウンロードとインストール

| 操作 | 構文 |
| --- | --- |
| Ubuntu/Debian | `sudo apt-get install sqlite3` |
| macOS (Homebrewを使用) | `brew install sqlite` |
| インストールの確認 | `sqlite3 --version` |

```bash
# sqlite.orgからダウンロード
# Windowsの場合: sqlite-tools-win32-x86-*.zip
# Linux/Macの場合: パッケージマネージャを使用

# Ubuntu/Debian
sudo apt-get install sqlite3

# macOS (Homebrewを使用)
brew install sqlite

# インストールの確認
sqlite3 --version
```

### 最初のデータベースの作成

| 操作 | 構文 |
| --- | --- |
| SQLite データベースファイルを作成し、簡単なコマンドを使用してデータ操作を開始します。 | `sqlite3 myapp.db` |

```bash
# 新しいデータベースの作成
sqlite3 myapp.db

# テーブルの作成とデータの追加
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE
);

INSERT INTO users (name, email)
VALUES ('John Doe', 'john@example.com');
```

### プログラミング言語との統合

| 操作 | 構文 |
| --- | --- |
| 組み込みライブラリまたはサードパーティライブラリを通じて、さまざまなプログラミング言語で SQLite を使用します。 | `sqlite3.connect("myapp.db")` |

```python
# Python（組み込み sqlite3 モジュール）
import sqlite3
conn = sqlite3.connect('mydb.db')
cursor = conn.cursor()
cursor.execute('SELECT * FROM users')
```

```javascript
// Node.js（sqlite3 パッケージが必要）
const sqlite3 = require('sqlite3')
const db = new sqlite3.Database('mydb.db')
db.all('SELECT * FROM users', (err, rows) => {
  console.log(rows)
})
```

```php
// PHP（組み込み PDO SQLite）
$pdo = new PDO('sqlite:mydb.db');
$stmt = $pdo->query('SELECT * FROM users');
```

## 関連リンク

- [データベース チートシート](./database.md)
- [MySQL チートシート](./mysql.md)
- [PostgreSQL チートシート](./postgresql.md)
- [MongoDB チートシート](./mongodb.md)
- [Redis チートシート](./redis.md)
- [Python チートシート](https://labex.io/pythoncheatsheet/ja)
- [JavaScript チートシート](./javascript.md)
- [DevOps チートシート](./devops.md)
