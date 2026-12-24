---
reference: syntax
title: 'SQL コマンドチートシート | LabEx'
description: 'データベース作業向けの SQL コマンドチートシート。CREATE、SELECT、INSERT、UPDATE、DELETE、JOIN、GROUP BY、インデックス、トランザクション、ユーザー、バックアップ、SQL ベストプラクティスのクイックリファレンス。'
pdfUrl: '/cheatsheets/pdf/database-cheatsheet.pdf'
---

# SQL コマンドチートシート

> [ハンズオンラボで SQL コマンドを練習](https://labex.io/ja/learn/database)
>
> この SQL コマンドチートシートを、データベース作成、テーブル設計、データクエリ、結合、集計、インデックス、トランザクション、ユーザー権限、バックアップ、リレーショナルデータベースのクエリ最適化の実用リファレンスとして使用してください。

## データベースの作成と管理

### データベースの作成：`CREATE DATABASE`

| 操作 | 構文 |
| --- | --- |
| 新しいデータベースを作成 | `CREATE DATABASE company_db;` |
| 文字セットを指定してデータベースを作成 | `CREATE DATABASE company_db CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;` |
| データベースを使用 | `USE company_db;` |

:::quiz database-create-1
`CREATE DATABASE company_db`は何をしますか？

- [x] company_db という名前の新しい空のデータベースを作成する
- [ ] データベース内にテーブルを作成する
- [ ] データベースを削除する
- [ ] データベースをバックアップする

`CREATE DATABASE`は新しい空のデータベースを作成します。作成後、`USE` を使用して選択し、その中にテーブルを作成する必要があります。
:::

### データベースの表示：`SHOW DATABASES`

| 操作 | 構文 |
| --- | --- |
| すべてのデータベースを一覧表示 | `SHOW DATABASES;` |
| データベース情報を表示 | `SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA;` |
| 現在のデータベースを表示 | `SELECT DATABASE();` |

### データベースの削除：`DROP DATABASE`

| 操作 | 構文 |
| --- | --- |
| データベースを削除（注意！） | `DROP DATABASE old_company_db;` |
| 存在する場合にのみデータベースを削除 | `DROP DATABASE IF EXISTS old_company_db;` |

### データベースのバックアップ：`mysqldump`

| 操作 | 構文 |
| --- | --- |
| データベースのバックアップコピーを作成します。 | `mysqldump -u root -p mydb > backup.sql` |

```sql
-- コマンドラインからのバックアップ
mysqldump -u username -p database_name > backup.sql
-- バックアップからのリストア
mysql -u username -p database_name < backup.sql
```

### データベースユーザー: `CREATE USER`

| 操作 | 構文 |
| --- | --- |
| 新しいユーザーを作成 | `CREATE USER 'newuser'@'localhost' IDENTIFIED BY 'password';` |
| 権限を付与 | `GRANT SELECT, INSERT ON company_db.* TO 'newuser'@'localhost';` |
| ユーザー権限を表示 | `SHOW GRANTS FOR 'newuser'@'localhost';` |

### データベース情報：`INFORMATION_SCHEMA`

| 操作 | 構文 |
| --- | --- |
| すべてのテーブルを表示 | `SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = 'company_db';` |
| テーブルの列を表示 | `DESCRIBE employees;` |

## テーブル構造と情報

### テーブルの作成：`CREATE TABLE`

| 操作 | 構文 |
| --- | --- |
| 列とデータ型を指定して新しいテーブルを定義します。 | `CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(80));` |

```sql
-- 基本的なテーブル作成
CREATE TABLE employees (
    id INT AUTO_INCREMENT PRIMARY
KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) UNIQUE,
    salary DECIMAL(10,2),
    hire_date DATE,
    department VARCHAR(50)
);
-- テーブル構造を表示
DESCRIBE employees;
SHOW COLUMNS FROM employees;
```

### テーブルの変更：`ALTER TABLE`

| 操作 | 構文 |
| --- | --- |
| 新しい列を追加 | `ALTER TABLE employees ADD COLUMN phone VARCHAR(15);` |
| 列の型を変更 | `ALTER TABLE employees MODIFY COLUMN salary DECIMAL(12,2);` |
| 列を削除 | `ALTER TABLE employees DROP COLUMN phone;` |
| テーブル名を変更 | `RENAME TABLE employees TO staff;` |

:::quiz database-alter-1
`ALTER TABLE employees ADD COLUMN phone VARCHAR(15)`は何をしますか？

- [ ] phone 列を削除する
- [ ] phone 列を変更する
- [x] employees テーブルに phone という新しい列を追加する
- [ ] テーブルの名前を変更する

`ALTER TABLE ... ADD COLUMN`は既存のテーブルに新しい列を追加します。デフォルト値を指定しない限り、既存の行に対して新しい列は NULL になります。
:::

### テーブル情報：`SHOW`

| 操作 | 構文 |
| --- | --- |
| すべてのテーブルを表示 | `SHOW TABLES;` |
| テーブル構造を表示 | `SHOW CREATE TABLE employees;` |
| テーブルの状態を表示 | `SHOW TABLE STATUS LIKE 'employees';` |
| テーブルの行数をカウント | `SELECT COUNT(*) FROM employees;` |

## データ操作と CRUD 操作

### データの挿入：`INSERT INTO`

| 操作 | 構文 |
| --- | --- |
| テーブルに新しいレコードを追加します。 | `INSERT INTO users (id, name) VALUES (1, 'Ada');` |

```sql
-- 単一レコードの挿入
INSERT INTO employees (name, email, salary, hire_date,
department)
VALUES ('John Doe', 'john@company.com', 75000.00,
'2024-01-15', 'Engineering');
-- 複数レコードの挿入
INSERT INTO employees (name, email, salary,
department) VALUES
('Jane Smith', 'jane@company.com', 80000.00,
'Marketing'),
('Bob Johnson', 'bob@company.com', 65000.00, 'Sales');
-- 他のテーブルから挿入
INSERT INTO backup_employees
SELECT * FROM employees WHERE department =
'Engineering';
```

### データの更新：`UPDATE`

| 操作 | 構文 |
| --- | --- |
| 単一レコードの更新 | `UPDATE employees SET salary = 85000.00, department = 'Senior Engineering' WHERE id = 1;` |
| JOIN を使用した更新 | `UPDATE employees e JOIN departments d ON e.department = d.name SET e.salary = e.salary + d.bonus;` |

```sql
-- 単一レコードの更新
UPDATE employees
SET salary = 85000.00, department = 'Senior Engineering'
WHERE id = 1;
-- 複数レコードの更新
UPDATE employees
SET salary = salary * 1.05
WHERE hire_date < '2024-01-01';
-- JOIN を使用した更新
UPDATE employees e
JOIN departments d ON e.department = d.name
SET e.salary = e.salary + d.bonus;
```

### データの削除：`DELETE FROM`

| 操作 | 構文 |
| --- | --- |
| 特定のレコードを削除 | `DELETE FROM employees WHERE department = 'Temporary';` |
| テーブル全体を切り詰める（すべてを削除する場合に高速） | `TRUNCATE TABLE temp_employees;` |

```sql
-- 特定のレコードを削除
DELETE FROM employees
WHERE department = 'Temporary';
-- 条件付きで削除
DELETE FROM employees
WHERE hire_date < '2020-01-01' AND salary < 50000;
-- テーブル全体を切り詰める（すべてを削除する場合に高速）
TRUNCATE TABLE temp_employees;
```

### データの置換：`REPLACE INTO`

| 操作 | 構文 |
| --- | --- |
| 主キーに基づいてレコードを挿入または更新します。 | `REPLACE INTO users (id, name) VALUES (1, 'Ada');` |

```sql
-- レコードを置換（挿入または更新）
REPLACE INTO employees (id, name, email, salary)
VALUES (1, 'John Doe Updated',
'john.new@company.com', 90000);
-- 重複キー時の更新
INSERT INTO employees (id, name, salary)
VALUES (1, 'John Doe', 85000)
ON DUPLICATE KEY UPDATE salary = VALUES(salary);
```

## データ照会と選択

### 基本的な SELECT: `SELECT`

<!-- quick: SELECT id, name FROM users; -->

| 操作 | 構文 |
| --- | --- |
| すべての列を選択 | `SELECT * FROM employees;` |
| 特定の列を選択 | `SELECT name, email, salary FROM employees;` |
| エイリアス付きの選択 | `SELECT name AS employee_name, salary AS annual_salary FROM employees;` |
| 重複しない値を選択 | `SELECT DISTINCT department FROM employees;` |

### データのフィルタリング：`WHERE`

<!-- quick: SELECT * FROM users WHERE id = 1; -->

| 操作 | 構文 |
| --- | --- |
| 基本的な条件 | `SELECT * FROM employees WHERE salary > 70000;` |
| 複数の条件 | `SELECT * FROM employees WHERE department = 'Engineering' AND salary > 75000;` |
| パターンマッチング | `SELECT * FROM employees WHERE name LIKE 'John%';` |
| 範囲クエリ | `SELECT * FROM employees WHERE hire_date BETWEEN '2023-01-01' AND '2023-12-31';` |

:::quiz database-where-1
WHERE 句で`LIKE 'John%'`は何に一致しますか？

- [ ] "John"との完全一致のみ
- [ ] "John"で終わる値
- [x] "John"で始まる値
- [ ] どこかに"John"を含む値

SQL の `%` ワイルドカードは任意の文字列に一致します。`LIKE 'John%'`は、「John」、「Johnny」、「Johnson」など、「John」で始まる任意の値に一致します。
:::

### データのソート：`ORDER BY`

<!-- quick: SELECT * FROM users ORDER BY name; -->

| 操作 | 構文 |
| --- | --- |
| 単一列でのソート | `SELECT * FROM employees ORDER BY salary DESC;` |
| 複数列でのソート | `SELECT * FROM employees ORDER BY department ASC, salary DESC;` |
| LIMIT 付きのソート | `SELECT * FROM employees ORDER BY hire_date DESC LIMIT 10;` |

### 結果の制限：`LIMIT`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| 操作 | 構文 |
| --- | --- |
| 結果の数を制限 | `SELECT * FROM employees LIMIT 5;` |
| OFFSET を使用したページネーション | `SELECT * FROM employees ORDER BY id LIMIT 10 OFFSET 20;` |
| 上位 N 件の結果 | `SELECT * FROM employees ORDER BY salary DESC LIMIT 5;` |

## 高度なクエリ

### 集計関数：`COUNT`, `SUM`, `AVG`

<!-- quick: SELECT COUNT(*) FROM users; -->

| 操作 | 構文 |
| --- | --- |
| レコードのカウント | `SELECT COUNT(*) FROM employees;` |
| 合計と平均 | `SELECT SUM(salary) as total_payroll, AVG(salary) as avg_salary FROM employees;` |
| グループ統計 | `SELECT department, COUNT(*) as employee_count, AVG(salary) as avg_salary FROM employees GROUP BY department;` |
| グループフィルタリングのための Having 句 | `SELECT department, COUNT(*) as count FROM employees GROUP BY department HAVING COUNT(*) > 5;` |

### サブクエリ：ネストされたクエリ

| 操作 | 構文 |
| --- | --- |
| WHERE 句内のサブクエリ | `SELECT * FROM employees WHERE salary > (SELECT AVG(salary) FROM employees);` |
| IN 句内のサブクエリ | `SELECT * FROM employees WHERE department IN ( SELECT name FROM departments WHERE budget > 100000 );` |

```sql
-- WHERE 句内のサブクエリ
SELECT * FROM employees
WHERE salary > (SELECT AVG(salary) FROM employees);
-- IN 句内のサブクエリ
SELECT * FROM employees
WHERE department IN (
    SELECT name FROM departments WHERE budget >
100000
);
-- 相関サブクエリ
SELECT * FROM employees e1
WHERE salary > (
    SELECT AVG(salary) FROM employees e2
    WHERE e2.department = e1.department
);
```

### テーブル結合：`JOIN`

<!-- quick: SELECT u.name FROM users u JOIN orders o ON u.id = o.user_id; -->

| 操作 | 構文 |
| --- | --- |
| 内部結合 | `SELECT e.name, e.salary, d.department_name FROM employees e INNER JOIN departments d ON e.department = d.id;` |
| 左結合 | `SELECT e.name, d.department_name FROM employees e LEFT JOIN departments d ON e.department = d.id;` |

```sql
-- 内部結合
SELECT e.name, e.salary, d.department_name
FROM employees e
INNER JOIN departments d ON e.department = d.id;
-- 左結合
SELECT e.name, d.department_name
FROM employees e
LEFT JOIN departments d ON e.department = d.id;
-- 複数結合
SELECT e.name, d.department_name, p.project_name
FROM employees e
LEFT JOIN departments d ON e.department = d.id
LEFT JOIN projects p ON e.id = p.employee_id;
```

### ウィンドウ関数：高度な分析

| 操作 | 構文 |
| --- | --- |
| 行番号付け | `SELECT name, salary, ROW_NUMBER() OVER (ORDER BY salary DESC) as rank FROM employees;` |
| 累積合計 | `SELECT name, salary, SUM(salary) OVER (ORDER BY hire_date) as running_total FROM employees;` |
| グループごとのパーティション | `SELECT name, department, salary, AVG(salary) OVER (PARTITION BY department) as dept_avg FROM employees;` |

## データベースの制約と整合性

### 主キー: `PRIMARY KEY`

| 操作 | 構文 |
| --- | --- |
| 単一列の主キー | `CREATE TABLE employees ( id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100) );` |
| 複合主キー | `CREATE TABLE order_items ( order_id INT, product_id INT, quantity INT, PRIMARY KEY (order_id, product_id) );` |

### 外部キー: `FOREIGN KEY`

| 操作 | 構文 |
| --- | --- |
| テーブル間の参照整合性を維持します。 | `FOREIGN KEY (user_id) REFERENCES users(id)` |

```sql
-- 外部キー制約の追加
CREATE TABLE orders (
    id INT PRIMARY KEY,
    customer_id INT,
    FOREIGN KEY (customer_id) REFERENCES customers(id)
);
-- 既存のテーブルへの外部キーの追加
ALTER TABLE employees
ADD CONSTRAINT fk_department
FOREIGN KEY (department_id) REFERENCES
departments(id);
```

### UNIQUE 制約：`UNIQUE`

| 操作 | 構文 |
| --- | --- |
| 単一列の UNIQUE 制約 | `ALTER TABLE employees ADD CONSTRAINT unique_email UNIQUE (email);` |
| 複合 UNIQUE 制約 | `ALTER TABLE employees ADD CONSTRAINT unique_name_dept UNIQUE (name, department);` |

### CHECK 制約：`CHECK`

| 操作 | 構文 |
| --- | --- |
| シンプルな CHECK 制約 | `ALTER TABLE employees ADD CONSTRAINT check_salary CHECK (salary > 0);` |
| 複雑な CHECK 制約 | `ALTER TABLE employees ADD CONSTRAINT check_age CHECK (YEAR(CURDATE()) - YEAR(birth_date) >= 18);` |

## データベースのパフォーマンスと最適化

### インデックス：`CREATE INDEX`

| 操作 | 構文 |
| --- | --- |
| 単一列へのインデックス作成 | `CREATE INDEX idx_employee_name ON employees(name);` |
| 複合インデックス | `CREATE INDEX idx_dept_salary ON employees(department, salary);` |
| ユニークインデックス | `CREATE UNIQUE INDEX idx_employee_email ON employees(email);` |
| テーブルインデックスの表示 | `SHOW INDEX FROM employees;` |

### クエリ最適化：`EXPLAIN`

| 操作 | 構文 |
| --- | --- |
| クエリ実行計画の分析 | `EXPLAIN SELECT * FROM employees WHERE salary > 75000;` |
| 詳細な分析 | `EXPLAIN ANALYZE SELECT e.name, d.department_name FROM employees e JOIN departments d ON e.department = d.id;` |

### パフォーマンス監視

| 操作 | 構文 |
| --- | --- |
| 実行中のプロセスを表示 | `SHOW PROCESSLIST;` |
| データベースステータスを表示 | `SHOW STATUS LIKE 'Slow_queries';` |
| クエリキャッシュ情報を表示 | `SHOW STATUS LIKE 'Qcache%';` |

```sql
-- 実行中のプロセスを表示
SHOW PROCESSLIST;
-- データベースステータスを表示
SHOW STATUS LIKE 'Slow_queries';
-- クエリキャッシュ情報を表示
SHOW STATUS LIKE 'Qcache%';
-- データベースサイズを照会
SELECT
    table_schema AS 'Database',
    SUM(data_length + index_length) / 1024 / 1024 AS 'Size
(MB)'
FROM information_schema.tables
GROUP BY table_schema;
```

### データベースメンテナンス

| 操作 | 構文 |
| --- | --- |
| テーブルの最適化 | `OPTIMIZE TABLE employees;` |
| テーブル統計の分析 | `ANALYZE TABLE employees;` |
| テーブルの整合性チェック | `CHECK TABLE employees;` |
| 必要に応じてテーブルを修復 | `REPAIR TABLE employees;` |

## データのインポート/エクスポート

### データのインポート：`LOAD DATA`

| 操作 | 構文 |
| --- | --- |
| 外部ファイルからデータベーステーブルへデータをインポートします。 | `LOAD DATA LOCAL INFILE 'data.csv' INTO TABLE users FIELDS TERMINATED BY ',';` |

```sql
-- CSV ファイルからのインポート
LOAD DATA INFILE 'employees.csv'
INTO TABLE employees
FIELDS TERMINATED BY ','
LINES TERMINATED BY '\n'
IGNORE 1 ROWS;
-- 列マッピング付きのインポート
LOAD DATA INFILE 'data.csv'
INTO TABLE employees (name, email, salary);
```

### データの書き出し：`SELECT INTO`

| 操作 | 構文 |
| --- | --- |
| クエリ結果を外部ファイルに書き出します。 | `SELECT * FROM users INTO OUTFILE '/tmp/users.csv' FIELDS TERMINATED BY ',';` |

```sql
-- CSV ファイルへのエクスポート
SELECT name, email, salary
INTO OUTFILE 'employee_export.csv'
FIELDS TERMINATED BY ','
LINES TERMINATED BY '\n'
FROM employees;
-- mysqldump を使用
mysqldump -u username -p --tab=/path/to/export
database_name table_name
```

### データ移行：データベース間

| 操作 | 構文 |
| --- | --- |
| 既存の構造からテーブルを作成 | `CREATE TABLE employees_backup LIKE employees;` |
| テーブル間でデータをコピー | `INSERT INTO employees_backup SELECT * FROM employees;` |
| 条件付きでの移行 | `INSERT INTO new_employees SELECT * FROM old_employees WHERE active = 1;` |

### バルク操作

| 操作 | 構文 |
| --- | --- |
| 大規模なデータ操作を効率的に処理します。 | `INSERT INTO users (id, name) VALUES (1, 'Ada'), (2, 'Sam');` |

```sql
-- INSERT IGNORE を使用した一括挿入
INSERT IGNORE INTO employees (name, email) VALUES
('John Doe', 'john@email.com'),
('Jane Smith', 'jane@email.com');
-- バッチ更新
UPDATE employees SET salary = salary * 1.1 WHERE
department = 'Sales';
```

## データベースのセキュリティとアクセス制御

### ユーザー管理：`CREATE USER`

| 操作 | 構文 |
| --- | --- |
| パスワード付きでユーザーを作成 | `CREATE USER 'app_user'@'localhost' IDENTIFIED BY 'secure_password';` |
| 特定のホスト用のユーザーを作成 | `CREATE USER 'remote_user'@'192.168.1.%' IDENTIFIED BY 'password';` |
| ユーザーを削除 | `DROP USER 'old_user'@'localhost';` |

### 権限：`GRANT` & `REVOKE`

| 操作 | 構文 |
| --- | --- |
| 特定の権限を付与 | `GRANT SELECT, INSERT ON company_db.employees TO 'app_user'@'localhost';` |
| すべての権限を付与 | `GRANT ALL PRIVILEGES ON company_db.* TO 'admin_user'@'localhost';` |
| 権限を取り消す | `REVOKE INSERT ON company_db.employees FROM 'app_user'@'localhost';` |
| ユーザー権限を表示 | `SHOW GRANTS FOR 'app_user'@'localhost';` |

### データベースロール

| 操作 | 構文 |
| --- | --- |
| ロールの作成（MySQL 8.0+） | `CREATE ROLE 'app_read_role', 'app_write_role';` |
| ユーザーにロールを割り当て | `GRANT 'app_read_role' TO 'readonly_user'@'localhost';` |

```sql
-- ロールの作成（MySQL 8.0+）
CREATE ROLE 'app_read_role', 'app_write_role';
-- ロールに権限を付与
GRANT SELECT ON company_db.* TO 'app_read_role';
GRANT INSERT, UPDATE, DELETE ON company_db.* TO
'app_write_role';
-- ユーザーにロールを割り当て
GRANT 'app_read_role' TO 'readonly_user'@'localhost';
```

### SQL インジェクションの防止

| 操作 | 構文 |
| --- | --- |
| 一般的なセキュリティ脆弱性から保護します。 | `SELECT * FROM users WHERE id = ?;` |

```sql
-- プリペアドステートメントの使用（アプリケーションレベル）
-- 悪い例：SELECT * FROM users WHERE id = ' + userInput
-- 良い例：パラメータ化されたクエリを使用
-- 入力データ型を検証する
-- 可能な限り最小権限の原則を適用する
```

## データベースのインストールとセットアップ

### MySQL のインストール

| 操作 | 構文 |
| --- | --- |
| 人気の高いオープンソースのリレーショナルデータベース。 | `sudo apt install mysql-server` |

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install mysql-server
# MySQLサービスを開始
sudo systemctl start mysql
sudo systemctl enable mysql
# インストールをセキュア化
sudo mysql_secure_installation
```

### PostgreSQL のインストール

| 操作 | 構文 |
| --- | --- |
| 高度なオープンソースのリレーショナルデータベース。 | `sudo apt install postgresql` |

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install postgresql
postgresql-contrib
# postgresユーザーに切り替える
sudo -u postgres psql
# データベースとユーザーの作成
CREATE DATABASE myapp;
CREATE USER myuser WITH
PASSWORD 'mypassword';
```

### SQLite のセットアップ

| 操作 | 構文 |
| --- | --- |
| SQLiteのインストール | `sudo apt install sqlite3` |
| データベースファイルの作成 | `sqlite3 mydatabase.db` |

```bash
# SQLiteのインストール
sudo apt install sqlite3
# データベースファイルの作成
sqlite3 mydatabase.db
# 基本的なSQLiteコマンド
.help
.tables
.schema tablename
.quit
```

## データベースの設定とチューニング

### MySQL の設定

| 操作 | 構文 |
| --- | --- |
| 主要な MySQL 設定パラメータ。 | `SHOW VARIABLES LIKE 'max_connections';` |

```sql
-- my.cnf 設定ファイル
[mysqld]
innodb_buffer_pool_size = 1G
max_connections = 200
query_cache_size = 64M
tmp_table_size = 64M
max_heap_table_size = 64M
-- 現在の設定を表示
SHOW VARIABLES LIKE 'innodb_buffer_pool_size';
SHOW STATUS LIKE 'Connections';
```

### 接続管理

| 操作 | 構文 |
| --- | --- |
| 現在の接続を表示 | `SHOW PROCESSLIST;` |
| 特定の接続をキル | `KILL CONNECTION 123;` |

```sql
-- 現在の接続を表示
SHOW PROCESSLIST;
-- 特定の接続をキル
KILL CONNECTION 123;
-- 接続タイムアウト設定
SET SESSION wait_timeout = 600;
SET SESSION interactive_timeout = 600;
```

### バックアップ設定

| 操作 | 構文 |
| --- | --- |
| 自動化されたデータベースバックアップを設定します。 | `mysqldump --single-transaction -u root -p mydb > backup.sql` |

```sql
-- 自動バックアップスクリプト
#!/bin/bash
DATE=$(date +%Y%m%d_%H%M%S)
mysqldump -u backup_user -p mydatabase >
backup_$DATE.sql
# cronでのスケジュール設定
0 2 * * * /path/to/backup_script.sh
```

### 監視とロギング

| 操作 | 構文 |
| --- | --- |
| データベースの活動とパフォーマンスを監視します。 | `SHOW PROCESSLIST;` |

```sql
-- ポイントインタイムリカバリの設定
SET GLOBAL log_bin = ON;
-- スロークエリログを有効化
SET GLOBAL slow_query_log = 'ON';
SET GLOBAL long_query_time = 2;
-- データベースサイズを照会
SELECT
    table_schema AS 'Database',
    SUM(data_length + index_length) / 1024 / 1024 AS 'Size
(MB)'
FROM information_schema.tables
GROUP BY table_schema;
```

## SQL のベストプラクティス

### クエリ記述のベストプラクティス

| 操作 | 構文 |
| --- | --- |
| 意味のあるテーブルエイリアスを使用 | `SELECT e.name, d.department_name FROM employees e JOIN departments d ON e.dept_id = d.id;` |
| SELECT * ではなく列名を指定する | `SELECT name, email, salary FROM employees;` |

```sql
-- 意味のあるテーブルエイリアスを使用
SELECT e.name, d.department_name
FROM employees e
JOIN departments d ON e.dept_id = d.id;
-- SELECT * ではなく列名を指定する
SELECT name, email, salary FROM employees;
-- 適切なデータ型を使用する
CREATE TABLE products (
    id INT PRIMARY KEY,
    price DECIMAL(10,2) NOT NULL,
    created_at TIMESTAMP DEFAULT
CURRENT_TIMESTAMP
);
```

### パフォーマンス最適化のヒント

| 操作 | 構文 |
| --- | --- |
| 頻繁に照会される列にインデックスを使用する | `CREATE INDEX idx_employee_dept ON employees(department);` |
| 可能な限り結果セットを制限する | `SELECT name FROM employees WHERE active = 1 LIMIT 100;` |
| サブクエリには IN の代わりに EXISTS を使用する | `SELECT * FROM customers c WHERE EXISTS (SELECT 1 FROM orders o WHERE o.customer_id = c.id);` |

## 関連リンク

- [MySQL チートシート](./mysql.md)
- [PostgreSQL チートシート](./postgresql.md)
- [SQLite チートシート](./sqlite.md)
- [MongoDB チートシート](./mongodb.md)
- [Redis チートシート](./redis.md)
- [Python チートシート](https://labex.io/pythoncheatsheet/ja)
- [JavaScript チートシート](./javascript.md)
- [DevOps チートシート](./devops.md)
