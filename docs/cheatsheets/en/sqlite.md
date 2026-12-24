---
reference: syntax
title: 'SQLite Cheat Sheet | LabEx'
description: 'Check the open database, inspect a table schema and query a few rows. Run dot commands in the SQLite shell on their own lines.'
pdfUrl: '/cheatsheets/pdf/sqlite-cheatsheet.pdf'
---

# SQLite Cheat Sheet

> [Learn SQLite with Hands-On Labs](https://labex.io/learn/sqlite)
>
> Learn SQLite database management through hands-on labs and real-world scenarios. LabEx provides comprehensive SQLite courses covering essential SQL operations, data manipulation, query optimization, database design, and performance tuning. Master lightweight database development and efficient data management.

## Database Creation & Connection

### Create Database: `sqlite3 database.db`

| Task | Syntax |
| --- | --- |
| Create or open a database | `sqlite3 mydata.db` |
| Create in-memory database (temporary) | `sqlite3 :memory:` |
| Create database with command | `.open mydata.db` |
| Show all databases | `.databases` |
| Show schema of all tables | `.schema` |
| Show table list | `.tables` |
| Exit SQLite | `.exit` |
| Alternative exit command | `.quit` |

### Database Info: `.databases`

<!-- quick: .databases -->

| Task | Syntax |
| --- | --- |
| Attach another database | `ATTACH DATABASE 'backup.db' AS backup;` |
| Query from attached database | `SELECT * FROM backup.users;` |
| Detach database | `DETACH DATABASE backup;` |

### Exit SQLite: `.exit` or `.quit`

| Task | Syntax |
| --- | --- |
| Close the SQLite command-line interface. | `.quit` |

```bash
.exit
.quit
```

### Backup Database: `.backup`

| Task | Syntax |
| --- | --- |
| Backup to file | `.backup backup.db` |
| Restore from backup | `.restore backup.db` |
| Import SQL script | `.read backup.sql` |

```bash
# Backup to file
.backup backup.db
# Restore from backup
.restore backup.db
# Export to SQL file
.output backup.sql
.dump
# Import SQL script
.read backup.sql
```

## Table Creation & Schema

### Create Table: `CREATE TABLE`

| Task | Syntax |
| --- | --- |
| Create a new table in the database with columns and constraints. | `CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);` |

```sql
-- Basic table creation
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE,
    age INTEGER,
    created_date DATE DEFAULT CURRENT_TIMESTAMP
);

-- Table with foreign key
CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    user_id INTEGER,
    amount REAL,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
```

:::quiz sqlite-create-table-1
What does `INTEGER PRIMARY KEY AUTOINCREMENT` do in SQLite?

- [x] Creates an auto-incrementing integer primary key
- [ ] Creates a text primary key
- [ ] Creates a foreign key constraint
- [ ] Creates a unique index

`INTEGER PRIMARY KEY AUTOINCREMENT` creates an integer column that automatically increments for each new row and serves as the primary key. This ensures each row has a unique identifier.
:::

### Data Types: `INTEGER`, `TEXT`, `REAL`, `BLOB`

| Task | Syntax |
| --- | --- |
| SQLite uses dynamic typing with storage classes for flexible data storage. | `SELECT typeof(42), typeof('text');` |

```sql
-- Common data types
CREATE TABLE products (
    id INTEGER,           -- Whole numbers
    name TEXT,           -- Text strings
    price REAL,          -- Floating point numbers
    image BLOB,          -- Binary data
    active BOOLEAN,      -- Boolean (stored as INTEGER)
    created_at DATETIME  -- Date and time
);
```

### Constraints: `PRIMARY KEY`, `NOT NULL`, `UNIQUE`

| Task | Syntax |
| --- | --- |
| Define constraints to enforce data integrity and table relationships. | `CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL);` |

```sql
CREATE TABLE employees (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    department TEXT NOT NULL,
    salary REAL CHECK(salary > 0),
    manager_id INTEGER REFERENCES employees(id)
);
```

## Data Insertion & Modification

### Insert Data: `INSERT INTO`

| Task | Syntax |
| --- | --- |
| Insert single record | `INSERT INTO users (name, email, age) VALUES ('John Doe', 'john@email.com', 30);` |
| Insert with all columns | `INSERT INTO users VALUES (NULL, 'Alice Brown', 'alice@email.com', 28, datetime('now'));` |

```sql
-- Insert single record
INSERT INTO users (name, email, age)
VALUES ('John Doe', 'john@email.com', 30);

-- Insert multiple records
INSERT INTO users (name, email, age) VALUES
    ('Jane Smith', 'jane@email.com', 25),
    ('Bob Wilson', 'bob@email.com', 35);

-- Insert with all columns
INSERT INTO users VALUES
    (NULL, 'Alice Brown', 'alice@email.com', 28, datetime('now'));
```

### Update Data: `UPDATE SET`

| Task | Syntax |
| --- | --- |
| Update single column | `UPDATE users SET age = 31 WHERE name = 'John Doe';` |
| Update multiple columns | `UPDATE users SET email = 'newemail@example.com', age = age + 1 WHERE id = 1;` |
| Update with subquery | `UPDATE products SET price = price * 1.1 WHERE category = 'Electronics';` |

:::quiz sqlite-update-1
What happens if you forget the WHERE clause in an UPDATE statement?

- [ ] The update fails
- [ ] Only the first row is updated
- [ ] Nothing happens
- [x] All rows in the table are updated

Without a WHERE clause, the UPDATE statement will modify all rows in the table. Always use WHERE to specify which rows should be updated to avoid accidentally changing unintended data.
:::

### Delete Data: `DELETE FROM`

| Task | Syntax |
| --- | --- |
| Delete all records (keep table structure) | `DELETE FROM users;` |
| Delete with subquery | `DELETE FROM orders WHERE user_id IN (SELECT id FROM users WHERE active = 0);` |

```sql
-- Delete specific records
DELETE FROM users WHERE age < 18;

-- Delete all records (keep table structure)
DELETE FROM users;

-- Delete with subquery
DELETE FROM orders
WHERE user_id IN (SELECT id FROM users WHERE active = 0);
```

### Upsert: `INSERT OR REPLACE`

| Task | Syntax |
| --- | --- |
| Insert or replace on conflict | `INSERT OR REPLACE INTO users (id, name, email) VALUES (1, 'Updated Name', 'updated@email.com');` |
| Insert or ignore duplicates | `INSERT OR IGNORE INTO users (name, email) VALUES ('Duplicate', 'existing@email.com');` |

:::quiz sqlite-upsert-1
What is the difference between `INSERT OR REPLACE` and `INSERT OR IGNORE`?

- [x] REPLACE updates existing rows, IGNORE skips duplicates
- [ ] There is no difference
- [ ] REPLACE deletes the row, IGNORE updates it
- [ ] REPLACE works with tables, IGNORE works with views

`INSERT OR REPLACE` will replace an existing row if there's a conflict (e.g., duplicate primary key). `INSERT OR IGNORE` will simply skip the insert if there's a conflict, leaving the existing row unchanged.
:::

## Data Querying & Selection

### Basic Queries: `SELECT`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| Task | Syntax |
| --- | --- |
| Select all columns | `SELECT * FROM users;` |
| Select specific columns | `SELECT name, email FROM users;` |
| Select with alias | `SELECT name AS full_name, age AS years_old FROM users;` |
| Select unique values | `SELECT DISTINCT department FROM employees;` |

:::quiz sqlite-select-1
What does `SELECT DISTINCT` do?

- [ ] Selects all rows
- [x] Returns only unique values, removing duplicates
- [ ] Selects the first row only
- [ ] Orders the results

`SELECT DISTINCT` eliminates duplicate rows from the result set, returning only unique values. This is useful when you want to see all unique values in a column.
:::

### Filtering: `WHERE`

| Task | Syntax |
| --- | --- |
| Filter rows using various conditions and comparison operators. | `SELECT * FROM users WHERE age >= 18;` |

```sql
-- Simple conditions
SELECT * FROM users WHERE age > 25;
SELECT * FROM users WHERE name = 'John Doe';

-- Multiple conditions
SELECT * FROM users WHERE age > 18 AND age < 65;
SELECT * FROM users WHERE department = 'IT' OR salary > 50000;

-- Pattern matching
SELECT * FROM users WHERE email LIKE '%@gmail.com';
SELECT * FROM users WHERE name GLOB 'J*';
```

### Sorting & Limiting: `ORDER BY` / `LIMIT`

| Task | Syntax |
| --- | --- |
| Sort ascending (default) | `SELECT * FROM users ORDER BY age;` |
| Sort descending | `SELECT * FROM users ORDER BY age DESC;` |
| Multiple sort columns | `SELECT * FROM users ORDER BY department, salary DESC;` |
| Limit results | `SELECT * FROM users LIMIT 10;` |
| Limit with offset (pagination) | `SELECT * FROM users LIMIT 10 OFFSET 20;` |

### Aggregate Functions: `COUNT`, `SUM`, `AVG`

<!-- quick: SELECT COUNT(*) FROM users; -->

| Task | Syntax |
| --- | --- |
| Sum and average | `SELECT SUM(salary), AVG(salary) FROM employees;` |
| Min and max values | `SELECT MIN(age), MAX(age) FROM users;` |

```sql
-- Count records
SELECT COUNT(*) FROM users;
SELECT COUNT(DISTINCT department) FROM employees;

-- Sum and average
SELECT SUM(salary), AVG(salary) FROM employees;

-- Min and max values
SELECT MIN(age), MAX(age) FROM users;
```

## Advanced Querying

### Grouping: `GROUP BY` / `HAVING`

| Task | Syntax |
| --- | --- |
| Group by single column | `SELECT department, COUNT(*) FROM employees GROUP BY department;` |
| Group by multiple columns | `SELECT department, job_title, AVG(salary) FROM employees GROUP BY department, job_title;` |
| Filter groups with HAVING | `SELECT department, AVG(salary) as avg_salary FROM employees GROUP BY department HAVING avg_salary > 60000;` |

### Subqueries

| Task | Syntax |
| --- | --- |
| Subquery in WHERE clause | `SELECT name FROM users WHERE age > (SELECT AVG(age) FROM users);` |
| EXISTS subquery | `SELECT * FROM users u WHERE EXISTS ( SELECT 1 FROM orders o WHERE o.user_id = u.id );` |

```sql
-- Subquery in WHERE clause
SELECT name FROM users
WHERE age > (SELECT AVG(age) FROM users);

-- Subquery in FROM clause
SELECT dept, avg_salary FROM (
    SELECT department as dept, AVG(salary) as avg_salary
    FROM employees
    GROUP BY department
) WHERE avg_salary > 50000;

-- EXISTS subquery
SELECT * FROM users u
WHERE EXISTS (
    SELECT 1 FROM orders o WHERE o.user_id = u.id
);
```

### Joins: `INNER`, `LEFT`, `RIGHT`

| Task | Syntax |
| --- | --- |
| Combine data from multiple tables using various join types for relational queries. | `SELECT u.name, o.id FROM users u JOIN orders o ON o.user_id = u.id;` |

```sql
-- Inner join
SELECT u.name, o.amount
FROM users u
INNER JOIN orders o ON u.id = o.user_id;

-- Left join (show all users)
SELECT u.name, COUNT(o.id) as order_count
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
GROUP BY u.id, u.name;

-- Self join
SELECT e1.name as employee, e2.name as manager
FROM employees e1
LEFT JOIN employees e2 ON e1.manager_id = e2.id;
```

### Set Operations: `UNION` / `INTERSECT`

| Task | Syntax |
| --- | --- |
| Union (combine results) | `SELECT name FROM customers UNION SELECT name FROM suppliers;` |
| Intersect (common results) | `SELECT email FROM users INTERSECT SELECT email FROM newsletter_subscribers;` |
| Except (difference) | `SELECT email FROM users EXCEPT SELECT email FROM unsubscribed;` |

## Indexes & Performance

### Create Indexes: `CREATE INDEX`

| Task | Syntax |
| --- | --- |
| Single column index | `CREATE INDEX idx_user_email ON users(email);` |
| Multi-column index | `CREATE INDEX idx_order_user_date ON orders(user_id, order_date);` |
| Unique index | `CREATE UNIQUE INDEX idx_product_sku ON products(sku);` |
| Partial index (with condition) | `CREATE INDEX idx_active_users ON users(name) WHERE active = 1;` |

### Query Analysis: `EXPLAIN QUERY PLAN`

| Task | Syntax |
| --- | --- |
| Analyze query performance | `EXPLAIN QUERY PLAN SELECT * FROM users WHERE email = 'test@example.com';` |
| Check if index is being used | `EXPLAIN QUERY PLAN SELECT * FROM orders WHERE user_id = 123;` |

### Database Optimization: `VACUUM` / `ANALYZE`

| Task | Syntax |
| --- | --- |
| Rebuild database to reclaim space | `VACUUM;` |
| Update index statistics | `ANALYZE;` |
| Check database integrity | `PRAGMA integrity_check;` |

### Performance Settings: `PRAGMA`

| Task | Syntax |
| --- | --- |
| Set journal mode for better performance | `PRAGMA journal_mode = WAL;` |
| Set synchronous mode | `PRAGMA synchronous = NORMAL;` |
| Enable foreign key constraints | `PRAGMA foreign_keys = ON;` |
| Set cache size (in pages) | `PRAGMA cache_size = 10000;` |

## Views & Triggers

### Views: `CREATE VIEW`

| Task | Syntax |
| --- | --- |
| Create a simple view | `CREATE VIEW active_users AS SELECT id, name, email FROM users WHERE active = 1;` |
| Query a view | `SELECT * FROM active_users WHERE name LIKE 'J%';` |
| Drop a view | `DROP VIEW IF EXISTS order_summary;` |

```sql
-- Create a simple view
CREATE VIEW active_users AS
SELECT id, name, email
FROM users
WHERE active = 1;

-- Complex view with joins
CREATE VIEW order_summary AS
SELECT
    u.name,
    COUNT(o.id) as total_orders,
    SUM(o.amount) as total_spent
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
GROUP BY u.id, u.name;

-- Query a view
SELECT * FROM active_users WHERE name LIKE 'J%';

-- Drop a view
DROP VIEW IF EXISTS order_summary;
```

### Using Views

| Task | Syntax |
| --- | --- |
| Query views like regular tables for simplified data access. | `CREATE VIEW names AS SELECT name FROM users;` |

```sql
SELECT * FROM active_users;
SELECT * FROM order_summary WHERE total_spent > 1000;
```

### Triggers: `CREATE TRIGGER`

| Task | Syntax |
| --- | --- |
| Automatically execute code in response to database events. | `SELECT name FROM sqlite_schema WHERE type = 'trigger';` |

```sql
-- Trigger on INSERT
CREATE TRIGGER update_user_count
AFTER INSERT ON users
BEGIN
    UPDATE stats SET user_count = user_count + 1;
END;

-- Trigger on UPDATE
CREATE TRIGGER log_salary_changes
AFTER UPDATE OF salary ON employees
BEGIN
    INSERT INTO audit_log (table_name, action, old_value, new_value)
    VALUES ('employees', 'salary_update', OLD.salary, NEW.salary);
END;

-- Drop trigger
DROP TRIGGER IF EXISTS update_user_count;
```

## Data Types & Functions

### Date & Time Functions

<!-- quick: SELECT date('now'); -->

| Task | Syntax |
| --- | --- |
| Handle date and time operations with SQLite's built-in functions. | `SELECT date('now');` |

```sql
-- Current date/time
SELECT datetime('now');
SELECT date('now');
SELECT time('now');

-- Date arithmetic
SELECT date('now', '+1 day');
SELECT datetime('now', '-1 hour');
SELECT date('now', 'start of month');

-- Format dates
SELECT strftime('%Y-%m-%d %H:%M', 'now');
SELECT strftime('%w', 'now'); -- day of week
```

### String Functions

| Task | Syntax |
| --- | --- |
| Manipulate text data with various string operations. | `SELECT upper(name) FROM users;` |

```sql
-- String manipulation
SELECT upper(name) FROM users;
SELECT lower(email) FROM users;
SELECT length(name) FROM users;
SELECT substr(name, 1, 3) FROM users;

-- String concatenation
SELECT name || ' - ' || email as display FROM users;
SELECT printf('%s (%d)', name, age) FROM users;

-- String replacement
SELECT replace(phone, '-', '') FROM users;
```

### Numeric Functions

| Task | Syntax |
| --- | --- |
| Perform mathematical operations and calculations. | `SELECT round(3.14159, 2);` |

```sql
-- Mathematical functions
SELECT abs(-15);
SELECT round(price, 2) FROM products;
SELECT random(); -- random number

-- Aggregation with math
SELECT department, round(AVG(salary), 2) as avg_salary
FROM employees
GROUP BY department;
```

### Conditional Logic: `CASE`

| Task | Syntax |
| --- | --- |
| Implement conditional logic within SQL queries. | `SELECT coalesce(name, 'Guest') FROM users;` |

```sql
-- Simple CASE statement
SELECT name,
    CASE
        WHEN age < 18 THEN 'Minor'
        WHEN age < 65 THEN 'Adult'
        ELSE 'Senior'
    END as age_category
FROM users;

-- CASE in WHERE clause
SELECT * FROM products
WHERE CASE WHEN category = 'Electronics' THEN price < 1000
          ELSE price < 100 END;
```

## Transactions & Concurrency

### Transaction Control

| Task | Syntax |
| --- | --- |
| SQLite transactions are fully ACID-compliant for reliable data operations. | `BEGIN TRANSACTION;` |

```sql
-- Basic transaction
BEGIN TRANSACTION;
INSERT INTO users (name, email) VALUES ('Test User', 'test@example.com');
UPDATE users SET age = 25 WHERE name = 'Test User';
COMMIT;

-- Transaction with rollback
BEGIN;
DELETE FROM orders WHERE amount < 10;
-- Check results, rollback if needed
ROLLBACK;

-- Savepoints for nested transactions
BEGIN;
SAVEPOINT sp1;
INSERT INTO products (name) VALUES ('Product A');
ROLLBACK TO sp1;
COMMIT;
```

### Locking & Concurrency

| Task | Syntax |
| --- | --- |
| Check lock status | `PRAGMA locking_mode;` |
| Set WAL mode for better concurrency | `PRAGMA journal_mode = WAL;` |
| Busy timeout for waiting on locks | `PRAGMA busy_timeout = 5000;` |
| Check current database connections | `.databases` |

## SQLite Command Line Tools

### Database Commands: `.help`

<!-- quick: .tables -->

| Task | Syntax |
| --- | --- |
| Show all available commands | `.help` |
| Show current settings | `.show` |

```bash
# Show all available commands
.help
# Show current settings
.show
# Set output format
.mode csv
.headers on
```

### Import/Export: `.import` / `.export`

| Task | Syntax |
| --- | --- |
| Transfer data between SQLite and external files in various formats. | `.import --csv data.csv users` |

```bash
# Import CSV file
.mode csv
.import data.csv users

# Export to CSV
.headers on
.mode csv
.output users.csv
SELECT * FROM users;
```

### Schema Management: `.schema` / `.tables`

<!-- quick: .schema users -->

| Task | Syntax |
| --- | --- |
| Show all tables | `.tables` |
| Show schema for specific table | `.schema users` |
| Show all schemas | `.schema` |

```bash
# Show all tables
.tables
# Show schema for specific table
.schema users
# Show all schemas
.schema
# Show table info
.mode column
.headers on
PRAGMA table_info(users);
```

### Output Formatting: `.mode`

| Task | Syntax |
| --- | --- |
| Set column width | `.width 10 15 20` |
| Read SQL from file | `.read script.sql` |
| Change database file | `.open another_database.db` |

```bash
# Different output modes
.mode csv        # Comma-separated values
.mode column     # Aligned columns
.mode html       # HTML table format
.mode json       # JSON format
.mode list       # List format
.mode table      # Table format (default)

# Set column width
.width 10 15 20

# Save output to file
.output results.txt
SELECT * FROM users;
.output stdout

# Read SQL from file
.read script.sql

# Change database file
.open another_database.db
```

## Configuration & Settings

### Database Settings: `PRAGMA`

| Task | Syntax |
| --- | --- |
| Enable foreign key constraints | `PRAGMA foreign_keys = ON;` |
| Set secure delete mode | `PRAGMA secure_delete = ON;` |
| Check constraints | `PRAGMA foreign_key_check;` |

```sql
-- Database information
PRAGMA database_list;
PRAGMA table_info(users);
PRAGMA foreign_key_list(orders);

-- Performance settings
PRAGMA cache_size = 10000;
PRAGMA temp_store = memory;
PRAGMA mmap_size = 268435456;

-- Enable foreign key constraints
PRAGMA foreign_keys = ON;

-- Set secure delete mode
PRAGMA secure_delete = ON;

-- Check constraints
PRAGMA foreign_key_check;
```

### Security Settings

| Task | Syntax |
| --- | --- |
| Enable foreign key constraints | `PRAGMA foreign_keys = ON;` |
| Secure delete mode | `PRAGMA secure_delete = ON;` |
| Check integrity | `PRAGMA integrity_check;` |

## Installation & Setup

### Download & Install

| Task | Syntax |
| --- | --- |
| Ubuntu/Debian | `sudo apt-get install sqlite3` |
| macOS with Homebrew | `brew install sqlite` |
| Verify installation | `sqlite3 --version` |

```bash
# Download from sqlite.org
# For Windows: sqlite-tools-win32-x86-*.zip
# For Linux/Mac: Use package manager

# Ubuntu/Debian
sudo apt-get install sqlite3

# macOS with Homebrew
brew install sqlite

# Verify installation
sqlite3 --version
```

### Creating Your First Database

| Task | Syntax |
| --- | --- |
| Create SQLite database files and start working with data using simple commands. | `sqlite3 myapp.db` |

```bash
# Create new database
sqlite3 myapp.db

# Create table and add data
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE
);

INSERT INTO users (name, email)
VALUES ('John Doe', 'john@example.com');
```

### Programming Language Integration

| Task | Syntax |
| --- | --- |
| Use SQLite with various programming languages through built-in or third-party libraries. | `sqlite3.connect("myapp.db")` |

```python
# Python (built-in sqlite3 module)
import sqlite3
conn = sqlite3.connect('mydb.db')
cursor = conn.cursor()
cursor.execute('SELECT * FROM users')
```

```javascript
// Node.js (requires sqlite3 package)
const sqlite3 = require('sqlite3')
const db = new sqlite3.Database('mydb.db')
db.all('SELECT * FROM users', (err, rows) => {
  console.log(rows)
})
```

```php
// PHP (built-in PDO SQLite)
$pdo = new PDO('sqlite:mydb.db');
$stmt = $pdo->query('SELECT * FROM users');
```

## Relevant Links

- [Database Cheat Sheet](./database.md)
- [MySQL Cheat Sheet](./mysql.md)
- [PostgreSQL Cheat Sheet](./postgresql.md)
- [MongoDB Cheat Sheet](./mongodb.md)
- [Redis Cheat Sheet](./redis.md)
- [Python Cheat Sheet](https://labex.io/pythoncheatsheet/)
- [JavaScript Cheat Sheet](./javascript.md)
- [DevOps Cheat Sheet](./devops.md)
