---
reference: syntax
title: 'PostgreSQL Cheat Sheet | LabEx'
description: 'List databases and tables in psql, query rows and inspect execution plans. Backslash commands run in psql without a semicolon.'
pdfUrl: '/cheatsheets/pdf/postgresql-cheatsheet.pdf'
---

# PostgreSQL Cheat Sheet

> [Learn PostgreSQL with Hands-On Labs](https://labex.io/learn/postgresql)
>
> Learn PostgreSQL database management through hands-on labs and real-world scenarios. LabEx provides comprehensive PostgreSQL courses covering essential SQL operations, advanced querying, performance optimization, database administration, and security. Master enterprise-grade relational database development and administration.

## Connection & Database Setup

### Connect to PostgreSQL: `psql`

| Task | Syntax |
| --- | --- |
| Connect to local database | `psql -U username -d database_name` |
| Connect to remote database | `psql -h hostname -p 5432 -U username -d database_name` |
| Connect with password prompt | `psql -U postgres -W` |
| Connect using connection string | `psql "host=localhost port=5432 dbname=mydb user=myuser"` |

### Create Database: `CREATE DATABASE`

| Task | Syntax |
| --- | --- |
| Create a new database | `CREATE DATABASE mydatabase;` |
| Create database with owner | `CREATE DATABASE mydatabase OWNER myuser;` |
| Create database with encoding | `CREATE DATABASE mydatabase WITH ENCODING 'UTF8' LC_COLLATE='en_US.UTF-8' LC_CTYPE='en_US.UTF-8';` |

### List Databases: `\l`

<!-- quick: \l -->

| Task | Syntax |
| --- | --- |
| List all databases | `\l` |
| List databases with detailed info | `\l+` |
| Connect to different database | `\c database_name` |

### Basic psql Commands

<!-- quick: \dt -->

| Task | Syntax |
| --- | --- |
| Quit psql | `\q` |
| Get help for SQL commands | `\help CREATE TABLE` |
| Get help for psql commands | `\?` |
| Show current database and user | `\conninfo` |
| Execute system commands | `\! ls` |
| List all tables | `\dt` |
| List all tables with details | `\dt+` |
| Describe specific table | `\d table_name` |
| List all schemas | `\dn` |
| List all users/roles | `\du` |

### Version & Settings

<!-- quick: SELECT version(); -->

| Task | Syntax |
| --- | --- |
| Check PostgreSQL version | `SELECT version();` |
| Show current settings | `SHOW ALL;` |
| Show specific setting | `SHOW max_connections;` |
| Set configuration parameter | `SET work_mem = '256MB';` |

## Table Creation & Management

### Create Table: `CREATE TABLE`

| Task | Syntax |
| --- | --- |
| Define new tables with columns, data types, and constraints. | `CREATE TABLE users (id SERIAL PRIMARY KEY, name TEXT);` |

```sql
# Basic table creation
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(100) NOT NULL,
    created_at TIMESTAMP DEFAULT NOW()
);

# Table with foreign key
CREATE TABLE orders (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    total DECIMAL(10,2) NOT NULL,
    status VARCHAR(20) DEFAULT 'pending'
);
```

:::quiz postgresql-create-table-1
What does `SERIAL PRIMARY KEY` do in PostgreSQL?

- [x] Creates an auto-incrementing integer column that serves as the primary key
- [ ] Creates a text column
- [ ] Creates a foreign key constraint
- [ ] Creates a unique index

`SERIAL` is a PostgreSQL-specific data type that creates an auto-incrementing integer. Combined with `PRIMARY KEY`, it creates a unique identifier for each row that automatically increments.
:::

### Modify Tables: `ALTER TABLE`

| Task | Syntax |
| --- | --- |
| Add new column | `ALTER TABLE users ADD COLUMN phone VARCHAR(15);` |
| Change column type | `ALTER TABLE users ALTER COLUMN phone TYPE VARCHAR(20);` |
| Drop column | `ALTER TABLE users DROP COLUMN phone;` |
| Add constraint | `ALTER TABLE users ADD CONSTRAINT unique_email UNIQUE (email);` |

### Drop & Truncate: `DROP/TRUNCATE`

| Task | Syntax |
| --- | --- |
| Drop table completely | `DROP TABLE IF EXISTS old_table;` |
| Remove all data but keep structure | `TRUNCATE TABLE users;` |
| Truncate with restart identity | `TRUNCATE TABLE users RESTART IDENTITY;` |

### Data Types & Constraints

| Task | Syntax |
| --- | --- |
| Character types | `CHAR(n), VARCHAR(n), TEXT` |
| Primary key | `id SERIAL PRIMARY KEY` |
| Foreign key | `user_id INTEGER REFERENCES users(id)` |
| Unique constraint | `email VARCHAR(100) UNIQUE` |
| Check constraint | `age INTEGER CHECK (age >= 0)` |

```sql
# Numeric types
INTEGER, BIGINT, SMALLINT
DECIMAL(10,2), NUMERIC(10,2)
REAL, DOUBLE PRECISION

# Character types
CHAR(n), VARCHAR(n), TEXT

# Date/Time types
DATE, TIME, TIMESTAMP
TIMESTAMPTZ (with timezone)

# Boolean and others
BOOLEAN
JSON, JSONB
UUID
ARRAY (e.g., INTEGER[])

# Primary key
id SERIAL PRIMARY KEY

# Foreign key
user_id INTEGER REFERENCES users(id)

# Unique constraint
email VARCHAR(100) UNIQUE

# Check constraint
age INTEGER CHECK (age >= 0)

# Not null
name VARCHAR(50) NOT NULL
```

### Indexes: `CREATE INDEX`

| Task | Syntax |
| --- | --- |
| Basic index | `CREATE INDEX idx_username ON users(username);` |
| Unique index | `CREATE UNIQUE INDEX idx_unique_email ON users(email);` |
| Composite index | `CREATE INDEX idx_user_date ON orders(user_id, created_at);` |
| Partial index | `CREATE INDEX idx_active_users ON users(username) WHERE active = true;` |
| Drop index | `DROP INDEX IF EXISTS idx_username;` |

:::quiz postgresql-index-1
What is the main purpose of creating an index in PostgreSQL?

- [x] To improve query performance by speeding up data retrieval
- [ ] To reduce database size
- [ ] To encrypt data
- [ ] To prevent duplicate entries

Indexes create a data structure that allows the database to find rows quickly without scanning the entire table. This significantly speeds up SELECT queries, especially on large tables.
:::

### Sequences: `CREATE SEQUENCE`

| Task | Syntax |
| --- | --- |
| Create sequence | `CREATE SEQUENCE user_id_seq;` |
| Use sequence in table | `CREATE TABLE users ( id INTEGER DEFAULT nextval('user_id_seq'), username VARCHAR(50) );` |
| Reset sequence | `ALTER SEQUENCE user_id_seq RESTART WITH 1000;` |

## CRUD Operations

### Insert Data: `INSERT`

| Task | Syntax |
| --- | --- |
| Insert single record | `INSERT INTO users (username, email) VALUES ('john_doe', 'john@example.com');` |
| Insert multiple records | `INSERT INTO users (username, email) VALUES ('alice', 'alice@example.com'), ('bob', 'bob@example.com');` |
| Insert with returning | `INSERT INTO users (username, email) VALUES ('jane', 'jane@example.com') RETURNING id, created_at;` |
| Insert from select | `INSERT INTO archive_users SELECT * FROM users WHERE active = false;` |

:::quiz postgresql-insert-1
What does `RETURNING` do in a PostgreSQL INSERT statement?

- [ ] It rolls back the insert
- [ ] It prevents the insert
- [x] It returns the inserted row data
- [ ] It updates existing rows

The `RETURNING` clause in PostgreSQL allows you to retrieve the inserted row data (or specific columns) immediately after insertion, which is useful for getting auto-generated IDs or timestamps.
:::

### Update Data: `UPDATE`

| Task | Syntax |
| --- | --- |
| Update specific records | `UPDATE users SET email = 'newemail@example.com' WHERE username = 'john_doe';` |
| Update multiple columns | `UPDATE users SET email = 'new@example.com', updated_at = NOW() WHERE id = 1;` |
| Update with subquery | `UPDATE orders SET total = (SELECT SUM(price) FROM order_items WHERE order_id = orders.id);` |

### Select Data: `SELECT`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| Task | Syntax |
| --- | --- |
| Basic select | `SELECT * FROM users;` |
| Select specific columns | `SELECT id, username, email FROM users;` |
| Select with conditions | `SELECT * FROM users WHERE active = true AND created_at > '2024-01-01';` |
| Select with ordering and limits | `SELECT * FROM users ORDER BY created_at DESC LIMIT 10 OFFSET 20;` |

### Delete Data: `DELETE`

| Task | Syntax |
| --- | --- |
| Delete specific records | `DELETE FROM users WHERE active = false;` |
| Delete with subquery | `DELETE FROM orders WHERE user_id IN ( SELECT id FROM users WHERE active = false );` |
| Delete all records | `DELETE FROM temp_table;` |
| Delete with returning | `DELETE FROM users WHERE id = 5 RETURNING *;` |

## Advanced Querying

### Joins: `INNER/LEFT/RIGHT JOIN`

| Task | Syntax |
| --- | --- |
| Inner join | `SELECT u.username, o.total FROM users u INNER JOIN orders o ON u.id = o.user_id;` |
| Left join | `SELECT u.username, o.total FROM users u LEFT JOIN orders o ON u.id = o.user_id;` |

```sql
# Inner join
SELECT u.username, o.total
FROM users u
INNER JOIN orders o ON u.id = o.user_id;
# Left join
SELECT u.username, o.total
FROM users u
LEFT JOIN orders o ON u.id = o.user_id;
# Multiple joins
SELECT u.username, o.total, p.name
FROM users u
JOIN orders o ON u.id = o.user_id
JOIN products p ON o.product_id = p.id;
```

### Subqueries & CTEs

| Task | Syntax |
| --- | --- |
| Use nested queries and common table expressions for complex operations. | `WITH recent AS (SELECT * FROM logs LIMIT 10) SELECT * FROM recent;` |

```sql
# Subquery in WHERE
SELECT * FROM users
WHERE id IN (SELECT user_id FROM orders);
# Common Table Expression (CTE)
WITH active_users AS (
    SELECT * FROM users WHERE active = true
)
SELECT au.username, COUNT(o.id) as order_count
FROM active_users au
LEFT JOIN orders o ON au.id = o.user_id
GROUP BY au.username;
```

### Aggregation: `GROUP BY`

<!-- quick: SELECT COUNT(*) FROM users; -->

| Task | Syntax |
| --- | --- |
| Group data and apply aggregate functions for analysis. | `SELECT COUNT(*) FROM users;` |

```sql
# Basic grouping
SELECT status, COUNT(*) as count
FROM orders
GROUP BY status;
# Multiple aggregations
SELECT user_id,
       COUNT(*) as order_count,
       SUM(total) as total_spent,
       AVG(total) as avg_order
FROM orders
GROUP BY user_id
HAVING COUNT(*) > 5;
```

### Window Functions

| Task | Syntax |
| --- | --- |
| Row numbering | `SELECT username, email, ROW_NUMBER() OVER (ORDER BY created_at) as row_num FROM users;` |
| Running totals | `SELECT date, amount, SUM(amount) OVER (ORDER BY date) as running_total FROM sales;` |
| Ranking | `SELECT username, score, RANK() OVER (ORDER BY score DESC) as rank FROM user_scores;` |

## Data Import & Export

### CSV Import: `COPY`

| Task | Syntax |
| --- | --- |
| Import from CSV file | `COPY users(username, email, age) FROM '/path/to/users.csv' DELIMITER ',' CSV HEADER;` |
| Import from stdin | `\copy users(username, email) FROM STDIN WITH CSV;` |

```sql
# Import from CSV file
COPY users(username, email, age)
FROM '/path/to/users.csv'
DELIMITER ',' CSV HEADER;
# Import with specific options
COPY products
FROM '/path/to/products.csv'
WITH (FORMAT csv, HEADER true, DELIMITER ';');
# Import from stdin
\copy users(username, email) FROM STDIN WITH CSV;
```

### CSV Export: `COPY TO`

| Task | Syntax |
| --- | --- |
| Export to CSV file | `COPY users TO '/path/to/users_export.csv' WITH (FORMAT csv, HEADER true);` |
| Export query results | `COPY (SELECT username, email FROM users WHERE active = true) TO '/path/to/active_users.csv' CSV HEADER;` |
| Export to stdout | `\copy (SELECT * FROM orders) TO STDOUT WITH CSV HEADER;` |

### Backup & Restore: `pg_dump`

| Task | Syntax |
| --- | --- |
| Dump entire database | `pg_dump -U username -h hostname database_name > backup.sql` |
| Dump specific table | `pg_dump -U username -t table_name database_name > table_backup.sql` |
| Compressed backup | `pg_dump -U username -Fc database_name > backup.dump` |
| Restore compressed backup | `pg_restore -U username -d database_name backup.dump` |

```bash
# Dump entire database
pg_dump -U username -h hostname database_name > backup.sql
# Dump specific table
pg_dump -U username -t table_name database_name > table_backup.sql
# Compressed backup
pg_dump -U username -Fc database_name > backup.dump
# Restore from backup
psql -U username -d database_name < backup.sql
# Restore compressed backup
pg_restore -U username -d database_name backup.dump
```

### JSON Data Operations

| Task | Syntax |
| --- | --- |
| Insert JSON data | `INSERT INTO products (name, metadata) VALUES ('Laptop', '{"brand": "Dell", "price": 999.99}');` |
| Query JSON fields | `SELECT name, metadata->>'brand' as brand FROM products WHERE metadata->>'price'::numeric > 500;` |
| JSON array operations | `SELECT name FROM products WHERE metadata->'features' ? 'wireless';` |

## User Management & Security

### Create Users & Roles

| Task | Syntax |
| --- | --- |
| Create user | `CREATE USER myuser WITH PASSWORD 'secretpassword';` |
| Create role | `CREATE ROLE readonly_user;` |
| Create user with specific privileges | `CREATE USER admin_user WITH CREATEDB CREATEROLE PASSWORD 'adminpass';` |
| Grant role to user | `GRANT readonly_user TO myuser;` |

### Permissions: `GRANT/REVOKE`

| Task | Syntax |
| --- | --- |
| Grant table permissions | `GRANT SELECT, INSERT ON users TO myuser;` |
| Grant all privileges on table | `GRANT ALL ON orders TO admin_user;` |
| Grant database permissions | `GRANT CONNECT ON DATABASE mydb TO myuser;` |
| Revoke permissions | `REVOKE INSERT ON users FROM myuser;` |

### View User Information

| Task | Syntax |
| --- | --- |
| List all users | `\du` |
| Check current user | `SELECT current_user;` |
| View role memberships | `SELECT r.rolname, r.rolsuper, r.rolcreaterole FROM pg_roles r;` |

```sql
# List all users
\du
# View table permissions
SELECT table_name, privilege_type, grantee
FROM information_schema.table_privileges
WHERE table_schema = 'public';
# Check current user
SELECT current_user;
# View role memberships
SELECT r.rolname, r.rolsuper, r.rolcreaterole
FROM pg_roles r;
```

### Password & Security

| Task | Syntax |
| --- | --- |
| Change user password | `ALTER USER myuser PASSWORD 'newpassword';` |
| Set password expiration | `ALTER USER myuser VALID UNTIL '2025-12-31';` |
| Create user without login | `CREATE ROLE reporting_role NOLOGIN;` |

```sql
# Change user password
ALTER USER myuser PASSWORD 'newpassword';
# Set password expiration
ALTER USER myuser VALID UNTIL '2025-12-31';
# Create user without login
CREATE ROLE reporting_role NOLOGIN;
# Enable/disable user
ALTER USER myuser WITH NOLOGIN;
ALTER USER myuser WITH LOGIN;
```

## Performance & Monitoring

### Query Analysis: `EXPLAIN`

<!-- quick: EXPLAIN SELECT * FROM users WHERE id = 1; -->

| Task | Syntax |
| --- | --- |
| Show query execution plan | `EXPLAIN SELECT * FROM users WHERE active = true;` |
| Detailed execution information | `EXPLAIN (ANALYZE, BUFFERS, VERBOSE) SELECT * FROM large_table WHERE indexed_col = 'value';` |

```sql
# Show query execution plan
EXPLAIN SELECT * FROM users WHERE active = true;
# Analyze with actual execution stats
EXPLAIN ANALYZE
SELECT u.username, COUNT(o.id)
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
GROUP BY u.username;
# Detailed execution information
EXPLAIN (ANALYZE, BUFFERS, VERBOSE)
SELECT * FROM large_table WHERE indexed_col = 'value';
```

### Database Maintenance: `VACUUM`

| Task | Syntax |
| --- | --- |
| Basic vacuum | `VACUUM users;` |
| Full vacuum with analyze | `VACUUM FULL ANALYZE users;` |
| Auto-vacuum status | `SELECT schemaname, tablename, last_vacuum, last_autovacuum FROM pg_stat_user_tables;` |
| Reindex table | `REINDEX TABLE users;` |

### Monitoring Queries

| Task | Syntax |
| --- | --- |
| Current activity | `SELECT pid, usename, query, state FROM pg_stat_activity WHERE state != 'idle';` |
| Kill specific query | `SELECT pg_terminate_backend(pid) WHERE pid = 12345;` |

```sql
# Current activity
SELECT pid, usename, query, state
FROM pg_stat_activity
WHERE state != 'idle';
# Long running queries
SELECT pid, now() - query_start as duration, query
FROM pg_stat_activity
WHERE state != 'idle'
ORDER BY duration DESC;
# Kill specific query
SELECT pg_terminate_backend(pid) WHERE pid = 12345;
```

### Database Statistics

| Task | Syntax |
| --- | --- |
| Table statistics | `SELECT schemaname, tablename, n_tup_ins, n_tup_upd, n_tup_del FROM pg_stat_user_tables;` |
| Index usage statistics | `SELECT schemaname, tablename, indexname, idx_tup_read, idx_tup_fetch FROM pg_stat_user_indexes;` |
| Database size | `SELECT pg_size_pretty(pg_database_size('mydatabase'));` |

## Advanced Features

### Views: `CREATE VIEW`

| Task | Syntax |
| --- | --- |
| Create simple view | `CREATE VIEW active_users AS SELECT id, username, email FROM users WHERE active = true;` |
| Drop view | `DROP VIEW IF EXISTS order_summary;` |

```sql
# Create simple view
CREATE VIEW active_users AS
SELECT id, username, email
FROM users WHERE active = true;
# Create view with joins
CREATE OR REPLACE VIEW order_summary AS
SELECT u.username, COUNT(o.id) as total_orders,
       SUM(o.total) as total_spent
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
GROUP BY u.id, u.username;
# Drop view
DROP VIEW IF EXISTS order_summary;
```

### Triggers & Functions

| Task | Syntax |
| --- | --- |
| Automate database operations with stored procedures and triggers. | `SELECT trigger_name FROM information_schema.triggers;` |

```sql
# Create function
CREATE OR REPLACE FUNCTION update_timestamp()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
# Create trigger
CREATE TRIGGER update_user_timestamp
    BEFORE UPDATE ON users
    FOR EACH ROW
    EXECUTE FUNCTION update_timestamp();
```

### Transactions

| Task | Syntax |
| --- | --- |
| Commit transaction | `COMMIT;` |
| Rollback if needed | `ROLLBACK;` |

```sql
# Begin transaction
BEGIN;
UPDATE accounts SET balance = balance - 100
WHERE id = 1;
UPDATE accounts SET balance = balance + 100
WHERE id = 2;
# Commit transaction
COMMIT;
# Rollback if needed
ROLLBACK;
# Savepoints
SAVEPOINT my_savepoint;
ROLLBACK TO my_savepoint;
```

### Configuration & Tuning

| Task | Syntax |
| --- | --- |
| Reload configuration | `SELECT pg_reload_conf();` |
| Show configuration file location | `SHOW config_file;` |

```sql
# View current configuration
SHOW shared_buffers;
SHOW max_connections;
# Set configuration parameters
SET work_mem = '256MB';
SET random_page_cost = 1.1;
# Reload configuration
SELECT pg_reload_conf();
# Show configuration file location
SHOW config_file;
```

## psql Configuration & Tips

### Connection Files: `.pgpass`

| Task | Syntax |
| --- | --- |
| Create .pgpass file (format: hostname:port:database:username:password) | `echo "localhost:5432:mydatabase:myuser:mypassword" >> ~/.pgpass` |
| Set proper permissions | `chmod 600 ~/.pgpass` |

```bash
# Create .pgpass file (format: hostname:port:database:username:password)
echo "localhost:5432:mydatabase:myuser:mypassword" >> ~/.pgpass
# Set proper permissions
chmod 600 ~/.pgpass
# Use connection service file
# ~/.pg_service.conf
[mydb]
host=localhost
port=5432
dbname=mydatabase
user=myuser
```

### psql Configuration: `.psqlrc`

| Task | Syntax |
| --- | --- |
| Customize psql startup settings and behavior. | `\pset null '(null)'` |

```bash
# Create ~/.psqlrc file with custom settings
\set QUIET on
\timing on
\set PROMPT1 '%n@%M:%> %`date` %R%# '
\set HISTSIZE 5000
\set COMP_KEYWORD_CASE upper
\x auto
\set QUIET off
# Custom aliases
\set show_slow_queries 'SELECT query, mean_time, calls FROM pg_stat_statements ORDER BY mean_time DESC LIMIT 10;'
```

### Environment Variables

| Task | Syntax |
| --- | --- |
| Then simply connect with | `psql` |
| Or use specific environment | `PGDATABASE=testdb psql` |

```bash
# Set in your shell profile
export PGHOST=localhost
export PGPORT=5432
export PGDATABASE=mydatabase
export PGUSER=myuser
# Then simply connect with
psql
# Or use specific environment
PGDATABASE=testdb psql
```

### Database Information

| Task | Syntax |
| --- | --- |
| List databases | `\l, \l+` |
| List tables in current database | `\dt, \dt+` |
| List views | `\dv, \dv+` |
| List indexes | `\di, \di+` |
| List functions | `\df, \df+` |

```bash
# List databases
\l, \l+
# List tables in current database
\dt, \dt+
# List views
\dv, \dv+
# List indexes
\di, \di+
# List functions
\df, \df+
# List sequences
\ds, \ds+
# Describe table structure
\d table_name
\d+ table_name
# List table constraints
\d+ table_name
# Show table permissions
\dp table_name
\z table_name
# List foreign keys
SELECT * FROM information_schema.table_constraints
WHERE constraint_type = 'FOREIGN KEY';
```

### Output & Formatting

| Task | Syntax |
| --- | --- |
| Toggle expanded output | `\x` |
| Execute SQL from file | `\i script.sql` |
| Edit query in external editor | `\e` |

```bash
# Toggle expanded output
\x
# Change output format
\H  -- HTML output
\t  -- Tuples only (no headers)
# Output to file
\o filename.txt
SELECT * FROM users;
\o  -- Stop output to file
# Execute SQL from file
\i script.sql
# Edit query in external editor
\e
```

### Timing & History

| Task | Syntax |
| --- | --- |
| Toggle timing display | `\timing` |
| Show command history | `\s` |
| Save command history to file | `\s filename.txt` |
| Show last error | `\errverbose` |

```bash
# Toggle timing display
\timing
# Show command history
\s
# Save command history to file
\s filename.txt
# Clear screen
\! clear  -- Linux/Mac
\! cls   -- Windows
# Show last error
\errverbose
```

## Relevant Links

- [Database Cheat Sheet](./database.md)
- [MySQL Cheat Sheet](./mysql.md)
- [SQLite Cheat Sheet](./sqlite.md)
- [MongoDB Cheat Sheet](./mongodb.md)
- [Redis Cheat Sheet](./redis.md)
- [Python Cheat Sheet](https://labex.io/pythoncheatsheet/)
- [JavaScript Cheat Sheet](./javascript.md)
- [DevOps Cheat Sheet](./devops.md)
