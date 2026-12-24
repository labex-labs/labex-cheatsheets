---
reference: syntax
title: 'SQL Commands Cheat Sheet | LabEx'
description: 'Select, filter and join rows in SQL. The examples use a users table and an orders table linked by orders.user_id.'
pdfUrl: '/cheatsheets/pdf/database-cheatsheet.pdf'
---

# SQL Commands Cheat Sheet

> [Practice SQL Commands with Hands-On Labs](https://labex.io/learn/database)
>
> Use this SQL commands cheat sheet as a practical reference for database creation, table design, data queries, joins, aggregations, indexes, transactions, user permissions, backups, and query optimization across relational database systems.

## Database Creation & Management

### Create Database: `CREATE DATABASE`

| Task | Syntax |
| --- | --- |
| Create a new database | `CREATE DATABASE company_db;` |
| Create database with character set | `CREATE DATABASE company_db CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;` |
| Use the database | `USE company_db;` |

:::quiz database-create-1
What does `CREATE DATABASE company_db` do?

- [x] Creates a new empty database named company_db
- [ ] Creates a table in the database
- [ ] Deletes the database
- [ ] Backs up the database

`CREATE DATABASE` creates a new, empty database. After creation, you need to use `USE` to select it and then create tables within it.
:::

### Show Databases: `SHOW DATABASES`

| Task | Syntax |
| --- | --- |
| List all databases | `SHOW DATABASES;` |
| Show database information | `SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA;` |
| Show current database | `SELECT DATABASE();` |

### Drop Database: `DROP DATABASE`

| Task | Syntax |
| --- | --- |
| Drop database (be careful!) | `DROP DATABASE old_company_db;` |
| Drop database if it exists | `DROP DATABASE IF EXISTS old_company_db;` |

### Backup Database: `mysqldump`

| Task | Syntax |
| --- | --- |
| Create backup copies of your database. | `mysqldump -u root -p mydb > backup.sql` |

```sql
-- Command line backup
mysqldump -u username -p database_name > backup.sql
-- Restore from backup
mysql -u username -p database_name < backup.sql
```

### Database Users: `CREATE USER`

| Task | Syntax |
| --- | --- |
| Create new user | `CREATE USER 'newuser'@'localhost' IDENTIFIED BY 'password';` |
| Grant privileges | `GRANT SELECT, INSERT ON company_db.* TO 'newuser'@'localhost';` |
| Show user privileges | `SHOW GRANTS FOR 'newuser'@'localhost';` |

### Database Information: `INFORMATION_SCHEMA`

| Task | Syntax |
| --- | --- |
| Show all tables | `SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = 'company_db';` |
| Show table columns | `DESCRIBE employees;` |

## Table Structure & Info

### Create Table: `CREATE TABLE`

| Task | Syntax |
| --- | --- |
| Define new tables with columns and data types. | `CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(80));` |

```sql
-- Basic table creation
CREATE TABLE employees (
    id INT AUTO_INCREMENT PRIMARY
KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) UNIQUE,
    salary DECIMAL(10,2),
    hire_date DATE,
    department VARCHAR(50)
);
-- Show table structure
DESCRIBE employees;
SHOW COLUMNS FROM employees;
```

### Alter Table: `ALTER TABLE`

| Task | Syntax |
| --- | --- |
| Add new column | `ALTER TABLE employees ADD COLUMN phone VARCHAR(15);` |
| Modify column type | `ALTER TABLE employees MODIFY COLUMN salary DECIMAL(12,2);` |
| Drop column | `ALTER TABLE employees DROP COLUMN phone;` |
| Rename table | `RENAME TABLE employees TO staff;` |

:::quiz database-alter-1
What does `ALTER TABLE employees ADD COLUMN phone VARCHAR(15)` do?

- [ ] Deletes the phone column
- [ ] Modifies the phone column
- [x] Adds a new column named phone to the employees table
- [ ] Renames the table

`ALTER TABLE ... ADD COLUMN` adds a new column to an existing table. The new column will be added with the specified data type and will be NULL for existing rows unless you specify a default value.
:::

### Table Information: `SHOW`

| Task | Syntax |
| --- | --- |
| Show all tables | `SHOW TABLES;` |
| Show table structure | `SHOW CREATE TABLE employees;` |
| Show table status | `SHOW TABLE STATUS LIKE 'employees';` |
| Count rows in table | `SELECT COUNT(*) FROM employees;` |

## Data Manipulation & CRUD Operations

### Insert Data: `INSERT INTO`

| Task | Syntax |
| --- | --- |
| Add new records to your tables. | `INSERT INTO users (id, name) VALUES (1, 'Ada');` |

```sql
-- Insert single record
INSERT INTO employees (name, email, salary, hire_date,
department)
VALUES ('John Doe', 'john@company.com', 75000.00,
'2024-01-15', 'Engineering');
-- Insert multiple records
INSERT INTO employees (name, email, salary,
department) VALUES
('Jane Smith', 'jane@company.com', 80000.00,
'Marketing'),
('Bob Johnson', 'bob@company.com', 65000.00, 'Sales');
-- Insert from another table
INSERT INTO backup_employees
SELECT * FROM employees WHERE department =
'Engineering';
```

### Update Data: `UPDATE`

| Task | Syntax |
| --- | --- |
| Update single record | `UPDATE employees SET salary = 85000.00, department = 'Senior Engineering' WHERE id = 1;` |
| Update with JOIN | `UPDATE employees e JOIN departments d ON e.department = d.name SET e.salary = e.salary + d.bonus;` |

```sql
-- Update single record
UPDATE employees
SET salary = 85000.00, department = 'Senior Engineering'
WHERE id = 1;
-- Update multiple records
UPDATE employees
SET salary = salary * 1.05
WHERE hire_date < '2024-01-01';
-- Update with JOIN
UPDATE employees e
JOIN departments d ON e.department = d.name
SET e.salary = e.salary + d.bonus;
```

### Delete Data: `DELETE FROM`

| Task | Syntax |
| --- | --- |
| Delete specific records | `DELETE FROM employees WHERE department = 'Temporary';` |
| Truncate table (faster for all records) | `TRUNCATE TABLE temp_employees;` |

```sql
-- Delete specific records
DELETE FROM employees
WHERE department = 'Temporary';
-- Delete with conditions
DELETE FROM employees
WHERE hire_date < '2020-01-01' AND salary < 50000;
-- Truncate table (faster for all records)
TRUNCATE TABLE temp_employees;
```

### Replace Data: `REPLACE INTO`

| Task | Syntax |
| --- | --- |
| Insert or update records based on primary key. | `REPLACE INTO users (id, name) VALUES (1, 'Ada');` |

```sql
-- Replace record (insert or update)
REPLACE INTO employees (id, name, email, salary)
VALUES (1, 'John Doe Updated',
'john.new@company.com', 90000);
-- On duplicate key update
INSERT INTO employees (id, name, salary)
VALUES (1, 'John Doe', 85000)
ON DUPLICATE KEY UPDATE salary = VALUES(salary);
```

## Data Querying & Selection

### Basic SELECT: `SELECT`

<!-- quick: SELECT id, name FROM users; -->

| Task | Syntax |
| --- | --- |
| Select all columns | `SELECT * FROM employees;` |
| Select specific columns | `SELECT name, email, salary FROM employees;` |
| Select with alias | `SELECT name AS employee_name, salary AS annual_salary FROM employees;` |
| Select distinct values | `SELECT DISTINCT department FROM employees;` |

### Filtering Data: `WHERE`

<!-- quick: SELECT * FROM users WHERE id = 1; -->

| Task | Syntax |
| --- | --- |
| Basic conditions | `SELECT * FROM employees WHERE salary > 70000;` |
| Multiple conditions | `SELECT * FROM employees WHERE department = 'Engineering' AND salary > 75000;` |
| Pattern matching | `SELECT * FROM employees WHERE name LIKE 'John%';` |
| Range queries | `SELECT * FROM employees WHERE hire_date BETWEEN '2023-01-01' AND '2023-12-31';` |

:::quiz database-where-1
What does `LIKE 'John%'` match in a WHERE clause?

- [ ] Only exact matches to "John"
- [ ] Values ending with "John"
- [x] Values starting with "John"
- [ ] Values containing "John" anywhere

The `%` wildcard in SQL matches any sequence of characters. `LIKE 'John%'` matches any value that starts with "John", such as "John", "Johnny", "Johnson", etc.
:::

### Sorting Data: `ORDER BY`

<!-- quick: SELECT * FROM users ORDER BY name; -->

| Task | Syntax |
| --- | --- |
| Sort by single column | `SELECT * FROM employees ORDER BY salary DESC;` |
| Sort by multiple columns | `SELECT * FROM employees ORDER BY department ASC, salary DESC;` |
| Sort with LIMIT | `SELECT * FROM employees ORDER BY hire_date DESC LIMIT 10;` |

### Limiting Results: `LIMIT`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| Task | Syntax |
| --- | --- |
| Limit number of results | `SELECT * FROM employees LIMIT 5;` |
| Pagination with OFFSET | `SELECT * FROM employees ORDER BY id LIMIT 10 OFFSET 20;` |
| Top N results | `SELECT * FROM employees ORDER BY salary DESC LIMIT 5;` |

## Advanced Querying

### Aggregate Functions: `COUNT`, `SUM`, `AVG`

<!-- quick: SELECT COUNT(*) FROM users; -->

| Task | Syntax |
| --- | --- |
| Count records | `SELECT COUNT(*) FROM employees;` |
| Sum and average | `SELECT SUM(salary) as total_payroll, AVG(salary) as avg_salary FROM employees;` |
| Group statistics | `SELECT department, COUNT(*) as employee_count, AVG(salary) as avg_salary FROM employees GROUP BY department;` |
| Having clause for group filtering | `SELECT department, COUNT(*) as count FROM employees GROUP BY department HAVING COUNT(*) > 5;` |

### Subqueries: Nested Queries

| Task | Syntax |
| --- | --- |
| Subquery in WHERE clause | `SELECT * FROM employees WHERE salary > (SELECT AVG(salary) FROM employees);` |
| Subquery with IN | `SELECT * FROM employees WHERE department IN ( SELECT name FROM departments WHERE budget > 100000 );` |

```sql
-- Subquery in WHERE clause
SELECT * FROM employees
WHERE salary > (SELECT AVG(salary) FROM employees);
-- Subquery with IN
SELECT * FROM employees
WHERE department IN (
    SELECT name FROM departments WHERE budget >
100000
);
-- Correlated subquery
SELECT * FROM employees e1
WHERE salary > (
    SELECT AVG(salary) FROM employees e2
    WHERE e2.department = e1.department
);
```

### Table Joins: `JOIN`

<!-- quick: SELECT u.name FROM users u JOIN orders o ON u.id = o.user_id; -->

| Task | Syntax |
| --- | --- |
| Inner join | `SELECT e.name, e.salary, d.department_name FROM employees e INNER JOIN departments d ON e.department = d.id;` |
| Left join | `SELECT e.name, d.department_name FROM employees e LEFT JOIN departments d ON e.department = d.id;` |

```sql
-- Inner join
SELECT e.name, e.salary, d.department_name
FROM employees e
INNER JOIN departments d ON e.department = d.id;
-- Left join
SELECT e.name, d.department_name
FROM employees e
LEFT JOIN departments d ON e.department = d.id;
-- Multiple joins
SELECT e.name, d.department_name, p.project_name
FROM employees e
LEFT JOIN departments d ON e.department = d.id
LEFT JOIN projects p ON e.id = p.employee_id;
```

### Window Functions: Advanced Analytics

| Task | Syntax |
| --- | --- |
| Row numbering | `SELECT name, salary, ROW_NUMBER() OVER (ORDER BY salary DESC) as rank FROM employees;` |
| Running totals | `SELECT name, salary, SUM(salary) OVER (ORDER BY hire_date) as running_total FROM employees;` |
| Partition by groups | `SELECT name, department, salary, AVG(salary) OVER (PARTITION BY department) as dept_avg FROM employees;` |

## Database Constraints & Integrity

### Primary Keys: `PRIMARY KEY`

| Task | Syntax |
| --- | --- |
| Single column primary key | `CREATE TABLE employees ( id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100) );` |
| Composite primary key | `CREATE TABLE order_items ( order_id INT, product_id INT, quantity INT, PRIMARY KEY (order_id, product_id) );` |

### Foreign Keys: `FOREIGN KEY`

| Task | Syntax |
| --- | --- |
| Maintain referential integrity between tables. | `FOREIGN KEY (user_id) REFERENCES users(id)` |

```sql
-- Add foreign key constraint
CREATE TABLE orders (
    id INT PRIMARY KEY,
    customer_id INT,
    FOREIGN KEY (customer_id) REFERENCES customers(id)
);
-- Add foreign key to existing table
ALTER TABLE employees
ADD CONSTRAINT fk_department
FOREIGN KEY (department_id) REFERENCES
departments(id);
```

### Unique Constraints: `UNIQUE`

| Task | Syntax |
| --- | --- |
| Unique constraint on single column | `ALTER TABLE employees ADD CONSTRAINT unique_email UNIQUE (email);` |
| Composite unique constraint | `ALTER TABLE employees ADD CONSTRAINT unique_name_dept UNIQUE (name, department);` |

### Check Constraints: `CHECK`

| Task | Syntax |
| --- | --- |
| Simple check constraint | `ALTER TABLE employees ADD CONSTRAINT check_salary CHECK (salary > 0);` |
| Complex check constraint | `ALTER TABLE employees ADD CONSTRAINT check_age CHECK (YEAR(CURDATE()) - YEAR(birth_date) >= 18);` |

## Database Performance & Optimization

### Indexes: `CREATE INDEX`

| Task | Syntax |
| --- | --- |
| Create index on single column | `CREATE INDEX idx_employee_name ON employees(name);` |
| Composite index | `CREATE INDEX idx_dept_salary ON employees(department, salary);` |
| Unique index | `CREATE UNIQUE INDEX idx_employee_email ON employees(email);` |
| Show table indexes | `SHOW INDEX FROM employees;` |

### Query Optimization: `EXPLAIN`

| Task | Syntax |
| --- | --- |
| Analyze query execution plan | `EXPLAIN SELECT * FROM employees WHERE salary > 75000;` |
| Detailed analysis | `EXPLAIN ANALYZE SELECT e.name, d.department_name FROM employees e JOIN departments d ON e.department = d.id;` |

### Performance Monitoring

| Task | Syntax |
| --- | --- |
| Show running processes | `SHOW PROCESSLIST;` |
| Show database status | `SHOW STATUS LIKE 'Slow_queries';` |
| Query cache information | `SHOW STATUS LIKE 'Qcache%';` |

### Database Maintenance

| Task | Syntax |
| --- | --- |
| Table optimization | `OPTIMIZE TABLE employees;` |
| Analyze table statistics | `ANALYZE TABLE employees;` |
| Check table integrity | `CHECK TABLE employees;` |
| Repair table if needed | `REPAIR TABLE employees;` |

## Data Import/Export

### Import Data: `LOAD DATA`

| Task | Syntax |
| --- | --- |
| Import data from external files into database tables. | `LOAD DATA LOCAL INFILE 'data.csv' INTO TABLE users FIELDS TERMINATED BY ',';` |

```sql
-- Import from CSV file
LOAD DATA INFILE 'employees.csv'
INTO TABLE employees
FIELDS TERMINATED BY ','
LINES TERMINATED BY '\n'
IGNORE 1 ROWS;
-- Import with column mapping
LOAD DATA INFILE 'data.csv'
INTO TABLE employees (name, email, salary);
```

### Export Data: `SELECT INTO`

| Task | Syntax |
| --- | --- |
| Export query results to external files. | `SELECT * FROM users INTO OUTFILE '/tmp/users.csv' FIELDS TERMINATED BY ',';` |

```sql
-- Export to CSV file
SELECT name, email, salary
INTO OUTFILE 'employee_export.csv'
FIELDS TERMINATED BY ','
LINES TERMINATED BY '\n'
FROM employees;
-- Export with mysqldump
mysqldump -u username -p --tab=/path/to/export
database_name table_name
```

### Data Migration: Between Databases

| Task | Syntax |
| --- | --- |
| Create table from existing structure | `CREATE TABLE employees_backup LIKE employees;` |
| Copy data between tables | `INSERT INTO employees_backup SELECT * FROM employees;` |
| Migrate with conditions | `INSERT INTO new_employees SELECT * FROM old_employees WHERE active = 1;` |

### Bulk Operations

| Task | Syntax |
| --- | --- |
| Handle large-scale data operations efficiently. | `INSERT INTO users (id, name) VALUES (1, 'Ada'), (2, 'Sam');` |

```sql
-- Bulk insert with INSERT IGNORE
INSERT IGNORE INTO employees (name, email) VALUES
('John Doe', 'john@email.com'),
('Jane Smith', 'jane@email.com');
-- Batch updates
UPDATE employees SET salary = salary * 1.1 WHERE
department = 'Sales';
```

## Database Security & Access Control

### User Management: `CREATE USER`

| Task | Syntax |
| --- | --- |
| Create user with password | `CREATE USER 'app_user'@'localhost' IDENTIFIED BY 'secure_password';` |
| Create user for specific host | `CREATE USER 'remote_user'@'192.168.1.%' IDENTIFIED BY 'password';` |
| Drop user | `DROP USER 'old_user'@'localhost';` |

### Permissions: `GRANT` & `REVOKE`

| Task | Syntax |
| --- | --- |
| Grant specific privileges | `GRANT SELECT, INSERT ON company_db.employees TO 'app_user'@'localhost';` |
| Grant all privileges | `GRANT ALL PRIVILEGES ON company_db.* TO 'admin_user'@'localhost';` |
| Revoke privileges | `REVOKE INSERT ON company_db.employees FROM 'app_user'@'localhost';` |
| Show user grants | `SHOW GRANTS FOR 'app_user'@'localhost';` |

### Database Roles

| Task | Syntax |
| --- | --- |
| Create role (MySQL 8.0+) | `CREATE ROLE 'app_read_role', 'app_write_role';` |
| Assign role to user | `GRANT 'app_read_role' TO 'readonly_user'@'localhost';` |

```sql
-- Create role (MySQL 8.0+)
CREATE ROLE 'app_read_role', 'app_write_role';
-- Grant privileges to role
GRANT SELECT ON company_db.* TO 'app_read_role';
GRANT INSERT, UPDATE, DELETE ON company_db.* TO
'app_write_role';
-- Assign role to user
GRANT 'app_read_role' TO 'readonly_user'@'localhost';
```

### SQL Injection Prevention

| Task | Syntax |
| --- | --- |
| Protect against common security vulnerabilities. | `SELECT * FROM users WHERE id = ?;` |

```sql
-- Use prepared statements (application level)
-- Bad: SELECT * FROM users WHERE id = ' + userInput
-- Good: Use parameterized queries
-- Validate input data types
-- Use stored procedures when possible
-- Apply principle of least privilege
```

## Database Installation & Setup

### MySQL Installation

| Task | Syntax |
| --- | --- |
| Popular open-source relational database. | `sudo apt install mysql-server` |

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install mysql-server
# Start MySQL service
sudo systemctl start mysql
sudo systemctl enable mysql
# Secure installation
sudo mysql_secure_installation
```

### PostgreSQL Installation

| Task | Syntax |
| --- | --- |
| Advanced open-source relational database. | `sudo apt install postgresql` |

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install postgresql
postgresql-contrib
# Switch to postgres user
sudo -u postgres psql
# Create database and user
CREATE DATABASE myapp;
CREATE USER myuser WITH
PASSWORD 'mypassword';
```

### SQLite Setup

| Task | Syntax |
| --- | --- |
| Install SQLite | `sudo apt install sqlite3` |
| Create database file | `sqlite3 mydatabase.db` |

```bash
# Install SQLite
sudo apt install sqlite3
# Create database file
sqlite3 mydatabase.db
# Basic SQLite commands
.help
.tables
.schema tablename
.quit
```

## Database Configuration & Tuning

### MySQL Configuration

| Task | Syntax |
| --- | --- |
| Key MySQL configuration parameters. | `SHOW VARIABLES LIKE 'max_connections';` |

```sql
-- my.cnf configuration file
[mysqld]
innodb_buffer_pool_size = 1G
max_connections = 200
query_cache_size = 64M
tmp_table_size = 64M
max_heap_table_size = 64M
-- Show current settings
SHOW VARIABLES LIKE 'innodb_buffer_pool_size';
SHOW STATUS LIKE 'Connections';
```

### Connection Management

| Task | Syntax |
| --- | --- |
| Show current connections | `SHOW PROCESSLIST;` |
| Kill specific connection | `KILL CONNECTION 123;` |

```sql
-- Show current connections
SHOW PROCESSLIST;
-- Kill specific connection
KILL CONNECTION 123;
-- Connection timeout settings
SET SESSION wait_timeout = 600;
SET SESSION interactive_timeout = 600;
```

### Backup Configuration

| Task | Syntax |
| --- | --- |
| Set up automated database backups. | `mysqldump --single-transaction -u root -p mydb > backup.sql` |

```bash
# Automated backup script
#!/bin/bash
DATE=$(date +%Y%m%d_%H%M%S)
mysqldump -u backup_user -p mydatabase >
backup_$DATE.sql
# Schedule with cron
0 2 * * * /path/to/backup_script.sh
```

### Monitoring & Logging

| Task | Syntax |
| --- | --- |
| Monitor database activity and performance. | `SHOW PROCESSLIST;` |

```sql
-- Point-in-time recovery setup
SET GLOBAL log_bin = ON;
-- Enable slow query log
SET GLOBAL slow_query_log = 'ON';
SET GLOBAL long_query_time = 2;
-- Show database size
SELECT
    table_schema AS 'Database',
    SUM(data_length + index_length) / 1024 / 1024 AS 'Size
(MB)'
FROM information_schema.tables
GROUP BY table_schema;
```

## SQL Best Practices

### Query Writing Best Practices

| Task | Syntax |
| --- | --- |
| Use meaningful table aliases | `SELECT e.name, d.department_name FROM employees e JOIN departments d ON e.dept_id = d.id;` |
| Specify column names instead of SELECT * | `SELECT name, email, salary FROM employees;` |

```sql
-- Use meaningful table aliases
SELECT e.name, d.department_name
FROM employees e
JOIN departments d ON e.dept_id = d.id;
-- Specify column names instead of SELECT *
SELECT name, email, salary FROM employees;
-- Use appropriate data types
CREATE TABLE products (
    id INT PRIMARY KEY,
    price DECIMAL(10,2) NOT NULL,
    created_at TIMESTAMP DEFAULT
CURRENT_TIMESTAMP
);
```

### Performance Optimization Tips

| Task | Syntax |
| --- | --- |
| Use indexes on frequently queried columns | `CREATE INDEX idx_employee_dept ON employees(department);` |
| Limit result sets when possible | `SELECT name FROM employees WHERE active = 1 LIMIT 100;` |
| Use EXISTS instead of IN for subqueries | `SELECT * FROM customers c WHERE EXISTS (SELECT 1 FROM orders o WHERE o.customer_id = c.id);` |

## Relevant Links

- [MySQL Cheat Sheet](./mysql.md)
- [PostgreSQL Cheat Sheet](./postgresql.md)
- [SQLite Cheat Sheet](./sqlite.md)
- [MongoDB Cheat Sheet](./mongodb.md)
- [Redis Cheat Sheet](./redis.md)
- [Python Cheat Sheet](https://labex.io/pythoncheatsheet/)
- [JavaScript Cheat Sheet](./javascript.md)
- [DevOps Cheat Sheet](./devops.md)
