---
reference: syntax
title: 'Шпаргалка по командам SQL | LabEx'
description: 'Шпаргалка по командам SQL для работы с базами данных. Быстрый справочник по CREATE, SELECT, INSERT, UPDATE, DELETE, JOIN, GROUP BY, индексам, транзакциям, пользователям, резервным копиям и лучшим практикам SQL.'
pdfUrl: '/cheatsheets/pdf/database-cheatsheet.pdf'
---

# Шпаргалка по командам SQL

> [Практикуйте команды SQL в лабораториях](https://labex.io/ru/learn/database)
>
> Используйте эту шпаргалку по командам SQL как практический справочник по созданию баз, проектированию таблиц, запросам, JOIN, агрегациям, индексам, транзакциям, правам пользователей, резервному копированию и оптимизации запросов.

## Создание и управление базами данных

### Создать базу данных: `CREATE DATABASE`

| Действие | Синтаксис |
| --- | --- |
| Создать новую базу данных | `CREATE DATABASE company_db;` |
| Создать базу данных с набором символов | `CREATE DATABASE company_db CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;` |
| Использовать базу данных | `USE company_db;` |

:::quiz database-create-1
Что делает команда `CREATE DATABASE company_db`?

- [x] Создает новую пустую базу данных с именем company_db
- [ ] Создает таблицу в базе данных
- [ ] Удаляет базу данных
- [ ] Создает резервную копию базы данных

`CREATE DATABASE` создает новую пустую базу данных. После создания необходимо использовать `USE` для ее выбора, а затем создавать в ней таблицы.
:::

### Показать базы данных: `SHOW DATABASES`

| Действие | Синтаксис |
| --- | --- |
| Вывести список всех баз данных | `SHOW DATABASES;` |
| Показать информацию о базе данных | `SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA;` |
| Показать текущую базу данных | `SELECT DATABASE();` |

### Удалить базу данных: `DROP DATABASE`

| Действие | Синтаксис |
| --- | --- |
| Удалить базу данных (будьте осторожны!) | `DROP DATABASE old_company_db;` |
| Удалить базу данных, если она существует | `DROP DATABASE IF EXISTS old_company_db;` |

### Резервное копирование базы данных: `mysqldump`

| Действие | Синтаксис |
| --- | --- |
| Создайте резервные копии вашей базы данных. | `mysqldump -u root -p mydb > backup.sql` |

```sql
-- Резервное копирование через командную строку
mysqldump -u username -p database_name > backup.sql
-- Восстановление из резервной копии
mysql -u username -p database_name < backup.sql
```

### Пользователи базы данных: `CREATE USER`

| Действие | Синтаксис |
| --- | --- |
| Создать нового пользователя | `CREATE USER 'newuser'@'localhost' IDENTIFIED BY 'password';` |
| Предоставить привилегии | `GRANT SELECT, INSERT ON company_db.* TO 'newuser'@'localhost';` |
| Показать привилегии пользователя | `SHOW GRANTS FOR 'newuser'@'localhost';` |

### Информация о базе данных: `INFORMATION_SCHEMA`

| Действие | Синтаксис |
| --- | --- |
| Показать все таблицы | `SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = 'company_db';` |
| Показать столбцы таблицы | `DESCRIBE employees;` |

## Структура и информация о таблицах

### Создать таблицу: `CREATE TABLE`

| Действие | Синтаксис |
| --- | --- |
| Определите новые таблицы со столбцами и типами данных. | `CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(80));` |

```sql
-- Создание базовой таблицы
CREATE TABLE employees (
    id INT AUTO_INCREMENT PRIMARY
KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) UNIQUE,
    salary DECIMAL(10,2),
    hire_date DATE,
    department VARCHAR(50)
);
-- Показать структуру таблицы
DESCRIBE employees;
SHOW COLUMNS FROM employees;
```

### Изменить таблицу: `ALTER TABLE`

| Действие | Синтаксис |
| --- | --- |
| Добавить новый столбец | `ALTER TABLE employees ADD COLUMN phone VARCHAR(15);` |
| Изменить тип столбца | `ALTER TABLE employees MODIFY COLUMN salary DECIMAL(12,2);` |
| Удалить столбец | `ALTER TABLE employees DROP COLUMN phone;` |
| Переименовать таблицу | `RENAME TABLE employees TO staff;` |

:::quiz database-alter-1
Что делает команда `ALTER TABLE employees ADD COLUMN phone VARCHAR(15)`?

- [ ] Удаляет столбец phone
- [ ] Изменяет столбец phone
- [x] Добавляет новый столбец с именем phone в таблицу employees
- [ ] Переименовывает таблицу

`ALTER TABLE ... ADD COLUMN` добавляет новый столбец в существующую таблицу. Новый столбец будет добавлен с указанным типом данных и будет иметь значение NULL для существующих строк, если не указано значение по умолчанию.
:::

### Информация о таблице: `SHOW`

| Действие | Синтаксис |
| --- | --- |
| Показать все таблицы | `SHOW TABLES;` |
| Показать структуру таблицы | `SHOW CREATE TABLE employees;` |
| Показать статус таблицы | `SHOW TABLE STATUS LIKE 'employees';` |
| Подсчитать строки в таблице | `SELECT COUNT(*) FROM employees;` |

## Манипулирование данными и операции CRUD

### Вставить данные: `INSERT INTO`

| Действие | Синтаксис |
| --- | --- |
| Добавьте новые записи в ваши таблицы. | `INSERT INTO users (id, name) VALUES (1, 'Ada');` |

```sql
-- Вставить одну запись
INSERT INTO employees (name, email, salary, hire_date,
department)
VALUES ('John Doe', 'john@company.com', 75000.00,
'2024-01-15', 'Engineering');
-- Вставить несколько записей
INSERT INTO employees (name, email, salary,
department) VALUES
('Jane Smith', 'jane@company.com', 80000.00,
'Marketing'),
('Bob Johnson', 'bob@company.com', 65000.00, 'Sales');
-- Вставить из другой таблицы
INSERT INTO backup_employees
SELECT * FROM employees WHERE department =
'Engineering';
```

### Обновить данные: `UPDATE`

| Действие | Синтаксис |
| --- | --- |
| Обновить одну запись | `UPDATE employees SET salary = 85000.00, department = 'Senior Engineering' WHERE id = 1;` |
| Обновить с помощью JOIN | `UPDATE employees e JOIN departments d ON e.department = d.name SET e.salary = e.salary + d.bonus;` |

```sql
-- Обновить одну запись
UPDATE employees
SET salary = 85000.00, department = 'Senior Engineering'
WHERE id = 1;
-- Обновить несколько записей
UPDATE employees
SET salary = salary * 1.05
WHERE hire_date < '2024-01-01';
-- Обновить с помощью JOIN
UPDATE employees e
JOIN departments d ON e.department = d.name
SET e.salary = e.salary + d.bonus;
```

### Удалить данные: `DELETE FROM`

| Действие | Синтаксис |
| --- | --- |
| Удалить определенные записи | `DELETE FROM employees WHERE department = 'Temporary';` |
| Очистить таблицу (быстрее для всех записей) | `TRUNCATE TABLE temp_employees;` |

```sql
-- Удалить определенные записи
DELETE FROM employees
WHERE department = 'Temporary';
-- Удалить с условиями
DELETE FROM employees
WHERE hire_date < '2020-01-01' AND salary < 50000;
-- Очистить таблицу (быстрее для всех записей)
TRUNCATE TABLE temp_employees;
```

### Заменить данные: `REPLACE INTO`

| Действие | Синтаксис |
| --- | --- |
| Вставить или обновить записи на основе первичного ключа. | `REPLACE INTO users (id, name) VALUES (1, 'Ada');` |

```sql
-- Заменить запись (вставить или обновить)
REPLACE INTO employees (id, name, email, salary)
VALUES (1, 'John Doe Updated',
'john.new@company.com', 90000);
-- При дублировании ключа обновить
INSERT INTO employees (id, name, salary)
VALUES (1, 'John Doe', 85000)
ON DUPLICATE KEY UPDATE salary = VALUES(salary);
```

## Запросы и выборка данных

### Базовый SELECT: `SELECT`

<!-- quick: SELECT id, name FROM users; -->

| Действие | Синтаксис |
| --- | --- |
| Выбрать все столбцы | `SELECT * FROM employees;` |
| Выбрать определенные столбцы | `SELECT name, email, salary FROM employees;` |
| Выбрать с псевдонимом | `SELECT name AS employee_name, salary AS annual_salary FROM employees;` |
| Выбрать уникальные значения | `SELECT DISTINCT department FROM employees;` |

### Фильтрация данных: `WHERE`

<!-- quick: SELECT * FROM users WHERE id = 1; -->

| Действие | Синтаксис |
| --- | --- |
| Базовые условия | `SELECT * FROM employees WHERE salary > 70000;` |
| Несколько условий | `SELECT * FROM employees WHERE department = 'Engineering' AND salary > 75000;` |
| Сопоставление с шаблоном | `SELECT * FROM employees WHERE name LIKE 'John%';` |
| Диапазонные запросы | `SELECT * FROM employees WHERE hire_date BETWEEN '2023-01-01' AND '2023-12-31';` |

:::quiz database-where-1
Что соответствует `LIKE 'John%'` в предложении WHERE?

- [ ] Только точные совпадения с "John"
- [ ] Значения, оканчивающиеся на "John"
- [x] Значения, начинающиеся с "John"
- [ ] Значения, содержащие "John" где-либо

Символ подстановки `%` в SQL соответствует любой последовательности символов. `LIKE 'John%'` соответствует любому значению, начинающемуся с "John", например, "John", "Johnny", "Johnson" и т. д.
:::

### Сортировка данных: `ORDER BY`

<!-- quick: SELECT * FROM users ORDER BY name; -->

| Действие | Синтаксис |
| --- | --- |
| Сортировка по одному столбцу | `SELECT * FROM employees ORDER BY salary DESC;` |
| Сортировка по нескольким столбцам | `SELECT * FROM employees ORDER BY department ASC, salary DESC;` |
| Сортировка с LIMIT | `SELECT * FROM employees ORDER BY hire_date DESC LIMIT 10;` |

### Ограничение результатов: `LIMIT`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| Действие | Синтаксис |
| --- | --- |
| Ограничить количество результатов | `SELECT * FROM employees LIMIT 5;` |
| Пагинация с OFFSET | `SELECT * FROM employees ORDER BY id LIMIT 10 OFFSET 20;` |
| Топ N результатов | `SELECT * FROM employees ORDER BY salary DESC LIMIT 5;` |

## Расширенные запросы

### Агрегатные функции: `COUNT`, `SUM`, `AVG`

<!-- quick: SELECT COUNT(*) FROM users; -->

| Действие | Синтаксис |
| --- | --- |
| Подсчет записей | `SELECT COUNT(*) FROM employees;` |
| Сумма и среднее | `SELECT SUM(salary) as total_payroll, AVG(salary) as avg_salary FROM employees;` |
| Статистика по группам | `SELECT department, COUNT(*) as employee_count, AVG(salary) as avg_salary FROM employees GROUP BY department;` |
| Предложение HAVING для фильтрации групп | `SELECT department, COUNT(*) as count FROM employees GROUP BY department HAVING COUNT(*) > 5;` |

### Подзапросы: Вложенные запросы

| Действие | Синтаксис |
| --- | --- |
| Подзапрос в предложении WHERE | `SELECT * FROM employees WHERE salary > (SELECT AVG(salary) FROM employees);` |
| Подзапрос с IN | `SELECT * FROM employees WHERE department IN ( SELECT name FROM departments WHERE budget > 100000 );` |

```sql
-- Подзапрос в предложении WHERE
SELECT * FROM employees
WHERE salary > (SELECT AVG(salary) FROM employees);
-- Подзапрос с IN
SELECT * FROM employees
WHERE department IN (
    SELECT name FROM departments WHERE budget >
100000
);
-- Коррелированный подзапрос
SELECT * FROM employees e1
WHERE salary > (
    SELECT AVG(salary) FROM employees e2
    WHERE e2.department = e1.department
);
```

### Объединение таблиц: `JOIN`

<!-- quick: SELECT u.name FROM users u JOIN orders o ON u.id = o.user_id; -->

| Действие | Синтаксис |
| --- | --- |
| Внутреннее соединение (INNER JOIN) | `SELECT e.name, e.salary, d.department_name FROM employees e INNER JOIN departments d ON e.department = d.id;` |
| Левое соединение (LEFT JOIN) | `SELECT e.name, d.department_name FROM employees e LEFT JOIN departments d ON e.department = d.id;` |

```sql
-- Внутреннее соединение (INNER JOIN)
SELECT e.name, e.salary, d.department_name
FROM employees e
INNER JOIN departments d ON e.department = d.id;
-- Левое соединение (LEFT JOIN)
SELECT e.name, d.department_name
FROM employees e
LEFT JOIN departments d ON e.department = d.id;
-- Несколько соединений
SELECT e.name, d.department_name, p.project_name
FROM employees e
LEFT JOIN departments d ON e.department = d.id
LEFT JOIN projects p ON e.id = p.employee_id;
```

### Оконные функции: Расширенная аналитика

| Действие | Синтаксис |
| --- | --- |
| Нумерация строк | `SELECT name, salary, ROW_NUMBER() OVER (ORDER BY salary DESC) as rank FROM employees;` |
| Накопительные суммы | `SELECT name, salary, SUM(salary) OVER (ORDER BY hire_date) as running_total FROM employees;` |
| Разделение по группам | `SELECT name, department, salary, AVG(salary) OVER (PARTITION BY department) as dept_avg FROM employees;` |

## Ограничения и целостность базы данных

### Первичные ключи: `PRIMARY KEY`

| Действие | Синтаксис |
| --- | --- |
| Первичный ключ из одного столбца | `CREATE TABLE employees ( id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100) );` |
| Составной первичный ключ | `CREATE TABLE order_items ( order_id INT, product_id INT, quantity INT, PRIMARY KEY (order_id, product_id) );` |

### Внешние ключи: `FOREIGN KEY`

| Действие | Синтаксис |
| --- | --- |
| Поддержание ссылочной целостности между таблицами. | `FOREIGN KEY (user_id) REFERENCES users(id)` |

```sql
-- Добавить ограничение внешнего ключа
CREATE TABLE orders (
    id INT PRIMARY KEY,
    customer_id INT,
    FOREIGN KEY (customer_id) REFERENCES customers(id)
);
-- Добавить внешний ключ к существующей таблице
ALTER TABLE employees
ADD CONSTRAINT fk_department
FOREIGN KEY (department_id) REFERENCES
departments(id);
```

### Уникальные ограничения: `UNIQUE`

| Действие | Синтаксис |
| --- | --- |
| Уникальное ограничение для одного столбца | `ALTER TABLE employees ADD CONSTRAINT unique_email UNIQUE (email);` |
| Составное уникальное ограничение | `ALTER TABLE employees ADD CONSTRAINT unique_name_dept UNIQUE (name, department);` |

### Ограничения проверки: `CHECK`

| Действие | Синтаксис |
| --- | --- |
| Простое ограничение проверки | `ALTER TABLE employees ADD CONSTRAINT check_salary CHECK (salary > 0);` |
| Сложное ограничение проверки | `ALTER TABLE employees ADD CONSTRAINT check_age CHECK (YEAR(CURDATE()) - YEAR(birth_date) >= 18);` |

## Производительность и оптимизация базы данных

### Индексы: `CREATE INDEX`

| Действие | Синтаксис |
| --- | --- |
| Создать индекс по одному столбцу | `CREATE INDEX idx_employee_name ON employees(name);` |
| Составной индекс | `CREATE INDEX idx_dept_salary ON employees(department, salary);` |
| Уникальный индекс | `CREATE UNIQUE INDEX idx_employee_email ON employees(email);` |
| Показать индексы таблицы | `SHOW INDEX FROM employees;` |

### Оптимизация запросов: `EXPLAIN`

| Действие | Синтаксис |
| --- | --- |
| Анализ плана выполнения запроса | `EXPLAIN SELECT * FROM employees WHERE salary > 75000;` |
| Детальный анализ | `EXPLAIN ANALYZE SELECT e.name, d.department_name FROM employees e JOIN departments d ON e.department = d.id;` |

### Мониторинг производительности

| Действие | Синтаксис |
| --- | --- |
| Показать выполняющиеся процессы | `SHOW PROCESSLIST;` |
| Показать статус базы данных | `SHOW STATUS LIKE 'Slow_queries';` |
| Информация об индексе кэша запросов | `SHOW STATUS LIKE 'Qcache%';` |

### Обслуживание базы данных

| Действие | Синтаксис |
| --- | --- |
| Оптимизация таблицы | `OPTIMIZE TABLE employees;` |
| Анализ статистики таблицы | `ANALYZE TABLE employees;` |
| Проверка целостности таблицы | `CHECK TABLE employees;` |
| Восстановление таблицы при необходимости | `REPAIR TABLE employees;` |

## Импорт/Экспорт данных

### Импорт данных: `LOAD DATA`

| Действие | Синтаксис |
| --- | --- |
| Импорт данных из внешних файлов в таблицы базы данных. | `LOAD DATA LOCAL INFILE 'data.csv' INTO TABLE users FIELDS TERMINATED BY ',';` |

```sql
-- Импорт из CSV файла
LOAD DATA INFILE 'employees.csv'
INTO TABLE employees
FIELDS TERMINATED BY ','
LINES TERMINATED BY '\n'
IGNORE 1 ROWS;
-- Импорт с сопоставлением столбцов
LOAD DATA INFILE 'data.csv'
INTO TABLE employees (name, email, salary);
```

### Экспорт данных: `SELECT INTO`

| Действие | Синтаксис |
| --- | --- |
| Экспорт результатов запроса во внешние файлы. | `SELECT * FROM users INTO OUTFILE '/tmp/users.csv' FIELDS TERMINATED BY ',';` |

```sql
-- Экспорт в CSV файл
SELECT name, email, salary
INTO OUTFILE 'employee_export.csv'
FIELDS TERMINATED BY ','
LINES TERMINATED BY '\n'
FROM employees;
-- Экспорт с помощью mysqldump
mysqldump -u username -p --tab=/path/to/export
database_name table_name
```

### Миграция данных: Между базами данных

| Действие | Синтаксис |
| --- | --- |
| Создать таблицу по существующей структуре | `CREATE TABLE employees_backup LIKE employees;` |
| Скопировать данные между таблицами | `INSERT INTO employees_backup SELECT * FROM employees;` |
| Миграция с условиями | `INSERT INTO new_employees SELECT * FROM old_employees WHERE active = 1;` |

### Массовые операции

| Действие | Синтаксис |
| --- | --- |
| Эффективная обработка крупномасштабных операций с данными. | `INSERT INTO users (id, name) VALUES (1, 'Ada'), (2, 'Sam');` |

```sql
-- Массовая вставка с INSERT IGNORE
INSERT IGNORE INTO employees (name, email) VALUES
('John Doe', 'john@email.com'),
('Jane Smith', 'jane@email.com');
-- Пакетные обновления
UPDATE employees SET salary = salary * 1.1 WHERE
department = 'Sales';
```

## Безопасность базы данных и управление доступом

### Управление пользователями: `CREATE USER`

| Действие | Синтаксис |
| --- | --- |
| Создать пользователя с паролем | `CREATE USER 'app_user'@'localhost' IDENTIFIED BY 'secure_password';` |
| Создать пользователя для определенного хоста | `CREATE USER 'remote_user'@'192.168.1.%' IDENTIFIED BY 'password';` |
| Удалить пользователя | `DROP USER 'old_user'@'localhost';` |

### Разрешения: `GRANT` & `REVOKE`

| Действие | Синтаксис |
| --- | --- |
| Предоставить определенные привилегии | `GRANT SELECT, INSERT ON company_db.employees TO 'app_user'@'localhost';` |
| Предоставить все привилегии | `GRANT ALL PRIVILEGES ON company_db.* TO 'admin_user'@'localhost';` |
| Отозвать привилегии | `REVOKE INSERT ON company_db.employees FROM 'app_user'@'localhost';` |
| Показать права пользователя | `SHOW GRANTS FOR 'app_user'@'localhost';` |

### Роли базы данных

| Действие | Синтаксис |
| --- | --- |
| Создать роль (MySQL 8.0+) | `CREATE ROLE 'app_read_role', 'app_write_role';` |
| Назначить роль пользователю | `GRANT 'app_read_role' TO 'readonly_user'@'localhost';` |

```sql
-- Создать роль (MySQL 8.0+)
CREATE ROLE 'app_read_role', 'app_write_role';
-- Предоставить привилегии роли
GRANT SELECT ON company_db.* TO 'app_read_role';
GRANT INSERT, UPDATE, DELETE ON company_db.* TO
'app_write_role';
-- Назначить роль пользователю
GRANT 'app_read_role' TO 'readonly_user'@'localhost';
```

### Предотвращение SQL-инъекций

| Действие | Синтаксис |
| --- | --- |
| Защита от распространенных уязвимостей безопасности. | `SELECT * FROM users WHERE id = ?;` |

```sql
-- Использование подготовленных операторов (на уровне приложения)
-- Плохо: SELECT * FROM users WHERE id = ' + userInput
-- Хорошо: Использовать параметризованные запросы
-- Проверять типы вводимых данных
-- Использовать хранимые процедуры, когда это возможно
-- Применять принцип наименьших привилегий
```

## Установка и настройка базы данных

### Установка MySQL

| Действие | Синтаксис |
| --- | --- |
| Популярная реляционная база данных с открытым исходным кодом. | `sudo apt install mysql-server` |

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install mysql-server
# Запустить службу MySQL
sudo systemctl start mysql
sudo systemctl enable mysql
# Безопасная установка
sudo mysql_secure_installation
```

### Установка PostgreSQL

| Действие | Синтаксис |
| --- | --- |
| Передовая реляционная база данных с открытым исходным кодом. | `sudo apt install postgresql` |

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install postgresql
postgresql-contrib
# Переключиться на пользователя postgres
sudo -u postgres psql
# Создать базу данных и пользователя
CREATE DATABASE myapp;
CREATE USER myuser WITH
PASSWORD 'mypassword';
```

### Настройка SQLite

| Действие | Синтаксис |
| --- | --- |
| Установить SQLite | `sudo apt install sqlite3` |
| Создать файл базы данных | `sqlite3 mydatabase.db` |

```bash
# Установить SQLite
sudo apt install sqlite3
# Создать файл базы данных
sqlite3 mydatabase.db
# Базовые команды SQLite
.help
.tables
.schema tablename
.quit
```

## Конфигурация и настройка базы данных

### Конфигурация MySQL

| Действие | Синтаксис |
| --- | --- |
| Ключевые параметры конфигурации MySQL. | `SHOW VARIABLES LIKE 'max_connections';` |

```sql
-- Конфигурационный файл my.cnf
[mysqld]
innodb_buffer_pool_size = 1G
max_connections = 200
query_cache_size = 64M
tmp_table_size = 64M
max_heap_table_size = 64M
-- Показать текущие настройки
SHOW VARIABLES LIKE 'innodb_buffer_pool_size';
SHOW STATUS LIKE 'Connections';
```

### Управление соединениями

| Действие | Синтаксис |
| --- | --- |
| Показать текущие соединения | `SHOW PROCESSLIST;` |
| Завершить конкретное соединение | `KILL CONNECTION 123;` |

```sql
-- Показать текущие соединения
SHOW PROCESSLIST;
-- Завершить конкретное соединение
KILL CONNECTION 123;
-- Настройки таймаута соединения
SET SESSION wait_timeout = 600;
SET SESSION interactive_timeout = 600;
```

### Настройка резервного копирования

| Действие | Синтаксис |
| --- | --- |
| Настройка автоматического резервного копирования базы данных. | `mysqldump --single-transaction -u root -p mydb > backup.sql` |

```bash
# Скрипт автоматического резервного копирования
#!/bin/bash
DATE=$(date +%Y%m%d_%H%M%S)
mysqldump -u backup_user -p mydatabase >
backup_$DATE.sql
# Планирование с помощью cron
0 2 * * * /path/to/backup_script.sh
```

### Мониторинг и логирование

| Действие | Синтаксис |
| --- | --- |
| Мониторинг активности и производительности базы данных. | `SHOW PROCESSLIST;` |

```sql
-- Настройка восстановления на момент времени
SET GLOBAL log_bin = ON;
-- Включить лог медленных запросов
SET GLOBAL slow_query_log = 'ON';
SET GLOBAL long_query_time = 2;
-- Показать размер базы данных
SELECT
    table_schema AS 'Database',
    SUM(data_length + index_length) / 1024 / 1024 AS 'Size
(MB)'
FROM information_schema.tables
GROUP BY table_schema;
```

## Лучшие практики SQL

### Лучшие практики написания запросов

| Действие | Синтаксис |
| --- | --- |
| Использовать осмысленные псевдонимы таблиц | `SELECT e.name, d.department_name FROM employees e JOIN departments d ON e.dept_id = d.id;` |
| Указывать имена столбцов вместо SELECT * | `SELECT name, email, salary FROM employees;` |

```sql
-- Использовать осмысленные псевдонимы таблиц
SELECT e.name, d.department_name
FROM employees e
JOIN departments d ON e.dept_id = d.id;
-- Указывать имена столбцов вместо SELECT *
SELECT name, email, salary FROM employees;
-- Использовать подходящие типы данных
CREATE TABLE products (
    id INT PRIMARY KEY,
    price DECIMAL(10,2) NOT NULL,
    created_at TIMESTAMP DEFAULT
CURRENT_TIMESTAMP
);
```

### Советы по оптимизации производительности

| Действие | Синтаксис |
| --- | --- |
| Использовать индексы для часто запрашиваемых столбцов | `CREATE INDEX idx_employee_dept ON employees(department);` |
| Ограничивать наборы результатов, когда это возможно | `SELECT name FROM employees WHERE active = 1 LIMIT 100;` |
| Использовать EXISTS вместо IN для подзапросов | `SELECT * FROM customers c WHERE EXISTS (SELECT 1 FROM orders o WHERE o.customer_id = c.id);` |

## Соответствующие ссылки

- [Шпаргалка по MySQL](./mysql.md)
- [Шпаргалка по PostgreSQL](./postgresql.md)
- [Шпаргалка по SQLite](./sqlite.md)
- [Шпаргалка по MongoDB](./mongodb.md)
- [Шпаргалка по Redis](./redis.md)
- [Шпаргалка по Python](https://labex.io/pythoncheatsheet/ru)
- [Шпаргалка по JavaScript](./javascript.md)
- [Шпаргалка по DevOps](./devops.md)
