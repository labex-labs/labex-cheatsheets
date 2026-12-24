---
reference: syntax
title: 'Шпаргалка по MySQL | LabEx'
description: 'Изучите управление базами данных MySQL с помощью этой исчерпывающей шпаргалки. Краткий справочник по SQL-запросам, соединениям, индексам, транзакциям, хранимым процедурам и администрированию баз данных.'
pdfUrl: '/cheatsheets/pdf/mysql-cheatsheet.pdf'
---

# Шпаргалка по MySQL

> [Изучите MySQL с практическими лабораториями](https://labex.io/ru/learn/mysql)
>
> Изучите управление базами данных MySQL с помощью практических лабораторий и сценариев реального мира. LabEx предлагает комплексные курсы по MySQL, охватывающие основные операции SQL, администрирование баз данных, оптимизацию производительности и расширенные методы запросов. Освойте одну из самых популярных в мире реляционных систем баз данных.

## Подключение и управление базами данных

### Подключение к серверу: `mysql -u username -p`

| Действие | Синтаксис |
| --- | --- |
| Подключение с запросом имени пользователя и пароля | `mysql -u root -p` |
| Подключение к определенной базе данных | `mysql -u username -p database_name` |
| Подключение к удаленному серверу | `mysql -h hostname -u username -p` |
| Подключение с указанием порта | `mysql -h hostname -P 3306 -u username -p database_name` |

### Операции с базами данных: `CREATE` / `DROP` / `USE`

<!-- quick: SHOW DATABASES; -->

| Действие | Синтаксис |
| --- | --- |
| Создать новую базу данных | `CREATE DATABASE company_db;` |
| Показать все базы данных | `SHOW DATABASES;` |
| Выбрать базу данных для использования | `USE company_db;` |
| Удалить базу данных (удалить навсегда) | `DROP DATABASE old_database;` |

:::quiz mysql-database-1
Что делает команда `USE database_name`?

- [ ] Создает новую базу данных
- [ ] Удаляет базу данных
- [x] Выбирает базу данных для последующих операций
- [ ] Показывает все таблицы в базе данных

Команда `USE` выбирает базу данных, делая ее активной для всех последующих SQL-операторов. Это эквивалентно выбору базы данных при подключении с помощью `mysql -u user -p database_name`.
:::

### Экспорт данных: `mysqldump`

| Действие | Синтаксис |
| --- | --- |
| Экспорт всей базы данных | `mysqldump -u username -p database_name > backup.sql` |
| Экспорт отдельной таблицы | `mysqldump -u username -p database_name table_name > table_backup.sql` |
| Экспорт только структуры | `mysqldump -u username -p --no-data database_name > structure.sql` |
| Полное резервное копирование базы данных с процедурами и триггерами | `mysqldump -u username -p --routines --triggers database_name > backup.sql` |

### Импорт данных: `mysql < file.sql`

| Действие | Синтаксис |
| --- | --- |
| Импорт SQL-файла в базу данных MySQL. | `mysql -u root -p mydb < backup.sql` |

```bash
# Импорт SQL-файла в базу данных
mysql -u username -p database_name < backup.sql
# Импорт без указания базы данных (если она включена в файл)
mysql -u username -p < full_backup.sql
```

### Управление пользователями: `CREATE USER` / `GRANT`

| Действие | Синтаксис |
| --- | --- |
| Создать нового пользователя | `CREATE USER 'newuser'@'localhost' IDENTIFIED BY 'password';` |
| Предоставить все привилегии | `GRANT ALL PRIVILEGES ON database_name.* TO 'user'@'localhost';` |
| Предоставить определенные привилегии | `GRANT SELECT, INSERT, UPDATE ON table_name TO 'user'@'localhost';` |
| Применить изменения привилегий | `FLUSH PRIVILEGES;` |

### Показать информацию о сервере: `SHOW STATUS` / `SHOW VARIABLES`

<!-- quick: SELECT VERSION(); -->

| Действие | Синтаксис |
| --- | --- |
| Показать статус сервера | `SHOW STATUS;` |
| Показать переменные конфигурации | `SHOW VARIABLES;` |
| Показать текущие процессы | `SHOW PROCESSLIST;` |

## Структура и схема таблиц

### Создание таблицы: `CREATE TABLE`

| Действие | Синтаксис |
| --- | --- |
| Создание новых таблиц с указанием столбцов и типов данных. | `CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(80));` |

```sql
# Создать таблицу с различными типами данных
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    email VARCHAR(100) UNIQUE,
    age INT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

# Создать таблицу с внешним ключом
CREATE TABLE orders (
    order_id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
```

### Информация о таблице: `DESCRIBE` / `SHOW`

<!-- quick: DESCRIBE users; -->

| Действие | Синтаксис |
| --- | --- |
| Показать структуру таблицы | `DESCRIBE users;` |
| Альтернативный синтаксис | `SHOW COLUMNS FROM users;` |
| Показать все таблицы | `SHOW TABLES;` |
| Показать оператор CREATE для таблицы | `SHOW CREATE TABLE users;` |

### Изменение таблиц: `ALTER TABLE`

| Действие | Синтаксис |
| --- | --- |
| Добавить новый столбец | `ALTER TABLE users ADD COLUMN phone VARCHAR(20);` |
| Удалить столбец | `ALTER TABLE users DROP COLUMN age;` |
| Изменить тип столбца | `ALTER TABLE users MODIFY COLUMN username VARCHAR(100);` |
| Переименовать столбец | `ALTER TABLE users CHANGE old_name new_name VARCHAR(50);` |

## Манипулирование данными и CRUD операции

### Вставка данных: `INSERT INTO`

| Действие | Синтаксис |
| --- | --- |
| Вставить одну запись | `INSERT INTO users (username, email, age) VALUES ('john_doe', 'john@email.com', 25);` |
| Вставить из другой таблицы | `INSERT INTO users_backup SELECT * FROM users;` |

```sql
# Вставить одну запись
INSERT INTO users (username, email, age)
VALUES ('john_doe', 'john@email.com', 25);
# Вставить несколько записей
INSERT INTO users (username, email, age) VALUES
('alice', 'alice@email.com', 30),
('bob', 'bob@email.com', 28);
# Вставить из другой таблицы
INSERT INTO users_backup SELECT * FROM users;
```

:::quiz mysql-insert-1
Какой синтаксис правильный для вставки одной записи?

- [x] `INSERT INTO table_name (column1, column2) VALUES (value1, value2);`
- [ ] `INSERT table_name VALUES (value1, value2);`
- [ ] `ADD INTO table_name (column1, column2) VALUES (value1, value2);`
- [ ] `INSERT table_name (column1, column2) = (value1, value2);`

Правильный синтаксис: `INSERT INTO table_name (columns) VALUES (values)`. Ключевое слово `INTO` является обязательным, и необходимо указать как имена столбцов, так и соответствующие им значения.
:::

### Обновление данных: `UPDATE`

| Действие | Синтаксис |
| --- | --- |
| Обновить конкретную запись | `UPDATE users SET age = 26 WHERE username = 'john_doe';` |
| Обновить несколько столбцов | `UPDATE users SET age = 31, email = 'alice_new@email.com' WHERE username = 'alice';` |
| Обновить с расчетом | `UPDATE products SET price = price * 1.1 WHERE category = 'electronics';` |

### Удаление данных: `DELETE` / `TRUNCATE`

| Действие | Синтаксис |
| --- | --- |
| Удалить все записи (сохранить структуру) | `DELETE FROM users;` |
| Удалить все записи (быстрее, сбрасывает AUTO_INCREMENT) | `TRUNCATE TABLE users;` |
| Удалить с JOIN | `DELETE u FROM users u JOIN inactive_accounts i ON u.id = i.user_id;` |

```sql
# Удалить конкретные записи
DELETE FROM users WHERE age < 18;
# Удалить все записи (сохранить структуру)
DELETE FROM users;
# Удалить все записи (быстрее, сбрасывает AUTO_INCREMENT)
TRUNCATE TABLE users;
# Удалить с JOIN
DELETE u FROM users u
JOIN inactive_accounts i ON u.id = i.user_id;
```

### Замена данных: `REPLACE` / `INSERT ... ON DUPLICATE KEY`

| Действие | Синтаксис |
| --- | --- |
| Обработка ситуаций с дублированием ключей при вставке. | `REPLACE INTO users (id, name) VALUES (1, 'Ada');` |

```sql
# Заменить существующую или вставить новую
REPLACE INTO users (id, username, email)
VALUES (1, 'updated_user', 'new@email.com');
# Вставить или обновить при дублировании ключа
INSERT INTO users (username, email)
VALUES ('john', 'john@email.com')
ON DUPLICATE KEY UPDATE email = VALUES(email);
```

## Запросы данных и выборка

### Базовый SELECT: `SELECT * FROM`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| Действие | Синтаксис |
| --- | --- |
| Выбрать все столбцы | `SELECT * FROM users;` |
| Выбрать определенные столбцы | `SELECT username, email FROM users;` |
| Выбрать с условием WHERE | `SELECT * FROM users WHERE age > 25;` |
| Выбрать с несколькими условиями | `SELECT * FROM users WHERE age > 20 AND email LIKE '%gmail.com';` |

:::quiz mysql-select-1
Что возвращает `SELECT * FROM users`?

- [ ] Только первую строку из таблицы users
- [ ] Только столбец username
- [ ] Структуру таблицы
- [x] Все столбцы и все строки из таблицы users

Символ `*` выбирает все столбцы, а без условия WHERE возвращаются все строки. Это полезно для просмотра всех данных, но следует использовать с осторожностью для больших таблиц.
:::

### Сортировка и ограничение: `ORDER BY` / `LIMIT`

| Действие | Синтаксис |
| --- | --- |
| Сортировать результаты | `SELECT * FROM users ORDER BY age DESC;` |
| Сортировать по нескольким столбцам | `SELECT * FROM users ORDER BY age DESC, username ASC;` |
| Ограничить результаты | `SELECT * FROM users LIMIT 10;` |
| Пагинация (пропустить первые 10, взять следующие 10) | `SELECT * FROM users LIMIT 10 OFFSET 10;` |

### Фильтрация: `WHERE` / `LIKE` / `IN`

| Действие | Синтаксис |
| --- | --- |
| Сопоставление с шаблоном | `SELECT * FROM users WHERE username LIKE 'john%';` |
| Несколько значений | `SELECT * FROM users WHERE age IN (25, 30, 35);` |
| Фильтрация диапазона | `SELECT * FROM users WHERE age BETWEEN 20 AND 30;` |
| Проверка на NULL | `SELECT * FROM users WHERE email IS NOT NULL;` |

### Группировка: `GROUP BY` / `HAVING`

<!-- quick: SELECT city, COUNT(*) FROM users GROUP BY city; -->

| Действие | Синтаксис |
| --- | --- |
| Группировка по столбцу | `SELECT age, COUNT(*) FROM users GROUP BY age;` |
| Группировка с условием по группам | `SELECT age, COUNT(*) as count FROM users GROUP BY age HAVING count > 1;` |
| Группировка по нескольким столбцам | `SELECT age, gender, COUNT(*) FROM users GROUP BY age, gender;` |

## Расширенные запросы

### Операции JOIN: `INNER` / `LEFT` / `RIGHT`

| Действие | Синтаксис |
| --- | --- |
| Внутреннее соединение (только совпадающие записи) | `SELECT u.username, o.order_date FROM users u INNER JOIN orders o ON u.id = o.user_id;` |
| Левое соединение (все пользователи, совпадающие заказы) | `SELECT u.username, o.order_date FROM users u LEFT JOIN orders o ON u.id = o.user_id;` |

```sql
# Внутреннее соединение (только совпадающие записи)
SELECT u.username, o.order_date
FROM users u
INNER JOIN orders o ON u.id = o.user_id;
# Левое соединение (все пользователи, совпадающие заказы)
SELECT u.username, o.order_date
FROM users u
LEFT JOIN orders o ON u.id = o.user_id;
# Множественные соединения
SELECT u.username, o.order_date, p.product_name
FROM users u
JOIN orders o ON u.id = o.user_id
JOIN products p ON o.product_id = p.id;
```

:::quiz mysql-join-1
В чем разница между INNER JOIN и LEFT JOIN?

- [ ] Разницы нет
- [x] INNER JOIN возвращает только совпадающие строки, LEFT JOIN возвращает все строки из левой таблицы
- [ ] INNER JOIN работает быстрее
- [ ] LEFT JOIN работает только с двумя таблицами

INNER JOIN возвращает только строки, имеющие совпадения в обеих таблицах. LEFT JOIN возвращает все строки из левой таблицы и совпадающие строки из правой таблицы, с NULL значениями для несовпадающих строк правой таблицы.
:::

### Подзапросы: `SELECT` внутри `SELECT`

| Действие | Синтаксис |
| --- | --- |
| Подзапрос в предложении WHERE | `SELECT * FROM users WHERE id IN (SELECT user_id FROM orders WHERE total > 100);` |
| Коррелированный подзапрос | `SELECT username FROM users u1 WHERE age > (SELECT AVG(age) FROM users u2);` |
| Подзапрос в SELECT | `SELECT username, (SELECT COUNT(*) FROM orders WHERE user_id = users.id) as order_count FROM users;` |

### Агрегатные функции: `COUNT` / `SUM` / `AVG`

| Действие | Синтаксис |
| --- | --- |
| Агрегация с группировкой | `SELECT department, AVG(salary) FROM employees GROUP BY department;` |
| Множественные агрегаты | `SELECT COUNT(*) as total_users, AVG(age) as avg_age, MAX(created_at) as latest_signup FROM users;` |

```sql
# Базовые агрегаты
SELECT COUNT(*) FROM users;
SELECT AVG(age), MIN(age), MAX(age) FROM users;
SELECT SUM(total) FROM orders;
# Агрегация с группировкой
SELECT department, AVG(salary)
FROM employees GROUP BY department;
# Множественные агрегаты
SELECT
    COUNT(*) as total_users,
    AVG(age) as avg_age,
    MAX(created_at) as latest_signup
FROM users;
```

### Оконные функции: `OVER` / `PARTITION BY`

| Действие | Синтаксис |
| --- | --- |
| Функции ранжирования | `SELECT username, age, RANK() OVER (ORDER BY age DESC) as age_rank FROM users;` |
| Разделение по группам | `SELECT username, department, salary, AVG(salary) OVER (PARTITION BY department) as dept_avg FROM employees;` |
| Накопительные итоги | `SELECT order_date, total, SUM(total) OVER (ORDER BY order_date) as running_total FROM orders;` |

## Индексы и производительность

### Создание индексов: `CREATE INDEX`

| Действие | Синтаксис |
| --- | --- |
| Создать обычный индекс | `CREATE INDEX idx_username ON users(username);` |
| Создать составной индекс | `CREATE INDEX idx_user_age ON users(username, age);` |
| Создать уникальный индекс | `CREATE UNIQUE INDEX idx_email ON users(email);` |
| Показать индексы таблицы | `SHOW INDEXES FROM users;` |

### Анализ запросов: `EXPLAIN`

<!-- quick: EXPLAIN SELECT * FROM users WHERE id = 1; -->

| Действие | Синтаксис |
| --- | --- |
| Показать план выполнения запроса | `EXPLAIN SELECT * FROM users WHERE age > 25;` |
| Детальный анализ | `EXPLAIN FORMAT=JSON SELECT u.*, o.total FROM users u JOIN orders o ON u.id = o.user_id;` |

```sql
# Показать план выполнения запроса
EXPLAIN SELECT * FROM users WHERE age > 25;
# Детальный анализ
EXPLAIN FORMAT=JSON SELECT u.*, o.total
FROM users u JOIN orders o ON u.id = o.user_id;
# Показать производительность запроса
SHOW PROFILES;
SET profiling = 1;
```

### Оптимизация запросов: Лучшие практики

| Действие | Синтаксис |
| --- | --- |
| Использовать конкретные столбцы вместо * | `SELECT username, email FROM users WHERE id = 1;` |
| Использовать LIMIT для больших наборов данных | `SELECT * FROM logs ORDER BY created_at DESC LIMIT 1000;` |
| Использовать правильные условия WHERE | `SELECT * FROM orders WHERE user_id = 123 AND status = 'pending';` |

```sql
# Использовать конкретные столбцы вместо *
SELECT username, email FROM users WHERE id = 1;
# Использовать LIMIT для больших наборов данных
SELECT * FROM logs ORDER BY created_at DESC LIMIT 1000;
# Использовать правильные условия WHERE
SELECT * FROM orders WHERE user_id = 123 AND status = 'pending';
-- Использовать покрывающие индексы, когда это возможно
```

### Обслуживание таблиц: `OPTIMIZE` / `ANALYZE`

| Действие | Синтаксис |
| --- | --- |
| Оптимизировать хранение таблицы | `OPTIMIZE TABLE users;` |
| Обновить статистику таблицы | `ANALYZE TABLE users;` |
| Проверить целостность таблицы | `CHECK TABLE users;` |
| Восстановить таблицу при необходимости | `REPAIR TABLE users;` |

## Импорт/Экспорт данных

### Загрузка данных: `LOAD DATA INFILE`

| Действие | Синтаксис |
| --- | --- |
| Импорт данных из CSV и текстовых файлов. | `LOAD DATA LOCAL INFILE 'data.csv' INTO TABLE users FIELDS TERMINATED BY ',';` |

```sql
# Загрузить CSV-файл
LOAD DATA INFILE '/path/to/data.csv'
INTO TABLE users
FIELDS TERMINATED BY ','
ENCLOSED BY '"'
LINES TERMINATED BY '\n'
IGNORE 1 ROWS;
# Загрузить с указанием столбцов
LOAD DATA INFILE '/path/to/data.csv'
INTO TABLE users (username, email, age);
```

### Экспорт данных: `SELECT INTO OUTFILE`

| Действие | Синтаксис |
| --- | --- |
| Экспорт результатов запроса в файлы. | `SELECT * FROM users INTO OUTFILE '/tmp/users.csv' FIELDS TERMINATED BY ',';` |

```sql
# Экспорт в CSV-файл
SELECT username, email, age
FROM users
INTO OUTFILE '/path/to/export.csv'
FIELDS TERMINATED BY ','
ENCLOSED BY '"'
LINES TERMINATED BY '\n';
```

### Резервное копирование и восстановление: `mysqldump` / `mysql`

| Действие | Синтаксис |
| --- | --- |
| Резервное копирование конкретных таблиц | `mysqldump -u username -p database_name table1 table2 > tables_backup.sql` |
| Экспорт с удаленного сервера | `mysqldump -h remote_host -u username -p database_name > remote_backup.sql` |
| Прямое копирование данных между серверами | `mysqldump -h source_host -u user -p db_name \| mysql -h dest_host -u user -p db_name` |

```bash
# Резервное копирование конкретных таблиц
mysqldump -u username -p database_name table1 table2 > tables_backup.sql
# Восстановление из резервной копии
mysql -u username -p database_name < backup.sql
# Экспорт с удаленного сервера
mysqldump -h remote_host -u username -p database_name > remote_backup.sql
# Импорт в локальную базу данных
mysql -u local_user -p local_database < remote_backup.sql
# Прямое копирование данных между серверами
mysqldump -h source_host -u user -p db_name | mysql -h dest_host -u user -p db_name
```

## Типы данных и функции

### Общие типы данных: Числа, Текст, Даты

| Действие | Синтаксис |
| --- | --- |
| Числовые типы | `INT, BIGINT, DECIMAL(10,2), FLOAT, DOUBLE` |
| Строковые типы | `VARCHAR(255), TEXT, CHAR(10), MEDIUMTEXT, LONGTEXT` |
| Типы даты и времени | `DATE, TIME, DATETIME, TIMESTAMP, YEAR` |
| Логический и бинарный | `BOOLEAN, BLOB, VARBINARY` |

```sql
# Числовые типы
INT, BIGINT, DECIMAL(10,2), FLOAT, DOUBLE
# Строковые типы
VARCHAR(255), TEXT, CHAR(10), MEDIUMTEXT, LONGTEXT
# Типы даты и времени
DATE, TIME, DATETIME, TIMESTAMP, YEAR
# Логический и бинарный
BOOLEAN, BLOB, VARBINARY

# Пример создания таблицы
CREATE TABLE products (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    price DECIMAL(10,2),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
```

### Строковые функции: `CONCAT` / `SUBSTRING` / `LENGTH`

| Действие | Синтаксис |
| --- | --- |
| Конкатенация строк | `SELECT CONCAT(first_name, ' ', last_name) as full_name FROM users;` |
| Сопоставление с шаблоном и замена | `SELECT REPLACE(phone, '-', '.') FROM users WHERE phone LIKE '___-___-____';` |

```sql
# Конкатенация строк
SELECT CONCAT(first_name, ' ', last_name) as full_name FROM users;
# Строковые операции
SELECT SUBSTRING(email, 1, LOCATE('@', email)-1) as username FROM users;
SELECT LENGTH(username), UPPER(username) FROM users;
# Сопоставление с шаблоном и замена
SELECT REPLACE(phone, '-', '.') FROM users WHERE phone LIKE '___-___-____';
```

### Функции даты: `NOW()` / `DATE_ADD` / `DATEDIFF`

| Действие | Синтаксис |
| --- | --- |
| Текущая дата и время | `SELECT NOW(), CURDATE(), CURTIME();` |
| Форматирование даты | `SELECT DATE_FORMAT(created_at, '%Y-%m-%d %H:%i') as formatted_date FROM orders;` |

```sql
# Текущая дата и время
SELECT NOW(), CURDATE(), CURTIME();
# Арифметика с датами
SELECT DATE_ADD(created_at, INTERVAL 30 DAY) as expiry_date FROM users;
SELECT DATEDIFF(NOW(), created_at) as days_since_signup FROM users;
# Форматирование даты
SELECT DATE_FORMAT(created_at, '%Y-%m-%d %H:%i') as formatted_date FROM orders;
```

### Числовые функции: `ROUND` / `ABS` / `RAND`

| Действие | Синтаксис |
| --- | --- |
| Математические функции | `SELECT ROUND(price, 2), ABS(profit_loss), SQRT(area) FROM products;` |
| Случайные и статистические | `SELECT RAND(), FLOOR(price), CEIL(rating) FROM products;` |
| Математическая агрегация | `SELECT AVG(price), STDDEV(price), VARIANCE(price) FROM products;` |

## Управление транзакциями

### Управление транзакциями: `BEGIN` / `COMMIT` / `ROLLBACK`

| Действие | Синтаксис |
| --- | --- |
| Начать транзакцию | `BEGIN;` |
| или | `START TRANSACTION;` |
| Зафиксировать изменения | `COMMIT;` |
| Или отменить в случае ошибки | `ROLLBACK;` |

```sql
# Начать транзакцию
BEGIN;
# или
START TRANSACTION;
# Выполнить операции
UPDATE accounts SET balance = balance - 100 WHERE id = 1;
UPDATE accounts SET balance = balance + 100 WHERE id = 2;
# Зафиксировать изменения
COMMIT;
# Или отменить в случае ошибки
ROLLBACK;
```

### Уровень изоляции транзакций: `SET TRANSACTION ISOLATION`

| Действие | Синтаксис |
| --- | --- |
| Контроль взаимодействия транзакций друг с другом. | `SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED;` |

```sql
# Установить уровень изоляции
SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
SET TRANSACTION ISOLATION LEVEL REPEATABLE READ;
SET TRANSACTION ISOLATION LEVEL SERIALIZABLE;
# Показать текущий уровень изоляции
SELECT @@transaction_isolation;
```

### Блокировки: `LOCK TABLES` / `SELECT FOR UPDATE`

| Действие | Синтаксис |
| --- | --- |
| Управление параллельным доступом к данным. | `SELECT * FROM users WHERE id = 1 FOR UPDATE;` |

```sql
# Блокировать таблицы для эксклюзивного доступа
LOCK TABLES users WRITE, orders READ;
# Выполнить операции
# ...
UNLOCK TABLES;
# Блокировка строк на уровне транзакции
BEGIN;
SELECT * FROM accounts WHERE id = 1 FOR UPDATE;
UPDATE accounts SET balance = balance - 100 WHERE id = 1;
COMMIT;
```

### Точки сохранения: `SAVEPOINT` / `ROLLBACK TO`

| Действие | Синтаксис |
| --- | --- |
| Создание точек отката внутри транзакций. | `SAVEPOINT before_edit;` |

```sql
BEGIN;
INSERT INTO users (username) VALUES ('user1');
SAVEPOINT sp1;
INSERT INTO users (username) VALUES ('user2');
SAVEPOINT sp2;
INSERT INTO users (username) VALUES ('user3');
# Откат к точке сохранения
ROLLBACK TO sp1;
COMMIT;
```

## Расширенные техники SQL

### Общие табличные выражения (CTE): `WITH`

| Действие | Синтаксис |
| --- | --- |
| Создание временных наборов результатов для сложных запросов. | `WITH active AS (SELECT * FROM users WHERE active = 1) SELECT * FROM active;` |

```sql
# Простой CTE
WITH user_orders AS (
    SELECT user_id, COUNT(*) as order_count,
           SUM(total) as total_spent
    FROM orders
    GROUP BY user_id
)
SELECT u.username, uo.order_count, uo.total_spent
FROM users u
JOIN user_orders uo ON u.id = uo.user_id
WHERE uo.total_spent > 1000;
```

### Хранимые процедуры: `CREATE PROCEDURE`

| Действие | Синтаксис |
| --- | --- |
| Создание многократно используемых процедур базы данных. | `CREATE PROCEDURE list_users() SELECT * FROM users;` |

```sql
# Создать хранимую процедуру
DELIMITER //
CREATE PROCEDURE GetUserOrders(IN user_id INT)
BEGIN
    SELECT o.*, p.product_name
    FROM orders o
    JOIN products p ON o.product_id = p.id
    WHERE o.user_id = user_id;
END //
DELIMITER ;
# Вызвать процедуру
CALL GetUserOrders(123);
```

### Триггеры: `CREATE TRIGGER`

| Действие | Синтаксис |
| --- | --- |
| Автоматическое выполнение кода в ответ на события базы данных. | `SHOW TRIGGERS;` |

```sql
# Создать триггер для аудита
CREATE TRIGGER user_update_audit
AFTER UPDATE ON users
FOR EACH ROW
BEGIN
    INSERT INTO user_audit (user_id, old_email, new_email, changed_at)
    VALUES (NEW.id, OLD.email, NEW.email, NOW());
END;
# Показать триггеры
SHOW TRIGGERS;
```

### Представления (Views): `CREATE VIEW`

| Действие | Синтаксис |
| --- | --- |
| Использовать представление как таблицу | `SELECT * FROM active_users WHERE username LIKE 'john%';` |
| Удалить представление | `DROP VIEW active_users;` |

```sql
# Создать представление
CREATE VIEW active_users AS
SELECT id, username, email, created_at
FROM users
WHERE status = 'active' AND last_login > DATE_SUB(NOW(), INTERVAL 30 DAY);
# Использовать представление как таблицу
SELECT * FROM active_users WHERE username LIKE 'john%';
# Удалить представление
DROP VIEW active_users;
```

## Установка и настройка MySQL

### Установка: Менеджеры пакетов

| Действие | Синтаксис |
| --- | --- |
| CentOS/RHEL | `sudo yum install mysql-server` |
| macOS с Homebrew | `brew install mysql` |
| Запустить службу MySQL | `sudo systemctl start mysql` |

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install mysql-server
# CentOS/RHEL
sudo yum install mysql-server
# macOS с Homebrew
brew install mysql
# Запустить службу MySQL
sudo systemctl start mysql
```

### Docker: `docker run mysql`

| Действие | Синтаксис |
| --- | --- |
| Запустить контейнер MySQL | `docker run --name mysql-dev -e MYSQL_ROOT_PASSWORD=password -p 3306:3306 -d mysql:8.0` |
| Подключиться к контейнеризованному MySQL | `docker exec -it mysql-dev mysql -u root -p` |
| Создать базу данных в контейнере | `docker exec -it mysql-dev mysql -u root -p -e "CREATE DATABASE testdb;"` |

### Начальная настройка и безопасность

| Действие | Синтаксис |
| --- | --- |
| Запустить скрипт безопасности | `sudo mysql_secure_installation` |
| Подключиться к MySQL | `mysql -u root -p` |
| Показать версию MySQL | `SELECT VERSION();` |
| Проверить статус подключения | `STATUS;` |
| Установить пароль root | `ALTER USER 'root'@'localhost' IDENTIFIED BY 'new_password';` |

## Конфигурация и настройки

### Файлы конфигурации: `my.cnf`

| Действие | Синтаксис |
| --- | --- |
| Изменение настроек конфигурации сервера MySQL. | `mysql --help` |

```ini
# Общие расположения конфигурации
# Linux: /etc/mysql/my.cnf
# Windows: C:\ProgramData\MySQL\MySQL Server\my.ini
# macOS: /usr/local/etc/my.cnf

[mysqld]
max_connections = 200
innodb_buffer_pool_size = 1G
query_cache_size = 64M
slow_query_log = 1
long_query_time = 2
```

### Конфигурация в реальном времени: `SET GLOBAL`

| Действие | Синтаксис |
| --- | --- |
| Изменение настроек во время работы MySQL. | `SHOW GLOBAL VARIABLES;` |

```sql
# Установить глобальные переменные
SET GLOBAL max_connections = 500;
SET GLOBAL slow_query_log = ON;
# Показать текущие настройки
SHOW VARIABLES LIKE 'max_connections';
SHOW GLOBAL STATUS LIKE 'Slow_queries';
```

### Тюнинг производительности: Память и кэш

| Действие | Синтаксис |
| --- | --- |
| Оптимизация настроек производительности MySQL. | `EXPLAIN SELECT * FROM users WHERE id = 1;` |

```sql
# Показать использование памяти
SHOW VARIABLES LIKE '%buffer_pool_size%';
SHOW VARIABLES LIKE '%query_cache%';
# Мониторинг производительности
SHOW STATUS LIKE 'Qcache%';
SHOW STATUS LIKE 'Created_tmp%';
# Настройки InnoDB
SET GLOBAL innodb_buffer_pool_size = 2147483648; -- 2GB
```

### Конфигурация логирования: Журналы ошибок и запросов

| Действие | Синтаксис |
| --- | --- |
| Настройка логирования MySQL для мониторинга и отладки. | `SHOW VARIABLES LIKE 'slow_query_log';` |

```sql
# Включить логирование общих запросов
SET GLOBAL general_log = 'ON';
SET GLOBAL general_log_file = '/var/log/mysql/query.log';
# Журнал медленных запросов
SET GLOBAL slow_query_log = 'ON';
SET GLOBAL long_query_time = 1;
# Показать настройки логов
SHOW VARIABLES LIKE '%log%';
```

## Связанные ссылки

- [Шпаргалка по базам данных](./database.md)
- [Шпаргалка по PostgreSQL](./postgresql.md)
- [Шпаргалка по SQLite](./sqlite.md)
- [Шпаргалка по MongoDB](./mongodb.md)
- [Шпаргалка по Redis](./redis.md)
- [Шпаргалка по Python](https://labex.io/pythoncheatsheet/ru)
- [Шпаргалка по JavaScript](./javascript.md)
- [Шпаргалка по DevOps](./devops.md)
