---
reference: syntax
title: 'Шпаргалка по PostgreSQL | LabEx'
description: 'Изучите управление базами данных PostgreSQL с помощью этой исчерпывающей шпаргалки. Краткий справочник по SQL-запросам, расширенным функциям, поддержке JSON, полнотекстовому поиску и администрированию корпоративных баз данных.'
pdfUrl: '/cheatsheets/pdf/postgresql-cheatsheet.pdf'
---

# Шпаргалка по PostgreSQL

> [Изучите PostgreSQL с практическими лабораториями](https://labex.io/ru/learn/postgresql)
>
> Изучите управление базами данных PostgreSQL с помощью практических лабораторий и сценариев реального мира. LabEx предлагает комплексные курсы по PostgreSQL, охватывающие основные операции SQL, расширенный запрос, оптимизацию производительности, администрирование баз данных и безопасность. Освойте разработку и администрирование реляционных баз данных корпоративного уровня.

## Подключение и настройка базы данных

### Подключение к PostgreSQL: `psql`

| Действие | Синтаксис |
| --- | --- |
| Подключение к локальной базе данных | `psql -U username -d database_name` |
| Подключение к удаленной базе данных | `psql -h hostname -p 5432 -U username -d database_name` |
| Подключение с запросом пароля | `psql -U postgres -W` |
| Подключение с использованием строки подключения | `psql "host=localhost port=5432 dbname=mydb user=myuser"` |

### Создание базы данных: `CREATE DATABASE`

| Действие | Синтаксис |
| --- | --- |
| Создание новой базы данных | `CREATE DATABASE mydatabase;` |
| Создание базы данных с владельцем | `CREATE DATABASE mydatabase OWNER myuser;` |
| Создание базы данных с кодировкой | `CREATE DATABASE mydatabase WITH ENCODING 'UTF8' LC_COLLATE='en_US.UTF-8' LC_CTYPE='en_US.UTF-8';` |

### Список баз данных: `\l`

<!-- quick: \l -->

| Действие | Синтаксис |
| --- | --- |
| Вывод списка всех баз данных | `\l` |
| Вывод списка баз данных с подробной информацией | `\l+` |
| Подключение к другой базе данных | `\c database_name` |

### Основные команды psql

<!-- quick: \dt -->

| Действие | Синтаксис |
| --- | --- |
| Выход из psql | `\q` |
| Получить справку по командам SQL | `\help CREATE TABLE` |
| Получить справку по командам psql | `\?` |
| Показать текущую базу данных и пользователя | `\conninfo` |
| Выполнение системных команд | `\! ls` |
| Вывод списка всех таблиц | `\dt` |
| Вывод списка всех таблиц с деталями | `\dt+` |
| Описание конкретной таблицы | `\d table_name` |
| Вывод списка всех схем | `\dn` |
| Вывод списка всех пользователей/ролей | `\du` |

### Версия и настройки

<!-- quick: SELECT version(); -->

| Действие | Синтаксис |
| --- | --- |
| Проверка версии PostgreSQL | `SELECT version();` |
| Показать все настройки | `SHOW ALL;` |
| Показать конкретную настройку | `SHOW max_connections;` |
| Установить параметр конфигурации | `SET work_mem = '256MB';` |

## Создание и управление таблицами

### Создание таблицы: `CREATE TABLE`

| Действие | Синтаксис |
| --- | --- |
| Определение новых таблиц с колонками, типами данных и ограничениями. | `CREATE TABLE users (id SERIAL PRIMARY KEY, name TEXT);` |

```sql
# Базовое создание таблицы
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(100) NOT NULL,
    created_at TIMESTAMP DEFAULT NOW()
);

# Таблица с внешним ключом
CREATE TABLE orders (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    total DECIMAL(10,2) NOT NULL,
    status VARCHAR(20) DEFAULT 'pending'
);
```

:::quiz postgresql-create-table-1
Что делает `SERIAL PRIMARY KEY` в PostgreSQL?

- [x] Создает автоинкрементруемый целочисленный столбец, который служит первичным ключом
- [ ] Создает текстовый столбец
- [ ] Создает ограничение внешнего ключа
- [ ] Создает уникальный индекс

`SERIAL` — это специфичный для PostgreSQL тип данных, который создает автоматически увеличивающееся целое число. В сочетании с `PRIMARY KEY` он создает уникальный идентификатор для каждой строки, который автоматически увеличивается.
:::

### Изменение таблиц: `ALTER TABLE`

| Действие | Синтаксис |
| --- | --- |
| Добавить новый столбец | `ALTER TABLE users ADD COLUMN phone VARCHAR(15);` |
| Изменить тип столбца | `ALTER TABLE users ALTER COLUMN phone TYPE VARCHAR(20);` |
| Удалить столбец | `ALTER TABLE users DROP COLUMN phone;` |
| Добавить ограничение | `ALTER TABLE users ADD CONSTRAINT unique_email UNIQUE (email);` |

### Удаление и усечение: `DROP/TRUNCATE`

| Действие | Синтаксис |
| --- | --- |
| Полное удаление таблицы | `DROP TABLE IF EXISTS old_table;` |
| Удалить все данные, но сохранить структуру | `TRUNCATE TABLE users;` |
| Усечение с перезапуском счетчика | `TRUNCATE TABLE users RESTART IDENTITY;` |

### Типы данных и ограничения

| Действие | Синтаксис |
| --- | --- |
| Типы символов | `CHAR(n), VARCHAR(n), TEXT` |
| Первичный ключ | `id SERIAL PRIMARY KEY` |
| Внешний ключ | `user_id INTEGER REFERENCES users(id)` |
| Уникальное ограничение | `email VARCHAR(100) UNIQUE` |
| Ограничение CHECK | `age INTEGER CHECK (age >= 0)` |

```sql
# Числовые типы
INTEGER, BIGINT, SMALLINT
DECIMAL(10,2), NUMERIC(10,2)
REAL, DOUBLE PRECISION

# Типы символов
CHAR(n), VARCHAR(n), TEXT

# Типы даты/времени
DATE, TIME, TIMESTAMP
TIMESTAMPTZ (с часовым поясом)

# Логический и другие
BOOLEAN
JSON, JSONB
UUID
ARRAY (например, INTEGER[])

# Первичный ключ
id SERIAL PRIMARY KEY

# Внешний ключ
user_id INTEGER REFERENCES users(id)

# Уникальное ограничение
email VARCHAR(100) UNIQUE

# Ограничение CHECK
age INTEGER CHECK (age >= 0)

# Не может быть NULL
name VARCHAR(50) NOT NULL
```

### Индексы: `CREATE INDEX`

| Действие | Синтаксис |
| --- | --- |
| Базовый индекс | `CREATE INDEX idx_username ON users(username);` |
| Уникальный индекс | `CREATE UNIQUE INDEX idx_unique_email ON users(email);` |
| Составной индекс | `CREATE INDEX idx_user_date ON orders(user_id, created_at);` |
| Частичный индекс | `CREATE INDEX idx_active_users ON users(username) WHERE active = true;` |
| Удалить индекс | `DROP INDEX IF EXISTS idx_username;` |

:::quiz postgresql-index-1
Какова основная цель создания индекса в PostgreSQL?

- [x] Для улучшения производительности запросов путем ускорения выборки данных
- [ ] Для уменьшения размера базы данных
- [ ] Для шифрования данных
- [ ] Для предотвращения дублирования записей

Индексы создают структуру данных, которая позволяет базе данных быстро находить строки без сканирования всей таблицы. Это значительно ускоряет запросы SELECT, особенно в больших таблицах.
:::

### Последовательности: `CREATE SEQUENCE`

| Действие | Синтаксис |
| --- | --- |
| Создание последовательности | `CREATE SEQUENCE user_id_seq;` |
| Использование последовательности в таблице | `CREATE TABLE users ( id INTEGER DEFAULT nextval('user_id_seq'), username VARCHAR(50) );` |
| Сброс последовательности | `ALTER SEQUENCE user_id_seq RESTART WITH 1000;` |

## Операции CRUD

### Вставка данных: `INSERT`

| Действие | Синтаксис |
| --- | --- |
| Вставка одной записи | `INSERT INTO users (username, email) VALUES ('john_doe', 'john@example.com');` |
| Вставка нескольких записей | `INSERT INTO users (username, email) VALUES ('alice', 'alice@example.com'), ('bob', 'bob@example.com');` |
| Вставка с возвратом данных | `INSERT INTO users (username, email) VALUES ('jane', 'jane@example.com') RETURNING id, created_at;` |
| Вставка из выборки | `INSERT INTO archive_users SELECT * FROM users WHERE active = false;` |

:::quiz postgresql-insert-1
Что делает `RETURNING` в операторе INSERT PostgreSQL?

- [ ] Откатывает вставку
- [ ] Предотвращает вставку
- [x] Возвращает данные вставленной строки
- [ ] Обновляет существующие строки

Предложение `RETURNING` в PostgreSQL позволяет извлечь данные вставленной строки (или конкретные столбцы) сразу после вставки, что полезно для получения автоматически сгенерированных идентификаторов или временных меток.
:::

### Обновление данных: `UPDATE`

| Действие | Синтаксис |
| --- | --- |
| Обновление конкретных записей | `UPDATE users SET email = 'newemail@example.com' WHERE username = 'john_doe';` |
| Обновление нескольких столбцов | `UPDATE users SET email = 'new@example.com', updated_at = NOW() WHERE id = 1;` |
| Обновление с подзапросом | `UPDATE orders SET total = (SELECT SUM(price) FROM order_items WHERE order_id = orders.id);` |

### Выборка данных: `SELECT`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| Действие | Синтаксис |
| --- | --- |
| Базовая выборка | `SELECT * FROM users;` |
| Выборка конкретных столбцов | `SELECT id, username, email FROM users;` |
| Выборка с условиями | `SELECT * FROM users WHERE active = true AND created_at > '2024-01-01';` |
| Выборка с сортировкой и ограничением | `SELECT * FROM users ORDER BY created_at DESC LIMIT 10 OFFSET 20;` |

### Удаление данных: `DELETE`

| Действие | Синтаксис |
| --- | --- |
| Удаление конкретных записей | `DELETE FROM users WHERE active = false;` |
| Удаление с подзапросом | `DELETE FROM orders WHERE user_id IN ( SELECT id FROM users WHERE active = false );` |
| Удаление всех записей | `DELETE FROM temp_table;` |
| Удаление с возвратом данных | `DELETE FROM users WHERE id = 5 RETURNING *;` |

## Расширенный запрос

### Объединения: `INNER/LEFT/RIGHT JOIN`

| Действие | Синтаксис |
| --- | --- |
| Внутреннее объединение (Inner join) | `SELECT u.username, o.total FROM users u INNER JOIN orders o ON u.id = o.user_id;` |
| Левое объединение (Left join) | `SELECT u.username, o.total FROM users u LEFT JOIN orders o ON u.id = o.user_id;` |

```sql
# Внутреннее объединение (Inner join)
SELECT u.username, o.total
FROM users u
INNER JOIN orders o ON u.id = o.user_id;
# Левое объединение (Left join)
SELECT u.username, o.total
FROM users u
LEFT JOIN orders o ON u.id = o.user_id;
# Несколько объединений
SELECT u.username, o.total, p.name
FROM users u
JOIN orders o ON u.id = o.user_id
JOIN products p ON o.product_id = p.id;
```

### Подзапросы и CTE

| Действие | Синтаксис |
| --- | --- |
| Использование вложенных запросов и общих табличных выражений для сложных операций. | `WITH recent AS (SELECT * FROM logs LIMIT 10) SELECT * FROM recent;` |

```sql
# Подзапрос в WHERE
SELECT * FROM users
WHERE id IN (SELECT user_id FROM orders);
# Общее табличное выражение (CTE)
WITH active_users AS (
    SELECT * FROM users WHERE active = true
)
SELECT au.username, COUNT(o.id) as order_count
FROM active_users au
LEFT JOIN orders o ON au.id = o.user_id
GROUP BY au.username;
```

### Агрегация: `GROUP BY`

<!-- quick: SELECT COUNT(*) FROM users; -->

| Действие | Синтаксис |
| --- | --- |
| Группировка данных и применение агрегатных функций для анализа. | `SELECT COUNT(*) FROM users;` |

```sql
# Базовая группировка
SELECT status, COUNT(*) as count
FROM orders
GROUP BY status;
# Множественные агрегации
SELECT user_id,
       COUNT(*) as order_count,
       SUM(total) as total_spent,
       AVG(total) as avg_order
FROM orders
GROUP BY user_id
HAVING COUNT(*) > 5;
```

### Оконные функции

| Действие | Синтаксис |
| --- | --- |
| Нумерация строк | `SELECT username, email, ROW_NUMBER() OVER (ORDER BY created_at) as row_num FROM users;` |
| Накопительные итоги | `SELECT date, amount, SUM(amount) OVER (ORDER BY date) as running_total FROM sales;` |
| Ранжирование | `SELECT username, score, RANK() OVER (ORDER BY score DESC) as rank FROM user_scores;` |

## Импорт и экспорт данных

### Импорт CSV: `COPY`

| Действие | Синтаксис |
| --- | --- |
| Импорт из CSV-файла | `COPY users(username, email, age) FROM '/path/to/users.csv' DELIMITER ',' CSV HEADER;` |
| Импорт из stdin | `\copy users(username, email) FROM STDIN WITH CSV;` |

```sql
# Импорт из CSV-файла
COPY users(username, email, age)
FROM '/path/to/users.csv'
DELIMITER ',' CSV HEADER;
# Импорт с конкретными опциями
COPY products
FROM '/path/to/products.csv'
WITH (FORMAT csv, HEADER true, DELIMITER ';');
# Импорт из stdin
\copy users(username, email) FROM STDIN WITH CSV;
```

### Экспорт CSV: `COPY TO`

| Действие | Синтаксис |
| --- | --- |
| Экспорт в CSV-файл | `COPY users TO '/path/to/users_export.csv' WITH (FORMAT csv, HEADER true);` |
| Экспорт результатов запроса | `COPY (SELECT username, email FROM users WHERE active = true) TO '/path/to/active_users.csv' CSV HEADER;` |
| Экспорт в stdout | `\copy (SELECT * FROM orders) TO STDOUT WITH CSV HEADER;` |

### Резервное копирование и восстановление: `pg_dump`

| Действие | Синтаксис |
| --- | --- |
| Дамп всей базы данных | `pg_dump -U username -h hostname database_name > backup.sql` |
| Дамп конкретной таблицы | `pg_dump -U username -t table_name database_name > table_backup.sql` |
| Сжатый дамп | `pg_dump -U username -Fc database_name > backup.dump` |
| Восстановление сжатой резервной копии | `pg_restore -U username -d database_name backup.dump` |

```bash
# Дамп всей базы данных
pg_dump -U username -h hostname database_name > backup.sql
# Дамп конкретной таблицы
pg_dump -U username -t table_name database_name > table_backup.sql
# Сжатый дамп
pg_dump -U username -Fc database_name > backup.dump
# Восстановление из резервной копии
psql -U username -d database_name < backup.sql
# Восстановление сжатой резервной копии
pg_restore -U username -d database_name backup.dump
```

### Операции с данными JSON

| Действие | Синтаксис |
| --- | --- |
| Вставка данных JSON | `INSERT INTO products (name, metadata) VALUES ('Laptop', '{"brand": "Dell", "price": 999.99}');` |
| Запрос полей JSON | `SELECT name, metadata->>'brand' as brand FROM products WHERE metadata->>'price'::numeric > 500;` |
| Операции с массивами JSON | `SELECT name FROM products WHERE metadata->'features' ? 'wireless';` |

## Управление пользователями и безопасность

### Создание пользователей и ролей

| Действие | Синтаксис |
| --- | --- |
| Создание пользователя | `CREATE USER myuser WITH PASSWORD 'secretpassword';` |
| Создание роли | `CREATE ROLE readonly_user;` |
| Создание пользователя с определенными привилегиями | `CREATE USER admin_user WITH CREATEDB CREATEROLE PASSWORD 'adminpass';` |
| Назначение роли пользователю | `GRANT readonly_user TO myuser;` |

### Разрешения: `GRANT/REVOKE`

| Действие | Синтаксис |
| --- | --- |
| Предоставление разрешений на таблицу | `GRANT SELECT, INSERT ON users TO myuser;` |
| Предоставление всех привилегий на таблицу | `GRANT ALL ON orders TO admin_user;` |
| Предоставление разрешений на базу данных | `GRANT CONNECT ON DATABASE mydb TO myuser;` |
| Отзыв разрешений | `REVOKE INSERT ON users FROM myuser;` |

### Просмотр информации о пользователе

| Действие | Синтаксис |
| --- | --- |
| Вывод списка всех пользователей | `\du` |
| Просмотр текущего пользователя | `SELECT current_user;` |

```bash
# Вывод списка всех пользователей
\du
# Просмотр разрешений на таблицу
SELECT table_name, privilege_type, grantee
FROM information_schema.table_privileges
WHERE table_schema = 'public';
# Просмотр текущего пользователя
SELECT current_user;
# Просмотр членства в ролях
SELECT r.rolname, r.rolsuper, r.rolcreaterole
FROM pg_roles r;
```

### Пароль и безопасность

| Действие | Синтаксис |
| --- | --- |
| Смена пароля пользователя | `ALTER USER myuser PASSWORD 'newpassword';` |
| Установка срока действия пароля | `ALTER USER myuser VALID UNTIL '2025-12-31';` |
| Создание пользователя без входа | `CREATE ROLE reporting_role NOLOGIN;` |

```sql
# Смена пароля пользователя
ALTER USER myuser PASSWORD 'newpassword';
# Установка срока действия пароля
ALTER USER myuser VALID UNTIL '2025-12-31';
# Создание пользователя без входа
CREATE ROLE reporting_role NOLOGIN;
# Включение/отключение пользователя
ALTER USER myuser WITH NOLOGIN;
ALTER USER myuser WITH LOGIN;
```

## Производительность и мониторинг

### Анализ запросов: `EXPLAIN`

<!-- quick: EXPLAIN SELECT * FROM users WHERE id = 1; -->

| Действие | Синтаксис |
| --- | --- |
| Показать план выполнения запроса | `EXPLAIN SELECT * FROM users WHERE active = true;` |
| Подробная информация о выполнении | `EXPLAIN (ANALYZE, BUFFERS, VERBOSE) SELECT * FROM large_table WHERE indexed_col = 'value';` |

```sql
# Показать план выполнения запроса
EXPLAIN SELECT * FROM users WHERE active = true;
# Анализ с фактическими статистиками выполнения
EXPLAIN ANALYZE
SELECT u.username, COUNT(o.id)
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
GROUP BY u.username;
# Подробная информация о выполнении
EXPLAIN (ANALYZE, BUFFERS, VERBOSE)
SELECT * FROM large_table WHERE indexed_col = 'value';
```

### Обслуживание базы данных: `VACUUM`

| Действие | Синтаксис |
| --- | --- |
| Базовый vacuum | `VACUUM users;` |
| Полный vacuum с анализом | `VACUUM FULL ANALYZE users;` |
| Статус авто-вакуума | `SELECT schemaname, tablename, last_vacuum, last_autovacuum FROM pg_stat_user_tables;` |
| Переиндексация таблицы | `REINDEX TABLE users;` |

### Мониторинг запросов

| Действие | Синтаксис |
| --- | --- |
| Текущая активность | `SELECT pid, usename, query, state FROM pg_stat_activity WHERE state != 'idle';` |
| Убить конкретный запрос | `SELECT pg_terminate_backend(pid) WHERE pid = 12345;` |

```sql
# Текущая активность
SELECT pid, usename, query, state
FROM pg_stat_activity
WHERE state != 'idle';
# Длительно выполняющиеся запросы
SELECT pid, now() - query_start as duration, query
FROM pg_stat_activity
WHERE state != 'idle'
ORDER BY duration DESC;
# Убить конкретный запрос
SELECT pg_terminate_backend(pid) WHERE pid = 12345;
```

### Статистика базы данных

| Действие | Синтаксис |
| --- | --- |
| Статистика по таблицам | `SELECT schemaname, tablename, n_tup_ins, n_tup_upd, n_tup_del FROM pg_stat_user_tables;` |
| Статистика использования индексов | `SELECT schemaname, tablename, indexname, idx_tup_read, idx_tup_fetch FROM pg_stat_user_indexes;` |
| Размер базы данных | `SELECT pg_size_pretty(pg_database_size('mydatabase'));` |

## Расширенные возможности

### Представления: `CREATE VIEW`

| Действие | Синтаксис |
| --- | --- |
| Создание простого представления | `CREATE VIEW active_users AS SELECT id, username, email FROM users WHERE active = true;` |
| Удаление представления | `DROP VIEW IF EXISTS order_summary;` |

```sql
# Создание простого представления
CREATE VIEW active_users AS
SELECT id, username, email
FROM users WHERE active = true;
# Создание представления с объединениями
CREATE OR REPLACE VIEW order_summary AS
SELECT u.username, COUNT(o.id) as total_orders,
       SUM(o.total) as total_spent
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
GROUP BY u.id, u.username;
# Удаление представления
DROP VIEW IF EXISTS order_summary;
```

### Триггеры и функции

| Действие | Синтаксис |
| --- | --- |
| Автоматизация операций базы данных с помощью хранимых процедур и триггеров. | `SELECT trigger_name FROM information_schema.triggers;` |

```sql
# Создание функции
CREATE OR REPLACE FUNCTION update_timestamp()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
# Создание триггера
CREATE TRIGGER update_user_timestamp
    BEFORE UPDATE ON users
    FOR EACH ROW
    EXECUTE FUNCTION update_timestamp();
```

### Транзакции

| Действие | Синтаксис |
| --- | --- |
| Фиксация транзакции | `COMMIT;` |
| Откат при необходимости | `ROLLBACK;` |

```sql
# Начало транзакции
BEGIN;
UPDATE accounts SET balance = balance - 100
WHERE id = 1;
UPDATE accounts SET balance = balance + 100
WHERE id = 2;
# Фиксация транзакции
COMMIT;
# Откат при необходимости
ROLLBACK;
# Точки сохранения
SAVEPOINT my_savepoint;
ROLLBACK TO my_savepoint;
```

### Конфигурация и настройка

| Действие | Синтаксис |
| --- | --- |
| Перезагрузка конфигурации | `SELECT pg_reload_conf();` |
| Показать расположение файла конфигурации | `SHOW config_file;` |

```sql
# Просмотр текущей конфигурации
SHOW shared_buffers;
SHOW max_connections;
# Установка параметров конфигурации
SET work_mem = '256MB';
SET random_page_cost = 1.1;
# Перезагрузка конфигурации
SELECT pg_reload_conf();
# Показать расположение файла конфигурации
SHOW config_file;
```

## Конфигурация и советы psql

### Файлы подключения: `.pgpass`

| Действие | Синтаксис |
| --- | --- |
| Создание файла .pgpass (формат: hostname:port:database:username:password) | `echo "localhost:5432:mydatabase:myuser:mypassword" >> ~/.pgpass` |
| Установка правильных разрешений | `chmod 600 ~/.pgpass` |

```bash
# Создание файла .pgpass (формат: hostname:port:database:username:password)
echo "localhost:5432:mydatabase:myuser:mypassword" >> ~/.pgpass
# Установка правильных разрешений
chmod 600 ~/.pgpass
# Использование файла сервисов подключения
# ~/.pg_service.conf
[mydb]
host=localhost
port=5432
dbname=mydatabase
user=myuser
```

### Конфигурация psql: `.psqlrc`

| Действие | Синтаксис |
| --- | --- |
| Настройка параметров запуска psql и поведения. | `\pset null '(null)'` |

```bash
# Создание файла ~/.psqlrc с пользовательскими настройками
\set QUIET on
\timing on
\set PROMPT1 '%n@%M:%> %`date` %R%# '
\set HISTSIZE 5000
\set COMP_KEYWORD_CASE upper
\x auto
\set QUIET off
# Пользовательские псевдонимы
\set show_slow_queries 'SELECT query, mean_time, calls FROM pg_stat_statements ORDER BY mean_time DESC LIMIT 10;'
```

### Переменные окружения

| Действие | Синтаксис |
| --- | --- |
| Затем просто подключитесь с помощью | `psql` |
| Или используйте специфичное окружение | `PGDATABASE=testdb psql` |

```bash
# Установить в вашем профиле оболочки
export PGHOST=localhost
export PGPORT=5432
export PGDATABASE=mydatabase
export PGUSER=myuser
# Затем просто подключитесь с помощью
psql
# Или используйте специфичное окружение
PGDATABASE=testdb psql
```

### Информация о базе данных

| Действие | Синтаксис |
| --- | --- |
| Вывод списка баз данных | `\l, \l+` |
| Вывод списка таблиц в текущей базе данных | `\dt, \dt+` |
| Вывод списка представлений | `\dv, \dv+` |
| Вывод списка индексов | `\di, \di+` |
| Вывод списка функций | `\df, \df+` |

```bash
# Вывод списка баз данных
\l, \l+
# Вывод списка таблиц в текущей базе данных
\dt, \dt+
# Вывод списка представлений
\dv, \dv+
# Вывод списка индексов
\di, \di+
# Вывод списка функций
\df, \df+
# Вывод списка последовательностей
\ds, \ds+
# Описание структуры таблицы
\d table_name
\d+ table_name
# Показать ограничения таблицы
\d+ table_name
# Показать разрешения таблицы
\dp table_name
\z table_name
# Вывод списка внешних ключей
SELECT * FROM information_schema.table_constraints
WHERE constraint_type = 'FOREIGN KEY';
```

### Вывод и форматирование

| Действие | Синтаксис |
| --- | --- |
| Переключение расширенного вывода | `\x` |
| Выполнение SQL из файла | `\i script.sql` |
| Редактировать запрос во внешнем редакторе | `\e` |

```bash
# Переключение расширенного вывода
\x
# Изменение формата вывода
\H  -- Вывод в формате HTML
\t  -- Только кортежи (без заголовков)
# Вывод в файл
\o filename.txt
SELECT * FROM users;
\o  -- Остановить вывод в файл
# Выполнение SQL из файла
\i script.sql
# Редактировать запрос во внешнем редакторе
\e
```

### Время и история

| Действие | Синтаксис |
| --- | --- |
| Переключение отображения времени выполнения | `\timing` |
| Показать историю команд | `\s` |
| Сохранить историю команд в файл | `\s filename.txt` |
| Показать последнюю ошибку | `\errverbose` |

```bash
# Переключение отображения времени выполнения
\timing
# Показать историю команд
\s
# Сохранить историю команд в файл
\s filename.txt
# Очистить экран
\! clear  -- Linux/Mac
\! cls   -- Windows
# Показать последнюю ошибку
\errverbose
```

## Связанные ссылки

- [Шпаргалка по базам данных](./database.md)
- [Шпаргалка по MySQL](./mysql.md)
- [Шпаргалка по SQLite](./sqlite.md)
- [Шпаргалка по MongoDB](./mongodb.md)
- [Шпаргалка по Redis](./redis.md)
- [Шпаргалка по Python](https://labex.io/pythoncheatsheet/ru)
- [Шпаргалка по JavaScript](./javascript.md)
- [Шпаргалка по DevOps](./devops.md)
