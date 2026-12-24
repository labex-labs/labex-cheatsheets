---
reference: syntax
title: 'Folha de Cola MySQL | LabEx'
description: 'Aprenda gerenciamento de banco de dados MySQL com esta folha de cola abrangente. Referência rápida para consultas SQL, junções, índices, transações, procedimentos armazenados e administração de banco de dados.'
pdfUrl: '/cheatsheets/pdf/mysql-cheatsheet.pdf'
---

# Folha de Dicas MySQL

> [Aprenda MySQL com Laboratórios Práticos](https://labex.io/pt/learn/mysql)
>
> Aprenda gerenciamento de banco de dados MySQL através de laboratórios práticos e cenários do mundo real. O LabEx oferece cursos abrangentes de MySQL cobrindo operações SQL essenciais, administração de banco de dados, otimização de desempenho e técnicas avançadas de consulta. Domine um dos sistemas de banco de dados relacionais mais populares do mundo.

## Conexão e Gerenciamento de Banco de Dados

### Conectar ao Servidor: `mysql -u username -p`

| Ação | Sintaxe |
| --- | --- |
| Conectar com nome de usuário e solicitação de senha | `mysql -u root -p` |
| Conectar a um banco de dados específico | `mysql -u username -p nome_do_banco_de_dados` |
| Conectar a um servidor remoto | `mysql -h hostname -u username -p` |
| Conectar com especificação de porta | `mysql -h hostname -P 3306 -u username -p nome_do_banco_de_dados` |

### Operações de Banco de Dados: `CREATE` / `DROP` / `USE`

<!-- quick: SHOW DATABASES; -->

| Ação | Sintaxe |
| --- | --- |
| Criar um novo banco de dados | `CREATE DATABASE company_db;` |
| Listar todos os bancos de dados | `SHOW DATABASES;` |
| Selecionar um banco de dados para usar | `USE company_db;` |
| Excluir um banco de dados (deletar permanentemente) | `DROP DATABASE old_database;` |

:::quiz mysql-database-1
O que `USE nome_do_banco_de_dados` faz?

- [ ] Cria um novo banco de dados
- [ ] Exclui o banco de dados
- [x] Seleciona o banco de dados para operações subsequentes
- [ ] Mostra todas as tabelas no banco de dados

A instrução `USE` seleciona um banco de dados, tornando-o o banco de dados ativo para todas as instruções SQL subsequentes. Isso é equivalente a selecionar um banco de dados ao conectar com `mysql -u user -p database_name`.
:::

### Exportar Dados: `mysqldump`

| Ação | Sintaxe |
| --- | --- |
| Exportar banco de dados inteiro | `mysqldump -u username -p database_name > backup.sql` |
| Exportar tabela específica | `mysqldump -u username -p database_name table_name > table_backup.sql` |
| Exportar apenas a estrutura | `mysqldump -u username -p --no-data database_name > structure.sql` |
| Backup completo do banco de dados com rotinas e triggers | `mysqldump -u username -p --routines --triggers database_name > backup.sql` |

### Importar Dados: `mysql < file.sql`

| Ação | Sintaxe |
| --- | --- |
| Importar arquivo SQL para o banco de dados MySQL. | `mysql -u root -p mydb < backup.sql` |

```bash
# Importar arquivo SQL para o banco de dados
mysql -u username -p database_name < backup.sql
# Importar sem especificar o banco de dados (se incluído no arquivo)
mysql -u username -p < full_backup.sql
```

### Gerenciamento de Usuários: `CREATE USER` / `GRANT`

| Ação | Sintaxe |
| --- | --- |
| Criar novo usuário | `CREATE USER 'newuser'@'localhost' IDENTIFIED BY 'password';` |
| Conceder todos os privilégios | `GRANT ALL PRIVILEGES ON database_name.* TO 'user'@'localhost';` |
| Conceder privilégios específicos | `GRANT SELECT, INSERT, UPDATE ON table_name TO 'user'@'localhost';` |
| Aplicar alterações de privilégios | `FLUSH PRIVILEGES;` |

### Mostrar Informações do Servidor: `SHOW STATUS` / `SHOW VARIABLES`

<!-- quick: SELECT VERSION(); -->

| Ação | Sintaxe |
| --- | --- |
| Mostrar status do servidor | `SHOW STATUS;` |
| Mostrar variáveis de configuração | `SHOW VARIABLES;` |
| Mostrar processos atuais | `SHOW PROCESSLIST;` |

## Estrutura e Esquema da Tabela

### Criação de Tabela: `CREATE TABLE`

| Ação | Sintaxe |
| --- | --- |
| Criar novas tabelas com colunas e tipos de dados especificados. | `CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(80));` |

```sql
# Criar tabela com vários tipos de dados
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    email VARCHAR(100) UNIQUE,
    age INT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

# Criar tabela com chave estrangeira
CREATE TABLE orders (
    order_id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
```

### Informações da Tabela: `DESCRIBE` / `SHOW`

<!-- quick: DESCRIBE users; -->

| Ação | Sintaxe |
| --- | --- |
| Mostrar estrutura da tabela | `DESCRIBE users;` |
| Sintaxe alternativa | `SHOW COLUMNS FROM users;` |
| Listar todas as tabelas | `SHOW TABLES;` |
| Mostrar instrução CREATE da tabela | `SHOW CREATE TABLE users;` |

### Modificar Tabelas: `ALTER TABLE`

| Ação | Sintaxe |
| --- | --- |
| Adicionar nova coluna | `ALTER TABLE users ADD COLUMN phone VARCHAR(20);` |
| Excluir coluna | `ALTER TABLE users DROP COLUMN age;` |
| Modificar tipo de coluna | `ALTER TABLE users MODIFY COLUMN username VARCHAR(100);` |
| Renomear coluna | `ALTER TABLE users CHANGE old_name new_name VARCHAR(50);` |

## Manipulação de Dados e Operações CRUD

### Inserir Dados: `INSERT INTO`

| Ação | Sintaxe |
| --- | --- |
| Inserir registro único | `INSERT INTO users (username, email, age) VALUES ('john_doe', 'john@email.com', 25);` |
| Inserir de outra tabela | `INSERT INTO users_backup SELECT * FROM users;` |

```sql
# Inserir registro único
INSERT INTO users (username, email, age)
VALUES ('john_doe', 'john@email.com', 25);
# Inserir múltiplos registros
INSERT INTO users (username, email, age) VALUES
('alice', 'alice@email.com', 30),
('bob', 'bob@email.com', 28);
# Inserir de outra tabela
INSERT INTO users_backup SELECT * FROM users;
```

:::quiz mysql-insert-1
Qual é a sintaxe correta para inserir um único registro?

- [x] `INSERT INTO table_name (column1, column2) VALUES (value1, value2);`
- [ ] `INSERT table_name VALUES (value1, value2);`
- [ ] `ADD INTO table_name (column1, column2) VALUES (value1, value2);`
- [ ] `INSERT table_name (column1, column2) = (value1, value2);`

A sintaxe correta é `INSERT INTO nome_da_tabela (colunas) VALUES (valores)`. A palavra-chave `INTO` é necessária, e você deve especificar tanto os nomes das colunas quanto os valores correspondentes.
:::

### Atualizar Dados: `UPDATE`

| Ação | Sintaxe |
| --- | --- |
| Atualizar registro específico | `UPDATE users SET age = 26 WHERE username = 'john_doe';` |
| Atualizar múltiplas colunas | `UPDATE users SET age = 31, email = 'alice_new@email.com' WHERE username = 'alice';` |
| Atualizar com cálculo | `UPDATE products SET price = price * 1.1 WHERE category = 'electronics';` |

### Excluir Dados: `DELETE` / `TRUNCATE`

| Ação | Sintaxe |
| --- | --- |
| Excluir todos os registros (manter estrutura) | `DELETE FROM users;` |
| Excluir todos os registros (mais rápido, redefine AUTO_INCREMENT) | `TRUNCATE TABLE users;` |
| Excluir com JOIN | `DELETE u FROM users u JOIN inactive_accounts i ON u.id = i.user_id;` |

```sql
# Excluir registros específicos
DELETE FROM users WHERE age < 18;
# Excluir todos os registros (manter estrutura)
DELETE FROM users;
# Excluir todos os registros (mais rápido, redefine AUTO_INCREMENT)
TRUNCATE TABLE users;
# Excluir com JOIN
DELETE u FROM users u
JOIN inactive_accounts i ON u.id = i.user_id;
```

### Substituir Dados: `REPLACE` / `INSERT ... ON DUPLICATE KEY`

| Ação | Sintaxe |
| --- | --- |
| Lidar com situações de chave duplicada durante inserções. | `REPLACE INTO users (id, name) VALUES (1, 'Ada');` |

```sql
# Substituir existente ou inserir novo
REPLACE INTO users (id, username, email)
VALUES (1, 'updated_user', 'new@email.com');
# Inserir ou atualizar em caso de chave duplicada
INSERT INTO users (username, email)
VALUES ('john', 'john@email.com')
ON DUPLICATE KEY UPDATE email = VALUES(email);
```

## Consulta e Seleção de Dados

### SELECT Básico: `SELECT * FROM`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| Ação | Sintaxe |
| --- | --- |
| Selecionar todas as colunas | `SELECT * FROM users;` |
| Selecionar colunas específicas | `SELECT username, email FROM users;` |
| Selecionar com condição WHERE | `SELECT * FROM users WHERE age > 25;` |
| Selecionar com múltiplas condições | `SELECT * FROM users WHERE age > 20 AND email LIKE '%gmail.com';` |

:::quiz mysql-select-1
O que `SELECT * FROM users` retorna?

- [ ] Apenas a primeira linha da tabela users
- [ ] Apenas a coluna username
- [ ] A estrutura da tabela
- [x] Todas as colunas e todas as linhas da tabela users

O curinga `*` seleciona todas as colunas e, sem uma cláusula WHERE, retorna todas as linhas. Isso é útil para visualizar todos os dados, mas deve ser usado com cuidado em tabelas grandes.
:::

### Ordenação e Limitação: `ORDER BY` / `LIMIT`

| Ação | Sintaxe |
| --- | --- |
| Ordenar resultados | `SELECT * FROM users ORDER BY age DESC;` |
| Ordenar por múltiplas colunas | `SELECT * FROM users ORDER BY age DESC, username ASC;` |
| Limitar resultados | `SELECT * FROM users LIMIT 10;` |
| Paginação (pular os primeiros 10, pegar os próximos 10) | `SELECT * FROM users LIMIT 10 OFFSET 10;` |

### Filtragem: `WHERE` / `LIKE` / `IN`

| Ação | Sintaxe |
| --- | --- |
| Correspondência de padrão | `SELECT * FROM users WHERE username LIKE 'john%';` |
| Múltiplos valores | `SELECT * FROM users WHERE age IN (25, 30, 35);` |
| Filtragem por intervalo | `SELECT * FROM users WHERE age BETWEEN 20 AND 30;` |
| Verificações de NULL | `SELECT * FROM users WHERE email IS NOT NULL;` |

### Agrupamento: `GROUP BY` / `HAVING`

<!-- quick: SELECT city, COUNT(*) FROM users GROUP BY city; -->

| Ação | Sintaxe |
| --- | --- |
| Agrupar por coluna | `SELECT age, COUNT(*) FROM users GROUP BY age;` |
| Agrupar com condição nos grupos | `SELECT age, COUNT(*) as count FROM users GROUP BY age HAVING count > 1;` |
| Múltiplas colunas de agrupamento | `SELECT age, gender, COUNT(*) FROM users GROUP BY age, gender;` |

## Consultas Avançadas

### Operações JOIN: `INNER` / `LEFT` / `RIGHT`

| Ação | Sintaxe |
| --- | --- |
| Inner join (apenas registros correspondentes) | `SELECT u.username, o.order_date FROM users u INNER JOIN orders o ON u.id = o.user_id;` |
| Left join (todos os usuários, pedidos correspondentes) | `SELECT u.username, o.order_date FROM users u LEFT JOIN orders o ON u.id = o.user_id;` |

```sql
# Inner join (apenas registros correspondentes)
SELECT u.username, o.order_date
FROM users u
INNER JOIN orders o ON u.id = o.user_id;
# Left join (todos os usuários, pedidos correspondentes)
SELECT u.username, o.order_date
FROM users u
LEFT JOIN orders o ON u.id = o.user_id;
# Múltiplos joins
SELECT u.username, o.order_date, p.product_name
FROM users u
JOIN orders o ON u.id = o.user_id
JOIN products p ON o.product_id = p.id;
```

:::quiz mysql-join-1
Qual é a diferença entre INNER JOIN e LEFT JOIN?

- [ ] Não há diferença
- [x] INNER JOIN retorna apenas linhas correspondentes, LEFT JOIN retorna todas as linhas da tabela da esquerda
- [ ] INNER JOIN é mais rápido
- [ ] LEFT JOIN só funciona com duas tabelas

INNER JOIN retorna apenas linhas onde há uma correspondência em ambas as tabelas. LEFT JOIN retorna todas as linhas da tabela da esquerda e as linhas correspondentes da tabela da direita, com valores NULL para linhas não correspondentes da tabela da direita.
:::

### Subconsultas: `SELECT` dentro de `SELECT`

| Ação | Sintaxe |
| --- | --- |
| Subconsulta na cláusula WHERE | `SELECT * FROM users WHERE id IN (SELECT user_id FROM orders WHERE total > 100);` |
| Subconsulta correlacionada | `SELECT username FROM users u1 WHERE age > (SELECT AVG(age) FROM users u2);` |
| Subconsulta no SELECT | `SELECT username, (SELECT COUNT(*) FROM orders WHERE user_id = users.id) as order_count FROM users;` |

### Funções de Agregação: `COUNT` / `SUM` / `AVG`

| Ação | Sintaxe |
| --- | --- |
| Agregação com agrupamento | `SELECT department, AVG(salary) FROM employees GROUP BY department;` |
| Múltiplas agregações | `SELECT COUNT(*) as total_users, AVG(age) as avg_age, MAX(created_at) as latest_signup FROM users;` |

```sql
# Agregações básicas
SELECT COUNT(*) FROM users;
SELECT AVG(age), MIN(age), MAX(age) FROM users;
SELECT SUM(total) FROM orders;
# Agregação com agrupamento
SELECT department, AVG(salary)
FROM employees GROUP BY department;
# Múltiplas agregações
SELECT
    COUNT(*) as total_users,
    AVG(age) as avg_age,
    MAX(created_at) as latest_signup
FROM users;
```

### Funções de Janela: `OVER` / `PARTITION BY`

| Ação | Sintaxe |
| --- | --- |
| Funções de classificação | `SELECT username, age, RANK() OVER (ORDER BY age DESC) as age_rank FROM users;` |
| Particionar por grupo | `SELECT username, department, salary, AVG(salary) OVER (PARTITION BY department) as dept_avg FROM employees;` |
| Totais acumulados | `SELECT order_date, total, SUM(total) OVER (ORDER BY order_date) as running_total FROM orders;` |

## Índices e Desempenho

### Criar Índices: `CREATE INDEX`

| Ação | Sintaxe |
| --- | --- |
| Criar índice regular | `CREATE INDEX idx_username ON users(username);` |
| Criar índice composto | `CREATE INDEX idx_user_age ON users(username, age);` |
| Criar índice único | `CREATE UNIQUE INDEX idx_email ON users(email);` |
| Mostrar índices na tabela | `SHOW INDEXES FROM users;` |

### Análise de Consulta: `EXPLAIN`

<!-- quick: EXPLAIN SELECT * FROM users WHERE id = 1; -->

| Ação | Sintaxe |
| --- | --- |
| Mostrar plano de execução da consulta | `EXPLAIN SELECT * FROM users WHERE age > 25;` |
| Análise detalhada | `EXPLAIN FORMAT=JSON SELECT u.*, o.total FROM users u JOIN orders o ON u.id = o.user_id;` |

```sql
# Mostrar plano de execução da consulta
EXPLAIN SELECT * FROM users WHERE age > 25;
# Análise detalhada
EXPLAIN FORMAT=JSON SELECT u.*, o.total
FROM users u JOIN orders o ON u.id = o.user_id;
# Mostrar desempenho da consulta
SHOW PROFILES;
SET profiling = 1;
```

### Otimizar Consultas: Melhores Práticas

| Ação | Sintaxe |
| --- | --- |
| Usar colunas específicas em vez de * | `SELECT username, email FROM users WHERE id = 1;` |
| Usar LIMIT para grandes conjuntos de dados | `SELECT * FROM logs ORDER BY created_at DESC LIMIT 1000;` |
| Usar condições WHERE adequadas | `SELECT * FROM orders WHERE user_id = 123 AND status = 'pending';` |

```sql
# Usar colunas específicas em vez de *
SELECT username, email FROM users WHERE id = 1;
# Usar LIMIT para grandes conjuntos de dados
SELECT * FROM logs ORDER BY created_at DESC LIMIT 1000;
# Usar condições WHERE adequadas
SELECT * FROM orders WHERE user_id = 123 AND status = 'pending';
-- Usar índices de cobertura quando possível
```

### Manutenção de Tabela: `OPTIMIZE` / `ANALYZE`

| Ação | Sintaxe |
| --- | --- |
| Otimizar armazenamento da tabela | `OPTIMIZE TABLE users;` |
| Atualizar estatísticas da tabela | `ANALYZE TABLE users;` |
| Verificar integridade da tabela | `CHECK TABLE users;` |
| Reparar tabela se necessário | `REPAIR TABLE users;` |

## Importação/Exportação de Dados

### Carregar Dados: `LOAD DATA INFILE`

| Ação | Sintaxe |
| --- | --- |
| Importar dados de arquivos CSV e de texto. | `LOAD DATA LOCAL INFILE 'data.csv' INTO TABLE users FIELDS TERMINATED BY ',';` |

```sql
# Carregar arquivo CSV
LOAD DATA INFILE '/path/to/data.csv'
INTO TABLE users
FIELDS TERMINATED BY ','
ENCLOSED BY '"'
LINES TERMINATED BY '\n'
IGNORE 1 ROWS;
# Carregar com colunas específicas
LOAD DATA INFILE '/path/to/data.csv'
INTO TABLE users (username, email, age);
```

### Exportar Dados: `SELECT INTO OUTFILE`

| Ação | Sintaxe |
| --- | --- |
| Exportar resultados de consulta para arquivos. | `SELECT * FROM users INTO OUTFILE '/tmp/users.csv' FIELDS TERMINATED BY ',';` |

```sql
# Exportar para arquivo CSV
SELECT username, email, age
FROM users
INTO OUTFILE '/path/to/export.csv'
FIELDS TERMINATED BY ','
ENCLOSED BY '"'
LINES TERMINATED BY '\n';
```

### Backup e Restauração: `mysqldump` / `mysql`

| Ação | Sintaxe |
| --- | --- |
| Backup de tabelas específicas | `mysqldump -u username -p database_name table1 table2 > tables_backup.sql` |
| Exportar do servidor remoto | `mysqldump -h remote_host -u username -p database_name > remote_backup.sql` |
| Cópia direta de dados entre servidores | `mysqldump -h source_host -u user -p db_name \| mysql -h dest_host -u user -p db_name` |

```bash
# Backup de tabelas específicas
mysqldump -u username -p database_name table1 table2 > tables_backup.sql
# Restaurar a partir do backup
mysql -u username -p database_name < backup.sql
# Exportar do servidor remoto
mysqldump -h remote_host -u username -p database_name > remote_backup.sql
# Importar para banco de dados local
mysql -u local_user -p local_database < remote_backup.sql
# Cópia direta de dados entre servidores
mysqldump -h source_host -u user -p db_name | mysql -h dest_host -u user -p db_name
```

## Tipos de Dados e Funções

### Tipos de Dados Comuns: Números, Texto, Datas

| Ação | Sintaxe |
| --- | --- |
| Tipos numéricos | `INT, BIGINT, DECIMAL(10,2), FLOAT, DOUBLE` |
| Tipos de string | `VARCHAR(255), TEXT, CHAR(10), MEDIUMTEXT, LONGTEXT` |
| Tipos de data e hora | `DATE, TIME, DATETIME, TIMESTAMP, YEAR` |
| Booleano e binário | `BOOLEAN, BLOB, VARBINARY` |

```sql
# Tipos numéricos
INT, BIGINT, DECIMAL(10,2), FLOAT, DOUBLE
# Tipos de string
VARCHAR(255), TEXT, CHAR(10), MEDIUMTEXT, LONGTEXT
# Tipos de data e hora
DATE, TIME, DATETIME, TIMESTAMP, YEAR
# Booleano e binário
BOOLEAN, BLOB, VARBINARY

# Criação de tabela de exemplo
CREATE TABLE products (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    price DECIMAL(10,2),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
```

### Funções de String: `CONCAT` / `SUBSTRING` / `LENGTH`

| Ação | Sintaxe |
| --- | --- |
| Concatenação de string | `SELECT CONCAT(first_name, ' ', last_name) as full_name FROM users;` |
| Correspondência de padrão e substituição | `SELECT REPLACE(phone, '-', '.') FROM users WHERE phone LIKE '___-___-____';` |

```sql
# Concatenação de string
SELECT CONCAT(first_name, ' ', last_name) as full_name FROM users;
# Operações de string
SELECT SUBSTRING(email, 1, LOCATE('@', email)-1) as username FROM users;
SELECT LENGTH(username), UPPER(username) FROM users;
# Correspondência de padrão e substituição
SELECT REPLACE(phone, '-', '.') FROM users WHERE phone LIKE '___-___-____';
```

### Funções de Data: `NOW()` / `DATE_ADD` / `DATEDIFF`

| Ação | Sintaxe |
| --- | --- |
| Data e hora atuais | `SELECT NOW(), CURDATE(), CURTIME();` |
| Formatação de data | `SELECT DATE_FORMAT(created_at, '%Y-%m-%d %H:%i') as formatted_date FROM orders;` |

```sql
# Data e hora atuais
SELECT NOW(), CURDATE(), CURTIME();
# Aritmética de data
SELECT DATE_ADD(created_at, INTERVAL 30 DAY) as expiry_date FROM users;
SELECT DATEDIFF(NOW(), created_at) as days_since_signup FROM users;
# Formatação de data
SELECT DATE_FORMAT(created_at, '%Y-%m-%d %H:%i') as formatted_date FROM orders;
```

### Funções Numéricas: `ROUND` / `ABS` / `RAND`

| Ação | Sintaxe |
| --- | --- |
| Funções matemáticas | `SELECT ROUND(price, 2), ABS(profit_loss), SQRT(area) FROM products;` |
| Aleatório e estatístico | `SELECT RAND(), FLOOR(price), CEIL(rating) FROM products;` |
| Matemática de agregação | `SELECT AVG(price), STDDEV(price), VARIANCE(price) FROM products;` |

## Gerenciamento de Transações

### Controle de Transação: `BEGIN` / `COMMIT` / `ROLLBACK`

| Ação | Sintaxe |
| --- | --- |
| Iniciar transação | `BEGIN;` |
| ou | `START TRANSACTION;` |
| Confirmar alterações | `COMMIT;` |
| Ou reverter em caso de erro | `ROLLBACK;` |

```sql
# Iniciar transação
BEGIN;
# ou
START TRANSACTION;
# Executar operações
UPDATE accounts SET balance = balance - 100 WHERE id = 1;
UPDATE accounts SET balance = balance + 100 WHERE id = 2;
# Confirmar alterações
COMMIT;
# Ou reverter em caso de erro
ROLLBACK;
```

### Nível de Isolamento da Transação: `SET TRANSACTION ISOLATION`

| Ação | Sintaxe |
| --- | --- |
| Controlar como as transações interagem umas com as outras. | `SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED;` |

```sql
# Definir nível de isolamento
SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
SET TRANSACTION ISOLATION LEVEL REPEATABLE READ;
SET TRANSACTION ISOLATION LEVEL SERIALIZABLE;
# Mostrar nível de isolamento atual
SELECT @@transaction_isolation;
```

### Bloqueio: `LOCK TABLES` / `SELECT FOR UPDATE`

| Ação | Sintaxe |
| --- | --- |
| Controlar o acesso concorrente aos dados. | `SELECT * FROM users WHERE id = 1 FOR UPDATE;` |

```sql
# Bloquear tabelas para acesso exclusivo
LOCK TABLES users WRITE, orders READ;
# Executar operações
# ...
UNLOCK TABLES;
# Bloqueio de nível de linha em transações
BEGIN;
SELECT * FROM accounts WHERE id = 1 FOR UPDATE;
UPDATE accounts SET balance = balance - 100 WHERE id = 1;
COMMIT;
```

### Savepoints: `SAVEPOINT` / `ROLLBACK TO`

| Ação | Sintaxe |
| --- | --- |
| Criar pontos de reversão dentro de transações. | `SAVEPOINT before_edit;` |

```sql
BEGIN;
INSERT INTO users (username) VALUES ('user1');
SAVEPOINT sp1;
INSERT INTO users (username) VALUES ('user2');
SAVEPOINT sp2;
INSERT INTO users (username) VALUES ('user3');
# Reverter para savepoint
ROLLBACK TO sp1;
COMMIT;
```

## Técnicas SQL Avançadas

### Expressões de Tabela Comuns (CTEs): `WITH`

| Ação | Sintaxe |
| --- | --- |
| Criar conjuntos de resultados temporários para consultas complexas. | `WITH active AS (SELECT * FROM users WHERE active = 1) SELECT * FROM active;` |

```sql
# CTE simples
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

### Procedimentos Armazenados: `CREATE PROCEDURE`

| Ação | Sintaxe |
| --- | --- |
| Criar procedimentos de banco de dados reutilizáveis. | `CREATE PROCEDURE list_users() SELECT * FROM users;` |

```sql
# Criar procedimento armazenado
DELIMITER //
CREATE PROCEDURE GetUserOrders(IN user_id INT)
BEGIN
    SELECT o.*, p.product_name
    FROM orders o
    JOIN products p ON o.product_id = p.id
    WHERE o.user_id = user_id;
END //
DELIMITER ;
# Chamar procedimento
CALL GetUserOrders(123);
```

### Triggers: `CREATE TRIGGER`

| Ação | Sintaxe |
| --- | --- |
| Executar código automaticamente em resposta a eventos de banco de dados. | `SHOW TRIGGERS;` |

```sql
# Criar trigger para log de auditoria
CREATE TRIGGER user_update_audit
AFTER UPDATE ON users
FOR EACH ROW
BEGIN
    INSERT INTO user_audit (user_id, old_email, new_email, changed_at)
    VALUES (NEW.id, OLD.email, NEW.email, NOW());
END;
# Mostrar triggers
SHOW TRIGGERS;
```

### Views: `CREATE VIEW`

| Ação | Sintaxe |
| --- | --- |
| Usar view como uma tabela | `SELECT * FROM active_users WHERE username LIKE 'john%';` |
| Excluir view | `DROP VIEW active_users;` |

```sql
# Criar view
CREATE VIEW active_users AS
SELECT id, username, email, created_at
FROM users
WHERE status = 'active' AND last_login > DATE_SUB(NOW(), INTERVAL 30 DAY);
# Usar view como uma tabela
SELECT * FROM active_users WHERE username LIKE 'john%';
# Excluir view
DROP VIEW active_users;
```

## Instalação e Configuração do MySQL

### Instalação: Gerenciadores de Pacotes

| Ação | Sintaxe |
| --- | --- |
| CentOS/RHEL | `sudo yum install mysql-server` |
| macOS com Homebrew | `brew install mysql` |
| Iniciar serviço MySQL | `sudo systemctl start mysql` |

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install mysql-server
# CentOS/RHEL
sudo yum install mysql-server
# macOS com Homebrew
brew install mysql
# Iniciar serviço MySQL
sudo systemctl start mysql
```

### Docker: `docker run mysql`

| Ação | Sintaxe |
| --- | --- |
| Executar contêiner MySQL | `docker run --name mysql-dev -e MYSQL_ROOT_PASSWORD=password -p 3306:3306 -d mysql:8.0` |
| Conectar ao MySQL conteinerizado | `docker exec -it mysql-dev mysql -u root -p` |
| Criar banco de dados no contêiner | `docker exec -it mysql-dev mysql -u root -p -e "CREATE DATABASE testdb;"` |

### Configuração Inicial e Segurança

| Ação | Sintaxe |
| --- | --- |
| Executar script de segurança | `sudo mysql_secure_installation` |
| Conectar ao MySQL | `mysql -u root -p` |
| Mostrar versão do MySQL | `SELECT VERSION();` |
| Verificar status da conexão | `STATUS;` |
| Definir senha do root | `ALTER USER 'root'@'localhost' IDENTIFIED BY 'new_password';` |

## Configuração e Ajustes

### Arquivos de Configuração: `my.cnf`

| Ação | Sintaxe |
| --- | --- |
| Modificar as configurações de configuração do servidor MySQL. | `mysql --help` |

```ini
# Locais comuns de configuração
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

### Configuração em Tempo de Execução: `SET GLOBAL`

| Ação | Sintaxe |
| --- | --- |
| Alterar configurações enquanto o MySQL está em execução. | `SHOW GLOBAL VARIABLES;` |

```sql
# Definir variáveis globais
SET GLOBAL max_connections = 500;
SET GLOBAL slow_query_log = ON;
# Mostrar configurações atuais
SHOW VARIABLES LIKE 'max_connections';
SHOW GLOBAL STATUS LIKE 'Slow_queries';
```

### Ajuste de Desempenho: Memória e Cache

| Ação | Sintaxe |
| --- | --- |
| Otimizar as configurações de desempenho do MySQL. | `EXPLAIN SELECT * FROM users WHERE id = 1;` |

```sql
# Mostrar uso de memória
SHOW VARIABLES LIKE '%buffer_pool_size%';
SHOW VARIABLES LIKE '%query_cache%';
# Monitorar desempenho
SHOW STATUS LIKE 'Qcache%';
SHOW STATUS LIKE 'Created_tmp%';
# Configurações do InnoDB
SET GLOBAL innodb_buffer_pool_size = 2147483648; -- 2GB
```

### Configuração de Logs: Logs de Erro e Consulta

| Ação | Sintaxe |
| --- | --- |
| Configurar o registro do MySQL para monitoramento e depuração. | `SHOW VARIABLES LIKE 'slow_query_log';` |

```sql
# Habilitar registro de consulta
SET GLOBAL general_log = 'ON';
SET GLOBAL general_log_file = '/var/log/mysql/query.log';
# Log de consulta lenta
SET GLOBAL slow_query_log = 'ON';
SET GLOBAL long_query_time = 1;
# Mostrar configurações de log
SHOW VARIABLES LIKE '%log%';
```

## Links Relevantes

- [Folha de Dicas de Banco de Dados](./database.md)
- [Folha de Dicas PostgreSQL](./postgresql.md)
- [Folha de Dicas SQLite](./sqlite.md)
- [Folha de Dicas MongoDB](./mongodb.md)
- [Folha de Dicas Redis](./redis.md)
- [Folha de Dicas Python](https://labex.io/pythoncheatsheet/pt)
- [Folha de Dicas JavaScript](./javascript.md)
- [Folha de Dicas DevOps](./devops.md)
