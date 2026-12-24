---
reference: syntax
title: 'Folha de consulta de comandos SQL | LabEx'
description: 'Folha de consulta de comandos SQL para bancos de dados. Referência rápida para CREATE, SELECT, INSERT, UPDATE, DELETE, JOIN, GROUP BY, índices, transações, usuários, backups e boas práticas SQL.'
pdfUrl: '/cheatsheets/pdf/database-cheatsheet.pdf'
---

# Folha de consulta de comandos SQL

> [Pratique comandos SQL com laboratórios práticos](https://labex.io/pt/learn/database)
>
> Use esta folha de consulta de comandos SQL como referência prática para criação de bancos de dados, design de tabelas, consultas, joins, agregações, índices, transações, permissões, backups e otimização de consultas em bancos relacionais.

## Criação e Gerenciamento de Banco de Dados

### Criar Banco de Dados: `CREATE DATABASE`

| Ação | Sintaxe |
| --- | --- |
| Criar um novo banco de dados | `CREATE DATABASE company_db;` |
| Criar banco de dados com conjunto de caracteres | `CREATE DATABASE company_db CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;` |
| Usar o banco de dados | `USE company_db;` |

:::quiz database-create-1
O que `CREATE DATABASE company_db` faz?

- [x] Cria um novo banco de dados vazio chamado company_db
- [ ] Cria uma tabela no banco de dados
- [ ] Exclui o banco de dados
- [ ] Faz backup do banco de dados

`CREATE DATABASE` cria um novo banco de dados vazio. Após a criação, você precisa usar `USE` para selecioná-lo e então criar tabelas dentro dele.
:::

### Mostrar Bancos de Dados: `SHOW DATABASES`

| Ação | Sintaxe |
| --- | --- |
| Listar todos os bancos de dados | `SHOW DATABASES;` |
| Mostrar informações do banco de dados | `SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA;` |
| Mostrar banco de dados atual | `SELECT DATABASE();` |

### Excluir Banco de Dados: `DROP DATABASE`

| Ação | Sintaxe |
| --- | --- |
| Excluir banco de dados (tenha cuidado!) | `DROP DATABASE old_company_db;` |
| Excluir banco de dados se ele existir | `DROP DATABASE IF EXISTS old_company_db;` |

### Backup de Banco de Dados: `mysqldump`

| Ação | Sintaxe |
| --- | --- |
| Crie cópias de backup do seu banco de dados. | `mysqldump -u root -p mydb > backup.sql` |

```sql
-- Backup via linha de comando
mysqldump -u username -p database_name > backup.sql
-- Restaurar a partir do backup
mysql -u username -p database_name < backup.sql
```

### Usuários do Banco de Dados: `CREATE USER`

| Ação | Sintaxe |
| --- | --- |
| Criar novo usuário | `CREATE USER 'newuser'@'localhost' IDENTIFIED BY 'password';` |
| Conceder privilégios | `GRANT SELECT, INSERT ON company_db.* TO 'newuser'@'localhost';` |
| Mostrar privilégios do usuário | `SHOW GRANTS FOR 'newuser'@'localhost';` |

### Informações do Banco de Dados: `INFORMATION_SCHEMA`

| Ação | Sintaxe |
| --- | --- |
| Mostrar todas as tabelas | `SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = 'company_db';` |
| Mostrar colunas da tabela | `DESCRIBE employees;` |

## Estrutura e Informações da Tabela

### Criar Tabela: `CREATE TABLE`

| Ação | Sintaxe |
| --- | --- |
| Defina novas tabelas com colunas e tipos de dados. | `CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(80));` |

```sql
-- Criação básica de tabela
CREATE TABLE employees (
    id INT AUTO_INCREMENT PRIMARY
KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) UNIQUE,
    salary DECIMAL(10,2),
    hire_date DATE,
    department VARCHAR(50)
);
-- Mostrar estrutura da tabela
DESCRIBE employees;
SHOW COLUMNS FROM employees;
```

### Alterar Tabela: `ALTER TABLE`

| Ação | Sintaxe |
| --- | --- |
| Adicionar nova coluna | `ALTER TABLE employees ADD COLUMN phone VARCHAR(15);` |
| Modificar tipo de coluna | `ALTER TABLE employees MODIFY COLUMN salary DECIMAL(12,2);` |
| Excluir coluna | `ALTER TABLE employees DROP COLUMN phone;` |
| Renomear tabela | `RENAME TABLE employees TO staff;` |

:::quiz database-alter-1
O que `ALTER TABLE employees ADD COLUMN phone VARCHAR(15)` faz?

- [ ] Exclui a coluna phone
- [ ] Modifica a coluna phone
- [x] Adiciona uma nova coluna chamada phone à tabela employees
- [ ] Renomeia a tabela

`ALTER TABLE ... ADD COLUMN` adiciona uma nova coluna a uma tabela existente. A nova coluna será adicionada com o tipo de dado especificado e será NULL para as linhas existentes, a menos que você especifique um valor padrão.
:::

### Informações da Tabela: `SHOW`

| Ação | Sintaxe |
| --- | --- |
| Mostrar todas as tabelas | `SHOW TABLES;` |
| Mostrar estrutura da tabela | `SHOW CREATE TABLE employees;` |
| Mostrar status da tabela | `SHOW TABLE STATUS LIKE 'employees';` |
| Contar linhas na tabela | `SELECT COUNT(*) FROM employees;` |

## Manipulação de Dados e Operações CRUD

### Inserir Dados: `INSERT INTO`

| Ação | Sintaxe |
| --- | --- |
| Adicione novos registros às suas tabelas. | `INSERT INTO users (id, name) VALUES (1, 'Ada');` |

```sql
-- Inserir registro único
INSERT INTO employees (name, email, salary, hire_date,
department)
VALUES ('John Doe', 'john@company.com', 75000.00,
'2024-01-15', 'Engineering');
-- Inserir múltiplos registros
INSERT INTO employees (name, email, salary,
department) VALUES
('Jane Smith', 'jane@company.com', 80000.00,
'Marketing'),
('Bob Johnson', 'bob@company.com', 65000.00, 'Sales');
-- Inserir a partir de outra tabela
INSERT INTO backup_employees
SELECT * FROM employees WHERE department =
'Engineering';
```

### Atualizar Dados: `UPDATE`

| Ação | Sintaxe |
| --- | --- |
| Atualizar registro único | `UPDATE employees SET salary = 85000.00, department = 'Senior Engineering' WHERE id = 1;` |
| Atualizar com JOIN | `UPDATE employees e JOIN departments d ON e.department = d.name SET e.salary = e.salary + d.bonus;` |

```sql
-- Atualizar registro único
UPDATE employees
SET salary = 85000.00, department = 'Senior Engineering'
WHERE id = 1;
-- Atualizar múltiplos registros
UPDATE employees
SET salary = salary * 1.05
WHERE hire_date < '2024-01-01';
-- Atualizar com JOIN
UPDATE employees e
JOIN departments d ON e.department = d.name
SET e.salary = e.salary + d.bonus;
```

### Excluir Dados: `DELETE FROM`

| Ação | Sintaxe |
| --- | --- |
| Excluir registros específicos | `DELETE FROM employees WHERE department = 'Temporary';` |
| Truncar tabela (mais rápido para todos os registros) | `TRUNCATE TABLE temp_employees;` |

```sql
-- Excluir registros específicos
DELETE FROM employees
WHERE department = 'Temporary';
-- Excluir com condições
DELETE FROM employees
WHERE hire_date < '2020-01-01' AND salary < 50000;
-- Truncar tabela (mais rápido para todos os registros)
TRUNCATE TABLE temp_employees;
```

### Substituir Dados: `REPLACE INTO`

| Ação | Sintaxe |
| --- | --- |
| Inserir ou atualizar registros com base na chave primária. | `REPLACE INTO users (id, name) VALUES (1, 'Ada');` |

```sql
-- Substituir registro (inserir ou atualizar)
REPLACE INTO employees (id, name, email, salary)
VALUES (1, 'John Doe Updated',
'john.new@company.com', 90000);
-- Em caso de chave duplicada, atualizar
INSERT INTO employees (id, name, salary)
VALUES (1, 'John Doe', 85000)
ON DUPLICATE KEY UPDATE salary = VALUES(salary);
```

## Consulta e Seleção de Dados

### SELECT Básico: `SELECT`

<!-- quick: SELECT id, name FROM users; -->

| Ação | Sintaxe |
| --- | --- |
| Selecionar todas as colunas | `SELECT * FROM employees;` |
| Selecionar colunas específicas | `SELECT name, email, salary FROM employees;` |
| Selecionar com alias | `SELECT name AS employee_name, salary AS annual_salary FROM employees;` |
| Selecionar valores distintos | `SELECT DISTINCT department FROM employees;` |

### Filtragem de Dados: `WHERE`

<!-- quick: SELECT * FROM users WHERE id = 1; -->

| Ação | Sintaxe |
| --- | --- |
| Condições básicas | `SELECT * FROM employees WHERE salary > 70000;` |
| Múltiplas condições | `SELECT * FROM employees WHERE department = 'Engineering' AND salary > 75000;` |
| Correspondência de padrão | `SELECT * FROM employees WHERE name LIKE 'John%';` |
| Consultas de intervalo | `SELECT * FROM employees WHERE hire_date BETWEEN '2023-01-01' AND '2023-12-31';` |

:::quiz database-where-1
O que `LIKE 'John%'` corresponde em uma cláusula WHERE?

- [ ] Apenas correspondências exatas para "John"
- [ ] Valores que terminam com "John"
- [x] Valores que começam com "John"
- [ ] Valores que contêm "John" em qualquer lugar

O curinga `%` em SQL corresponde a qualquer sequência de caracteres. `LIKE 'John%'` corresponde a qualquer valor que comece com "John", como "John", "Johnny", "Johnson", etc.
:::

### Ordenação de Dados: `ORDER BY`

<!-- quick: SELECT * FROM users ORDER BY name; -->

| Ação | Sintaxe |
| --- | --- |
| Ordenar por coluna única | `SELECT * FROM employees ORDER BY salary DESC;` |
| Ordenar por múltiplas colunas | `SELECT * FROM employees ORDER BY department ASC, salary DESC;` |
| Ordenar com LIMIT | `SELECT * FROM employees ORDER BY hire_date DESC LIMIT 10;` |

### Limitar Resultados: `LIMIT`

<!-- quick: SELECT * FROM users LIMIT 10; -->

| Ação | Sintaxe |
| --- | --- |
| Limitar número de resultados | `SELECT * FROM employees LIMIT 5;` |
| Paginação com OFFSET | `SELECT * FROM employees ORDER BY id LIMIT 10 OFFSET 20;` |
| Top N resultados | `SELECT * FROM employees ORDER BY salary DESC LIMIT 5;` |

## Consultas Avançadas

### Funções de Agregação: `COUNT`, `SUM`, `AVG`

<!-- quick: SELECT COUNT(*) FROM users; -->

| Ação | Sintaxe |
| --- | --- |
| Contar registros | `SELECT COUNT(*) FROM employees;` |
| Soma e média | `SELECT SUM(salary) as total_payroll, AVG(salary) as avg_salary FROM employees;` |
| Estatísticas de grupo | `SELECT department, COUNT(*) as employee_count, AVG(salary) as avg_salary FROM employees GROUP BY department;` |
| Cláusula HAVING para filtragem de grupo | `SELECT department, COUNT(*) as count FROM employees GROUP BY department HAVING COUNT(*) > 5;` |

### Subconsultas: Consultas Aninhadas

| Ação | Sintaxe |
| --- | --- |
| Subconsulta na cláusula WHERE | `SELECT * FROM employees WHERE salary > (SELECT AVG(salary) FROM employees);` |
| Subconsulta com IN | `SELECT * FROM employees WHERE department IN ( SELECT name FROM departments WHERE budget > 100000 );` |

```sql
-- Subconsulta na cláusula WHERE
SELECT * FROM employees
WHERE salary > (SELECT AVG(salary) FROM employees);
-- Subconsulta com IN
SELECT * FROM employees
WHERE department IN (
    SELECT name FROM departments WHERE budget >
100000
);
-- Subconsulta correlacionada
SELECT * FROM employees e1
WHERE salary > (
    SELECT AVG(salary) FROM employees e2
    WHERE e2.department = e1.department
);
```

### Junções de Tabela: `JOIN`

<!-- quick: SELECT u.name FROM users u JOIN orders o ON u.id = o.user_id; -->

| Ação | Sintaxe |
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
-- Múltiplas junções
SELECT e.name, d.department_name, p.project_name
FROM employees e
LEFT JOIN departments d ON e.department = d.id
LEFT JOIN projects p ON e.id = p.employee_id;
```

### Funções de Janela: Análise Avançada

| Ação | Sintaxe |
| --- | --- |
| Numeração de linha | `SELECT name, salary, ROW_NUMBER() OVER (ORDER BY salary DESC) as rank FROM employees;` |
| Totais acumulados | `SELECT name, salary, SUM(salary) OVER (ORDER BY hire_date) as running_total FROM employees;` |
| Particionar por grupos | `SELECT name, department, salary, AVG(salary) OVER (PARTITION BY department) as dept_avg FROM employees;` |

## Restrições e Integridade do Banco de Dados

### Chaves Primárias: `PRIMARY KEY`

| Ação | Sintaxe |
| --- | --- |
| Chave primária de coluna única | `CREATE TABLE employees ( id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100) );` |
| Chave primária composta | `CREATE TABLE order_items ( order_id INT, product_id INT, quantity INT, PRIMARY KEY (order_id, product_id) );` |

### Chaves Estrangeiras: `FOREIGN KEY`

| Ação | Sintaxe |
| --- | --- |
| Mantenha a integridade referencial entre tabelas. | `FOREIGN KEY (user_id) REFERENCES users(id)` |

```sql
-- Adicionar restrição de chave estrangeira
CREATE TABLE orders (
    id INT PRIMARY KEY,
    customer_id INT,
    FOREIGN KEY (customer_id) REFERENCES customers(id)
);
-- Adicionar chave estrangeira a tabela existente
ALTER TABLE employees
ADD CONSTRAINT fk_department
FOREIGN KEY (department_id) REFERENCES
departments(id);
```

### Restrições Únicas: `UNIQUE`

| Ação | Sintaxe |
| --- | --- |
| Restrição única em coluna única | `ALTER TABLE employees ADD CONSTRAINT unique_email UNIQUE (email);` |
| Restrição única composta | `ALTER TABLE employees ADD CONSTRAINT unique_name_dept UNIQUE (name, department);` |

### Restrições CHECK: `CHECK`

| Ação | Sintaxe |
| --- | --- |
| Restrição check simples | `ALTER TABLE employees ADD CONSTRAINT check_salary CHECK (salary > 0);` |
| Restrição check complexa | `ALTER TABLE employees ADD CONSTRAINT check_age CHECK (YEAR(CURDATE()) - YEAR(birth_date) >= 18);` |

## Desempenho e Otimização de Banco de Dados

### Índices: `CREATE INDEX`

| Ação | Sintaxe |
| --- | --- |
| Criar índice em coluna única | `CREATE INDEX idx_employee_name ON employees(name);` |
| Índice composto | `CREATE INDEX idx_dept_salary ON employees(department, salary);` |
| Índice único | `CREATE UNIQUE INDEX idx_employee_email ON employees(email);` |
| Mostrar índices da tabela | `SHOW INDEX FROM employees;` |

### Otimização de Consultas: `EXPLAIN`

| Ação | Sintaxe |
| --- | --- |
| Analisar plano de execução da consulta | `EXPLAIN SELECT * FROM employees WHERE salary > 75000;` |
| Análise detalhada | `EXPLAIN ANALYZE SELECT e.name, d.department_name FROM employees e JOIN departments d ON e.department = d.id;` |

### Monitoramento de Desempenho

| Ação | Sintaxe |
| --- | --- |
| Mostrar processos em execução | `SHOW PROCESSLIST;` |
| Mostrar status do banco de dados | `SHOW STATUS LIKE 'Slow_queries';` |
| Informações do cache de consulta | `SHOW STATUS LIKE 'Qcache%';` |

### Manutenção de Banco de Dados

| Ação | Sintaxe |
| --- | --- |
| Otimização de tabela | `OPTIMIZE TABLE employees;` |
| Analisar estatísticas da tabela | `ANALYZE TABLE employees;` |
| Verificar integridade da tabela | `CHECK TABLE employees;` |
| Reparar tabela se necessário | `REPAIR TABLE employees;` |

## Importação/Exportação de Dados

### Importar Dados: `LOAD DATA`

| Ação | Sintaxe |
| --- | --- |
| Importe dados de arquivos externos para tabelas de banco de dados. | `LOAD DATA LOCAL INFILE 'data.csv' INTO TABLE users FIELDS TERMINATED BY ',';` |

```sql
-- Importar de arquivo CSV
LOAD DATA INFILE 'employees.csv'
INTO TABLE employees
FIELDS TERMINATED BY ','
LINES TERMINATED BY '\n'
IGNORE 1 ROWS;
-- Importar com mapeamento de colunas
LOAD DATA INFILE 'data.csv'
INTO TABLE employees (name, email, salary);
```

### Exportar Dados: `SELECT INTO`

| Ação | Sintaxe |
| --- | --- |
| Exporte resultados de consultas para arquivos externos. | `SELECT * FROM users INTO OUTFILE '/tmp/users.csv' FIELDS TERMINATED BY ',';` |

```sql
-- Exportar para arquivo CSV
SELECT name, email, salary
INTO OUTFILE 'employee_export.csv'
FIELDS TERMINATED BY ','
LINES TERMINATED BY '\n'
FROM employees;
-- Exportar com mysqldump
mysqldump -u username -p --tab=/path/to/export
database_name table_name
```

### Migração de Dados: Entre Bancos de Dados

| Ação | Sintaxe |
| --- | --- |
| Criar tabela a partir da estrutura existente | `CREATE TABLE employees_backup LIKE employees;` |
| Copiar dados entre tabelas | `INSERT INTO employees_backup SELECT * FROM employees;` |
| Migrar com condições | `INSERT INTO new_employees SELECT * FROM old_employees WHERE active = 1;` |

### Operações em Lote

| Ação | Sintaxe |
| --- | --- |
| Lide com operações de dados em grande escala de forma eficiente. | `INSERT INTO users (id, name) VALUES (1, 'Ada'), (2, 'Sam');` |

```sql
-- Inserção em lote com INSERT IGNORE
INSERT IGNORE INTO employees (name, email) VALUES
('John Doe', 'john@email.com'),
('Jane Smith', 'jane@email.com');
-- Atualizações em lote
UPDATE employees SET salary = salary * 1.1 WHERE
department = 'Sales';
```

## Segurança e Controle de Acesso do Banco de Dados

### Gerenciamento de Usuários: `CREATE USER`

| Ação | Sintaxe |
| --- | --- |
| Criar usuário com senha | `CREATE USER 'app_user'@'localhost' IDENTIFIED BY 'secure_password';` |
| Criar usuário para host específico | `CREATE USER 'remote_user'@'192.168.1.%' IDENTIFIED BY 'password';` |
| Excluir usuário | `DROP USER 'old_user'@'localhost';` |

### Permissões: `GRANT` & `REVOKE`

| Ação | Sintaxe |
| --- | --- |
| Conceder privilégios específicos | `GRANT SELECT, INSERT ON company_db.employees TO 'app_user'@'localhost';` |
| Conceder todos os privilégios | `GRANT ALL PRIVILEGES ON company_db.* TO 'admin_user'@'localhost';` |
| Revogar privilégios | `REVOKE INSERT ON company_db.employees FROM 'app_user'@'localhost';` |
| Mostrar concessões do usuário | `SHOW GRANTS FOR 'app_user'@'localhost';` |

### Funções do Banco de Dados

| Ação | Sintaxe |
| --- | --- |
| Criar função (MySQL 8.0+) | `CREATE ROLE 'app_read_role', 'app_write_role';` |
| Atribuir função ao usuário | `GRANT 'app_read_role' TO 'readonly_user'@'localhost';` |

```sql
-- Criar função (MySQL 8.0+)
CREATE ROLE 'app_read_role', 'app_write_role';
-- Conceder privilégios à função
GRANT SELECT ON company_db.* TO 'app_read_role';
GRANT INSERT, UPDATE, DELETE ON company_db.* TO
'app_write_role';
-- Atribuir função ao usuário
GRANT 'app_read_role' TO 'readonly_user'@'localhost';
```

### Prevenção de Injeção SQL

| Ação | Sintaxe |
| --- | --- |
| Proteja-se contra vulnerabilidades de segurança comuns. | `SELECT * FROM users WHERE id = ?;` |

```sql
-- Usar prepared statements (nível de aplicação)
-- Ruim: SELECT * FROM users WHERE id = ' + userInput
-- Bom: Usar consultas parametrizadas
-- Validar tipos de dados de entrada
-- Usar stored procedures quando possível
-- Aplicar princípio do menor privilégio
```

## Instalação e Configuração do Banco de Dados

### Instalação do MySQL

| Ação | Sintaxe |
| --- | --- |
| Banco de dados relacional de código aberto popular. | `sudo apt install mysql-server` |

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install mysql-server
# Iniciar serviço MySQL
sudo systemctl start mysql
sudo systemctl enable mysql
# Instalação segura
sudo mysql_secure_installation
```

### Instalação do PostgreSQL

| Ação | Sintaxe |
| --- | --- |
| Banco de dados relacional de código aberto avançado. | `sudo apt install postgresql` |

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install postgresql
postgresql-contrib
# Mudar para usuário postgres
sudo -u postgres psql
# Criar banco de dados e usuário
CREATE DATABASE myapp;
CREATE USER myuser WITH
PASSWORD 'mypassword';
```

### Configuração do SQLite

| Ação | Sintaxe |
| --- | --- |
| Instalar SQLite | `sudo apt install sqlite3` |
| Criar arquivo de banco de dados | `sqlite3 mydatabase.db` |

```bash
# Instalar SQLite
sudo apt install sqlite3
# Criar arquivo de banco de dados
sqlite3 mydatabase.db
# Comandos básicos do SQLite
.help
.tables
.schema tablename
.quit
```

## Configuração e Ajuste do Banco de Dados

### Configuração do MySQL

| Ação | Sintaxe |
| --- | --- |
| Parâmetros chave de configuração do MySQL. | `SHOW VARIABLES LIKE 'max_connections';` |

```sql
-- Arquivo de configuração my.cnf
[mysqld]
innodb_buffer_pool_size = 1G
max_connections = 200
query_cache_size = 64M
tmp_table_size = 64M
max_heap_table_size = 64M
-- Mostrar configurações atuais
SHOW VARIABLES LIKE 'innodb_buffer_pool_size';
SHOW STATUS LIKE 'Connections';
```

### Gerenciamento de Conexão

| Ação | Sintaxe |
| --- | --- |
| Mostrar conexões atuais | `SHOW PROCESSLIST;` |
| Matar conexão específica | `KILL CONNECTION 123;` |

```sql
-- Mostrar conexões atuais
SHOW PROCESSLIST;
-- Matar conexão específica
KILL CONNECTION 123;
-- Configurações de timeout de conexão
SET SESSION wait_timeout = 600;
SET SESSION interactive_timeout = 600;
```

### Configuração de Backup

| Ação | Sintaxe |
| --- | --- |
| Configurar backups automatizados de banco de dados. | `mysqldump --single-transaction -u root -p mydb > backup.sql` |

```bash
# Script de backup automatizado
#!/bin/bash
DATE=$(date +%Y%m%d_%H%M%S)
mysqldump -u backup_user -p mydatabase >
backup_$DATE.sql
# Agendar com cron
0 2 * * * /path/to/backup_script.sh
```

### Monitoramento e Registro (Logging)

| Ação | Sintaxe |
| --- | --- |
| Monitore a atividade e o desempenho do banco de dados. | `SHOW PROCESSLIST;` |

```sql
-- Configuração de recuperação ponto-no-tempo
SET GLOBAL log_bin = ON;
-- Habilitar log de consultas lentas
SET GLOBAL slow_query_log = 'ON';
SET GLOBAL long_query_time = 2;
-- Mostrar tamanho do banco de dados
SELECT
    table_schema AS 'Database',
    SUM(data_length + index_length) / 1024 / 1024 AS 'Size
(MB)'
FROM information_schema.tables
GROUP BY table_schema;
```

## Melhores Práticas de SQL

### Melhores Práticas de Escrita de Consultas

| Ação | Sintaxe |
| --- | --- |
| Usar aliases de tabela significativos | `SELECT e.name, d.department_name FROM employees e JOIN departments d ON e.dept_id = d.id;` |
| Especificar nomes de coluna em vez de SELECT * | `SELECT name, email, salary FROM employees;` |

```sql
-- Usar aliases de tabela significativos
SELECT e.name, d.department_name
FROM employees e
JOIN departments d ON e.dept_id = d.id;
-- Especificar nomes de coluna em vez de SELECT *
SELECT name, email, salary FROM employees;
-- Usar tipos de dados apropriados
CREATE TABLE products (
    id INT PRIMARY KEY,
    price DECIMAL(10,2) NOT NULL,
    created_at TIMESTAMP DEFAULT
CURRENT_TIMESTAMP
);
```

### Dicas de Otimização de Desempenho

| Ação | Sintaxe |
| --- | --- |
| Usar índices em colunas consultadas frequentemente | `CREATE INDEX idx_employee_dept ON employees(department);` |
| Limitar conjuntos de resultados quando possível | `SELECT name FROM employees WHERE active = 1 LIMIT 100;` |
| Usar EXISTS em vez de IN para subconsultas | `SELECT * FROM customers c WHERE EXISTS (SELECT 1 FROM orders o WHERE o.customer_id = c.id);` |

## Links Relevantes

- [Folha de Dicas MySQL](./mysql.md)
- [Folha de Dicas PostgreSQL](./postgresql.md)
- [Folha de Dicas SQLite](./sqlite.md)
- [Folha de Dicas MongoDB](./mongodb.md)
- [Folha de Dicas Redis](./redis.md)
- [Folha de Dicas Python](https://labex.io/pythoncheatsheet/pt)
- [Folha de Dicas JavaScript](./javascript.md)
- [Folha de Dicas DevOps](./devops.md)
