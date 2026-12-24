---
reference: commands
title: 'Guia Rápido Redis | LabEx'
description: 'Aprenda o Redis, o armazenamento de dados em memória, com este guia completo. Referência rápida para comandos Redis, estruturas de dados, cache, pub/sub, persistência e soluções de cache de alto desempenho.'
pdfUrl: '/cheatsheets/pdf/redis-cheatsheet.pdf'
---

# Folha de Dicas do Redis

> [Aprenda Redis com Laboratórios Práticos](https://labex.io/pt/learn/redis)
>
> Aprenda operações de estrutura de dados na memória do Redis através de laboratórios práticos e cenários do mundo real. O LabEx fornece cursos abrangentes de Redis cobrindo comandos essenciais, estruturas de dados, estratégias de cache, mensagens pub/sub e otimização de desempenho. Domine o cache de alto desempenho e o processamento de dados em tempo real.

## Instalação e Configuração do Redis

### Docker: `docker run redis`

| Comando | Ação |
| --- | --- |
| `docker run --name my-redis -p 6379:6379 -d redis` | Execute o Redis no Docker |
| `docker exec -it my-redis redis-cli` | Conecte-se ao CLI do Redis |
| `docker run --name redis-persistent -p 6379:6379 -v redis-data:/data -d redis` | Execute com armazenamento persistente |

### Linux: `sudo apt install redis`

| Comando | Ação |
| --- | --- |
| `sudo systemctl start redis-server` | Iniciar o serviço Redis |
| `sudo systemctl enable redis-server` | Habilitar inicialização automática na inicialização |
| `sudo systemctl status redis` | Verificar status |

```bash
# Instalar Redis
sudo apt update
sudo apt install redis-server
# Iniciar o serviço Redis
sudo systemctl start redis-server
# Habilitar inicialização automática na inicialização
sudo systemctl enable redis-server
# Verificar status
sudo systemctl status redis
```

### Conectar e Testar: `redis-cli`

<!-- quick: PING -->

| Comando | Ação |
| --- | --- |
| `redis-cli` | Conectar ao Redis local |
| `redis-cli PING` | Testar conexão |
| `redis-cli -h hostname -p 6379 -a password` | Conectar ao Redis remoto |
| `redis-cli SET mykey "Hello Redis"` | Executar comando único |

## Operações Básicas de String

### Definir e Obter: `SET` / `GET`

<!-- quick: GET name -->

| Comando | Ação |
| --- | --- |
| `SET mykey "Hello World"` | Definir um par chave-valor |
| `GET mykey` | Obter valor pela chave |
| `SET session:123 "user_data" EX 3600` | Definir com expiração (em segundos) |
| `SET mykey "new_value" NX` | Definir apenas se a chave não existir |

:::quiz redis-set-get-1
O que faz `SET mykey "value" EX 3600`?

- [ ] Define a chave com um valor de 3600 bytes
- [ ] Define a chave apenas se ela existir
- [x] Define a chave com um valor que expira após 3600 segundos
- [ ] Define a chave com 3600 valores diferentes

A opção `EX` define um tempo de expiração em segundos. `SET mykey "value" EX 3600` armazena o valor e o exclui automaticamente após 3600 segundos (1 hora).
:::

### Manipulação de String: `APPEND` / `STRLEN`

| Comando | Ação |
| --- | --- |
| `APPEND mykey " - Welcome!"` | Anexar à string existente |
| `STRLEN mykey` | Obter o comprimento da string |
| `GETRANGE mykey 0 4` | Obter substring |
| `SETRANGE mykey 6 "Redis"` | Definir substring |

### Operações Numéricas: `INCR` / `DECR`

| Comando | Ação |
| --- | --- |
| `INCR counter` | Incrementar em 1 |
| `DECR counter` | Decrementar em 1 |
| `INCRBY counter 5` | Incrementar por quantidade específica |
| `INCRBYFLOAT price 0.1` | Incrementar float |

:::quiz redis-incr-1
O que acontece se você usar `INCR` em uma chave que não existe?

- [x] O Redis cria a chave com o valor 1
- [ ] O Redis retorna um erro
- [ ] O Redis cria a chave com o valor 0
- [ ] Nada acontece

Se uma chave não existir, `INCR` a trata como se tivesse o valor 0, a incrementa para 1 e cria a chave. Isso torna `INCR` útil para inicializar contadores.
:::

### Operações Múltiplas: `MSET` / `MGET`

| Comando | Ação |
| --- | --- |
| `MSET key1 "value1" key2 "value2" key3 "value3"` | Definir múltiplas chaves de uma vez |
| `MGET key1 key2 key3` | Obter múltiplos valores |
| `MSETNX key1 "val1" key2 "val2"` | Definir múltiplos apenas se nenhum existir |

## Operações de Lista

Listas são sequências ordenadas de strings, úteis como filas ou pilhas.

### Adicionar Elementos: `LPUSH` / `RPUSH`

| Comando | Ação |
| --- | --- |
| `LPUSH mylist "first"` | Adicionar à cabeça (esquerda) |
| `RPUSH mylist "last"` | Adicionar à cauda (direita) |
| `LPUSH mylist "item1" "item2" "item3"` | Adicionar múltiplos elementos |

### Remover Elementos: `LPOP` / `RPOP`

| Comando | Ação |
| --- | --- |
| `LPOP mylist` | Remover da cabeça |
| `RPOP mylist` | Remover da cauda |
| `BLPOP mylist 10` | Pop bloqueante (espera por elemento) |

### Acessar Elementos: `LRANGE` / `LINDEX`

<!-- quick: LRANGE queue 0 9 -->

| Comando | Ação |
| --- | --- |
| `LRANGE mylist 0 -1` | Obter a lista inteira |
| `LRANGE mylist 0 2` | Obter os 3 primeiros elementos |
| `LINDEX mylist 0` | Obter elemento específico pelo índice |
| `LLEN mylist` | Obter o comprimento da lista |

:::quiz redis-list-1
O que retorna `LRANGE mylist 0 -1`?

- [ ] Apenas o primeiro elemento
- [x] Todos os elementos na lista
- [ ] Apenas o último elemento
- [ ] Um erro

`LRANGE` com `0 -1` retorna todos os elementos da lista. O `0` é o índice inicial e `-1` representa o último elemento, então isso recupera tudo do primeiro ao último elemento.
:::

### Utilitários de Lista: `LSET` / `LTRIM`

| Comando | Ação |
| --- | --- |
| `LSET mylist 0 "new_value"` | Definir elemento no índice |
| `LTRIM mylist 0 99` | Aparar lista para intervalo |
| `LPOS mylist "search_value"` | Encontrar posição do elemento |

## Operações de Conjunto (Set)

Conjuntos são coleções de elementos de string únicos e não ordenados.

### Operações Básicas de Conjunto: `SADD` / `SMEMBERS`

| Comando | Ação |
| --- | --- |
| `SADD myset "apple" "banana" "cherry"` | Adicionar elementos ao conjunto |
| `SMEMBERS myset` | Obter todos os membros do conjunto |
| `SISMEMBER myset "apple"` | Verificar se o elemento existe |
| `SCARD myset` | Obter tamanho do conjunto |

:::quiz redis-set-1
O que acontece se você tentar adicionar um elemento duplicado a um conjunto Redis?

- [ ] Cria um erro
- [ ] Substitui o elemento existente
- [x] O duplicado é ignorado e o conjunto permanece inalterado
- [ ] Cria uma lista em vez disso

Os conjuntos Redis contêm apenas elementos únicos. Se você tentar adicionar um elemento que já existe, o Redis o ignora e retorna 0 (indicando que nenhum elemento foi adicionado). O conjunto permanece inalterado.
:::

### Modificações de Conjunto: `SREM` / `SPOP`

| Comando | Ação |
| --- | --- |
| `SREM myset "banana"` | Remover elementos específicos |
| `SPOP myset` | Remover e retornar elemento aleatório |
| `SRANDMEMBER myset` | Obter elemento aleatório sem remover |

### Operações de Conjunto: `SINTER` / `SUNION`

| Comando | Ação |
| --- | --- |
| `SINTER set1 set2` | Interseção de conjuntos |
| `SUNION set1 set2` | União de conjuntos |
| `SDIFF set1 set2` | Diferença de conjuntos |
| `SINTERSTORE result set1 set2` | Armazenar resultado em novo conjunto |

### Utilitários de Conjunto: `SMOVE` / `SSCAN`

| Comando | Ação |
| --- | --- |
| `SMOVE source_set dest_set "element"` | Mover elemento entre conjuntos |
| `SSCAN myset 0 MATCH "a*" COUNT 10` | Varredura de conjunto incrementalmente |

## Operações de Hash

Hashes armazenam pares campo-valor, como mini objetos JSON ou dicionários.

### Operações Básicas de Hash: `HSET` / `HGET`

| Comando | Ação |
| --- | --- |
| `HSET user:123 name "John Doe" age 30` | Definir campo de hash |
| `HGET user:123 name` | Obter campo de hash |
| `HMSET user:123 email "john@example.com" city "NYC"` | Definir múltiplos campos |
| `HMGET user:123 name age email` | Obter múltiplos campos |

### Inspeção de Hash: `HKEYS` / `HVALS`

<!-- quick: HKEYS user:1 -->

| Comando | Ação |
| --- | --- |
| `HKEYS user:123` | Obter todos os nomes de campo |
| `HVALS user:123` | Obter todos os valores |
| `HGETALL user:123` | Obter todos os campos e valores |
| `HLEN user:123` | Obter número de campos |

### Utilitários de Hash: `HEXISTS` / `HDEL`

| Comando | Ação |
| --- | --- |
| `HEXISTS user:123 email` | Verificar se o campo existe |
| `HDEL user:123 age city` | Excluir campos |
| `HINCRBY user:123 age 1` | Incrementar campo de hash |
| `HINCRBYFLOAT user:123 balance 10.50` | Incrementar por float |

### Varredura de Hash: `HSCAN`

| Comando | Ação |
| --- | --- |
| `HSCAN user:123 0` | Varredura de campos de hash |
| `HSCAN user:123 0 MATCH "addr*" COUNT 10` | Varredura com correspondência de padrão |

## Operações de Conjunto Ordenado (Sorted Set)

Conjuntos ordenados combinam a exclusividade de conjuntos com ordenação baseada em pontuações.

### Operações Básicas: `ZADD` / `ZRANGE`

| Comando | Ação |
| --- | --- |
| `ZADD leaderboard 100 "player1" 200 "player2"` | Adicionar membros com pontuações |
| `ZRANGE leaderboard 0 -1` | Obter membros por classificação (baseado em 0) |
| `ZRANGE leaderboard 0 -1 WITHSCORES` | Obter com pontuações |
| `ZRANGEBYSCORE leaderboard 100 200` | Obter por intervalo de pontuação |

### Informações do Conjunto Ordenado: `ZCARD` / `ZSCORE`

| Comando | Ação |
| --- | --- |
| `ZCARD leaderboard` | Obter tamanho do conjunto |
| `ZSCORE leaderboard "player1"` | Obter pontuação do membro |
| `ZRANK leaderboard "player1"` | Obter classificação do membro |
| `ZCOUNT leaderboard 100 200` | Contar membros no intervalo de pontuação |

### Modificações: `ZREM` / `ZINCRBY`

| Comando | Ação |
| --- | --- |
| `ZREM leaderboard "player1"` | Remover membros |
| `ZINCRBY leaderboard 10 "player2"` | Incrementar pontuação do membro |
| `ZREMRANGEBYRANK leaderboard 0 2` | Remover por classificação |
| `ZREMRANGEBYSCORE leaderboard 0 100` | Remover por pontuação |

### Avançado: `ZUNIONSTORE` / `ZINTERSTORE`

| Comando | Ação |
| --- | --- |
| `ZUNIONSTORE result 2 set1 set2` | União de conjuntos ordenados |
| `ZINTERSTORE result 2 set1 set2 WEIGHTS 1 2` | Interseção com pesos |
| `ZUNIONSTORE result 2 set1 set2 AGGREGATE MAX` | Com função de agregação |

## Gerenciamento de Chaves

### Inspeção de Chaves: `KEYS` / `EXISTS`

<!-- quick: TYPE name -->

| Comando | Ação |
| --- | --- |
| `KEYS *` | Obter todas as chaves (use com cuidado em produção) |
| `KEYS user:*` | Chaves com padrão |
| `KEYS *:profile` | Chaves terminando com padrão |
| `KEYS order:?` | Coringa de caractere único |
| `EXISTS mykey` | Verificar se a chave existe |

### Informações da Chave: `TYPE` / `TTL`

| Comando | Ação |
| --- | --- |
| `TYPE mykey` | Obter tipo de dados da chave |
| `TTL mykey` | Obter tempo de vida (segundos) |
| `PTTL mykey` | Obter TTL em milissegundos |
| `PERSIST mykey` | Remover expiração |

### Operações de Chave: `RENAME` / `DEL`

| Comando | Ação |
| --- | --- |
| `RENAME oldkey newkey` | Renomear chave |
| `RENAMENX oldkey newkey` | Renomear apenas se a nova chave não existir |
| `DEL key1 key2 key3` | Excluir chaves |
| `MOVE mykey 1` | Mover chave para banco de dados diferente |

### Expiração: `EXPIRE` / `EXPIREAT`

<!-- quick: TTL name -->

| Comando | Ação |
| --- | --- |
| `EXPIRE mykey 3600` | Definir expiração em segundos |
| `EXPIREAT mykey 1609459200` | Definir expiração em carimbo de data/hora específico |
| `PEXPIRE mykey 60000` | Definir expiração em milissegundos |

## Gerenciamento de Banco de Dados

### Seleção de Banco de Dados: `SELECT` / `FLUSHDB`

| Comando | Ação |
| --- | --- |
| `SELECT 0` | Selecionar banco de dados (0-15 por padrão) |
| `FLUSHDB` | Limpar banco de dados atual |
| `FLUSHALL` | Limpar todos os bancos de dados |
| `DBSIZE` | Obter tamanho do banco de dados atual |

### Informações do Servidor: `INFO` / `PING`

| Comando | Ação |
| --- | --- |
| `PING` | Testar conexão com o servidor |
| `INFO` | Obter informações do servidor |
| `TIME` | Obter tempo do servidor |

```redis
# Testar conexão com o servidor
PING
# Obter informações do servidor
INFO
# Obter seção de informações específica
INFO memory
INFO replication
# Obter tempo do servidor
TIME
```

### Persistência: `SAVE` / `BGSAVE`

| Comando | Ação |
| --- | --- |
| `SAVE` | Salvamento síncrono (bloqueia o servidor) |
| `BGSAVE` | Salvamento em segundo plano (não bloqueante) |
| `LASTSAVE` | Obter hora do último salvamento |
| `BGREWRITEAOF` | Reescrever arquivo AOF |

### Configuração: `CONFIG GET` / `CONFIG SET`

| Comando | Ação |
| --- | --- |
| `CONFIG GET *` | Obter toda a configuração |
| `CONFIG GET maxmemory` | Obter configuração específica |
| `CONFIG SET timeout 300` | Definir configuração |
| `CONFIG RESETSTAT` | Resetar estatísticas |

## Monitoramento de Desempenho

### Monitoramento em Tempo Real: `MONITOR` / `SLOWLOG`

| Comando | Ação |
| --- | --- |
| `MONITOR` | Monitorar todos os comandos em tempo real |
| `SLOWLOG GET 10` | Obter log de consultas lentas |
| `SLOWLOG LEN` | Obter comprimento do log lento |
| `SLOWLOG RESET` | Resetar log lento |

### Análise de Memória: `MEMORY USAGE` / `MEMORY STATS`

| Comando | Ação |
| --- | --- |
| `MEMORY USAGE mykey` | Obter uso de memória da chave |
| `MEMORY STATS` | Obter estatísticas de memória |
| `MEMORY DOCTOR` | Obter relatório do médico de memória |
| `MEMORY PURGE` | Limpar memória |

### Informações do Cliente: `CLIENT LIST`

| Comando | Ação |
| --- | --- |
| `CLIENT LIST` | Listar todos os clientes |
| `CLIENT INFO` | Obter informações do cliente |
| `CLIENT KILL ip:port` | Encerrar conexão do cliente |
| `CLIENT SETNAME "my-app"` | Definir nome do cliente |

### Benchmarking: `redis-benchmark`

| Comando | Ação |
| --- | --- |
| `redis-benchmark` | Benchmark básico |
| `redis-benchmark -t SET,GET -n 100000` | Operações específicas |
| `redis-benchmark -d 1024 -t SET -n 10000` | Tamanho de carga útil personalizado |

## Recursos Avançados

### Transações: `MULTI` / `EXEC`

| Comando | Ação |
| --- | --- |
| `EXEC` | Executar todos os comandos |
| `DISCARD` | Descartar transação |
| `WATCH mykey` | Observar chaves para alterações |

```redis
# Iniciar transação
MULTI
SET key1 "value1"
INCR counter
# Executar todos os comandos
EXEC
# Descartar transação
DISCARD
# Observar chaves para alterações
WATCH mykey
```

### Pub/Sub: `PUBLISH` / `SUBSCRIBE`

| Comando | Ação |
| --- | --- |
| `SUBSCRIBE news sports` | Assinar canal |
| `PUBLISH news "Breaking: Redis 7.0 released!"` | Publicar mensagem |
| `PSUBSCRIBE news:*` | Assinatura de padrão |
| `UNSUBSCRIBE news` | Cancelar assinatura |

### Scripting Lua: `EVAL` / `SCRIPT`

| Comando | Ação |
| --- | --- |
| `EVAL "return redis.call('SET', 'key', 'value')" 0` | Executar script Lua |
| `SCRIPT LOAD "return redis.call('GET', KEYS[1])"` | Carregar script e obter SHA |
| `EVALSHA sha1 1 mykey` | Executar por SHA |
| `SCRIPT EXISTS sha1` | Verificar existência do script |

### Streams: `XADD` / `XREAD`

| Comando | Ação |
| --- | --- |
| `XADD mystream * field1 value1 field2 value2` | Adicionar entrada ao stream |
| `XREAD STREAMS mystream 0` | Ler do stream |
| `XLEN mystream` | Obter comprimento do stream |
| `XGROUP CREATE mystream mygroup 0` | Criar grupo de consumidores |

## Visão Geral dos Tipos de Dados

### Strings: Tipo mais versátil

| Comando | Ação |
| --- | --- |
| `SET greeting "Hello"` | Pode armazenar texto, números, JSON, dados binários. Tamanho máximo: 512MB. Usado para: cache, contadores, flags. |

```redis
SET user:123:name "John"
GET user:123:name
INCR page:views
```

### Listas: Coleções ordenadas

| Comando | Ação |
| --- | --- |
| `LPUSH queue item` | Listas ligadas de strings. Usado para: filas, pilhas, feeds de atividade, itens recentes. |

```redis
LPUSH queue:jobs "job1"
RPOP queue:jobs
LRANGE recent:posts 0 9
```

### Conjuntos (Sets): Coleções únicas

| Comando | Ação |
| --- | --- |
| `SADD tags redis` | Coleções não ordenadas de strings únicas. Usado para: tags, visitantes únicos, relacionamentos. |

```redis
SADD post:123:tags "redis" "database"
SISMEMBER post:123:tags "redis"
SINTER user:123:friends user:456:friends
```

## Dicas de Configuração do Redis

### Gerenciamento de Memória

| Comando | Ação |
| --- | --- |
| `CONFIG SET maxmemory 2gb` | Definir limite de memória |
| `CONFIG SET maxmemory-policy allkeys-lru` | Definir política de despejo |
| `INFO memory` | Verificar uso de memória |

### Configurações de Persistência

| Comando | Ação |
| --- | --- |
| `CONFIG SET appendonly yes` | Habilitar AOF |
| `CONFIG SET save "900 1 300 10 60 10000"` | Definir intervalos de salvamento |
| `CONFIG SET auto-aof-rewrite-percentage 100` | Configurações de reescrita AOF |

### Configurações de Segurança

| Comando | Ação |
| --- | --- |
| `CONFIG SET requirepass mypassword` | Definir senha |
| `AUTH mypassword` | Autenticar |
| `CONFIG SET rename-command FLUSHALL ""` | Desabilitar comandos perigosos |
| `CONFIG SET timeout 300` | Definir timeout |
| `CONFIG SET tcp-keepalive 60` | TCP keep alive |
| `CONFIG SET maxclients 10000` | Máximo de clientes |

### Ajuste de Desempenho

| Comando | Ação |
| --- | --- |
| `INFO memory` | Otimize o Redis para melhor desempenho. |

```redis
# Habilitar pipelining para múltiplos comandos
# Usar pool de conexões
# Configurar política maxmemory apropriada
# Monitorar consultas lentas regularmente
# Usar estruturas de dados apropriadas para casos de uso
```

## Links Relevantes

- [Folha de Dicas de Banco de Dados](./database.md)
- [Folha de Dicas do MySQL](./mysql.md)
- [Folha de Dicas do PostgreSQL](./postgresql.md)
- [Folha de Dicas do MongoDB](./mongodb.md)
- [Folha de Dicas do SQLite](./sqlite.md)
- [Folha de Dicas do Python](https://labex.io/pythoncheatsheet/pt)
- [Folha de Dicas do JavaScript](./javascript.md)
- [Folha de Dicas de DevOps](./devops.md)
