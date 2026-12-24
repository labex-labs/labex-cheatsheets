---
reference: syntax
title: 'Folha de Cola Pandas | LabEx'
description: 'Aprenda manipulação de dados Pandas com esta folha de cola abrangente. Referência rápida para operações de DataFrame, limpeza de dados, filtragem, agrupamento, mesclagem e análise de dados em Python.'
pdfUrl: '/cheatsheets/pdf/pandas-cheatsheet.pdf'
---

# Folha de Dicas Pandas

> [Aprenda Pandas com Laboratórios Práticos](https://labex.io/pt/learn/pandas)
>
> Aprenda manipulação de dados Pandas através de laboratórios práticos e cenários do mundo real. O LabEx oferece cursos abrangentes de Pandas cobrindo operações essenciais, limpeza de dados, análise e visualização. Aprenda a trabalhar com DataFrames, lidar com dados ausentes, realizar agregações e analisar conjuntos de dados de forma eficiente usando a poderosa biblioteca de análise de dados do Python.

## Carregamento e Salvamento de Dados

### Ler CSV: `pd.read_csv()`

<!-- quick: df = pd.read_csv('data.csv') -->

| Ação | Sintaxe |
| --- | --- |
| Ler um arquivo CSV | `df = pd.read_csv('data.csv')` |
| Definir a primeira coluna como índice | `df = pd.read_csv('data.csv', index_col=0)` |
| Especificar um separador diferente | `df = pd.read_csv('data.csv', sep=';')` |
| Analisar datas | `df = pd.read_csv('data.csv', parse_dates=['Date'])` |

```python
import pandas as pd
# Ler um arquivo CSV
df = pd.read_csv('data.csv')
# Definir a primeira coluna como índice
df = pd.read_csv('data.csv', index_col=0)
# Especificar um separador diferente
df = pd.read_csv('data.csv', sep=';')
# Analisar datas
df = pd.read_csv('data.csv', parse_dates=['Date'])
```

:::quiz pandas-read-csv-1
O que `pd.read_csv('data.csv')` retorna?

- [ ] Uma lista de dicionários
- [x] Um DataFrame pandas
- [ ] Um array NumPy
- [ ] Uma string

`pd.read_csv()` lê um arquivo CSV e retorna um DataFrame pandas, que é uma estrutura de dados bidimensional rotulada com colunas e linhas.
:::

### Ler Excel: `pd.read_excel()`

| Ação | Sintaxe |
| --- | --- |
| Ler a primeira planilha | `df = pd.read_excel('data.xlsx')` |
| Ler planilha específica | `df = pd.read_excel('data.xlsx', sheet_name='Sheet2')` |
| Definir a linha 2 como cabeçalho (indexado em 0) | `df = pd.read_excel('data.xlsx', header=1)` |

### Ler SQL: `pd.read_sql()`

| Ação | Sintaxe |
| --- | --- |
| Lê uma consulta SQL ou tabela em um DataFrame. | `pd.read_sql("SELECT * FROM users", conn)` |

```python
from sqlalchemy import create_engine
engine = create_engine('sqlite:///my_database.db')
df = pd.read_sql('SELECT * FROM users', engine)
df = pd.read_sql_table('products', engine)
```

### Salvar CSV: `df.to_csv()`

| Ação | Sintaxe |
| --- | --- |
| Excluir a coluna de índice | `df.to_csv('output.csv', index=False)` |
| Excluir a linha de cabeçalho | `df.to_csv('output.csv', header=False)` |

### Salvar Excel: `df.to_excel()`

| Ação | Sintaxe |
| --- | --- |
| Escreve o DataFrame em um arquivo Excel. | `df.to_excel("report.xlsx", index=False)` |

```python
# Salvar no Excel
df.to_excel('output.xlsx', sheet_name='Results')
writer = pd.ExcelWriter('output.xlsx')
df1.to_excel(writer, sheet_name='Sheet1')
df2.to_excel(writer, sheet_name='Sheet2')
writer.save()
```

### Salvar SQL: `df.to_sql()`

| Ação | Sintaxe |
| --- | --- |
| Criar/substituir tabela | `df.to_sql('new_table', engine, if_exists='replace', index=False)` |
| Anexar à tabela existente | `df.to_sql('existing_table', engine, if_exists='append')` |

## Informações e Estrutura do DataFrame

### Informações Básicas: `df.info()`

<!-- quick: df.info() -->

| Ação | Sintaxe |
| --- | --- |
| Exibir resumo do DataFrame | `df.info()` |
| Mostrar tipos de dados de cada coluna | `df.dtypes` |
| Obter o número de linhas e colunas (tupla) | `df.shape` |
| Obter nomes das colunas | `df.columns` |
| Obter índice das linhas | `df.index` |

### Estatísticas Descritivas: `df.describe()`

<!-- quick: df.describe() -->

| Ação | Sintaxe |
| --- | --- |
| Estatísticas resumidas para colunas numéricas | `df.describe()` |
| Resumo para uma coluna específica | `df['column'].describe()` |
| Incluir todas as colunas (tipo objeto também) | `df.describe(include='all')` |

### Visualizar Dados: `df.head()` / `df.tail()`

<!-- quick: df.head() -->

| Ação | Sintaxe |
| --- | --- |
| Primeiras 5 linhas | `df.head()` |
| Últimas 10 linhas | `df.tail(10)` |
| 5 linhas aleatórias | `df.sample(5)` |

## Limpeza e Transformação de Dados

### Valores Ausentes: `isnull()` / `fillna()` / `dropna()`

<!-- quick: df.isna().sum() -->

| Ação | Sintaxe |
| --- | --- |
| Contar valores ausentes por coluna | `df.isnull().sum()` |
| Preencher todos os NaN com 0 | `df.fillna(0)` |
| Preencher com a média da coluna | `df['col'].fillna(df['col'].mean())` |
| Remover linhas com qualquer NaN | `df.dropna()` |
| Remover colunas com qualquer NaN | `df.dropna(axis=1)` |

:::quiz pandas-missing-1
O que `df.dropna(axis=1)` faz?

- [ ] Remove linhas com valores ausentes
- [x] Remove colunas com valores ausentes
- [ ] Preenche valores ausentes com 0
- [ ] Conta valores ausentes

O parâmetro `axis=1` significa "colunas", então `df.dropna(axis=1)` remove colunas que contêm quaisquer valores ausentes. Use `axis=0` (padrão) para remover linhas.
:::

### Duplicatas: `duplicated()` / `drop_duplicates()`

| Ação | Sintaxe |
| --- | --- |
| Série booleana indicando duplicatas | `df.duplicated()` |
| Remover todas as linhas duplicadas | `df.drop_duplicates()` |
| Remover com base em colunas específicas | `df.drop_duplicates(subset=['col1', 'col2'])` |

:::quiz pandas-duplicates-1
O que `df.drop_duplicates()` faz por padrão?

- [x] Remove linhas duplicadas, mantendo a primeira ocorrência
- [ ] Remove todas as linhas
- [ ] Mantém apenas linhas duplicadas
- [ ] Remove a primeira ocorrência de duplicatas

Por padrão, `drop_duplicates()` mantém a primeira ocorrência de cada linha duplicada e remove as duplicatas subsequentes. Você pode usar `keep='last'` para manter a última ocorrência.
:::

### Tipos de Dados: `astype()`

| Ação | Sintaxe |
| --- | --- |
| Mudar para inteiro | `df['col'].astype(int)` |
| Mudar para string | `df['col'].astype(str)` |
| Converter para datetime | `df['col'] = pd.to_datetime(df['col'])` |

### Aplicar Função: `apply()` / `map()` / `replace()`

| Ação | Sintaxe |
| --- | --- |
| Aplicar função lambda a uma coluna | `df['col'].apply(lambda x: x*2)` |
| Mapear valores usando um dicionário | `df['col'].map({'old': 'new'})` |
| Substituir valores | `df.replace('old_val', 'new_val')` |
| Substituir múltiplos valores | `df.replace(['A', 'B'], ['C', 'D'])` |

:::quiz pandas-apply-1
O que `df['col'].apply(lambda x: x*2)` faz?

- [x] Aplica uma função a cada elemento na coluna, multiplicando cada um por 2
- [ ] Multiplica a coluna inteira por 2 de uma vez
- [ ] Substitui a coluna por 2
- [ ] Conta elementos na coluna

O método `apply()` aplica uma função a cada elemento em uma Série. A função lambda `lambda x: x*2` multiplica cada valor por 2, retornando uma nova Série com os valores transformados.
:::

## Inspeção do DataFrame

### Valores Únicos: `unique()` / `value_counts()`

| Ação | Sintaxe |
| --- | --- |
| Obter valores únicos em uma coluna | `df['col'].unique()` |
| Obter número de valores únicos | `df['col'].nunique()` |
| Contar ocorrências de cada valor único | `df['col'].value_counts()` |
| Proporções de valores únicos | `df['col'].value_counts(normalize=True)` |

### Correlação: `corr()` / `cov()`

| Ação | Sintaxe |
| --- | --- |
| Correlação par a par das colunas | `df.corr()` |
| Covariância par a par das colunas | `df.cov()` |
| Correlação entre duas colunas específicas | `df['col1'].corr(df['col2'])` |

### Agregações: `groupby()` / `agg()`

| Ação | Sintaxe |
| --- | --- |
| Média para cada categoria | `df.groupby('category_col').mean()` |
| Agrupar por múltiplas colunas | `df.groupby(['col1', 'col2']).sum()` |
| Múltiplas agregações | `df.groupby('category_col').agg({'num_col': ['min', 'max', 'mean']})` |

### Tabelas de Contingência: `pd.crosstab()`

| Ação | Sintaxe |
| --- | --- |
| Tabela de frequência simples | `pd.crosstab(df['col1'], df['col2'])` |
| Com somas de linha/coluna | `pd.crosstab(df['col1'], df['col2'], margins=True)` |
| Com valores agregados | `pd.crosstab(df['col1'], df['col2'], values=df['value_col'], aggfunc='mean')` |

```python
df.pivot_table(values='sales', index='region', columns='product', aggfunc='sum')
# Tabela de frequência simples
pd.crosstab(df['col1'], df['col2'])
# Com somas de linha/coluna
pd.crosstab(df['col1'], df['col2'], margins=True)
# Com valores agregados
pd.crosstab(df['col1'], df['col2'], values=df['value_col'], aggfunc='mean')
```

## Gerenciamento de Memória

### Uso de Memória: `df.memory_usage()`

| Ação | Sintaxe |
| --- | --- |
| Uso de memória de cada coluna | `df.memory_usage()` |
| Uso total de memória em bytes | `df.memory_usage(deep=True).sum()` |
| Uso de memória detalhado na saída de info() | `df.info(memory_usage='deep')` |

### Otimizar Tipos de Dados: `astype()`

| Ação | Sintaxe |
| --- | --- |
| Reduzir inteiro | `df['int_col'] = df['int_col'].astype('int16')` |
| Reduzir float | `df['float_col'] = df['float_col'].astype('float32')` |
| Usar tipo categórico | `df['category_col'] = df['category_col'].astype('category')` |

### Arquivos Grandes em Blocos: `read_csv(chunksize=...)`

| Ação | Sintaxe |
| --- | --- |
| Processa arquivos grandes em blocos para evitar carregar tudo na memória de uma vez. | `pd.read_csv("data.csv", chunksize=1000)` |

```python
chunk_iterator = pd.read_csv('large_data.csv', chunksize=10000)
for chunk in chunk_iterator:
    # Processar cada bloco
    print(chunk.shape)
# Concatenar blocos processados (se necessário)
# processed_chunks = []
# for chunk in chunk_iterator:
#    processed_chunks.append(process_chunk(chunk))
# final_df = pd.concat(processed_chunks)
```

## Importação/Exportação de Dados

### Ler JSON: `pd.read_json()`

| Ação | Sintaxe |
| --- | --- |
| Ler de JSON local | `df = pd.read_json('data.json')` |
| Ler de URL | `df = pd.read_json('http://example.com/api/data')` |
| Ler de string JSON | `df = pd.read_json(json_string_data)` |

### Ler HTML: `pd.read_html()`

| Ação | Sintaxe |
| --- | --- |
| Analisa tabelas HTML de uma URL, string ou arquivo. | `tables = pd.read_html("tables.html")` |

```python
tables = pd.read_html('http://www.w3.org/TR/html401/sgml/entities.html')
# Geralmente retorna uma lista de DataFrames
df = tables[0]
```

### Para JSON: `df.to_json()`

| Ação | Sintaxe |
| --- | --- |
| Para arquivo JSON | `df.to_json('output.json', orient='records', indent=4)` |
| Para string JSON | `json_str = df.to_json(orient='split')` |

### Para HTML: `df.to_html()`

| Ação | Sintaxe |
| --- | --- |
| Para string HTML | `html_table_str = df.to_html()` |
| Para arquivo HTML | `df.to_html('output.html', index=False)` |

### Ler Área de Transferência: `pd.read_clipboard()`

Lê texto da área de transferência para um DataFrame.

| Ação | Sintaxe |
| --- | --- |
| Copie dados de tabela da web/planilha e execute | `df = pd.read_clipboard()` |

## Serialização de Dados

### Pickle: `df.to_pickle()` / `pd.read_pickle()`

| Ação | Sintaxe |
| --- | --- |
| Salvar DataFrame como um arquivo pickle | `df.to_pickle('my_dataframe.pkl')` |
| Carregar DataFrame | `loaded_df = pd.read_pickle('my_dataframe.pkl')` |

### HDF5: `df.to_hdf()` / `pd.read_hdf()`

| Ação | Sintaxe |
| --- | --- |
| Salvar em HDF5 | `df.to_hdf('my_data.h5', key='df', mode='w')` |
| Carregar de HDF5 | `loaded_df = pd.read_hdf('my_data.h5', key='df')` |

## Filtragem e Seleção de Dados

### Baseado em Rótulo: `df.loc[]` / `df.at[]`

| Ação | Sintaxe |
| --- | --- |
| Selecionar linha com índice 0 | `df.loc[0]` |
| Selecionar todas as linhas para 'col1' | `df.loc[:, 'col1']` |
| Fatiar linhas e selecionar múltiplas colunas | `df.loc[0:5, ['col1', 'col2']]` |
| Indexação booleana para linhas | `df.loc[df['col'] > 5]` |
| Acesso rápido a escalar por rótulo | `df.at[0, 'col1']` |

### Baseado em Posição: `df.iloc[]` / `df.iat[]`

<!-- quick: df.iloc[:5, :3] -->

| Ação | Sintaxe |
| --- | --- |
| Selecionar a primeira linha por posição | `df.iloc[0]` |
| Selecionar a primeira coluna por posição | `df.iloc[:, 0]` |
| Fatiar linhas e selecionar múltiplas colunas por posição | `df.iloc[0:5, [0, 1]]` |
| Acesso rápido a escalar por posição | `df.iat[0, 0]` |

### Indexação Booleana: `df[condition]`

| Ação | Sintaxe |
| --- | --- |
| Linhas onde 'col1' é maior que 10 | `df[df['col1'] > 10]` |
| Múltiplas condições | `df[(df['col1'] > 10) & (df['col2'] == 'A')]` |
| Linhas onde 'col1' NÃO está na lista | `df[~df['col1'].isin([1, 2, 3])]` |

### Consultar Dados: `df.query()`

| Ação | Sintaxe |
| --- | --- |
| Equivalente à indexação booleana | `df.query('col1 > 10')` |
| Consulta complexa | `df.query('col1 > 10 and col2 == "A"')` |
| Usar variáveis locais com '@' | `df.query('col1 in @my_list')` |

## Monitoramento de Desempenho

### Cronometrar Operações: `%%timeit` / `time`

| Ação | Sintaxe |
| --- | --- |
| Mede o tempo de execução de código Python/Pandas. | `%timeit df.sum()` |

```python
# Comando mágico do Jupyter/IPython para cronometrar uma linha/célula
%%timeit
df['col'].apply(lambda x: x*2) # Operação de exemplo

import time
start_time = time.time()
# Seu código Pandas aqui
end_time = time.time()
print(f"Tempo de execução: {end_time - start_time} segundos")
```

### Operações Otimizadas: `eval()` / `query()`

| Ação | Sintaxe |
| --- | --- |
| Mais rápido que df['col1'] + df['col2'] | `df['new_col'] = df.eval('col1 + col2')` |
| Filtragem mais rápida | `df_filtered = df.query('col1 > @threshold and col2 == "value"')` |

### Perfilamento de Código: `cProfile` / `line_profiler`

| Ação | Sintaxe |
| --- | --- |
| Analisa onde o tempo é gasto nas suas funções Python. | `%prun df.describe()` |

```python
import cProfile
def my_pandas_function(df):
    # Operações Pandas
    return df.groupby('col').mean()
cProfile.run('my_pandas_function(df)') # Executar função com cProfile

# Para line_profiler (instalar com pip install line_profiler):
# @profile
# def my_function(df):
#    ...
# %load_ext line_profiler
# %lprun -f my_function my_function(df)
```

## Instalação e Configuração do Pandas

### Pip: `pip install pandas`

| Ação | Sintaxe |
| --- | --- |
| Instalador de pacotes Python padrão. | `pip install pandas` |

```python
# Instalar Pandas
pip install pandas
# Atualizar Pandas para a versão mais recente
pip install pandas --upgrade
# Mostrar informações do pacote Pandas instalado
pip show pandas
```

### Conda: `conda install pandas`

| Ação | Sintaxe |
| --- | --- |
| Gerenciador de pacotes para ambientes Anaconda/Miniconda. | `conda install pandas` |

```python
# Instalar Pandas no ambiente conda atual
conda install pandas
# Atualizar Pandas
conda update pandas
# Listar pacote Pandas instalado
conda list pandas
# Criar novo ambiente com Pandas
conda create -n myenv pandas
```

### Verificar Versão / Importar

| Ação | Sintaxe |
| --- | --- |
| Alias de importação padrão | `import pandas as pd` |
| Verificar a versão do Pandas instalada | `print(pd.__version__)` |
| Exibir todas as colunas | `pd.set_option('display.max_columns', None)` |
| Exibir mais linhas | `pd.set_option('display.max_rows', 100)` |

## Opções de Configuração

### Opções de Exibição: `pd.set_option()`

| Ação | Sintaxe |
| --- | --- |
| Máximo de linhas a serem exibidas | `pd.set_option('display.max_rows', 50)` |
| Exibir todas as colunas | `pd.set_option('display.max_columns', None)` |
| Largura da exibição | `pd.set_option('display.width', 1000)` |
| Formatar valores float | `pd.set_option('display.float_format', '{:.2f}'.format)` |

### Redefinir Opções: `pd.reset_option()`

| Ação | Sintaxe |
| --- | --- |
| Redefinir opção específica | `pd.reset_option('display.max_rows')` |
| Redefinir todas as opções para o padrão | `pd.reset_option('all')` |

### Obter Opções: `pd.get_option()`

Recupera o valor atual de uma opção especificada.

| Ação | Sintaxe |
| --- | --- |
| Obter a configuração atual de max_rows | `print(pd.get_option('display.max_rows'))` |

### Gerenciador de Contexto: `pd.option_context()`

| Ação | Sintaxe |
| --- | --- |
| Define temporariamente opções dentro de uma instrução with. | `with pd.option_context("display.max_rows", 10): print(df)` |

```python
with pd.option_context('display.max_rows', 10, 'display.max_columns', 5):
    print(df) # DataFrame exibido com opções temporárias
print(df) # As opções retornam às configurações anteriores fora do bloco
```

## Encademanento de Métodos

### Encadear Operações

| Ação | Sintaxe |
| --- | --- |
| Aplica uma sequência de transformações a um DataFrame. | `df.dropna().sort_values("age").head()` |

```python
(
    df.dropna(subset=['col1'])
    .assign(new_col = lambda x: x['col2'] * 2)
    .query('new_col > 10')
    .groupby('category_col')
    ['new_col']
    .mean()
    .reset_index()
)
```

### Usando `.pipe()`

| Ação | Sintaxe |
| --- | --- |
| Aplica funções que recebem o DataFrame como seu primeiro argumento, permitindo etapas personalizadas em uma cadeia. | `df.pipe(clean).pipe(transform)` |

```python
def custom_filter(df, threshold):
    return df[df['value'] > threshold]

(
    df.pipe(custom_filter, threshold=50)
    .groupby('group')
    .agg(total_value=('value', 'sum'))
)
```

## Links Relevantes

- [Folha de Dicas Python](https://labex.io/pythoncheatsheet/pt)
- [Folha de Dicas NumPy](./numpy.md)
- [Folha de Dicas Matplotlib](./matplotlib.md)
- [Folha de Dicas scikit-learn](./sklearn.md)
- [Folha de Dicas de Ciência de Dados](./datascience.md)
- [Folha de Dicas MySQL](./mysql.md)
- [Folha de Dicas PostgreSQL](./postgresql.md)
- [Folha de Dicas SQLite](./sqlite.md)
