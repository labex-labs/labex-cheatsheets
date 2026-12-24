---
reference: syntax
title: 'Pandas 速查表 | LabEx'
description: '读取 CSV、查看列类型、定位缺失值，按位置选取行列。示例中 pd 指 pandas，df 表示 DataFrame。'
pdfUrl: '/cheatsheets/pdf/pandas-cheatsheet.pdf'
---

# Pandas 速查表

> [通过实践实验室学习 Pandas](https://labex.io/zh/learn/pandas)
>
> 通过实践实验室和真实场景学习 Pandas 数据操作。LabEx 提供全面的 Pandas 课程，涵盖基本操作、数据清洗、分析和可视化。学习如何使用 Python 强大的数据分析库来处理 DataFrame、处理缺失数据、执行聚合和高效分析数据集。

## 数据加载与保存

### 读取 CSV: `pd.read_csv()`

<!-- quick: df = pd.read_csv('data.csv') -->

| 操作 | 语法 |
| --- | --- |
| 读取一个 CSV 文件 | `df = pd.read_csv('data.csv')` |
| 将第一列设为索引 | `df = pd.read_csv('data.csv', index_col=0)` |
| 指定不同的分隔符 | `df = pd.read_csv('data.csv', sep=';')` |
| 解析日期 | `df = pd.read_csv('data.csv', parse_dates=['Date'])` |

```python
import pandas as pd
# 读取一个 CSV 文件
df = pd.read_csv('data.csv')
# 将第一列设为索引
df = pd.read_csv('data.csv', index_col=0)
# 指定不同的分隔符
df = pd.read_csv('data.csv', sep=';')
# 解析日期
df = pd.read_csv('data.csv', parse_dates=['Date'])
```

:::quiz pandas-read-csv-1
`pd.read_csv('data.csv')` 返回什么？

- [ ] 字典列表
- [x] 一个 pandas DataFrame
- [ ] 一个 NumPy 数组
- [ ] 一个字符串

`pd.read_csv()` 读取一个 CSV 文件并返回一个 pandas DataFrame，它是一个具有列和行的二维带标签的数据结构。
:::

### 读取 Excel: `pd.read_excel()`

| 操作 | 语法 |
| --- | --- |
| 读取第一个工作表 | `df = pd.read_excel('data.xlsx')` |
| 读取特定工作表 | `df = pd.read_excel('data.xlsx', sheet_name='Sheet2')` |
| 将第 2 行设为标题行 (0-索引) | `df = pd.read_excel('data.xlsx', header=1)` |

### 读取 SQL: `pd.read_sql()`

| 操作 | 语法 |
| --- | --- |
| 将 SQL 查询或表读入 DataFrame。 | `pd.read_sql("SELECT * FROM users", conn)` |

```python
from sqlalchemy import create_engine
engine = create_engine('sqlite:///my_database.db')
df = pd.read_sql('SELECT * FROM users', engine)
df = pd.read_sql_table('products', engine)
```

### 保存 CSV: `df.to_csv()`

| 操作 | 语法 |
| --- | --- |
| 排除索引列 | `df.to_csv('output.csv', index=False)` |
| 排除标题行 | `df.to_csv('output.csv', header=False)` |

### 保存 Excel: `df.to_excel()`

| 操作 | 语法 |
| --- | --- |
| 将 DataFrame 写入 Excel 文件。 | `df.to_excel("report.xlsx", index=False)` |

```python
# 保存到 Excel
df.to_excel('output.xlsx', sheet_name='Results')
writer = pd.ExcelWriter('output.xlsx')
df1.to_excel(writer, sheet_name='Sheet1')
df2.to_excel(writer, sheet_name='Sheet2')
writer.save()
```

### 保存 SQL: `df.to_sql()`

| 操作 | 语法 |
| --- | --- |
| 创建/替换表 | `df.to_sql('new_table', engine, if_exists='replace', index=False)` |
| 追加到现有表 | `df.to_sql('existing_table', engine, if_exists='append')` |

## DataFrame 信息与结构

### 基本信息：`df.info()`

<!-- quick: df.info() -->

| 操作 | 语法 |
| --- | --- |
| 显示 DataFrame 摘要 | `df.info()` |
| 显示每列的数据类型 | `df.dtypes` |
| 获取行数和列数 (元组) | `df.shape` |
| 获取列名 | `df.columns` |
| 获取行索引 | `df.index` |

### 描述性统计：`df.describe()`

<!-- quick: df.describe() -->

| 操作 | 语法 |
| --- | --- |
| 数值列的摘要统计 | `df.describe()` |
| 特定列的摘要 | `df['column'].describe()` |
| 包含所有列 (包括 object 类型) | `df.describe(include='all')` |

### 查看数据：`df.head()` / `df.tail()`

<!-- quick: df.head() -->

| 操作 | 语法 |
| --- | --- |
| 前 5 行 | `df.head()` |
| 后 10 行 | `df.tail(10)` |
| 随机 5 行 | `df.sample(5)` |

## 数据清洗与转换

### 缺失值：`isnull()` / `fillna()` / `dropna()`

<!-- quick: df.isna().sum() -->

| 操作 | 语法 |
| --- | --- |
| 统计每列的缺失值数量 | `df.isnull().sum()` |
| 用 0 填充所有 NaN | `df.fillna(0)` |
| 用列均值填充 | `df['col'].fillna(df['col'].mean())` |
| 删除任何包含 NaN 的行 | `df.dropna()` |
| 删除任何包含 NaN 的列 | `df.dropna(axis=1)` |

:::quiz pandas-missing-1
`df.dropna(axis=1)` 执行什么操作？

- [ ] 删除包含缺失值的行
- [x] 删除包含缺失值的列
- [ ] 用 0 填充缺失值
- [ ] 计算缺失值的数量

`axis=1` 参数表示“列”，因此 `df.dropna(axis=1)` 会删除包含任何缺失值的列。使用 `axis=0` (默认值) 来删除行。
:::

### 重复项：`duplicated()` / `drop_duplicates()`

| 操作 | 语法 |
| --- | --- |
| 指示重复项的布尔序列 | `df.duplicated()` |
| 删除所有重复行 | `df.drop_duplicates()` |
| 基于特定列删除重复项 | `df.drop_duplicates(subset=['col1', 'col2'])` |

:::quiz pandas-duplicates-1
`df.drop_duplicates()` 默认执行什么操作？

- [x] 删除重复行，保留第一次出现的记录
- [ ] 删除所有行
- [ ] 只保留重复的行
- [ ] 删除重复项的第一次出现

默认情况下，`drop_duplicates()` 保留每个重复行第一次出现的结果，并删除后续的重复项。您可以使用 `keep='last'` 来保留最后一次出现的结果。
:::

### 数据类型：`astype()`

| 操作 | 语法 |
| --- | --- |
| 更改为整数 | `df['col'].astype(int)` |
| 更改为字符串 | `df['col'].astype(str)` |
| 转换为 datetime | `df['col'] = pd.to_datetime(df['col'])` |

### 应用函数：`apply()` / `map()` / `replace()`

| 操作 | 语法 |
| --- | --- |
| 对列应用 lambda 函数 | `df['col'].apply(lambda x: x*2)` |
| 使用字典映射值 | `df['col'].map({'old': 'new'})` |
| 替换值 | `df.replace('old_val', 'new_val')` |
| 替换多个值 | `df.replace(['A', 'B'], ['C', 'D'])` |

:::quiz pandas-apply-1
`df['col'].apply(lambda x: x*2)` 执行什么操作？

- [x] 将函数应用于列中的每个元素，将每个元素乘以 2
- [ ] 一次性将整个列乘以 2
- [ ] 将列替换为 2
- [ ] 计算列中的元素数量

`apply()` 方法将函数应用于 Series 中的每个元素。lambda 函数 `lambda x: x*2` 将每个值乘以 2，返回一个包含转换后值的新 Series。
:::

## DataFrame 检查

### 唯一值：`unique()` / `value_counts()`

| 操作 | 语法 |
| --- | --- |
| 获取列中的唯一值 | `df['col'].unique()` |
| 获取唯一值的数量 | `df['col'].nunique()` |
| 统计每个唯一值的出现次数 | `df['col'].value_counts()` |
| 唯一值的比例 | `df['col'].value_counts(normalize=True)` |

### 相关性：`corr()` / `cov()`

| 操作 | 语法 |
| --- | --- |
| 列的成对相关性 | `df.corr()` |
| 列的成对协方差 | `df.cov()` |
| 两个特定列之间的相关性 | `df['col1'].corr(df['col2'])` |

### 聚合：`groupby()` / `agg()`

| 操作 | 语法 |
| --- | --- |
| 每个类别的平均值 | `df.groupby('category_col').mean()` |
| 按多列分组 | `df.groupby(['col1', 'col2']).sum()` |
| 多重聚合 | `df.groupby('category_col').agg({'num_col': ['min', 'max', 'mean']})` |

### 交叉表：`pd.crosstab()`

| 操作 | 语法 |
| --- | --- |
| 简单的频率表 | `pd.crosstab(df['col1'], df['col2'])` |
| 带行/列总计 | `pd.crosstab(df['col1'], df['col2'], margins=True)` |
| 带聚合值 | `pd.crosstab(df['col1'], df['col2'], values=df['value_col'], aggfunc='mean')` |

```python
df.pivot_table(values='sales', index='region', columns='product', aggfunc='sum')
# 简单的频率表
pd.crosstab(df['col1'], df['col2'])
# 带行/列总计
pd.crosstab(df['col1'], df['col2'], margins=True)
# 带聚合值
pd.crosstab(df['col1'], df['col2'], values=df['value_col'], aggfunc='mean')
```

## 内存管理

### 内存使用：`df.memory_usage()`

| 操作 | 语法 |
| --- | --- |
| 每列的内存使用情况 | `df.memory_usage()` |
| 总内存使用量（字节） | `df.memory_usage(deep=True).sum()` |
| info() 输出中的详细内存使用情况 | `df.info(memory_usage='deep')` |

### 优化数据类型：`astype()`

| 操作 | 语法 |
| --- | --- |
| 降级整数类型 | `df['int_col'] = df['int_col'].astype('int16')` |
| 降级浮点数类型 | `df['float_col'] = df['float_col'].astype('float32')` |
| 使用分类类型 | `df['category_col'] = df['category_col'].astype('category')` |

### 分块处理大文件：`read_csv(chunksize=...)`

| 操作 | 语法 |
| --- | --- |
| 分块处理大文件，避免一次性将所有内容加载到内存中。 | `pd.read_csv("data.csv", chunksize=1000)` |

```python
chunk_iterator = pd.read_csv('large_data.csv', chunksize=10000)
for chunk in chunk_iterator:
    # 处理每个分块
    print(chunk.shape)
# 如果需要，连接处理后的分块
# processed_chunks = []
# for chunk in chunk_iterator:
#    processed_chunks.append(process_chunk(chunk))
# final_df = pd.concat(processed_chunks)
```

## 数据导入/导出

### 读取 JSON: `pd.read_json()`

| 操作 | 语法 |
| --- | --- |
| 从本地 JSON 读取 | `df = pd.read_json('data.json')` |
| 从 URL 读取 | `df = pd.read_json('http://example.com/api/data')` |
| 从 JSON 字符串读取 | `df = pd.read_json(json_string_data)` |

### 读取 HTML: `pd.read_html()`

| 操作 | 语法 |
| --- | --- |
| 解析来自 URL、字符串或文件的 HTML 表格。 | `tables = pd.read_html("tables.html")` |

```python
tables = pd.read_html('http://www.w3.org/TR/html401/sgml/entities.html')
# 通常返回一个 DataFrame 列表
df = tables[0]
```

### 导出为 JSON: `df.to_json()`

| 操作 | 语法 |
| --- | --- |
| 导出到 JSON 文件 | `df.to_json('output.json', orient='records', indent=4)` |
| 导出到 JSON 字符串 | `json_str = df.to_json(orient='split')` |

### 导出为 HTML: `df.to_html()`

| 操作 | 语法 |
| --- | --- |
| 导出到 HTML 字符串 | `html_table_str = df.to_html()` |
| 导出到 HTML 文件 | `df.to_html('output.html', index=False)` |

### 读取剪贴板：`pd.read_clipboard()`

将剪贴板中的文本读入 DataFrame。

| 操作 | 语法 |
| --- | --- |
| 复制来自网页/电子表格的表格数据并运行 | `df = pd.read_clipboard()` |

## 数据序列化

### Pickle: `df.to_pickle()` / `pd.read_pickle()`

| 操作 | 语法 |
| --- | --- |
| 将 DataFrame 保存为 pickle 文件 | `df.to_pickle('my_dataframe.pkl')` |
| 加载 DataFrame | `loaded_df = pd.read_pickle('my_dataframe.pkl')` |

### HDF5: `df.to_hdf()` / `pd.read_hdf()`

| 操作 | 语法 |
| --- | --- |
| 保存到 HDF5 | `df.to_hdf('my_data.h5', key='df', mode='w')` |
| 从 HDF5 加载 | `loaded_df = pd.read_hdf('my_data.h5', key='df')` |

## 数据过滤与选择

### 基于标签：`df.loc[]` / `df.at[]`

| 操作 | 语法 |
| --- | --- |
| 选择索引标签为 0 的行 | `df.loc[0]` |
| 选择 'col1' 的所有行 | `df.loc[:, 'col1']` |
| 切片行并选择多列 | `df.loc[0:5, ['col1', 'col2']]` |
| 布尔索引选择行 | `df.loc[df['col'] > 5]` |
| 按标签快速标量访问 | `df.at[0, 'col1']` |

### 基于位置：`df.iloc[]` / `df.iat[]`

<!-- quick: df.iloc[:5, :3] -->

| 操作 | 语法 |
| --- | --- |
| 按位置选择第一行 | `df.iloc[0]` |
| 按位置选择第一列 | `df.iloc[:, 0]` |
| 切片行并选择多列（按位置） | `df.iloc[0:5, [0, 1]]` |
| 按位置快速标量访问 | `df.iat[0, 0]` |

### 布尔索引：`df[condition]`

| 操作 | 语法 |
| --- | --- |
| 'col1' 大于 10 的行 | `df[df['col1'] > 10]` |
| 多条件 | `df[(df['col1'] > 10) & (df['col2'] == 'A')]` |
| 'col1' 不在列表中的行 | `df[~df['col1'].isin([1, 2, 3])]` |

### 查询数据：`df.query()`

| 操作 | 语法 |
| --- | --- |
| 等同于布尔索引 | `df.query('col1 > 10')` |
| 复杂查询 | `df.query('col1 > 10 and col2 == "A"')` |
| 使用 '@' 符号使用本地变量 | `df.query('col1 in @my_list')` |

## 性能监控

### 计时操作：`%%timeit` / `time`

| 操作 | 语法 |
| --- | --- |
| 测量 Python/Pandas 代码的执行时间。 | `%timeit df.sum()` |

```python
# 用于计时一行/一个单元格的 Jupyter/IPython 魔术命令
%%timeit
df['col'].apply(lambda x: x*2) # 示例操作

import time
start_time = time.time()
# 您的 Pandas 代码
end_time = time.time()
print(f"Execution time: {end_time - start_time} seconds")
```

### 优化操作：`eval()` / `query()`

| 操作 | 语法 |
| --- | --- |
| 比 df['col1'] + df['col2'] 更快 | `df['new_col'] = df.eval('col1 + col2')` |
| 更快的过滤 | `df_filtered = df.query('col1 > @threshold and col2 == "value"')` |

### 代码分析：`cProfile` / `line_profiler`

| 操作 | 语法 |
| --- | --- |
| 分析代码中时间花费的位置（在 Python 函数中）。 | `%prun df.describe()` |

```python
import cProfile
def my_pandas_function(df):
    # Pandas 操作
    return df.groupby('col').mean()
cProfile.run('my_pandas_function(df)') # 使用 cProfile 运行函数

# 对于 line_profiler (使用 pip install line_profiler 安装):
# @profile
# def my_function(df):
#    ...
# %load_ext line_profiler
# %lprun -f my_function my_function(df)
```

## Pandas 安装与设置

### Pip: `pip install pandas`

| 操作 | 语法 |
| --- | --- |
| 标准的 Python 包安装程序。 | `pip install pandas` |

```python
# 安装 Pandas
pip install pandas
# 将 Pandas 升级到最新版本
pip install pandas --upgrade
# 显示已安装的 Pandas 包信息
pip show pandas
```

### Conda: `conda install pandas`

| 操作 | 语法 |
| --- | --- |
| Anaconda/Miniconda 环境的包管理器。 | `conda install pandas` |

```python
# 在当前 conda 环境中安装 Pandas
conda install pandas
# 更新 Pandas
conda update pandas
# 列出已安装的 Pandas 包
conda list pandas
# 创建带 Pandas 的新环境
conda create -n myenv pandas
```

### 检查版本 / 导入

| 操作 | 语法 |
| --- | --- |
| 标准导入别名 | `import pandas as pd` |
| 检查已安装的 Pandas 版本 | `print(pd.__version__)` |
| 显示所有列 | `pd.set_option('display.max_columns', None)` |
| 显示更多行 | `pd.set_option('display.max_rows', 100)` |

## 配置与设置

### 显示选项：`pd.set_option()`

| 操作 | 语法 |
| --- | --- |
| 最大显示行数 | `pd.set_option('display.max_rows', 50)` |
| 显示所有列 | `pd.set_option('display.max_columns', None)` |
| 显示宽度 | `pd.set_option('display.width', 1000)` |
| 格式化浮点数值 | `pd.set_option('display.float_format', '{:.2f}'.format)` |

### 重置选项：`pd.reset_option()`

| 操作 | 语法 |
| --- | --- |
| 重置特定选项 | `pd.reset_option('display.max_rows')` |
| 重置所有选项为默认值 | `pd.reset_option('all')` |

### 获取选项：`pd.get_option()`

检索指定选项的当前值。

| 操作 | 语法 |
| --- | --- |
| 获取当前的 max_rows 设置 | `print(pd.get_option('display.max_rows'))` |

### 上下文管理器：`pd.option_context()`

| 操作 | 语法 |
| --- | --- |
| 在 with 语句中临时设置选项。 | `with pd.option_context("display.max_rows", 10): print(df)` |

```python
with pd.option_context('display.max_rows', 10, 'display.max_columns', 5):
    print(df) # DataFrame 使用临时选项显示
print(df) # 选项在代码块外部恢复到先前设置
```

## 方法链式调用

### 链式操作

| 操作 | 语法 |
| --- | --- |
| 对 DataFrame 应用一系列转换。 | `df.dropna().sort_values("age").head()` |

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

### 使用 `.pipe()`

| 操作 | 语法 |
| --- | --- |
| 应用将 DataFrame 作为其第一个参数的函数，从而可以在链中启用自定义步骤。 | `df.pipe(clean).pipe(transform)` |

```python
def custom_filter(df, threshold):
    return df[df['value'] > threshold]

(
    df.pipe(custom_filter, threshold=50)
    .groupby('group')
    .agg(total_value=('value', 'sum'))
)
```

## 相关链接

- [Python 速查表](https://labex.io/pythoncheatsheet/zh)
- [NumPy 速查表](./numpy.md)
- [Matplotlib 速查表](./matplotlib.md)
- [scikit-learn 速查表](./sklearn.md)
- [数据科学速查表](./datascience.md)
- [MySQL 速查表](./mysql.md)
- [PostgreSQL 速查表](./postgresql.md)
- [SQLite 速查表](./sqlite.md)
