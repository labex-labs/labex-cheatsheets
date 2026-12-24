---
reference: syntax
title: 'Pandas Cheat Sheet | LabEx'
description: 'Load a CSV, inspect columns, find missing values and select rows by position. The examples use pd for pandas and df for a DataFrame.'
pdfUrl: '/cheatsheets/pdf/pandas-cheatsheet.pdf'
---

# Pandas Cheat Sheet

> [Learn Pandas with Hands-On Labs](https://labex.io/learn/pandas)
>
> Learn Pandas data manipulation through hands-on labs and real-world scenarios. LabEx provides comprehensive Pandas courses covering essential operations, data cleaning, analysis, and visualization. Learn to work with DataFrames, handle missing data, perform aggregations, and analyze datasets efficiently using Python's powerful data analysis library.

## Data Loading & Saving

### Read CSV: `pd.read_csv()`

<!-- quick: df = pd.read_csv('data.csv') -->

| Task | Syntax |
| --- | --- |
| Read a CSV file | `df = pd.read_csv('data.csv')` |
| Set first column as index | `df = pd.read_csv('data.csv', index_col=0)` |
| Specify a different separator | `df = pd.read_csv('data.csv', sep=';')` |
| Parse dates | `df = pd.read_csv('data.csv', parse_dates=['Date'])` |

```python
import pandas as pd
# Read a CSV file
df = pd.read_csv('data.csv')
# Set first column as index
df = pd.read_csv('data.csv', index_col=0)
# Specify a different separator
df = pd.read_csv('data.csv', sep=';')
# Parse dates
df = pd.read_csv('data.csv', parse_dates=['Date'])
```

:::quiz pandas-read-csv-1
What does `pd.read_csv('data.csv')` return?

- [ ] A list of dictionaries
- [x] A pandas DataFrame
- [ ] A NumPy array
- [ ] A string

`pd.read_csv()` reads a CSV file and returns a pandas DataFrame, which is a two-dimensional labeled data structure with columns and rows.
:::

### Read Excel: `pd.read_excel()`

| Task | Syntax |
| --- | --- |
| Read first sheet | `df = pd.read_excel('data.xlsx')` |
| Read specific sheet | `df = pd.read_excel('data.xlsx', sheet_name='Sheet2')` |
| Set row 2 as header (0-indexed) | `df = pd.read_excel('data.xlsx', header=1)` |

### Read SQL: `pd.read_sql()`

| Task | Syntax |
| --- | --- |
| Read SQL query or table into a DataFrame. | `pd.read_sql("SELECT * FROM users", conn)` |

```python
from sqlalchemy import create_engine
engine = create_engine('sqlite:///my_database.db')
df = pd.read_sql('SELECT * FROM users', engine)
df = pd.read_sql_table('products', engine)
```

### Save CSV: `df.to_csv()`

| Task | Syntax |
| --- | --- |
| Exclude index column | `df.to_csv('output.csv', index=False)` |
| Exclude header row | `df.to_csv('output.csv', header=False)` |

### Save Excel: `df.to_excel()`

| Task | Syntax |
| --- | --- |
| Write DataFrame to an Excel file. | `df.to_excel("report.xlsx", index=False)` |

```python
# Save to Excel
df.to_excel('output.xlsx', sheet_name='Results')
writer = pd.ExcelWriter('output.xlsx')
df1.to_excel(writer, sheet_name='Sheet1')
df2.to_excel(writer, sheet_name='Sheet2')
writer.save()
```

### Save SQL: `df.to_sql()`

| Task | Syntax |
| --- | --- |
| Create/replace table | `df.to_sql('new_table', engine, if_exists='replace', index=False)` |
| Append to existing table | `df.to_sql('existing_table', engine, if_exists='append')` |

## DataFrame Info & Structure

### Basic Info: `df.info()`

<!-- quick: df.info() -->

| Task | Syntax |
| --- | --- |
| Display DataFrame summary | `df.info()` |
| Show data types of each column | `df.dtypes` |
| Get the number of rows and columns (tuple) | `df.shape` |
| Get column names | `df.columns` |
| Get row index | `df.index` |

### Descriptive Statistics: `df.describe()`

<!-- quick: df.describe() -->

| Task | Syntax |
| --- | --- |
| Summary statistics for numerical columns | `df.describe()` |
| Summary for a specific column | `df['column'].describe()` |
| Include all columns (object type too) | `df.describe(include='all')` |

### View Data: `df.head()` / `df.tail()`

<!-- quick: df.head() -->

| Task | Syntax |
| --- | --- |
| First 5 rows | `df.head()` |
| Last 10 rows | `df.tail(10)` |
| Random 5 rows | `df.sample(5)` |

## Data Cleaning & Transformation

### Missing Values: `isnull()` / `fillna()` / `dropna()`

<!-- quick: df.isna().sum() -->

| Task | Syntax |
| --- | --- |
| Count missing values per column | `df.isnull().sum()` |
| Fill all NaN with 0 | `df.fillna(0)` |
| Fill with column mean | `df['col'].fillna(df['col'].mean())` |
| Drop rows with any NaN | `df.dropna()` |
| Drop columns with any NaN | `df.dropna(axis=1)` |

:::quiz pandas-missing-1
What does `df.dropna(axis=1)` do?

- [ ] Drops rows with missing values
- [x] Drops columns with missing values
- [ ] Fills missing values with 0
- [ ] Counts missing values

The `axis=1` parameter means "columns", so `df.dropna(axis=1)` removes columns that contain any missing values. Use `axis=0` (default) to drop rows.
:::

### Duplicates: `duplicated()` / `drop_duplicates()`

| Task | Syntax |
| --- | --- |
| Boolean Series indicating duplicates | `df.duplicated()` |
| Remove all duplicate rows | `df.drop_duplicates()` |
| Remove based on specific columns | `df.drop_duplicates(subset=['col1', 'col2'])` |

:::quiz pandas-duplicates-1
What does `df.drop_duplicates()` do by default?

- [x] Removes duplicate rows, keeping the first occurrence
- [ ] Removes all rows
- [ ] Keeps only duplicate rows
- [ ] Removes the first occurrence of duplicates

By default, `drop_duplicates()` keeps the first occurrence of each duplicate row and removes subsequent duplicates. You can use `keep='last'` to keep the last occurrence instead.
:::

### Data Types: `astype()`

| Task | Syntax |
| --- | --- |
| Change to integer | `df['col'].astype(int)` |
| Change to string | `df['col'].astype(str)` |
| Convert to datetime | `df['col'] = pd.to_datetime(df['col'])` |

### Apply Function: `apply()` / `map()` / `replace()`

| Task | Syntax |
| --- | --- |
| Apply lambda function to a column | `df['col'].apply(lambda x: x*2)` |
| Map values using a dictionary | `df['col'].map({'old': 'new'})` |
| Replace values | `df.replace('old_val', 'new_val')` |
| Replace multiple values | `df.replace(['A', 'B'], ['C', 'D'])` |

:::quiz pandas-apply-1
What does `df['col'].apply(lambda x: x*2)` do?

- [x] Applies a function to each element in the column, multiplying each by 2
- [ ] Multiplies the entire column by 2 once
- [ ] Replaces the column with 2
- [ ] Counts elements in the column

The `apply()` method applies a function to each element in a Series. The lambda function `lambda x: x*2` multiplies each value by 2, returning a new Series with the transformed values.
:::

## DataFrame Inspection

### Unique Values: `unique()` / `value_counts()`

| Task | Syntax |
| --- | --- |
| Get unique values in a column | `df['col'].unique()` |
| Get number of unique values | `df['col'].nunique()` |
| Count occurrences of each unique value | `df['col'].value_counts()` |
| Proportions of unique values | `df['col'].value_counts(normalize=True)` |

### Correlation: `corr()` / `cov()`

| Task | Syntax |
| --- | --- |
| Pairwise correlation of columns | `df.corr()` |
| Pairwise covariance of columns | `df.cov()` |
| Correlation between two specific columns | `df['col1'].corr(df['col2'])` |

### Aggregations: `groupby()` / `agg()`

| Task | Syntax |
| --- | --- |
| Mean for each category | `df.groupby('category_col').mean()` |
| Group by multiple columns | `df.groupby(['col1', 'col2']).sum()` |
| Multiple aggregations | `df.groupby('category_col').agg({'num_col': ['min', 'max', 'mean']})` |

### Cross-Tabulations: `pd.crosstab()`

| Task | Syntax |
| --- | --- |
| Simple frequency table | `pd.crosstab(df['col1'], df['col2'])` |
| With row/column sums | `pd.crosstab(df['col1'], df['col2'], margins=True)` |
| With aggregate values | `pd.crosstab(df['col1'], df['col2'], values=df['value_col'], aggfunc='mean')` |

```python
df.pivot_table(values='sales', index='region', columns='product', aggfunc='sum')
# Simple frequency table
pd.crosstab(df['col1'], df['col2'])
# With row/column sums
pd.crosstab(df['col1'], df['col2'], margins=True)
# With aggregate values
pd.crosstab(df['col1'], df['col2'], values=df['value_col'], aggfunc='mean')
```

## Memory Management

### Memory Usage: `df.memory_usage()`

| Task | Syntax |
| --- | --- |
| Memory usage of each column | `df.memory_usage()` |
| Total memory usage in bytes | `df.memory_usage(deep=True).sum()` |
| Detailed memory usage in info() output | `df.info(memory_usage='deep')` |

### Optimize Dtypes: `astype()`

| Task | Syntax |
| --- | --- |
| Downcast integer | `df['int_col'] = df['int_col'].astype('int16')` |
| Downcast float | `df['float_col'] = df['float_col'].astype('float32')` |
| Use categorical type | `df['category_col'] = df['category_col'].astype('category')` |

### Chunking Large Files: `read_csv(chunksize=...)`

| Task | Syntax |
| --- | --- |
| Process large files in chunks to avoid loading everything into memory at once. | `pd.read_csv("data.csv", chunksize=1000)` |

```python
chunk_iterator = pd.read_csv('large_data.csv', chunksize=10000)
for chunk in chunk_iterator:
    # Process each chunk
    print(chunk.shape)
# Concatenate processed chunks (if needed)
# processed_chunks = []
# for chunk in chunk_iterator:
#    processed_chunks.append(process_chunk(chunk))
# final_df = pd.concat(processed_chunks)
```

## Data Import/Export

### Read JSON: `pd.read_json()`

| Task | Syntax |
| --- | --- |
| Read from local JSON | `df = pd.read_json('data.json')` |
| Read from URL | `df = pd.read_json('http://example.com/api/data')` |
| Read from JSON string | `df = pd.read_json(json_string_data)` |

### Read HTML: `pd.read_html()`

| Task | Syntax |
| --- | --- |
| Parse HTML tables from a URL, string, or file. | `tables = pd.read_html("tables.html")` |

```python
tables = pd.read_html('http://www.w3.org/TR/html401/sgml/entities.html')
# Usually returns a list of DataFrames
df = tables[0]
```

### To JSON: `df.to_json()`

| Task | Syntax |
| --- | --- |
| To JSON file | `df.to_json('output.json', orient='records', indent=4)` |
| To JSON string | `json_str = df.to_json(orient='split')` |

### To HTML: `df.to_html()`

| Task | Syntax |
| --- | --- |
| To HTML string | `html_table_str = df.to_html()` |
| To HTML file | `df.to_html('output.html', index=False)` |

### Read Clipboard: `pd.read_clipboard()`

Read text from the clipboard into a DataFrame.

| Task | Syntax |
| --- | --- |
| Copy table data from web/spreadsheet and run | `df = pd.read_clipboard()` |

## Data Serialization

### Pickle: `df.to_pickle()` / `pd.read_pickle()`

| Task | Syntax |
| --- | --- |
| Save DataFrame as a pickle file | `df.to_pickle('my_dataframe.pkl')` |
| Load DataFrame | `loaded_df = pd.read_pickle('my_dataframe.pkl')` |

### HDF5: `df.to_hdf()` / `pd.read_hdf()`

| Task | Syntax |
| --- | --- |
| Save to HDF5 | `df.to_hdf('my_data.h5', key='df', mode='w')` |
| Load from HDF5 | `loaded_df = pd.read_hdf('my_data.h5', key='df')` |

## Data Filtering & Selection

### Label-based: `df.loc[]` / `df.at[]`

| Task | Syntax |
| --- | --- |
| Select row with index 0 | `df.loc[0]` |
| Select all rows for 'col1' | `df.loc[:, 'col1']` |
| Slice rows and select multiple columns | `df.loc[0:5, ['col1', 'col2']]` |
| Boolean indexing for rows | `df.loc[df['col'] > 5]` |
| Fast scalar access by label | `df.at[0, 'col1']` |

### Position-based: `df.iloc[]` / `df.iat[]`

<!-- quick: df.iloc[:5, :3] -->

| Task | Syntax |
| --- | --- |
| Select first row by position | `df.iloc[0]` |
| Select first column by position | `df.iloc[:, 0]` |
| Slice rows and select multiple columns by position | `df.iloc[0:5, [0, 1]]` |
| Fast scalar access by position | `df.iat[0, 0]` |

### Boolean Indexing: `df[condition]`

| Task | Syntax |
| --- | --- |
| Rows where 'col1' is greater than 10 | `df[df['col1'] > 10]` |
| Multiple conditions | `df[(df['col1'] > 10) & (df['col2'] == 'A')]` |
| Rows where 'col1' is NOT in list | `df[~df['col1'].isin([1, 2, 3])]` |

### Query Data: `df.query()`

| Task | Syntax |
| --- | --- |
| Equivalent to boolean indexing | `df.query('col1 > 10')` |
| Complex query | `df.query('col1 > 10 and col2 == "A"')` |
| Use local variables with '@' | `df.query('col1 in @my_list')` |

## Performance Monitoring

### Timing Operations: `%%timeit` / `time`

| Task | Syntax |
| --- | --- |
| Measure execution time of Python/Pandas code. | `%timeit df.sum()` |

```python
# Jupyter/IPython magic command for timing a line/cell
%%timeit
df['col'].apply(lambda x: x*2) # Example operation

import time
start_time = time.time()
# Your Pandas code here
end_time = time.time()
print(f"Execution time: {end_time - start_time} seconds")
```

### Optimized Operations: `eval()` / `query()`

| Task | Syntax |
| --- | --- |
| Faster than df['col1'] + df['col2'] | `df['new_col'] = df.eval('col1 + col2')` |
| Faster filtering | `df_filtered = df.query('col1 > @threshold and col2 == "value"')` |

### Profiling Code: `cProfile` / `line_profiler`

| Task | Syntax |
| --- | --- |
| Analyze where time is spent in your Python functions. | `%prun df.describe()` |

```python
import cProfile
def my_pandas_function(df):
    # Pandas operations
    return df.groupby('col').mean()
cProfile.run('my_pandas_function(df)') # Run function with cProfile

# For line_profiler (install with pip install line_profiler):
# @profile
# def my_function(df):
#    ...
# %load_ext line_profiler
# %lprun -f my_function my_function(df)
```

## Pandas Installation & Setup

### Pip: `pip install pandas`

| Task | Syntax |
| --- | --- |
| Standard Python package installer. | `pip install pandas` |

```python
# Install Pandas
pip install pandas
# Upgrade Pandas to the latest version
pip install pandas --upgrade
# Show installed Pandas package information
pip show pandas
```

### Conda: `conda install pandas`

| Task | Syntax |
| --- | --- |
| Package manager for Anaconda/Miniconda environments. | `conda install pandas` |

```python
# Install Pandas in current conda env
conda install pandas
# Update Pandas
conda update pandas
# List installed Pandas package
conda list pandas
# Create new env with Pandas
conda create -n myenv pandas
```

### Check Version / Import

| Task | Syntax |
| --- | --- |
| Standard import alias | `import pandas as pd` |
| Check installed Pandas version | `print(pd.__version__)` |
| Display all columns | `pd.set_option('display.max_columns', None)` |
| Display more rows | `pd.set_option('display.max_rows', 100)` |

## Configuration & Settings

### Display Options: `pd.set_option()`

| Task | Syntax |
| --- | --- |
| Max rows to display | `pd.set_option('display.max_rows', 50)` |
| Display all columns | `pd.set_option('display.max_columns', None)` |
| Width of the display | `pd.set_option('display.width', 1000)` |
| Format float values | `pd.set_option('display.float_format', '{:.2f}'.format)` |

### Reset Options: `pd.reset_option()`

| Task | Syntax |
| --- | --- |
| Reset specific option | `pd.reset_option('display.max_rows')` |
| Reset all options to default | `pd.reset_option('all')` |

### Getting Options: `pd.get_option()`

Retrieve the current value of a specified option.

| Task | Syntax |
| --- | --- |
| Get current max_rows setting | `print(pd.get_option('display.max_rows'))` |

### Context Manager: `pd.option_context()`

| Task | Syntax |
| --- | --- |
| Temporarily set options within a with statement. | `with pd.option_context("display.max_rows", 10): print(df)` |

```python
with pd.option_context('display.max_rows', 10, 'display.max_columns', 5):
    print(df) # DataFrame displayed with temporary options
print(df) # Options revert to previous settings outside the block
```

## Method Chaining

### Chaining Operations

| Task | Syntax |
| --- | --- |
| Apply a sequence of transformations to a DataFrame. | `df.dropna().sort_values("age").head()` |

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

### Using `.pipe()`

| Task | Syntax |
| --- | --- |
| Apply functions that take the DataFrame as their first argument, enabling custom steps in a chain. | `df.pipe(clean).pipe(transform)` |

```python
def custom_filter(df, threshold):
    return df[df['value'] > threshold]

(
    df.pipe(custom_filter, threshold=50)
    .groupby('group')
    .agg(total_value=('value', 'sum'))
)
```

## Relevant Links

- [Python Cheat Sheet](https://labex.io/pythoncheatsheet/)
- [NumPy Cheat Sheet](./numpy.md)
- [Matplotlib Cheat Sheet](./matplotlib.md)
- [scikit-learn Cheat Sheet](./sklearn.md)
- [Data Science Cheat Sheet](./datascience.md)
- [MySQL Cheat Sheet](./mysql.md)
- [PostgreSQL Cheat Sheet](./postgresql.md)
- [SQLite Cheat Sheet](./sqlite.md)
