---
reference: syntax
title: 'Шпаргалка по Pandas | LabEx'
description: 'Изучите манипуляции с данными Pandas с помощью этой исчерпывающей шпаргалки. Краткий справочник по операциям с DataFrame, очистке данных, фильтрации, группировке, объединению и анализу данных на Python.'
pdfUrl: '/cheatsheets/pdf/pandas-cheatsheet.pdf'
---

# Шпаргалка по Pandas

> [Изучите Pandas с практическими лабораториями](https://labex.io/ru/learn/pandas)
>
> Изучите манипулирование данными Pandas с помощью практических лабораторий и сценариев из реального мира. LabEx предлагает комплексные курсы по Pandas, охватывающие основные операции, очистку данных, анализ и визуализацию. Научитесь эффективно работать с DataFrame, обрабатывать отсутствующие данные, выполнять агрегации и анализировать наборы данных с помощью мощной библиотеки анализа данных Python.

## Загрузка и сохранение данных

### Чтение CSV: `pd.read_csv()`

<!-- quick: df = pd.read_csv('data.csv') -->

| Действие | Синтаксис |
| --- | --- |
| Чтение CSV-файла | `df = pd.read_csv('data.csv')` |
| Установка первого столбца в качестве индекса | `df = pd.read_csv('data.csv', index_col=0)` |
| Указание другого разделителя | `df = pd.read_csv('data.csv', sep=';')` |
| Разбор дат | `df = pd.read_csv('data.csv', parse_dates=['Date'])` |

```python
import pandas as pd
# Чтение CSV-файла
df = pd.read_csv('data.csv')
# Установка первого столбца в качестве индекса
df = pd.read_csv('data.csv', index_col=0)
# Указание другого разделителя
df = pd.read_csv('data.csv', sep=';')
# Разбор дат
df = pd.read_csv('data.csv', parse_dates=['Date'])
```

:::quiz pandas-read-csv-1
Что возвращает `pd.read_csv('data.csv')`?

- [ ] Список словарей
- [x] Pandas DataFrame
- [ ] Массив NumPy
- [ ] Строку

`pd.read_csv()` считывает CSV-файл и возвращает pandas DataFrame, который представляет собой двумерную маркированную структуру данных со столбцами и строками.
:::

### Чтение Excel: `pd.read_excel()`

| Действие | Синтаксис |
| --- | --- |
| Чтение первого листа | `df = pd.read_excel('data.xlsx')` |
| Чтение определенного листа | `df = pd.read_excel('data.xlsx', sheet_name='Sheet2')` |
| Установка строки 2 в качестве заголовка (индексация с 0) | `df = pd.read_excel('data.xlsx', header=1)` |

### Чтение SQL: `pd.read_sql()`

| Действие | Синтаксис |
| --- | --- |
| Чтение SQL-запроса или таблицы в DataFrame. | `pd.read_sql("SELECT * FROM users", conn)` |

```python
from sqlalchemy import create_engine
engine = create_engine('sqlite:///my_database.db')
df = pd.read_sql('SELECT * FROM users', engine)
df = pd.read_sql_table('products', engine)
```

### Сохранение CSV: `df.to_csv()`

| Действие | Синтаксис |
| --- | --- |
| Исключить столбец индекса | `df.to_csv('output.csv', index=False)` |
| Исключить строку заголовка | `df.to_csv('output.csv', header=False)` |

### Сохранение Excel: `df.to_excel()`

| Действие | Синтаксис |
| --- | --- |
| Запись DataFrame в файл Excel. | `df.to_excel("report.xlsx", index=False)` |

```python
# Сохранить в Excel
df.to_excel('output.xlsx', sheet_name='Results')
writer = pd.ExcelWriter('output.xlsx')
df1.to_excel(writer, sheet_name='Sheet1')
df2.to_excel(writer, sheet_name='Sheet2')
writer.save()
```

### Сохранение SQL: `df.to_sql()`

| Действие | Синтаксис |
| --- | --- |
| Создать/заменить таблицу | `df.to_sql('new_table', engine, if_exists='replace', index=False)` |
| Добавить в существующую таблицу | `df.to_sql('existing_table', engine, if_exists='append')` |

## Информация и структура DataFrame

### Основная информация: `df.info()`

<!-- quick: df.info() -->

| Действие | Синтаксис |
| --- | --- |
| Отобразить сводку DataFrame | `df.info()` |
| Показать типы данных каждого столбца | `df.dtypes` |
| Получить количество строк и столбцов (кортеж) | `df.shape` |
| Получить имена столбцов | `df.columns` |
| Получить индекс строк | `df.index` |

### Описательная статистика: `df.describe()`

<!-- quick: df.describe() -->

| Действие | Синтаксис |
| --- | --- |
| Сводная статистика для числовых столбцов | `df.describe()` |
| Сводка для определенного столбца | `df['column'].describe()` |
| Включить все столбцы (включая тип object) | `df.describe(include='all')` |

### Просмотр данных: `df.head()` / `df.tail()`

<!-- quick: df.head() -->

| Действие | Синтаксис |
| --- | --- |
| Первые 5 строк | `df.head()` |
| Последние 10 строк | `df.tail(10)` |
| Случайные 5 строк | `df.sample(5)` |

## Очистка и преобразование данных

### Отсутствующие значения: `isnull()` / `fillna()` / `dropna()`

<!-- quick: df.isna().sum() -->

| Действие | Синтаксис |
| --- | --- |
| Подсчет отсутствующих значений по столбцам | `df.isnull().sum()` |
| Заполнение всех NaN нулем | `df.fillna(0)` |
| Заполнение средним значением столбца | `df['col'].fillna(df['col'].mean())` |
| Удаление строк с любым NaN | `df.dropna()` |
| Удаление столбцов с любым NaN | `df.dropna(axis=1)` |

:::quiz pandas-missing-1
Что делает `df.dropna(axis=1)`?

- [ ] Удаляет строки с отсутствующими значениями
- [x] Удаляет столбцы с отсутствующими значениями
- [ ] Заполняет отсутствующие значения нулем
- [ ] Считает отсутствующие значения

Параметр `axis=1` означает "столбцы", поэтому `df.dropna(axis=1)` удаляет столбцы, содержащие какие-либо отсутствующие значения. Используйте `axis=0` (по умолчанию) для удаления строк.
:::

### Дубликаты: `duplicated()` / `drop_duplicates()`

| Действие | Синтаксис |
| --- | --- |
| Булево представление, указывающее на дубликаты | `df.duplicated()` |
| Удаление всех дублирующихся строк | `df.drop_duplicates()` |
| Удаление на основе определенных столбцов | `df.drop_duplicates(subset=['col1', 'col2'])` |

:::quiz pandas-duplicates-1
Что делает `df.drop_duplicates()` по умолчанию?

- [x] Удаляет дублирующиеся строки, сохраняя первое вхождение
- [ ] Удаляет все строки
- [ ] Сохраняет только дублирующиеся строки
- [ ] Удаляет первое вхождение дубликатов

По умолчанию `drop_duplicates()` сохраняет первое вхождение каждой дублирующейся строки и удаляет последующие дубликаты. Вы можете использовать `keep='last'`, чтобы вместо этого сохранить последнее вхождение.
:::

### Типы данных: `astype()`

| Действие | Синтаксис |
| --- | --- |
| Изменить на целое число | `df['col'].astype(int)` |
| Изменить на строку | `df['col'].astype(str)` |
| Преобразовать в datetime | `df['col'] = pd.to_datetime(df['col'])` |

### Применение функции: `apply()` / `map()` / `replace()`

| Действие | Синтаксис |
| --- | --- |
| Применить лямбда-функцию к столбцу | `df['col'].apply(lambda x: x*2)` |
| Сопоставить значения с помощью словаря | `df['col'].map({'old': 'new'})` |
| Заменить значения | `df.replace('old_val', 'new_val')` |
| Заменить несколько значений | `df.replace(['A', 'B'], ['C', 'D'])` |

:::quiz pandas-apply-1
Что делает `df['col'].apply(lambda x: x*2)`?

- [x] Применяет функцию к каждому элементу в столбце, умножая каждый на 2
- [ ] Умножает весь столбец на 2 один раз
- [ ] Заменяет столбец значением 2
- [ ] Считает элементы в столбце

Метод `apply()` применяет функцию к каждому элементу в Series. Лямбда-функция `lambda x: x*2` умножает каждое значение на 2, возвращая новый Series с преобразованными значениями.
:::

## Инспекция DataFrame

### Уникальные значения: `unique()` / `value_counts()`

| Действие | Синтаксис |
| --- | --- |
| Получить уникальные значения в столбце | `df['col'].unique()` |
| Получить количество уникальных значений | `df['col'].nunique()` |
| Подсчет вхождений каждого уникального значения | `df['col'].value_counts()` |
| Доли уникальных значений | `df['col'].value_counts(normalize=True)` |

### Корреляция: `corr()` / `cov()`

| Действие | Синтаксис |
| --- | --- |
| Попарная корреляция столбцов | `df.corr()` |
| Попарная ковариация столбцов | `df.cov()` |
| Корреляция между двумя конкретными столбцами | `df['col1'].corr(df['col2'])` |

### Агрегации: `groupby()` / `agg()`

| Действие | Синтаксис |
| --- | --- |
| Среднее для каждой категории | `df.groupby('category_col').mean()` |
| Группировка по нескольким столбцам | `df.groupby(['col1', 'col2']).sum()` |
| Несколько агрегаций | `df.groupby('category_col').agg({'num_col': ['min', 'max', 'mean']})` |

### Перекрестные таблицы: `pd.crosstab()`

| Действие | Синтаксис |
| --- | --- |
| Простая таблица частот | `pd.crosstab(df['col1'], df['col2'])` |
| С суммами по строкам/столбцам | `pd.crosstab(df['col1'], df['col2'], margins=True)` |
| С агрегированными значениями | `pd.crosstab(df['col1'], df['col2'], values=df['value_col'], aggfunc='mean')` |

```python
df.pivot_table(values='sales', index='region', columns='product', aggfunc='sum')
# Простая таблица частот
pd.crosstab(df['col1'], df['col2'])
# С суммами по строкам/столбцам
pd.crosstab(df['col1'], df['col2'], margins=True)
# С агрегированными значениями
pd.crosstab(df['col1'], df['col2'], values=df['value_col'], aggfunc='mean')
```

## Управление памятью

### Использование памяти: `df.memory_usage()`

| Действие | Синтаксис |
| --- | --- |
| Использование памяти каждым столбцом | `df.memory_usage()` |
| Общее использование памяти в байтах | `df.memory_usage(deep=True).sum()` |
| Подробное использование памяти в выводе info() | `df.info(memory_usage='deep')` |

### Оптимизация типов данных: `astype()`

| Действие | Синтаксис |
| --- | --- |
| Понижение разрядности целого числа | `df['int_col'] = df['int_col'].astype('int16')` |
| Понижение разрядности числа с плавающей точкой | `df['float_col'] = df['float_col'].astype('float32')` |
| Использование типа category | `df['category_col'] = df['category_col'].astype('category')` |

### Обработка больших файлов по частям: `read_csv(chunksize=...)`

| Действие | Синтаксис |
| --- | --- |
| Обработка больших файлов по частям, чтобы избежать загрузки всего в память одновременно. | `pd.read_csv("data.csv", chunksize=1000)` |

```python
chunk_iterator = pd.read_csv('large_data.csv', chunksize=10000)
for chunk in chunk_iterator:
    # Обработка каждого чанка
    print(chunk.shape)
# Объединение обработанных чанков (если необходимо)
# processed_chunks = []
# for chunk in chunk_iterator:
#    processed_chunks.append(process_chunk(chunk))
# final_df = pd.concat(processed_chunks)
```

## Импорт/Экспорт данных

### Чтение JSON: `pd.read_json()`

| Действие | Синтаксис |
| --- | --- |
| Чтение из локального JSON | `df = pd.read_json('data.json')` |
| Чтение из URL | `df = pd.read_json('http://example.com/api/data')` |
| Чтение из строки JSON | `df = pd.read_json(json_string_data)` |

### Чтение HTML: `pd.read_html()`

| Действие | Синтаксис |
| --- | --- |
| Разбор HTML-таблиц из URL, строки или файла. | `tables = pd.read_html("tables.html")` |

```python
tables = pd.read_html('http://www.w3.org/TR/html401/sgml/entities.html')
# Обычно возвращает список DataFrame
df = tables[0]
```

### В JSON: `df.to_json()`

| Действие | Синтаксис |
| --- | --- |
| В JSON-файл | `df.to_json('output.json', orient='records', indent=4)` |
| В строку JSON | `json_str = df.to_json(orient='split')` |

### В HTML: `df.to_html()`

| Действие | Синтаксис |
| --- | --- |
| В строку HTML | `html_table_str = df.to_html()` |
| В HTML-файл | `df.to_html('output.html', index=False)` |

### Чтение буфера обмена: `pd.read_clipboard()`

Чтение текста из буфера обмена в DataFrame.

| Действие | Синтаксис |
| --- | --- |
| Скопируйте табличные данные из веба/таблицы и выполните | `df = pd.read_clipboard()` |

## Сериализация данных

### Pickle: `df.to_pickle()` / `pd.read_pickle()`

| Действие | Синтаксис |
| --- | --- |
| Сохранить DataFrame как файл pickle | `df.to_pickle('my_dataframe.pkl')` |
| Загрузить DataFrame | `loaded_df = pd.read_pickle('my_dataframe.pkl')` |

### HDF5: `df.to_hdf()` / `pd.read_hdf()`

| Действие | Синтаксис |
| --- | --- |
| Сохранить в HDF5 | `df.to_hdf('my_data.h5', key='df', mode='w')` |
| Загрузить из HDF5 | `loaded_df = pd.read_hdf('my_data.h5', key='df')` |

## Фильтрация и выбор данных

### По меткам: `df.loc[]` / `df.at[]`

| Действие | Синтаксис |
| --- | --- |
| Выбрать строку с индексом 0 | `df.loc[0]` |
| Выбрать все строки для 'col1' | `df.loc[:, 'col1']` |
| Срез строк и выбор нескольких столбцов | `df.loc[0:5, ['col1', 'col2']]` |
| Булева индексация для строк | `df.loc[df['col'] > 5]` |
| Быстрый доступ к скаляру по метке | `df.at[0, 'col1']` |

### По позиции: `df.iloc[]` / `df.iat[]`

<!-- quick: df.iloc[:5, :3] -->

| Действие | Синтаксис |
| --- | --- |
| Выбрать первую строку по позиции | `df.iloc[0]` |
| Выбрать первый столбец по позиции | `df.iloc[:, 0]` |
| Срез строк и выбор нескольких столбцов по позиции | `df.iloc[0:5, [0, 1]]` |
| Быстрый доступ к скаляру по позиции | `df.iat[0, 0]` |

### Булева индексация: `df[condition]`

| Действие | Синтаксис |
| --- | --- |
| Строки, где 'col1' больше 10 | `df[df['col1'] > 10]` |
| Несколько условий | `df[(df['col1'] > 10) & (df['col2'] == 'A')]` |
| Строки, где 'col1' НЕ в списке | `df[~df['col1'].isin([1, 2, 3])]` |

### Запрос данных: `df.query()`

| Действие | Синтаксис |
| --- | --- |
| Эквивалентно булевой индексации | `df.query('col1 > 10')` |
| Сложный запрос | `df.query('col1 > 10 and col2 == "A"')` |
| Использование локальных переменных с '@' | `df.query('col1 in @my_list')` |

## Мониторинг производительности

### Измерение времени: `%%timeit` / `time`

| Действие | Синтаксис |
| --- | --- |
| Измерение времени выполнения кода Python/Pandas. | `%timeit df.sum()` |

```python
# Магическая команда Jupyter/IPython для измерения времени строки/ячейки
%%timeit
df['col'].apply(lambda x: x*2) # Пример операции

import time
start_time = time.time()
# Ваш код Pandas здесь
end_time = time.time()
print(f"Время выполнения: {end_time - start_time} секунд")
```

### Оптимизированные операции: `eval()` / `query()`

| Действие | Синтаксис |
| --- | --- |
| Быстрее, чем df['col1'] + df['col2'] | `df['new_col'] = df.eval('col1 + col2')` |
| Более быстрая фильтрация | `df_filtered = df.query('col1 > @threshold and col2 == "value"')` |

### Профилирование кода: `cProfile` / `line_profiler`

| Действие | Синтаксис |
| --- | --- |
| Анализ того, где тратится время в ваших функциях Python. | `%prun df.describe()` |

```python
import cProfile
def my_pandas_function(df):
    # Операции Pandas
    return df.groupby('col').mean()
cProfile.run('my_pandas_function(df)') # Запуск функции с cProfile

# Для line_profiler (установить через pip install line_profiler):
# @profile
# def my_function(df):
#    ...
# %load_ext line_profiler
# %lprun -f my_function my_function(df)
```

## Установка и настройка Pandas

### Pip: `pip install pandas`

| Действие | Синтаксис |
| --- | --- |
| Стандартный установщик пакетов Python. | `pip install pandas` |

```python
# Установка Pandas
pip install pandas
# Обновление Pandas до последней версии
pip install pandas --upgrade
# Показать информацию об установленном пакете Pandas
pip show pandas
```

### Conda: `conda install pandas`

| Действие | Синтаксис |
| --- | --- |
| Менеджер пакетов для сред Anaconda/Miniconda. | `conda install pandas` |

```python
# Установка Pandas в текущей среде conda
conda install pandas
# Обновление Pandas
conda update pandas
# Список установленного пакета Pandas
conda list pandas
# Создание новой среды с Pandas
conda create -n myenv pandas
```

### Проверка версии / Импорт

| Действие | Синтаксис |
| --- | --- |
| Стандартный псевдоним импорта | `import pandas as pd` |
| Проверить установленную версию Pandas | `print(pd.__version__)` |
| Отобразить все столбцы | `pd.set_option('display.max_columns', None)` |
| Отобразить больше строк | `pd.set_option('display.max_rows', 100)` |

## Конфигурация и настройки

### Параметры отображения: `pd.set_option()`

| Действие | Синтаксис |
| --- | --- |
| Максимальное количество отображаемых строк | `pd.set_option('display.max_rows', 50)` |
| Отображать все столбцы | `pd.set_option('display.max_columns', None)` |
| Ширина отображения | `pd.set_option('display.width', 1000)` |
| Форматирование чисел с плавающей точкой | `pd.set_option('display.float_format', '{:.2f}'.format)` |

### Сброс параметров: `pd.reset_option()`

| Действие | Синтаксис |
| --- | --- |
| Сброс определенного параметра | `pd.reset_option('display.max_rows')` |
| Сброс всех параметров по умолчанию | `pd.reset_option('all')` |

### Получение параметров: `pd.get_option()`

Получение текущего значения указанного параметра.

| Действие | Синтаксис |
| --- | --- |
| Получить текущее значение max_rows | `print(pd.get_option('display.max_rows'))` |

### Менеджер контекста: `pd.option_context()`

| Действие | Синтаксис |
| --- | --- |
| Временная установка параметров внутри блока with. | `with pd.option_context("display.max_rows", 10): print(df)` |

```python
with pd.option_context('display.max_rows', 10, 'display.max_columns', 5):
    print(df) # DataFrame отображается с временными параметрами
print(df) # Параметры возвращаются к предыдущим настройкам за пределами блока
```

## Цепочки методов

### Цепочка операций

| Действие | Синтаксис |
| --- | --- |
| Применение последовательности преобразований к DataFrame. | `df.dropna().sort_values("age").head()` |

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

### Использование `.pipe()`

| Действие | Синтаксис |
| --- | --- |
| Применение функций, которые принимают DataFrame в качестве первого аргумента, что позволяет выполнять настраиваемые шаги в цепочке. | `df.pipe(clean).pipe(transform)` |

```python
def custom_filter(df, threshold):
    return df[df['value'] > threshold]

(
    df.pipe(custom_filter, threshold=50)
    .groupby('group')
    .agg(total_value=('value', 'sum'))
)
```

## Соответствующие ссылки

- [Шпаргалка по Python](https://labex.io/pythoncheatsheet/ru)
- [Шпаргалка по NumPy](./numpy.md)
- [Шпаргалка по Matplotlib](./matplotlib.md)
- [Шпаргалка по scikit-learn](./sklearn.md)
- [Шпаргалка по науке о данных](./datascience.md)
- [Шпаргалка по MySQL](./mysql.md)
- [Шпаргалка по PostgreSQL](./postgresql.md)
- [Шпаргалка по SQLite](./sqlite.md)
