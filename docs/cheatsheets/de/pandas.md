---
reference: syntax
title: 'Pandas Spickzettel | LabEx'
description: 'Lernen Sie Pandas-Datenmanipulation mit diesem umfassenden Spickzettel. Schnelle Referenz für DataFrame-Operationen, Datenbereinigung, Filterung, Gruppierung, Zusammenführung und Python-Datenanalyse.'
pdfUrl: '/cheatsheets/pdf/pandas-cheatsheet.pdf'
---

# Pandas Spickzettel

> [Pandas mit praxisnahen Labs lernen](https://labex.io/de/learn/pandas)
>
> Lernen Sie die Datenmanipulation mit Pandas durch praxisnahe Labs und reale Szenarien. LabEx bietet umfassende Pandas-Kurse, die wesentliche Operationen, Datenbereinigung, Analyse und Visualisierung abdecken. Lernen Sie, effizient mit DataFrames zu arbeiten, fehlende Daten zu behandeln, Aggregationen durchzuführen und Datensätze mithilfe der leistungsstarken Datenanalysebibliothek von Python zu analysieren.

## Daten laden & Speichern

### CSV lesen: `pd.read_csv()`

<!-- quick: df = pd.read_csv('data.csv') -->

| Aufgabe | Syntax |
| --- | --- |
| Eine CSV-Datei lesen | `df = pd.read_csv('data.csv')` |
| Erste Spalte als Index festlegen | `df = pd.read_csv('data.csv', index_col=0)` |
| Einen anderen Separator angeben | `df = pd.read_csv('data.csv', sep=';')` |
| Daten parsen | `df = pd.read_csv('data.csv', parse_dates=['Date'])` |

```python
import pandas as pd
# Eine CSV-Datei lesen
df = pd.read_csv('data.csv')
# Erste Spalte als Index festlegen
df = pd.read_csv('data.csv', index_col=0)
# Einen anderen Separator angeben
df = pd.read_csv('data.csv', sep=';')
# Daten parsen
df = pd.read_csv('data.csv', parse_dates=['Date'])
```

:::quiz pandas-read-csv-1
Was gibt `pd.read_csv('data.csv')` zurück?

- [ ] Eine Liste von Dictionaries
- [x] Ein pandas DataFrame
- [ ] Ein NumPy Array
- [ ] Ein String

`pd.read_csv()` liest eine CSV-Datei und gibt ein pandas DataFrame zurück, eine zweidimensionale, beschriftete Datenstruktur mit Spalten und Zeilen.
:::

### Excel lesen: `pd.read_excel()`

| Aufgabe | Syntax |
| --- | --- |
| Erstes Tabellenblatt lesen | `df = pd.read_excel('data.xlsx')` |
| Spezifisches Tabellenblatt lesen | `df = pd.read_excel('data.xlsx', sheet_name='Sheet2')` |
| Zeile 2 als Kopfzeile festlegen (0-indiziert) | `df = pd.read_excel('data.xlsx', header=1)` |

### SQL lesen: `pd.read_sql()`

| Aufgabe | Syntax |
| --- | --- |
| SQL-Abfrage oder Tabelle in einen DataFrame lesen. | `pd.read_sql("SELECT * FROM users", conn)` |

```python
from sqlalchemy import create_engine
engine = create_engine('sqlite:///my_database.db')
df = pd.read_sql('SELECT * FROM users', engine)
df = pd.read_sql_table('products', engine)
```

### CSV speichern: `df.to_csv()`

| Aufgabe | Syntax |
| --- | --- |
| Indexspalte ausschließen | `df.to_csv('output.csv', index=False)` |
| Kopfzeile ausschließen | `df.to_csv('output.csv', header=False)` |

### Excel speichern: `df.to_excel()`

| Aufgabe | Syntax |
| --- | --- |
| DataFrame in eine Excel-Datei schreiben. | `df.to_excel("report.xlsx", index=False)` |

```python
# In Excel speichern
df.to_excel('output.xlsx', sheet_name='Results')
writer = pd.ExcelWriter('output.xlsx')
df1.to_excel(writer, sheet_name='Sheet1')
df2.to_excel(writer, sheet_name='Sheet2')
writer.save()
```

### SQL speichern: `df.to_sql()`

| Aufgabe | Syntax |
| --- | --- |
| Tabelle erstellen/ersetzen | `df.to_sql('new_table', engine, if_exists='replace', index=False)` |
| An bestehende Tabelle anhängen | `df.to_sql('existing_table', engine, if_exists='append')` |

## DataFrame Info & Struktur

### Basisinformationen: `df.info()`

<!-- quick: df.info() -->

| Aufgabe | Syntax |
| --- | --- |
| Zusammenfassung des DataFrames anzeigen | `df.info()` |
| Datentypen jeder Spalte anzeigen | `df.dtypes` |
| Anzahl der Zeilen und Spalten (Tupel) abrufen | `df.shape` |
| Spaltennamen abrufen | `df.columns` |
| Zeilenindex abrufen | `df.index` |

### Beschreibende Statistiken: `df.describe()`

<!-- quick: df.describe() -->

| Aufgabe | Syntax |
| --- | --- |
| Zusammenfassende Statistiken für numerische Spalten | `df.describe()` |
| Zusammenfassung für eine bestimmte Spalte | `df['column'].describe()` |
| Alle Spalten einschließen (auch Objekttyp) | `df.describe(include='all')` |

### Daten anzeigen: `df.head()` / `df.tail()`

<!-- quick: df.head() -->

| Aufgabe | Syntax |
| --- | --- |
| Erste 5 Zeilen | `df.head()` |
| Letzte 10 Zeilen | `df.tail(10)` |
| Zufällige 5 Zeilen | `df.sample(5)` |

## Datenbereinigung & Transformation

### Fehlende Werte: `isnull()` / `fillna()` / `dropna()`

<!-- quick: df.isna().sum() -->

| Aufgabe | Syntax |
| --- | --- |
| Fehlende Werte pro Spalte zählen | `df.isnull().sum()` |
| Alle NaN mit 0 füllen | `df.fillna(0)` |
| Mit Spaltenmittelwert füllen | `df['col'].fillna(df['col'].mean())` |
| Zeilen mit beliebigen NaN entfernen | `df.dropna()` |
| Spalten mit beliebigen NaN entfernen | `df.dropna(axis=1)` |

:::quiz pandas-missing-1
Was bewirkt `df.dropna(axis=1)`?

- [ ] Entfernt Zeilen mit fehlenden Werten
- [x] Entfernt Spalten mit fehlenden Werten
- [ ] Füllt fehlende Werte mit 0
- [ ] Zählt fehlende Werte

Der Parameter `axis=1` bedeutet "Spalten", daher entfernt `df.dropna(axis=1)` Spalten, die fehlende Werte enthalten. Verwenden Sie `axis=0` (Standard), um Zeilen zu entfernen.
:::

### Duplikate: `duplicated()` / `drop_duplicates()`

| Aufgabe | Syntax |
| --- | --- |
| Boolesche Serie, die Duplikate anzeigt | `df.duplicated()` |
| Alle doppelten Zeilen entfernen | `df.drop_duplicates()` |
| Basierend auf bestimmten Spalten entfernen | `df.drop_duplicates(subset=['col1', 'col2'])` |

:::quiz pandas-duplicates-1
Was bewirkt `df.drop_duplicates()` standardmäßig?

- [x] Entfernt doppelte Zeilen und behält das erste Vorkommen bei
- [ ] Entfernt alle Zeilen
- [ ] Behält nur doppelte Zeilen bei
- [ ] Entfernt das erste Vorkommen von Duplikaten

Standardmäßig behält `drop_duplicates()` das erste Vorkommen jeder doppelten Zeile bei und entfernt nachfolgende Duplikate. Sie können `keep='last'` verwenden, um stattdessen das letzte Vorkommen beizubehalten.
:::

### Datentypen: `astype()`

| Aufgabe | Syntax |
| --- | --- |
| In Integer ändern | `df['col'].astype(int)` |
| In String ändern | `df['col'].astype(str)` |
| In Datum konvertieren | `df['col'] = pd.to_datetime(df['col'])` |

### Funktion anwenden: `apply()` / `map()` / `replace()`

| Aufgabe | Syntax |
| --- | --- |
| Lambda-Funktion auf eine Spalte anwenden | `df['col'].apply(lambda x: x*2)` |
| Werte mithilfe eines Dictionaries zuordnen | `df['col'].map({'old': 'new'})` |
| Werte ersetzen | `df.replace('old_val', 'new_val')` |
| Mehrere Werte ersetzen | `df.replace(['A', 'B'], ['C', 'D'])` |

:::quiz pandas-apply-1
Was bewirkt `df['col'].apply(lambda x: x*2)`?

- [x] Wendet eine Funktion auf jedes Element in der Spalte an und multipliziert jedes mit 2
- [ ] Multipliziert die gesamte Spalte einmal mit 2
- [ ] Ersetzt die Spalte durch 2
- [ ] Zählt Elemente in der Spalte

Die Methode `apply()` wendet eine Funktion auf jedes Element in einer Serie an. Die Lambda-Funktion `lambda x: x*2` multipliziert jeden Wert mit 2 und gibt eine neue Serie mit den transformierten Werten zurück.
:::

## DataFrame Inspektion

### Eindeutige Werte: `unique()` / `value_counts()`

| Aufgabe | Syntax |
| --- | --- |
| Eindeutige Werte in einer Spalte abrufen | `df['col'].unique()` |
| Anzahl der eindeutigen Werte abrufen | `df['col'].nunique()` |
| Vorkommen jedes eindeutigen Wertes zählen | `df['col'].value_counts()` |
| Anteile der eindeutigen Werte | `df['col'].value_counts(normalize=True)` |

### Korrelation: `corr()` / `cov()`

| Aufgabe | Syntax |
| --- | --- |
| Paarweise Korrelation der Spalten | `df.corr()` |
| Paarweise Kovarianz der Spalten | `df.cov()` |
| Korrelation zwischen zwei spezifischen Spalten | `df['col1'].corr(df['col2'])` |

### Aggregationen: `groupby()` / `agg()`

| Aufgabe | Syntax |
| --- | --- |
| Mittelwert für jede Kategorie | `df.groupby('category_col').mean()` |
| Nach mehreren Spalten gruppieren | `df.groupby(['col1', 'col2']).sum()` |
| Mehrere Aggregationen | `df.groupby('category_col').agg({'num_col': ['min', 'max', 'mean']})` |

### Kreuztabellen: `pd.crosstab()`

| Aufgabe | Syntax |
| --- | --- |
| Einfache Häufigkeitstabelle | `pd.crosstab(df['col1'], df['col2'])` |
| Mit Zeilen-/Spaltensummen | `pd.crosstab(df['col1'], df['col2'], margins=True)` |
| Mit aggregierten Werten | `pd.crosstab(df['col1'], df['col2'], values=df['value_col'], aggfunc='mean')` |

```python
df.pivot_table(values='sales', index='region', columns='product', aggfunc='sum')
# Einfache Häufigkeitstabelle
pd.crosstab(df['col1'], df['col2'])
# Mit Zeilen-/Spaltensummen
pd.crosstab(df['col1'], df['col2'], margins=True)
# Mit aggregierten Werten
pd.crosstab(df['col1'], df['col2'], values=df['value_col'], aggfunc='mean')
```

## Speichermanagement

### Speichernutzung: `df.memory_usage()`

| Aufgabe | Syntax |
| --- | --- |
| Speichernutzung jeder Spalte | `df.memory_usage()` |
| Gesamte Speichernutzung in Bytes | `df.memory_usage(deep=True).sum()` |
| Detaillierte Speichernutzung in der info()-Ausgabe | `df.info(memory_usage='deep')` |

### Dtypes optimieren: `astype()`

| Aufgabe | Syntax |
| --- | --- |
| Integer herunterstufen | `df['int_col'] = df['int_col'].astype('int16')` |
| Float herunterstufen | `df['float_col'] = df['float_col'].astype('float32')` |
| Kategorialen Typ verwenden | `df['category_col'] = df['category_col'].astype('category')` |

### Große Dateien in Chunks lesen: `read_csv(chunksize=...)`

| Aufgabe | Syntax |
| --- | --- |
| Große Dateien in Blöcken verarbeiten, um zu vermeiden, dass alles auf einmal in den Speicher geladen wird. | `pd.read_csv("data.csv", chunksize=1000)` |

```python
chunk_iterator = pd.read_csv('large_data.csv', chunksize=10000)
for chunk in chunk_iterator:
    # Jeden Chunk verarbeiten
    print(chunk.shape)
# Verarbeitete Chunks zusammenfügen (falls erforderlich)
# processed_chunks = []
# for chunk in chunk_iterator:
#    processed_chunks.append(process_chunk(chunk))
# final_df = pd.concat(processed_chunks)
```

## Daten Import/Export

### JSON lesen: `pd.read_json()`

| Aufgabe | Syntax |
| --- | --- |
| Von lokalem JSON lesen | `df = pd.read_json('data.json')` |
| Von URL lesen | `df = pd.read_json('http://example.com/api/data')` |
| Aus JSON-String lesen | `df = pd.read_json(json_string_data)` |

### HTML lesen: `pd.read_html()`

| Aufgabe | Syntax |
| --- | --- |
| HTML-Tabellen aus einer URL, einem String oder einer Datei parsen. | `tables = pd.read_html("tables.html")` |

```python
tables = pd.read_html('http://www.w3.org/TR/html401/sgml/entities.html')
# Gibt normalerweise eine Liste von DataFrames zurück
df = tables[0]
```

### Zu JSON: `df.to_json()`

| Aufgabe | Syntax |
| --- | --- |
| In JSON-Datei | `df.to_json('output.json', orient='records', indent=4)` |
| In JSON-String | `json_str = df.to_json(orient='split')` |

### Zu HTML: `df.to_html()`

| Aufgabe | Syntax |
| --- | --- |
| In HTML-String | `html_table_str = df.to_html()` |
| In HTML-Datei | `df.to_html('output.html', index=False)` |

### Zwischenablage lesen: `pd.read_clipboard()`

Text aus der Zwischenablage in einen DataFrame lesen.

| Aufgabe | Syntax |
| --- | --- |
| Tabellendaten aus dem Web/Tabellenkalkulation kopieren und ausführen | `df = pd.read_clipboard()` |

## Daten Serialisierung

### Pickle: `df.to_pickle()` / `pd.read_pickle()`

| Aufgabe | Syntax |
| --- | --- |
| DataFrame als Pickle-Datei speichern | `df.to_pickle('my_dataframe.pkl')` |
| DataFrame laden | `loaded_df = pd.read_pickle('my_dataframe.pkl')` |

### HDF5: `df.to_hdf()` / `pd.read_hdf()`

| Aufgabe | Syntax |
| --- | --- |
| In HDF5 speichern | `df.to_hdf('my_data.h5', key='df', mode='w')` |
| Aus HDF5 laden | `loaded_df = pd.read_hdf('my_data.h5', key='df')` |

## Datenfilterung & Auswahl

### Label-basiert: `df.loc[]` / `df.at[]`

| Aufgabe | Syntax |
| --- | --- |
| Zeile mit Index 0 auswählen | `df.loc[0]` |
| Alle Zeilen für 'col1' auswählen | `df.loc[:, 'col1']` |
| Zeilen aufteilen und mehrere Spalten auswählen | `df.loc[0:5, ['col1', 'col2']]` |
| Boolesche Indizierung für Zeilen | `df.loc[df['col'] > 5]` |
| Schneller Skalarzugriff nach Label | `df.at[0, 'col1']` |

### Positionsbasiert: `df.iloc[]` / `df.iat[]`

<!-- quick: df.iloc[:5, :3] -->

| Aufgabe | Syntax |
| --- | --- |
| Erste Zeile nach Position auswählen | `df.iloc[0]` |
| Erste Spalte nach Position auswählen | `df.iloc[:, 0]` |
| Zeilen aufteilen und mehrere Spalten nach Position auswählen | `df.iloc[0:5, [0, 1]]` |
| Schneller Skalarzugriff nach Position | `df.iat[0, 0]` |

### Boolesche Indizierung: `df[condition]`

| Aufgabe | Syntax |
| --- | --- |
| Zeilen, bei denen 'col1' größer als 10 ist | `df[df['col1'] > 10]` |
| Mehrere Bedingungen | `df[(df['col1'] > 10) & (df['col2'] == 'A')]` |
| Zeilen, bei denen 'col1' NICHT in der Liste ist | `df[~df['col1'].isin([1, 2, 3])]` |

### Daten abfragen: `df.query()`

| Aufgabe | Syntax |
| --- | --- |
| Äquivalent zur booleschen Indizierung | `df.query('col1 > 10')` |
| Komplexe Abfrage | `df.query('col1 > 10 and col2 == "A"')` |
| Lokale Variablen mit '@' verwenden | `df.query('col1 in @my_list')` |

## Leistungsüberwachung

### Operationen timen: `%%timeit` / `time`

| Aufgabe | Syntax |
| --- | --- |
| Die Ausführungszeit von Python/Pandas-Code messen. | `%timeit df.sum()` |

```python
# Jupyter/IPython Magic Command zum Timen einer Zeile/Zelle
%%timeit
df['col'].apply(lambda x: x*2) # Beispieloperation

import time
start_time = time.time()
# Ihr Pandas-Code hier
end_time = time.time()
print(f"Ausführungszeit: {end_time - start_time} Sekunden")
```

### Optimierte Operationen: `eval()` / `query()`

| Aufgabe | Syntax |
| --- | --- |
| Schneller als df['col1'] + df['col2'] | `df['new_col'] = df.eval('col1 + col2')` |
| Schnellere Filterung | `df_filtered = df.query('col1 > @threshold and col2 == "value"')` |

### Code profilieren: `cProfile` / `line_profiler`

| Aufgabe | Syntax |
| --- | --- |
| Analysieren, wo Zeit bei der Ausführung Ihrer Python-Funktionen verbracht wird. | `%prun df.describe()` |

```python
import cProfile
def my_pandas_function(df):
    # Pandas-Operationen
    return df.groupby('col').mean()
cProfile.run('my_pandas_function(df)') # Funktion mit cProfile ausführen

# Für line_profiler (mit pip install line_profiler installieren):
# @profile
# def my_function(df):
#    ...
# %load_ext line_profiler
# %lprun -f my_function my_function(df)
```

## Pandas Installation & Einrichtung

### Pip: `pip install pandas`

| Aufgabe | Syntax |
| --- | --- |
| Standard Python Paketinstallationsprogramm. | `pip install pandas` |

```python
# Pandas installieren
pip install pandas
# Pandas auf die neueste Version aktualisieren
pip install pandas --upgrade
# Informationen zum installierten Pandas-Paket anzeigen
pip show pandas
```

### Conda: `conda install pandas`

| Aufgabe | Syntax |
| --- | --- |
| Paketmanager für Anaconda/Miniconda-Umgebungen. | `conda install pandas` |

```python
# Pandas in der aktuellen Conda-Umgebung installieren
conda install pandas
# Pandas aktualisieren
conda update pandas
# Installiertes Pandas-Paket auflisten
conda list pandas
# Neue Umgebung mit Pandas erstellen
conda create -n myenv pandas
```

### Version prüfen / Importieren

| Aufgabe | Syntax |
| --- | --- |
| Standard-Importalias | `import pandas as pd` |
| Installierte Pandas-Version prüfen | `print(pd.__version__)` |
| Alle Spalten anzeigen | `pd.set_option('display.max_columns', None)` |
| Mehr Zeilen anzeigen | `pd.set_option('display.max_rows', 100)` |

## Konfiguration & Einstellungen

### Anzeigeoptionen: `pd.set_option()`

| Aufgabe | Syntax |
| --- | --- |
| Max. anzuzeigende Zeilen | `pd.set_option('display.max_rows', 50)` |
| Alle Spalten anzeigen | `pd.set_option('display.max_columns', None)` |
| Breite der Anzeige | `pd.set_option('display.width', 1000)` |
| Gleitkommazahlen formatieren | `pd.set_option('display.float_format', '{:.2f}'.format)` |

### Optionen zurücksetzen: `pd.reset_option()`

| Aufgabe | Syntax |
| --- | --- |
| Spezifische Option zurücksetzen | `pd.reset_option('display.max_rows')` |
| Alle Optionen auf Standard zurücksetzen | `pd.reset_option('all')` |

### Optionen abrufen: `pd.get_option()`

Den aktuellen Wert einer angegebenen Option abrufen.

| Aufgabe | Syntax |
| --- | --- |
| Aktuelle max_rows-Einstellung abrufen | `print(pd.get_option('display.max_rows'))` |

### Kontextmanager: `pd.option_context()`

| Aufgabe | Syntax |
| --- | --- |
| Optionen temporär innerhalb einer with-Anweisung festlegen. | `with pd.option_context("display.max_rows", 10): print(df)` |

```python
with pd.option_context('display.max_rows', 10, 'display.max_columns', 5):
    print(df) # DataFrame wird mit temporären Optionen angezeigt
print(df) # Optionen kehren außerhalb des Blocks zu den vorherigen Einstellungen zurück
```

## Method Chaining

### Operationen verketten

| Aufgabe | Syntax |
| --- | --- |
| Eine Sequenz von Transformationen auf einen DataFrame anwenden. | `df.dropna().sort_values("age").head()` |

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

### `.pipe()` verwenden

| Aufgabe | Syntax |
| --- | --- |
| Funktionen anwenden, die den DataFrame als erstes Argument entgegennehmen, um benutzerdefinierte Schritte in einer Kette zu ermöglichen. | `df.pipe(clean).pipe(transform)` |

```python
def custom_filter(df, threshold):
    return df[df['value'] > threshold]

(
    df.pipe(custom_filter, threshold=50)
    .groupby('group')
    .agg(total_value=('value', 'sum'))
)
```

## Relevante Links

- [Python Spickzettel](https://labex.io/pythoncheatsheet/de)
- [NumPy Spickzettel](./numpy.md)
- [Matplotlib Spickzettel](./matplotlib.md)
- [scikit-learn Spickzettel](./sklearn.md)
- [Data Science Spickzettel](./datascience.md)
- [MySQL Spickzettel](./mysql.md)
- [PostgreSQL Spickzettel](./postgresql.md)
- [SQLite Spickzettel](./sqlite.md)
