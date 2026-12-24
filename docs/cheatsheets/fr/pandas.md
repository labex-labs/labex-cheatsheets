---
reference: syntax
title: 'Fiche Mémo Pandas | LabEx'
description: "Maîtrisez la manipulation de données Pandas avec cette fiche mémo complète. Référence rapide pour les opérations DataFrame, le nettoyage de données, le filtrage, le regroupement, la fusion et l'analyse de données Python."
pdfUrl: '/cheatsheets/pdf/pandas-cheatsheet.pdf'
---

# Feuille de triche Pandas

> [Apprenez Pandas avec des Labs Pratiques](https://labex.io/fr/learn/pandas)
>
> Apprenez la manipulation de données Pandas grâce à des laboratoires pratiques et des scénarios réels. LabEx propose des cours Pandas complets couvrant les opérations essentielles, le nettoyage des données, l'analyse et la visualisation. Apprenez à travailler avec des DataFrames, à gérer les données manquantes, à effectuer des agrégations et à analyser efficacement des ensembles de données en utilisant la puissante bibliothèque d'analyse de données de Python.

## Chargement et Sauvegarde des Données

### Lire un CSV : `pd.read_csv()`

<!-- quick: df = pd.read_csv('data.csv') -->

| Action | Syntaxe |
| --- | --- |
| Lire un fichier CSV | `df = pd.read_csv('data.csv')` |
| Définir la première colonne comme index | `df = pd.read_csv('data.csv', index_col=0)` |
| Spécifier un séparateur différent | `df = pd.read_csv('data.csv', sep=';')` |
| Analyser les dates | `df = pd.read_csv('data.csv', parse_dates=['Date'])` |

```python
import pandas as pd
# Lire un fichier CSV
df = pd.read_csv('data.csv')
# Définir la première colonne comme index
df = pd.read_csv('data.csv', index_col=0)
# Spécifier un séparateur différent
df = pd.read_csv('data.csv', sep=';')
# Analyser les dates
df = pd.read_csv('data.csv', parse_dates=['Date'])
```

:::quiz pandas-read-csv-1
Que retourne `pd.read_csv('data.csv')` ?

- [ ] Une liste de dictionnaires
- [x] Un DataFrame pandas
- [ ] Un tableau NumPy
- [ ] Une chaîne de caractères

`pd.read_csv()` lit un fichier CSV et retourne un DataFrame pandas, qui est une structure de données bidimensionnelle étiquetée avec des colonnes et des lignes.
:::

### Lire un Excel : `pd.read_excel()`

| Action | Syntaxe |
| --- | --- |
| Lire la première feuille | `df = pd.read_excel('data.xlsx')` |
| Lire une feuille spécifique | `df = pd.read_excel('data.xlsx', sheet_name='Sheet2')` |
| Définir la ligne 2 comme en-tête (indexé à partir de 0) | `df = pd.read_excel('data.xlsx', header=1)` |

### Lire SQL : `pd.read_sql()`

| Action | Syntaxe |
| --- | --- |
| Lire une requête SQL ou une table dans un DataFrame. | `pd.read_sql("SELECT * FROM users", conn)` |

```python
from sqlalchemy import create_engine
engine = create_engine('sqlite:///my_database.db')
df = pd.read_sql('SELECT * FROM users', engine)
df = pd.read_sql_table('products', engine)
```

### Sauvegarder en CSV : `df.to_csv()`

| Action | Syntaxe |
| --- | --- |
| Exclure la colonne d'index | `df.to_csv('output.csv', index=False)` |
| Exclure la ligne d'en-tête | `df.to_csv('output.csv', header=False)` |

### Sauvegarder en Excel : `df.to_excel()`

| Action | Syntaxe |
| --- | --- |
| Écrire le DataFrame dans un fichier Excel. | `df.to_excel("report.xlsx", index=False)` |

```python
# Sauvegarder en Excel
df.to_excel('output.xlsx', sheet_name='Résultats')
writer = pd.ExcelWriter('output.xlsx')
df1.to_excel(writer, sheet_name='Feuille1')
df2.to_excel(writer, sheet_name='Feuille2')
writer.save()
```

### Sauvegarder en SQL : `df.to_sql()`

| Action | Syntaxe |
| --- | --- |
| Créer/remplacer la table | `df.to_sql('new_table', engine, if_exists='replace', index=False)` |
| Ajouter à la table existante | `df.to_sql('existing_table', engine, if_exists='append')` |

## Informations et Structure du DataFrame

### Informations de Base : `df.info()`

<!-- quick: df.info() -->

| Action | Syntaxe |
| --- | --- |
| Afficher le résumé du DataFrame | `df.info()` |
| Afficher les types de données de chaque colonne | `df.dtypes` |
| Obtenir le nombre de lignes et de colonnes (tuple) | `df.shape` |
| Obtenir les noms des colonnes | `df.columns` |
| Obtenir l'index des lignes | `df.index` |

### Statistiques Descriptives : `df.describe()`

<!-- quick: df.describe() -->

| Action | Syntaxe |
| --- | --- |
| Statistiques récapitulatives pour les colonnes numériques | `df.describe()` |
| Résumé pour une colonne spécifique | `df['column'].describe()` |
| Inclure toutes les colonnes (y compris le type objet) | `df.describe(include='all')` |

### Voir les Données : `df.head()` / `df.tail()`

<!-- quick: df.head() -->

| Action | Syntaxe |
| --- | --- |
| Premières 5 lignes | `df.head()` |
| Dernières 10 lignes | `df.tail(10)` |
| 5 lignes aléatoires | `df.sample(5)` |

## Nettoyage et Transformation des Données

### Valeurs Manquantes : `isnull()` / `fillna()` / `dropna()`

<!-- quick: df.isna().sum() -->

| Action | Syntaxe |
| --- | --- |
| Compter les valeurs manquantes par colonne | `df.isnull().sum()` |
| Remplir tous les NaN avec 0 | `df.fillna(0)` |
| Remplir avec la moyenne de la colonne | `df['col'].fillna(df['col'].mean())` |
| Supprimer les lignes avec n'importe quel NaN | `df.dropna()` |
| Supprimer les colonnes avec n'importe quel NaN | `df.dropna(axis=1)` |

:::quiz pandas-missing-1
Que fait `df.dropna(axis=1)` ?

- [ ] Supprime les lignes avec des valeurs manquantes
- [x] Supprime les colonnes avec des valeurs manquantes
- [ ] Remplit les valeurs manquantes avec 0
- [ ] Compte les valeurs manquantes

Le paramètre `axis=1` signifie "colonnes", donc `df.dropna(axis=1)` supprime les colonnes qui contiennent des valeurs manquantes. Utilisez `axis=0` (par défaut) pour supprimer les lignes.
:::

### Doublons : `duplicated()` / `drop_duplicates()`

| Action | Syntaxe |
| --- | --- |
| Série booléenne indiquant les doublons | `df.duplicated()` |
| Supprimer toutes les lignes dupliquées | `df.drop_duplicates()` |
| Supprimer en se basant sur des colonnes spécifiques | `df.drop_duplicates(subset=['col1', 'col2'])` |

:::quiz pandas-duplicates-1
Que fait `df.drop_duplicates()` par défaut ?

- [x] Supprime les lignes dupliquées, en conservant la première occurrence
- [ ] Supprime toutes les lignes
- [ ] Ne conserve que les lignes dupliquées
- [ ] Supprime la première occurrence des doublons

Par défaut, `drop_duplicates()` conserve la première occurrence de chaque ligne dupliquée et supprime les doublons suivants. Vous pouvez utiliser `keep='last'` pour conserver la dernière occurrence à la place.
:::

### Types de Données : `astype()`

| Action | Syntaxe |
| --- | --- |
| Changer en entier | `df['col'].astype(int)` |
| Changer en chaîne de caractères | `df['col'].astype(str)` |
| Convertir en datetime | `df['col'] = pd.to_datetime(df['col'])` |

### Appliquer une Fonction : `apply()` / `map()` / `replace()`

| Action | Syntaxe |
| --- | --- |
| Appliquer une fonction lambda à une colonne | `df['col'].apply(lambda x: x*2)` |
| Mapper des valeurs en utilisant un dictionnaire | `df['col'].map({'old': 'new'})` |
| Remplacer des valeurs | `df.replace('old_val', 'new_val')` |
| Remplacer plusieurs valeurs | `df.replace(['A', 'B'], ['C', 'D'])` |

:::quiz pandas-apply-1
Que fait `df['col'].apply(lambda x: x*2)` ?

- [x] Applique une fonction à chaque élément de la colonne, multipliant chacun par 2
- [ ] Multiplie la colonne entière par 2 une seule fois
- [ ] Remplace la colonne par 2
- [ ] Compte les éléments dans la colonne

La méthode `apply()` applique une fonction à chaque élément d'une Série. La fonction lambda `lambda x: x*2` multiplie chaque valeur par 2, retournant une nouvelle Série avec les valeurs transformées.
:::

## Inspection du DataFrame

### Valeurs Uniques : `unique()` / `value_counts()`

| Action | Syntaxe |
| --- | --- |
| Obtenir les valeurs uniques dans une colonne | `df['col'].unique()` |
| Obtenir le nombre de valeurs uniques | `df['col'].nunique()` |
| Compter les occurrences de chaque valeur unique | `df['col'].value_counts()` |
| Proportions des valeurs uniques | `df['col'].value_counts(normalize=True)` |

### Corrélation : `corr()` / `cov()`

| Action | Syntaxe |
| --- | --- |
| Corrélation par paires des colonnes | `df.corr()` |
| Covariance par paires des colonnes | `df.cov()` |
| Corrélation entre deux colonnes spécifiques | `df['col1'].corr(df['col2'])` |

### Agrégations : `groupby()` / `agg()`

| Action | Syntaxe |
| --- | --- |
| Moyenne pour chaque catégorie | `df.groupby('category_col').mean()` |
| Grouper par plusieurs colonnes | `df.groupby(['col1', 'col2']).sum()` |
| Agrégations multiples | `df.groupby('category_col').agg({'num_col': ['min', 'max', 'mean']})` |

### Tableaux Croisés : `pd.crosstab()`

| Action | Syntaxe |
| --- | --- |
| Tableau de fréquences simple | `pd.crosstab(df['col1'], df['col2'])` |
| Avec sommes de lignes/colonnes | `pd.crosstab(df['col1'], df['col2'], margins=True)` |
| Avec valeurs agrégées | `pd.crosstab(df['col1'], df['col2'], values=df['value_col'], aggfunc='mean')` |

```python
df.pivot_table(values='sales', index='region', columns='product', aggfunc='sum')
# Tableau de fréquences simple
pd.crosstab(df['col1'], df['col2'])
# Avec sommes de lignes/colonnes
pd.crosstab(df['col1'], df['col2'], margins=True)
# Avec valeurs agrégées
pd.crosstab(df['col1'], df['col2'], values=df['value_col'], aggfunc='mean')
```

## Gestion de la Mémoire

### Utilisation de la Mémoire : `df.memory_usage()`

| Action | Syntaxe |
| --- | --- |
| Utilisation de la mémoire de chaque colonne | `df.memory_usage()` |
| Utilisation totale de la mémoire en octets | `df.memory_usage(deep=True).sum()` |
| Utilisation détaillée de la mémoire dans la sortie de info() | `df.info(memory_usage='deep')` |

### Optimiser les Types de Données : `astype()`

| Action | Syntaxe |
| --- | --- |
| Réduire un entier | `df['int_col'] = df['int_col'].astype('int16')` |
| Réduire un flottant | `df['float_col'] = df['float_col'].astype('float32')` |
| Utiliser le type catégoriel | `df['category_col'] = df['category_col'].astype('category')` |

### Fichiers Volumineux : `read_csv(chunksize=...)`

| Action | Syntaxe |
| --- | --- |
| Traiter les fichiers volumineux par morceaux pour éviter de tout charger en mémoire à la fois. | `pd.read_csv("data.csv", chunksize=1000)` |

```python
chunk_iterator = pd.read_csv('large_data.csv', chunksize=10000)
for chunk in chunk_iterator:
    # Traiter chaque morceau
    print(chunk.shape)
# Concaténer les morceaux traités (si nécessaire)
# processed_chunks = []
# for chunk in chunk_iterator:
#    processed_chunks.append(process_chunk(chunk))
# final_df = pd.concat(processed_chunks)
```

## Importation/Exportation de Données

### Lire JSON : `pd.read_json()`

| Action | Syntaxe |
| --- | --- |
| Lire depuis un JSON local | `df = pd.read_json('data.json')` |
| Lire depuis une URL | `df = pd.read_json('http://example.com/api/data')` |
| Lire depuis une chaîne JSON | `df = pd.read_json(json_string_data)` |

### Lire HTML : `pd.read_html()`

| Action | Syntaxe |
| --- | --- |
| Analyser les tables HTML à partir d'une URL, d'une chaîne ou d'un fichier. | `tables = pd.read_html("tables.html")` |

```python
tables = pd.read_html('http://www.w3.org/TR/html401/sgml/entities.html')
# Retourne généralement une liste de DataFrames
df = tables[0]
```

### Vers JSON : `df.to_json()`

| Action | Syntaxe |
| --- | --- |
| Vers un fichier JSON | `df.to_json('output.json', orient='records', indent=4)` |
| Vers une chaîne JSON | `json_str = df.to_json(orient='split')` |

### Vers HTML : `df.to_html()`

| Action | Syntaxe |
| --- | --- |
| Vers une chaîne HTML | `html_table_str = df.to_html()` |
| Vers un fichier HTML | `df.to_html('output.html', index=False)` |

### Lire le Presse-papiers : `pd.read_clipboard()`

Lire le texte du presse-papiers dans un DataFrame.

| Action | Syntaxe |
| --- | --- |
| Copier les données du tableau depuis le web/tableur et exécuter | `df = pd.read_clipboard()` |

## Sérialisation des Données

### Pickle : `df.to_pickle()` / `pd.read_pickle()`

| Action | Syntaxe |
| --- | --- |
| Sauvegarder le DataFrame comme un fichier pickle | `df.to_pickle('my_dataframe.pkl')` |
| Charger le DataFrame | `loaded_df = pd.read_pickle('my_dataframe.pkl')` |

### HDF5 : `df.to_hdf()` / `pd.read_hdf()`

| Action | Syntaxe |
| --- | --- |
| Sauvegarder en HDF5 | `df.to_hdf('my_data.h5', key='df', mode='w')` |
| Charger depuis HDF5 | `loaded_df = pd.read_hdf('my_data.h5', key='df')` |

## Filtrage et Sélection des Données

### Basé sur les Étiquettes : `df.loc[]` / `df.at[]`

| Action | Syntaxe |
| --- | --- |
| Sélectionner la ligne avec l'index 0 | `df.loc[0]` |
| Sélectionner toutes les lignes pour 'col1' | `df.loc[:, 'col1']` |
| Trancher les lignes et sélectionner plusieurs colonnes | `df.loc[0:5, ['col1', 'col2']]` |
| Indexation booléenne pour les lignes | `df.loc[df['col'] > 5]` |
| Accès scalaire rapide par étiquette | `df.at[0, 'col1']` |

### Basé sur la Position : `df.iloc[]` / `df.iat[]`

<!-- quick: df.iloc[:5, :3] -->

| Action | Syntaxe |
| --- | --- |
| Sélectionner la première ligne par position | `df.iloc[0]` |
| Sélectionner la première colonne par position | `df.iloc[:, 0]` |
| Trancher les lignes et sélectionner plusieurs colonnes par position | `df.iloc[0:5, [0, 1]]` |
| Accès scalaire rapide par position | `df.iat[0, 0]` |

### Indexation Booléenne : `df[condition]`

| Action | Syntaxe |
| --- | --- |
| Lignes où 'col1' est supérieur à 10 | `df[df['col1'] > 10]` |
| Conditions multiples | `df[(df['col1'] > 10) & (df['col2'] == 'A')]` |
| Lignes où 'col1' N'EST PAS dans la liste | `df[~df['col1'].isin([1, 2, 3])]` |

### Interroger les Données : `df.query()`

| Action | Syntaxe |
| --- | --- |
| Équivalent à l'indexation booléenne | `df.query('col1 > 10')` |
| Requête complexe | `df.query('col1 > 10 and col2 == "A"')` |
| Utiliser des variables locales avec '@' | `df.query('col1 in @my_list')` |

## Surveillance des Performances

### Chronométrage des Opérations : `%%timeit` / `time`

| Action | Syntaxe |
| --- | --- |
| Mesurer le temps d'exécution du code Python/Pandas. | `%timeit df.sum()` |

```python
# Commande magique Jupyter/IPython pour chronométrer une ligne/cellule
%%timeit
df['col'].apply(lambda x: x*2) # Opération exemple

import time
start_time = time.time()
# Votre code Pandas ici
end_time = time.time()
print(f"Temps d'exécution : {end_time - start_time} secondes")
```

### Opérations Optimisées : `eval()` / `query()`

| Action | Syntaxe |
| --- | --- |
| Plus rapide que df['col1'] + df['col2'] | `df['new_col'] = df.eval('col1 + col2')` |
| Filtrage plus rapide | `df_filtered = df.query('col1 > @threshold and col2 == "value"')` |

### Profilage du Code : `cProfile` / `line_profiler`

| Action | Syntaxe |
| --- | --- |
| Analyser où le temps est passé dans vos fonctions Python. | `%prun df.describe()` |

```python
import cProfile
def my_pandas_function(df):
    # Opérations Pandas
    return df.groupby('col').mean()
cProfile.run('my_pandas_function(df)') # Exécuter la fonction avec cProfile

# Pour line_profiler (installer avec pip install line_profiler):
# @profile
# def my_function(df):
#    ...
# %load_ext line_profiler
# %lprun -f my_function my_function(df)
```

## Installation et Configuration de Pandas

### Pip : `pip install pandas`

| Action | Syntaxe |
| --- | --- |
| Installateur de paquets Python standard. | `pip install pandas` |

```python
# Installer Pandas
pip install pandas
# Mettre à jour Pandas vers la dernière version
pip install pandas --upgrade
# Afficher les informations sur le paquet Pandas installé
pip show pandas
```

### Conda : `conda install pandas`

| Action | Syntaxe |
| --- | --- |
| Gestionnaire de paquets pour les environnements Anaconda/Miniconda. | `conda install pandas` |

```python
# Installer Pandas dans l'environnement conda actuel
conda install pandas
# Mettre à jour Pandas
conda update pandas
# Lister le paquet Pandas installé
conda list pandas
# Créer un nouvel environnement avec Pandas
conda create -n myenv pandas
```

### Vérifier la Version / Importer

| Action | Syntaxe |
| --- | --- |
| Alias d'importation standard | `import pandas as pd` |
| Vérifier la version de Pandas installée | `print(pd.__version__)` |
| Afficher toutes les colonnes | `pd.set_option('display.max_columns', None)` |
| Afficher plus de lignes | `pd.set_option('display.max_rows', 100)` |

## Options et Paramètres

### Options d'Affichage : `pd.set_option()`

| Action | Syntaxe |
| --- | --- |
| Nombre maximal de lignes à afficher | `pd.set_option('display.max_rows', 50)` |
| Afficher toutes les colonnes | `pd.set_option('display.max_columns', None)` |
| Largeur de l'affichage | `pd.set_option('display.width', 1000)` |
| Formater les valeurs flottantes | `pd.set_option('display.float_format', '{:.2f}'.format)` |

### Réinitialiser les Options : `pd.reset_option()`

| Action | Syntaxe |
| --- | --- |
| Réinitialiser une option spécifique | `pd.reset_option('display.max_rows')` |
| Réinitialiser toutes les options par défaut | `pd.reset_option('all')` |

### Obtenir les Options : `pd.get_option()`

Récupérer la valeur actuelle d'une option spécifiée.

| Action | Syntaxe |
| --- | --- |
| Obtenir le paramètre max_rows actuel | `print(pd.get_option('display.max_rows'))` |

### Gestionnaire de Contexte : `pd.option_context()`

| Action | Syntaxe |
| --- | --- |
| Définir temporairement des options dans une instruction with. | `with pd.option_context("display.max_rows", 10): print(df)` |

```python
with pd.option_context('display.max_rows', 10, 'display.max_columns', 5):
    print(df) # DataFrame affiché avec les options temporaires
print(df) # Les options reviennent aux paramètres précédents en dehors du bloc
```

## Enchaînement de Méthodes

### Opérations en Chaîne

| Action | Syntaxe |
| --- | --- |
| Appliquer une séquence de transformations à un DataFrame. | `df.dropna().sort_values("age").head()` |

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

### Utilisation de `.pipe()`

| Action | Syntaxe |
| --- | --- |
| Appliquer des fonctions qui prennent le DataFrame comme premier argument, permettant des étapes personnalisées dans une chaîne. | `df.pipe(clean).pipe(transform)` |

```python
def custom_filter(df, threshold):
    return df[df['value'] > threshold]

(
    df.pipe(custom_filter, threshold=50)
    .groupby('group')
    .agg(total_value=('value', 'sum'))
)
```

## Liens Pertinents

- [Feuille de triche Python](https://labex.io/pythoncheatsheet/fr)
- [Feuille de triche NumPy](./numpy.md)
- [Feuille de triche Matplotlib](./matplotlib.md)
- [Feuille de triche scikit-learn](./sklearn.md)
- [Feuille de triche Science des Données](./datascience.md)
- [Feuille de triche MySQL](./mysql.md)
- [Feuille de triche PostgreSQL](./postgresql.md)
- [Feuille de triche SQLite](./sqlite.md)
