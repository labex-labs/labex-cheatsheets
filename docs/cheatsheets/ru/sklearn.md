---
reference: syntax
title: 'Шпаргалка по scikit-learn | LabEx'
description: 'Изучите машинное обучение с scikit-learn с помощью этой исчерпывающей шпаргалки. Быстрый справочник по алгоритмам машинного обучения, обучению моделей, предварительной обработке, оценке и рабочим процессам машинного обучения на Python.'
pdfUrl: '/cheatsheets/pdf/scikit-learn-cheatsheet.pdf'
---

# scikit-learn Шпаргалка

> [Изучите scikit-learn с практическими лабораториями](https://labex.io/ru/learn/sklearn)
>
> Изучите машинное обучение с помощью scikit-learn через практические лаборатории и сценарии реального мира. LabEx предлагает комплексные курсы по scikit-learn, охватывающие необходимое предварительное преобразование данных, выбор модели, обучение, оценку и инжиниринг признаков. Освойте алгоритмы машинного обучения и создавайте предиктивные модели с помощью Python.

## Установка и Импорты

### Установка: `pip install scikit-learn`

| Действие | Синтаксис |
| --- | --- |
| Установить scikit-learn | `pip install scikit-learn` |
| Установить с дополнительными пакетами | `pip install scikit-learn pandas numpy matplotlib` |
| Обновить до последней версии | `pip install scikit-learn --upgrade` |

### Основные Импорты

| Действие | Синтаксис |
| --- | --- |
| Стандартные импорты для рабочих процессов scikit-learn. | `from sklearn.model_selection import train_test_split` |

```python
# Основные импорты
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score,
classification_report
# Общие алгоритмы
from sklearn.linear_model import LinearRegression,
LogisticRegression
from sklearn.ensemble import RandomForestClassifier,
GradientBoostingRegressor
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier
```

### Проверка Версии

| Действие | Синтаксис |
| --- | --- |
| Проверка вашей установки scikit-learn. | `import sklearn; print(sklearn.__version__)` |

```python
import sklearn
print(sklearn.__version__)
# Показать конфигурацию сборки
sklearn.show_versions()
```

### Загрузка Наборов Данных

<!-- quick: X, y = load_iris(return_X_y=True) -->

| Действие | Синтаксис |
| --- | --- |
| Загрузка встроенных наборов данных для практики. | `X, y = load_iris(return_X_y=True)` |

```python
from sklearn.datasets import load_iris, load_boston,
make_classification
# Загрузить примеры наборов данных
iris = load_iris()
X, y = iris.data, iris.target
# Сгенерировать синтетические данные
X_synth, y_synth = make_classification(n_samples=1000,
n_features=20, n_informative=10, random_state=42)
```

## Предварительная Обработка Данных

### Разделение на Обучающую/Тестовую Выборки: `train_test_split()`

<!-- quick: train_test_split(X, y, random_state=42) -->

| Действие | Синтаксис |
| --- | --- |
| Базовое разделение (80% обучение, 20% тест) | `X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)` |
| Стратифицированное разделение для классификации | `X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)` |

```python
# Базовое разделение (80% обучение, 20% тест)
X_train, X_test, y_train, y_test =
train_test_split(X, y, test_size=0.2,
random_state=42)
# Стратифицированное разделение для классификации
X_train, X_test, y_train, y_test =
train_test_split(X, y, test_size=0.2,
stratify=y, random_state=42)
# Множественное разделение
X_train, X_temp, y_train, y_temp =
train_test_split(X, y, test_size=0.4,
random_state=42)
X_val, X_test, y_val, y_test =
train_test_split(X_temp, y_temp,
test_size=0.5, random_state=42)
```

:::quiz sklearn-split-1
Почему важно разделять данные на обучающие и тестовые наборы?

- [ ] Чтобы уменьшить размер набора данных
- [x] Для оценки производительности модели на невидимых данных и предотвращения переобучения
- [ ] Чтобы ускорить обучение модели
- [ ] Чтобы сбалансировать набор данных

Разделение данных позволяет обучать модель на одной части и тестировать ее на другой. Это помогает оценить, насколько хорошо модель обобщается на новых, невидимых данных, и предотвращает переобучение на обучающих данных.
:::

### Масштабирование Признаков: `StandardScaler()` / `MinMaxScaler()`

<!-- quick: StandardScaler().fit_transform(X_train) -->

| Действие | Синтаксис |
| --- | --- |
| Нормализация признаков до схожих масштабов. | `StandardScaler().fit_transform(X_train)` |

```python
# Стандартизация (среднее=0, стд=1)
from sklearn.preprocessing import
StandardScaler, MinMaxScaler
scaler = StandardScaler()
X_scaled =
scaler.fit_transform(X_train)
X_test_scaled =
scaler.transform(X_test)
# Масштабирование Min-Max (диапазон 0-1)
minmax_scaler = MinMaxScaler()
X_minmax =
minmax_scaler.fit_transform(X_train)
X_test_minmax =
minmax_scaler.transform(X_test)
```

:::quiz sklearn-scaling-1
Почему масштабирование признаков важно в машинном обучении?

- [x] Оно гарантирует, что все признаки находятся в схожем масштабе, не позволяя некоторым признакам доминировать
- [ ] Оно удаляет пропущенные значения
- [ ] Оно увеличивает количество признаков
- [ ] Оно удаляет дублирующиеся строки

Масштабирование признаков важно, поскольку алгоритмы, такие как SVM, KNN и нейронные сети, чувствительны к масштабам признаков. Без масштабирования признаки с большими диапазонами могут доминировать в процессе обучения модели.
:::

### Кодирование: `LabelEncoder()` / `OneHotEncoder()`

| Действие | Синтаксис |
| --- | --- |
| Преобразование категориальных переменных в числовой формат. | `OneHotEncoder(handle_unknown="ignore").fit_transform(X_train)` |

```python
# Кодирование меток для целевой переменной
from sklearn.preprocessing import
LabelEncoder, OneHotEncoder
label_encoder = LabelEncoder()
y_encoded =
label_encoder.fit_transform(y)
# One-hot кодирование для категориальных
признаков
from sklearn.preprocessing import
OneHotEncoder
encoder =
OneHotEncoder(sparse=False,
drop='first')
X_encoded =
encoder.fit_transform(X_categorical)
# Получить имена признаков
feature_names =
encoder.get_feature_names_out()
```

## Обучение с Учителем - Классификация

### Логистическая Регрессия: `LogisticRegression()`

<!-- quick: LogisticRegression().fit(X_train, y_train) -->

| Действие | Синтаксис |
| --- | --- |
| Линейная модель для бинарной и многоклассовой классификации. | `LogisticRegression(max_iter=1000).fit(X_train, y_train)` |

```python
# Базовая логистическая регрессия
from sklearn.linear_model import LogisticRegression
log_reg = LogisticRegression(random_state=42)
log_reg.fit(X_train, y_train)
y_pred = log_reg.predict(X_test)
y_proba = log_reg.predict_proba(X_test)
# С регуляризацией
log_reg_l2 = LogisticRegression(C=0.1, penalty='l2')
log_reg_l1 = LogisticRegression(C=0.1, penalty='l1',
solver='liblinear')
```

### Дерево Решений: `DecisionTreeClassifier()`

| Действие | Синтаксис |
| --- | --- |
| Модель на основе деревьев для задач классификации. | `DecisionTreeClassifier(max_depth=5, random_state=42)` |

```python
# Классификатор на основе дерева решений
from sklearn.tree import DecisionTreeClassifier
tree_clf = DecisionTreeClassifier(max_depth=5,
random_state=42)
tree_clf.fit(X_train, y_train)
y_pred = tree_clf.predict(X_test)
# Важность признаков
importances = tree_clf.feature_importances_
# Визуализация дерева
from sklearn.tree import plot_tree
plot_tree(tree_clf, max_depth=3, filled=True)
```

### Случайный Лес: `RandomForestClassifier()`

| Действие | Синтаксис |
| --- | --- |
| Ансамблевый метод, объединяющий несколько деревьев решений. | `RandomForestClassifier(n_estimators=100, random_state=42)` |

```python
# Классификатор случайного леса
from sklearn.ensemble import RandomForestClassifier
rf_clf = RandomForestClassifier(n_estimators=100,
random_state=42)
rf_clf.fit(X_train, y_train)
y_pred = rf_clf.predict(X_test)
# Настройка гиперпараметров
rf_clf = RandomForestClassifier(
    n_estimators=200,
    max_depth=10,
    min_samples_split=5,
    min_samples_leaf=2,
    random_state=42
)
```

:::quiz sklearn-randomforest-1
Что контролирует `n_estimators` в RandomForestClassifier?

- [x] Количество деревьев решений в лесу
- [ ] Максимальная глубина каждого дерева
- [ ] Количество признаков для рассмотрения
- [ ] Случайное начальное число (seed)

`n_estimators` указывает, сколько деревьев решений включить в случайный лес. Большее количество деревьев обычно улучшает производительность, но увеличивает время вычислений. По умолчанию обычно 100.
:::

### Метод Опорных Векторов: `SVC()`

| Действие | Синтаксис |
| --- | --- |
| Мощный классификатор, использующий ядерные методы. | `SVC(kernel="rbf", C=1.0)` |

```python
# Классификатор SVM
from sklearn.svm import SVC
svm_clf = SVC(kernel='rbf', C=1.0, gamma='scale',
random_state=42)
svm_clf.fit(X_train, y_train)
y_pred = svm_clf.predict(X_test)
# Различные ядра
svm_linear = SVC(kernel='linear')
svm_poly = SVC(kernel='poly', degree=3)
svm_rbf = SVC(kernel='rbf', gamma=0.1)
```

## Обучение с Учителем - Регрессия

### Линейная Регрессия: `LinearRegression()`

| Действие | Синтаксис |
| --- | --- |
| Базовая линейная модель для непрерывных целевых переменных. | `LinearRegression().fit(X_train, y_train)` |

```python
# Простая линейная регрессия
from sklearn.linear_model import LinearRegression
lin_reg = LinearRegression()
lin_reg.fit(X_train, y_train)
y_pred = lin_reg.predict(X_test)
# Получить коэффициенты и смещение
coefficients = lin_reg.coef_
intercept = lin_reg.intercept_
print(f"R² score: {lin_reg.score(X_test, y_test)}")
```

### Регрессия Ридж: `Ridge()`

| Действие | Синтаксис |
| --- | --- |
| Линейная регрессия с L2-регуляризацией. | `Ridge(alpha=1.0)` |

```python
# Регрессия Ридж (L2-регуляризация)
from sklearn.linear_model import Ridge
ridge_reg = Ridge(alpha=1.0)
ridge_reg.fit(X_train, y_train)
y_pred = ridge_reg.predict(X_test)
# Кросс-валидация для выбора alpha
from sklearn.linear_model import RidgeCV
ridge_cv = RidgeCV(alphas=[0.1, 1.0, 10.0])
ridge_cv.fit(X_train, y_train)
```

### Регрессия Лассо: `Lasso()`

| Действие | Синтаксис |
| --- | --- |
| Линейная регрессия с L1-регуляризацией для отбора признаков. | `Lasso(alpha=0.1)` |

```python
# Регрессия Лассо (L1-регуляризация)
from sklearn.linear_model import Lasso
lasso_reg = Lasso(alpha=0.1)
lasso_reg.fit(X_train, y_train)
y_pred = lasso_reg.predict(X_test)
# Отбор признаков (ненулевые коэффициенты)
selected_features = X.columns[lasso_reg.coef_ != 0]
print(f"Selected features: {len(selected_features)}")
```

### Регрессия Случайного Леса: `RandomForestRegressor()`

| Действие | Синтаксис |
| --- | --- |
| Ансамблевый метод для задач регрессии. | `RandomForestRegressor(n_estimators=100, random_state=42)` |

```python
# Регрессор случайного леса
from sklearn.ensemble import RandomForestRegressor
rf_reg = RandomForestRegressor(n_estimators=100,
random_state=42)
rf_reg.fit(X_train, y_train)
y_pred = rf_reg.predict(X_test)
# Важность признаков для регрессии
feature_importance = rf_reg.feature_importances_
```

## Оценка Модели

### Метрики Классификации

<!-- quick: accuracy_score(y_test, predictions) -->

| Действие | Синтаксис |
| --- | --- |
| Оценка производительности модели классификации. | `classification_report(y_test, y_pred)` |

```python
# Базовая точность
from sklearn.metrics import accuracy_score,
precision_score, recall_score, f1_score
accuracy = accuracy_score(y_test, y_pred)
precision = precision_score(y_test, y_pred,
average='weighted')
recall = recall_score(y_test, y_pred, average='weighted')
f1 = f1_score(y_test, y_pred, average='weighted')
# Подробный отчет о классификации
from sklearn.metrics import classification_report
print(classification_report(y_test, y_pred))
# Матрица ошибок
from sklearn.metrics import confusion_matrix
cm = confusion_matrix(y_test, y_pred)
```

### Кривая ROC и AUC

| Действие | Синтаксис |
| --- | --- |
| Построение кривой ROC и вычисление площади под ней. | `roc_auc_score(y_test, y_score)` |

```python
# Кривая ROC для бинарной классификации
from sklearn.metrics import roc_curve, auc
fpr, tpr, thresholds = roc_curve(y_test, y_proba[:, 1])
roc_auc = auc(fpr, tpr)
# Построение кривой ROC
import matplotlib.pyplot as plt
plt.figure(figsize=(8, 6))
plt.plot(fpr, tpr, label=f'ROC Curve (AUC = {roc_auc:.2f})')
plt.plot([0, 1], [0, 1], 'k--')
plt.xlabel('False Positive Rate')
plt.ylabel('True Positive Rate')
plt.legend()
```

### Метрики Регрессии

| Действие | Синтаксис |
| --- | --- |
| Оценка производительности модели регрессии. | `mean_squared_error(y_test, y_pred)` |

```python
# Метрики регрессии
from sklearn.metrics import mean_squared_error,
mean_absolute_error, r2_score
mse = mean_squared_error(y_test, y_pred)
rmse = np.sqrt(mse)
mae = mean_absolute_error(y_test, y_pred)
r2 = r2_score(y_test, y_pred)
print(f"MSE: {mse:.4f}")
print(f"RMSE: {rmse:.4f}")
print(f"MAE: {mae:.4f}")
print(f"R²: {r2:.4f}")
```

### Кросс-Валидация

<!-- quick: cross_val_score(model, X, y, cv=5) -->

| Действие | Синтаксис |
| --- | --- |
| Надежная оценка модели с использованием кросс-валидации. | `cross_val_score(model, X, y, cv=5)` |

```python
# K-блочная кросс-валидация
from sklearn.model_selection import cross_val_score,
StratifiedKFold
cv_scores = cross_val_score(model, X, y, cv=5,
scoring='accuracy')
print(f"CV Accuracy: {cv_scores.mean():.4f} (+/-
{cv_scores.std() * 2:.4f})")
# Стратифицированный K-блок для несбалансированных наборов данных
skf = StratifiedKFold(n_splits=5, shuffle=True,
random_state=42)
cv_scores = cross_val_score(model, X, y, cv=skf,
scoring='f1_weighted')
```

## Обучение без Учителя

### Кластеризация K-Means: `KMeans()`

| Действие | Синтаксис |
| --- | --- |
| Разделение данных на k кластеров. | `KMeans(n_clusters=3, random_state=42).fit_predict(X)` |

```python
# Кластеризация K-средних
from sklearn.cluster import KMeans
kmeans = KMeans(n_clusters=3, random_state=42)
cluster_labels = kmeans.fit_predict(X)
centroids = kmeans.cluster_centers_
# Определение оптимального числа кластеров (метод локтя)
inertias = []
K_range = range(1, 11)
for k in K_range:
    kmeans = KMeans(n_clusters=k, random_state=42)
    kmeans.fit(X)
    inertias.append(kmeans.inertia_)
```

### Анализ Главных Компонент: `PCA()`

| Действие | Синтаксис |
| --- | --- |
| Метод снижения размерности. | `PCA(n_components=2).fit_transform(X)` |

```python
# PCA для снижения размерности
from sklearn.decomposition import PCA
pca = PCA(n_components=2)
X_pca = pca.fit_transform(X)
explained_variance = pca.explained_variance_ratio_
# Найти оптимальное число компонент
pca_full = PCA()
pca_full.fit(X)
cumsum =
np.cumsum(pca_full.explained_variance_ratio_)
# Найти компоненты для 95% дисперсии
n_components = np.argmax(cumsum >= 0.95) + 1
```

### Кластеризация DBSCAN: `DBSCAN()`

| Действие | Синтаксис |
| --- | --- |
| Алгоритм кластеризации на основе плотности. | `DBSCAN(eps=0.5, min_samples=5).fit_predict(X)` |

```python
# Кластеризация DBSCAN
from sklearn.cluster import DBSCAN
dbscan = DBSCAN(eps=0.5, min_samples=5)
cluster_labels = dbscan.fit_predict(X)
n_clusters = len(set(cluster_labels)) - (1 if -1 in
cluster_labels else 0)
n_noise = list(cluster_labels).count(-1)
print(f"Number of clusters: {n_clusters}")
print(f"Number of noise points: {n_noise}")
```

### Иерархическая Кластеризация: `AgglomerativeClustering()`

| Действие | Синтаксис |
| --- | --- |
| Построение иерархии кластеров. | `AgglomerativeClustering(n_clusters=3).fit_predict(X)` |

```python
# Агломеративная кластеризация
from sklearn.cluster import AgglomerativeClustering
agg_clustering = AgglomerativeClustering(n_clusters=3,
linkage='ward')
cluster_labels = agg_clustering.fit_predict(X)
# Визуализация дендрограммы
from scipy.cluster.hierarchy import dendrogram, linkage
linked = linkage(X, 'ward')
plt.figure(figsize=(12, 8))
dendrogram(linked)
```

## Выбор Модели и Настройка Гиперпараметров

### Поиск по Сетке: `GridSearchCV()`

| Действие | Синтаксис |
| --- | --- |
| Исчерпывающий поиск по сетке параметров. | `GridSearchCV(model, param_grid, cv=5)` |

```python
# Поиск по сетке для настройки гиперпараметров
from sklearn.model_selection import GridSearchCV
param_grid = {
    'n_estimators': [100, 200, 300],
    'max_depth': [3, 5, 7, None],
    'min_samples_split': [2, 5, 10]
}
grid_search = GridSearchCV(
    RandomForestClassifier(random_state=42),
    param_grid, cv=5, scoring='accuracy', n_jobs=-1
)
grid_search.fit(X_train, y_train)
best_model = grid_search.best_estimator_
best_params = grid_search.best_params_
```

### Случайный Поиск: `RandomizedSearchCV()`

| Действие | Синтаксис |
| --- | --- |
| Случайная выборка из распределений параметров. | `RandomizedSearchCV(model, params, n_iter=10, random_state=42)` |

```python
# Случайный поиск (быстрее для больших пространств параметров)
from sklearn.model_selection import
RandomizedSearchCV
from scipy.stats import randint
param_dist = {
    'n_estimators': randint(100, 500),
    'max_depth': [3, 5, 7, None],
    'min_samples_split': randint(2, 11)
}
random_search = RandomizedSearchCV(
    RandomForestClassifier(random_state=42),
    param_dist, n_iter=50, cv=5, scoring='accuracy',
n_jobs=-1, random_state=42
)
random_search.fit(X_train, y_train)
```

### Конвейер: `Pipeline()`

| Действие | Синтаксис |
| --- | --- |
| Объединение шагов предварительной обработки и моделирования. | `make_pipeline(StandardScaler(), LogisticRegression())` |

```python
# Создание конвейера предварительной обработки и моделирования
from sklearn.pipeline import Pipeline
pipeline = Pipeline([
    ('scaler', StandardScaler()),
    ('classifier', RandomForestClassifier(random_state=42))
])
pipeline.fit(X_train, y_train)
y_pred = pipeline.predict(X_test)
# Конвейер с поиском по сетке
param_grid = {
    'classifier__n_estimators': [100, 200],
    'classifier__max_depth': [3, 5, None]
}
grid_search = GridSearchCV(pipeline, param_grid, cv=5)
grid_search.fit(X_train, y_train)
```

### Отбор Признаков: `SelectKBest()` / `RFE()`

| Действие | Синтаксис |
| --- | --- |
| Выбор наиболее информативных признаков. | `SelectKBest(k=5).fit_transform(X_train, y_train)` |

```python
# Унивариантный отбор признаков
from sklearn.feature_selection import SelectKBest,
f_classif
selector = SelectKBest(score_func=f_classif, k=10)
X_selected = selector.fit_transform(X_train, y_train)
selected_features = X.columns[selector.get_support()]
# Рекурсивное исключение признаков
from sklearn.feature_selection import RFE
rfe = RFE(RandomForestClassifier(random_state=42),
n_features_to_select=10)
X_rfe = rfe.fit_transform(X_train, y_train)
```

## Продвинутые Методы

### Ансамблевые Методы: `VotingClassifier()` / `BaggingClassifier()`

| Действие | Синтаксис |
| --- | --- |
| Объединение нескольких моделей для лучшей производительности. | `VotingClassifier(estimators=models, voting="soft")` |

```python
# Классификатор голосования (ансамбль различных алгоритмов)
from sklearn.ensemble import VotingClassifier
voting_clf = VotingClassifier(
    estimators=[
        ('lr', LogisticRegression(random_state=42)),
        ('rf', RandomForestClassifier(random_state=42)),
        ('svm', SVC(probability=True, random_state=42))
    ], voting='soft'
)
voting_clf.fit(X_train, y_train)
y_pred = voting_clf.predict(X_test)
# Классификатор бэггинга
from sklearn.ensemble import BaggingClassifier
bagging_clf = BaggingClassifier(DecisionTreeClassifier(),
n_estimators=100, random_state=42)
bagging_clf.fit(X_train, y_train)
```

### Градиентный Бустинг: `GradientBoostingClassifier()`

| Действие | Синтаксис |
| --- | --- |
| Последовательный ансамблевый метод с коррекцией ошибок. | `GradientBoostingClassifier(random_state=42)` |

```python
# Классификатор градиентного бустинга
from sklearn.ensemble import
GradientBoostingClassifier
gb_clf = GradientBoostingClassifier(n_estimators=100,
learning_rate=0.1, random_state=42)
gb_clf.fit(X_train, y_train)
y_pred = gb_clf.predict(X_test)
# Важность признаков
importances = gb_clf.feature_importances_
# Кривая обучения
from sklearn.model_selection import learning_curve
train_sizes, train_scores, val_scores =
learning_curve(gb_clf, X, y, cv=5)
```

### Обработка Несбалансированных Данных: `SMOTE()` / Веса Классов

| Действие | Синтаксис |
| --- | --- |
| Решение проблемы несбалансированности классов в наборах данных. | `LogisticRegression(class_weight="balanced")` |

```python
# Установка imbalanced-learn: pip install imbalanced-learn
from imblearn.over_sampling import SMOTE
smote = SMOTE(random_state=42)
X_resampled, y_resampled = smote.fit_resample(X_train,
y_train)
# Использование весов классов
rf_balanced =
RandomForestClassifier(class_weight='balanced',
random_state=42)
rf_balanced.fit(X_train, y_train)
# Ручные веса классов
from sklearn.utils.class_weight import
compute_class_weight
class_weights = compute_class_weight('balanced',
classes=np.unique(y_train), y=y_train)
weight_dict = dict(zip(np.unique(y_train), class_weights))
```

### Сохранение Модели: `joblib`

| Действие | Синтаксис |
| --- | --- |
| Сохранение и загрузка обученных моделей. | `joblib.dump(model, "model.joblib")` |

```python
# Сохранить модель
import joblib
joblib.dump(model, 'trained_model.pkl')
# Загрузить модель
loaded_model = joblib.load('trained_model.pkl')
y_pred = loaded_model.predict(X_test)
# Сохранить весь конвейер
joblib.dump(pipeline, 'preprocessing_pipeline.pkl')
loaded_pipeline =
joblib.load('preprocessing_pipeline.pkl')
# Альтернатива с использованием pickle
import pickle
with open('model.pkl', 'wb') as f:
    pickle.dump(model, f)
with open('model.pkl', 'rb') as f:
    loaded_model = pickle.load(f)
```

## Производительность и Отладка

### Кривые Обучения: `learning_curve()`

| Действие | Синтаксис |
| --- | --- |
| Диагностика переобучения и недообучения. | `learning_curve(model, X, y, cv=5)` |

```python
# Построение кривых обучения
from sklearn.model_selection import learning_curve
train_sizes, train_scores, val_scores = learning_curve(
    model, X, y, cv=5, train_sizes=np.linspace(0.1, 1.0, 10)
)
plt.figure(figsize=(10, 6))
plt.plot(train_sizes, np.mean(train_scores, axis=1), 'o-',
label='Training Score')
plt.plot(train_sizes, np.mean(val_scores, axis=1), 'o-',
label='Validation Score')
plt.xlabel('Training Set Size')
plt.ylabel('Score')
plt.legend()
```

### Кривые Валидации: `validation_curve()`

| Действие | Синтаксис |
| --- | --- |
| Анализ влияния гиперпараметров. | `validation_curve(model, X, y, param_name="C", param_range=values)` |

```python
# Кривая валидации для одного гиперпараметра
from sklearn.model_selection import validation_curve
param_range = [10, 50, 100, 200, 500]
train_scores, val_scores = validation_curve(
    RandomForestClassifier(random_state=42), X, y,
    param_name='n_estimators',
param_range=param_range, cv=5
)
plt.figure(figsize=(10, 6))
plt.plot(param_range, np.mean(train_scores, axis=1), 'o-',
label='Training')
plt.plot(param_range, np.mean(val_scores, axis=1), 'o-',
label='Validation')
plt.xlabel('Number of Estimators')
plt.ylabel('Score')
```

### Визуализация Важности Признаков

| Действие | Синтаксис |
| --- | --- |
| Понимание того, какие признаки определяют прогнозы модели. | `model.feature_importances_` |

```python
# Построение важности признаков
importances = model.feature_importances_
indices = np.argsort(importances)[::-1]
plt.figure(figsize=(12, 8))
plt.title("Feature Importance")
plt.bar(range(X.shape[1]), importances[indices])
plt.xticks(range(X.shape[1]), [X.columns[i] for i in indices],
rotation=90)
# Значения SHAP для интерпретируемости модели
# pip install shap
import shap
explainer = shap.TreeExplainer(model)
shap_values = explainer.shap_values(X_test)
shap.summary_plot(shap_values, X_test)
```

### Сравнение Моделей

| Действие | Синтаксис |
| --- | --- |
| Систематическое сравнение нескольких алгоритмов. | `cross_val_score(model, X, y, scoring="accuracy")` |

```python
# Сравнить несколько моделей
from sklearn.model_selection import cross_val_score
models = {
    'Logistic Regression':
LogisticRegression(random_state=42),
    'Random Forest':
RandomForestClassifier(random_state=42),
    'SVM': SVC(random_state=42),
    'Gradient Boosting':
GradientBoostingClassifier(random_state=42)
}
results = {}
for name, model in models.items():
    scores = cross_val_score(model, X_train, y_train, cv=5,
scoring='accuracy')
    results[name] = scores.mean()
    print(f"{name}: {scores.mean():.4f} (+/- {scores.std() *
2:.4f})")
```

## Конфигурация и Лучшие Практики

### Случайное Начальное Число и Воспроизводимость

| Действие | Синтаксис |
| --- | --- |
| Обеспечение согласованных результатов при каждом запуске. | `train_test_split(X, y, random_state=42)` |

```python
# Установить случайное начальное число для
воспроизводимости
import numpy as np
np.random.seed(42)
# Установить random_state во всех
компонентах sklearn
model =
RandomForestClassifier(random
_state=42)
train_test_split(X, y,
random_state=42)
# Для кросс-валидации
cv = StratifiedKFold(n_splits=5,
shuffle=True, random_state=42)
```

### Память и Производительность

| Действие | Синтаксис |
| --- | --- |
| Оптимизация для больших наборов данных и вычислительной эффективности. | `X.astype("float32")` |

```python
# Использовать n_jobs=-1 для параллельной
обработки
model =
RandomForestClassifier(n_jobs=
-1)
grid_search =
GridSearchCV(model,
param_grid, n_jobs=-1)
# Для больших наборов данных использовать
partial_fit, когда доступно
from sklearn.linear_model
import SGDClassifier
sgd = SGDClassifier()
# Обработка данных по частям
for chunk in chunks:
    sgd.partial_fit(chunk_X,
chunk_y)
```

### Предупреждения и Отладка

| Действие | Синтаксис |
| --- | --- |
| Обработка общих проблем и отладка моделей. | `sklearn.show_versions()` |

```python
# Подавить предупреждения (использовать
осторожно)
import warnings
warnings.filterwarnings('ignore')
# Включить set_config sklearn для
улучшенной отладки
from sklearn import set_config
set_config(display='diagram')  #
Улучшенный дисплей в Jupyter
# Проверить на утечку данных
from sklearn.model_selection
import cross_val_score
# Убедиться, что предварительная
обработка выполняется внутри цикла CV
```

## Соответствующие Ссылки

- [Шпаргалка по Python](https://labex.io/pythoncheatsheet/ru)
- [Шпаргалка по Pandas](./pandas.md)
- [Шпаргалка по NumPy](./numpy.md)
- [Шпаргалка по Matplotlib](./matplotlib.md)
- [Шпаргалка по Науке о Данных](./datascience.md)
- [Шпаргалка по Базам Данных](./database.md)
