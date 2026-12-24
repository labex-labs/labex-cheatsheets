---
reference: syntax
title: '数据科学速查表 | LabEx'
description: '预览数据、统计缺失值、描述数值列并绘图。示例中 df 表示 pandas 的 DataFrame，np 和 plt 分别代表 NumPy 和 Matplotlib 的 pyplot。'
pdfUrl: '/cheatsheets/pdf/data-science-cheatsheet.pdf'
---

# 数据科学速查表

> [通过实践实验室学习数据科学](https://labex.io/zh/learn/datascience)
>
> 通过实践实验室和真实场景学习数据科学。LabEx 提供全面的数据科学课程，涵盖基本的 Python 库、数据操作、统计分析、机器学习和数据可视化。掌握数据收集、清洗、分析和模型部署技术。

## 核心 Python 库

### 核心数据科学栈

| 操作 | 语法 |
| --- | --- |
| 安装核心库 | `pip install numpy pandas matplotlib seaborn scikit-learn` |

```python
# Essential imports for data science
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LinearRegression
from sklearn.metrics import accuracy_score,
classification_report
```

### NumPy: `import numpy as np`

<!-- quick: np.mean(values) -->

| 操作 | 语法 |
| --- | --- |
| 用于 Python 数值计算的基础包。 | `np.array([1, 2, 3])` |

```python
# Create arrays
arr = np.array([1, 2, 3, 4, 5])
matrix = np.array([[1, 2], [3, 4]])
# Basic operations
np.mean(arr)       # 平均值
np.std(arr)        # 标准差
np.reshape(arr, (5, 1))  # 重塑数组
# Generate data
np.random.normal(0, 1, 100)  # 随机正态分布
distribution
```

### Pandas: `import pandas as pd`

<!-- quick: df.head() -->

| 操作 | 语法 |
| --- | --- |
| Create DataFrame | `df = pd.DataFrame({'A': [1, 2, 3], 'B': [4, 5, 6]})` |
| Read data | `df = pd.read_csv('data.csv')` |

```python
# Create DataFrame
df = pd.DataFrame({'A': [1, 2, 3], 'B': [4, 5, 6]})
# Read data
df = pd.read_csv('data.csv')
# Basic exploration
df.head()          # 前 5 行
df.info()          # 数据类型和缺失值
df.describe()      # 摘要统计信息
# Data manipulation
df.groupby('column').mean()
df.fillna(df.mean())  # 处理缺失值
```

:::quiz datascience-pandas-1
Pandas 中的 `df.head()` 返回什么？

- [ ] DataFrame 的最后 5 行
- [ ] DataFrame 的摘要
- [x] DataFrame 的前 5 行
- [ ] DataFrame 的所有行

`df.head()` 默认显示 DataFrame 的前 5 行。您可以指定不同的数字，例如 `df.head(10)` 查看前 10 行。它对于快速检查数据很有用。
:::

### Matplotlib & Seaborn: 可视化

<!-- quick: plt.plot(x, y) -->

| 操作 | 语法 |
| --- | --- |
| 创建统计可视化和图表。 | `sns.scatterplot(data=df, x="x", y="y")` |

```python
# Matplotlib basics
plt.plot(x, y)
plt.hist(data, bins=20)
plt.scatter(x, y)
plt.show()
# Seaborn for statistical plots
sns.boxplot(data=df, x='category', y='value')
sns.heatmap(df.corr(), annot=True)
sns.pairplot(df)
```

## 数据科学工作流程

### 1. 问题定义

数据科学是一个多学科领域，结合了数学、统计学、编程和商业智能。定义目标和成功指标。

```python
# Define business problem
# - What question are we answering?
# - What metrics will measure
success?
# - What data do we need?
```

### 2. 数据收集与导入

| 操作 | 语法 |
| --- | --- |
| 从各种来源和格式收集数据。 | `df = pd.read_csv("data.csv")` |

```python
# Multiple data sources
df_csv = pd.read_csv('data.csv')
df_json = pd.read_json('data.json')
df_sql = pd.read_sql('SELECT * FROM
table', connection)
# APIs and web scraping
import requests
response =
requests.get('https://api.example.co
m/data')
```

### 3. 数据探索 (EDA)

| 操作 | 语法 |
| --- | --- |
| 了解数据结构、模式和质量。 | `df.describe(include="all")` |

```python
# Exploratory Data Analysis
df.shape              # 维度
df.dtypes             # 数据类型
df.isnull().sum()     # 缺失值
df['column'].value_counts()  #
频率计数
df.corr()             # 相关性矩阵
# Visualizations for EDA
sns.histplot(df['numeric_column'])
sns.boxplot(data=df,
y='numeric_column')
plt.figure(figsize=(10, 8))
sns.heatmap(df.corr(), annot=True)
```

## 数据清洗与预处理

### 处理缺失数据

<!-- quick: df.isna().sum() -->

| 操作 | 语法 |
| --- | --- |
| 统计缺失值 | `df.isna().sum()` |

```python
# Identify missing values
df.isnull().sum()
df.isnull().sum() / len(df) * 100  # 缺失百分比
# Handle missing values
df.dropna()                    # 删除含 NaN 的行
df.fillna(df.mean())          # 用均值填充
df.fillna(method='forward')   # 前向填充
df.fillna(method='backward')  # 后向填充
# Advanced imputation
from sklearn.impute import SimpleImputer, KNNImputer
imputer = SimpleImputer(strategy='median')
df_filled = pd.DataFrame(imputer.fit_transform(df))
```

:::quiz datascience-missing-1
前向填充（`method='forward'`）用于什么？

- [ ] 用均值填充缺失值
- [x] 用前一个非空值填充缺失值
- [ ] 用随机值填充缺失值
- [ ] 删除缺失值

前向填充将上一个有效观测值向前传播以填充缺失值。这对于时间序列数据很有用，因为您希望在有新数据可用之前保持前一个值。
:::

### 数据转换

| 操作 | 语法 |
| --- | --- |
| 标准化特征 | `StandardScaler().fit_transform(X_train)` |

```python
# Scaling and normalization
from sklearn.preprocessing import StandardScaler,
MinMaxScaler
scaler = StandardScaler()
df_scaled = scaler.fit_transform(df[numeric_columns])
# Min-Max scaling to [0,1]
minmax = MinMaxScaler()
df_normalized =
minmax.fit_transform(df[numeric_columns])
# Encoding categorical variables
pd.get_dummies(df, columns=['category_column'])
from sklearn.preprocessing import LabelEncoder
le = LabelEncoder()
df['encoded'] = le.fit_transform(df['category'])
```

:::quiz datascience-scaling-1
StandardScaler 和 MinMaxScaler 有什么区别？

- [ ] 没有区别
- [ ] StandardScaler 缩放到 [0,1]，MinMaxScaler 缩放到均值为 0、标准差为 1
- [x] StandardScaler 归一化到均值为 0、标准差为 1，MinMaxScaler 缩放到 [0,1] 范围
- [ ] StandardScaler 更快

StandardScaler 将数据转换为均值为 0、标准差为 1（Z-分数归一化）。MinMaxScaler 将数据缩放到固定范围，通常是 [0, 1]。两者都很有用，但适用于不同的场景。
:::

### 异常值检测与处理

| 操作 | 语法 |
| --- | --- |
| 识别并处理可能影响分析的极端值。 | `df["value"].quantile([0.25, 0.75])` |

```python
# Statistical outlier detection
Q1 = df['column'].quantile(0.25)
Q3 = df['column'].quantile(0.75)
IQR = Q3 - Q1
lower_bound = Q1 - 1.5 * IQR
upper_bound = Q3 + 1.5 * IQR
# Remove outliers
df_clean = df[(df['column'] >= lower_bound) &
              (df['column'] <= upper_bound)]
# Z-score method
from scipy import stats
z_scores = np.abs(stats.zscore(df['column']))
df_no_outliers = df[z_scores < 3]
```

### 特征工程

| 操作 | 语法 |
| --- | --- |
| 创建新变量以提高模型性能。 | `pd.get_dummies(df, columns=["category"])` |

```python
# Create new features
df['feature_ratio'] = df['feature1'] / df['feature2']
df['feature_sum'] = df['feature1'] + df['feature2']
# Date/time features
df['date'] = pd.to_datetime(df['date'])
df['year'] = df['date'].dt.year
df['month'] = df['date'].dt.month
df['day_of_week'] = df['date'].dt.day_name()
# Binning continuous variables
df['age_group'] = pd.cut(df['age'], bins=[0, 18, 35, 50, 100],
                        labels=['Child', 'Young Adult', 'Adult',
'Senior'])
```

## 统计分析

### 描述性统计

<!-- quick: df.describe() -->

| 操作 | 语法 |
| --- | --- |
| 汇总数值列 | `df.describe()` |

```python
# Central tendency
mean = df['column'].mean()
median = df['column'].median()
mode = df['column'].mode()[0]
# Variability measures
std_dev = df['column'].std()
variance = df['column'].var()
range_val = df['column'].max() - df['column'].min()
# Distribution shape
skewness = df['column'].skew()
kurtosis = df['column'].kurtosis()
# Percentiles
percentiles = df['column'].quantile([0.25, 0.5, 0.75, 0.95])
```

### 假设检验

| 操作 | 语法 |
| --- | --- |
| T-test for comparing means | `from scipy.stats import ttest_ind, ttest_1samp` |
| One-sample t-test | `t_stat, p_value = ttest_1samp(data, population_mean)` |

```python
# T-test for comparing means
from scipy.stats import ttest_ind, ttest_1samp
# One-sample t-test
t_stat, p_value = ttest_1samp(data, population_mean)
# Two-sample t-test
group1 = df[df['group'] == 'A']['value']
group2 = df[df['group'] == 'B']['value']
t_stat, p_value = ttest_ind(group1, group2)
# Chi-square test for independence
from scipy.stats import chi2_contingency
chi2, p_value, dof, expected =
chi2_contingency(contingency_table)
```

### 相关性分析

<!-- quick: df.corr(numeric_only=True) -->

| 操作 | 语法 |
| --- | --- |
| 了解变量之间的关系。 | `df.corr(numeric_only=True)` |

```python
# Correlation matrix
correlation_matrix = df.corr()
plt.figure(figsize=(10, 8))
sns.heatmap(correlation_matrix, annot=True,
cmap='coolwarm')
# Specific correlations
pearson_corr = df['var1'].corr(df['var2'])
spearman_corr = df['var1'].corr(df['var2'],
method='spearman')
# Statistical significance of correlation
from scipy.stats import pearsonr
correlation, p_value = pearsonr(df['var1'], df['var2'])
```

### 方差分析 (ANOVA) 和回归

| 操作 | 语法 |
| --- | --- |
| 分析方差和变量之间的关系。 | `stats.f_oneway(group_a, group_b, group_c)` |

```python
# One-way ANOVA
from scipy.stats import f_oneway
group_data = [df[df['group'] == g]['value'] for g in
df['group'].unique()]
f_stat, p_value = f_oneway(*group_data)
# Linear regression analysis
from sklearn.linear_model import LinearRegression
from sklearn.metrics import r2_score
X = df[['feature1', 'feature2']]
y = df['target']
model = LinearRegression().fit(X, y)
y_pred = model.predict(X)
r2 = r2_score(y, y_pred)
```

## 机器学习模型

### 监督学习 - 分类

| 操作 | 语法 |
| --- | --- |
| 训练随机森林 | `RandomForestClassifier(random_state=42).fit(X_train, y_train)` |

```python
# Train-test split
from sklearn.model_selection import train_test_split
X_train, X_test, y_train, y_test = train_test_split(X, y,
test_size=0.2, random_state=42)
# Logistic Regression
from sklearn.linear_model import LogisticRegression
log_reg = LogisticRegression()
log_reg.fit(X_train, y_train)
y_pred = log_reg.predict(X_test)
# Decision Tree
from sklearn.tree import DecisionTreeClassifier
dt = DecisionTreeClassifier(max_depth=5)
dt.fit(X_train, y_train)
# Random Forest
from sklearn.ensemble import RandomForestClassifier
rf = RandomForestClassifier(n_estimators=100)
rf.fit(X_train, y_train)
```

### 监督学习 - 回归

| 操作 | 语法 |
| --- | --- |
| 预测连续的目标变量。 | `LinearRegression().fit(X_train, y_train)` |

```python
# Linear Regression
from sklearn.linear_model import LinearRegression
lr = LinearRegression()
lr.fit(X_train, y_train)
y_pred = lr.predict(X_test)
# Polynomial Regression
from sklearn.preprocessing import PolynomialFeatures
poly = PolynomialFeatures(degree=2)
X_poly = poly.fit_transform(X)
# Ridge & Lasso Regression
from sklearn.linear_model import Ridge, Lasso
ridge = Ridge(alpha=1.0)
lasso = Lasso(alpha=0.1)
ridge.fit(X_train, y_train)
lasso.fit(X_train, y_train)
```

### 无监督学习

| 操作 | 语法 |
| --- | --- |
| 在没有标签结果的情况下发现数据中的模式。 | `KMeans(n_clusters=3, random_state=42).fit_predict(X)` |

```python
# K-Means Clustering
from sklearn.cluster import KMeans
kmeans = KMeans(n_clusters=3, random_state=42)
clusters = kmeans.fit_predict(X)
df['cluster'] = clusters
# Principal Component Analysis (PCA)
from sklearn.decomposition import PCA
pca = PCA(n_components=2)
X_pca = pca.fit_transform(X_scaled)
# Hierarchical Clustering
from scipy.cluster.hierarchy import dendrogram, linkage
linkage_matrix = linkage(X_scaled, method='ward')
dendrogram(linkage_matrix)
```

### 模型评估

| 操作 | 语法 |
| --- | --- |
| 使用适当的指标评估模型性能。 | `classification_report(y_test, y_pred)` |

```python
# Classification metrics
from sklearn.metrics import accuracy_score,
precision_score, recall_score, f1_score, confusion_matrix
accuracy = accuracy_score(y_test, y_pred)
precision = precision_score(y_test, y_pred,
average='weighted')
recall = recall_score(y_test, y_pred, average='weighted')
f1 = f1_score(y_test, y_pred, average='weighted')
# Confusion Matrix
cm = confusion_matrix(y_test, y_pred)
sns.heatmap(cm, annot=True, fmt='d')
# Regression metrics
from sklearn.metrics import mean_squared_error,
mean_absolute_error
mse = mean_squared_error(y_test, y_pred)
mae = mean_absolute_error(y_test, y_pred)
rmse = np.sqrt(mse)
```

## 数据可视化

### 探索性可视化

| 操作 | 语法 |
| --- | --- |
| 了解数据分布和关系。 | `df.hist(figsize=(10, 6))` |

```python
# Distribution plots
plt.figure(figsize=(12, 4))
plt.subplot(1, 3, 1)
plt.hist(df['numeric_col'], bins=20, edgecolor='black')
plt.subplot(1, 3, 2)
sns.boxplot(y=df['numeric_col'])
plt.subplot(1, 3, 3)
sns.violinplot(y=df['numeric_col'])
# Relationship plots
plt.figure(figsize=(10, 6))
sns.scatterplot(data=df, x='feature1', y='feature2',
hue='category')
sns.regplot(data=df, x='feature1', y='target')
# Categorical data
sns.countplot(data=df, x='category')
sns.barplot(data=df, x='category', y='value')
```

### 高级可视化

| 操作 | 语法 |
| --- | --- |
| 创建全面的仪表板和报告。 | `sns.heatmap(df.corr(numeric_only=True), annot=True)` |

```python
# Subplots for multiple views
fig, axes = plt.subplots(2, 2, figsize=(15, 10))
axes[0,0].hist(df['col1'])
axes[0,1].scatter(df['col1'], df['col2'])
axes[1,0].boxplot(df['col1'])
sns.heatmap(df.corr(), ax=axes[1,1])
# Interactive plots with Plotly
import plotly.express as px
fig = px.scatter(df, x='feature1', y='feature2',
                color='category', size='value',
                hover_data=['additional_info'])
fig.show()
```

### 统计图表

| 操作 | 语法 |
| --- | --- |
| 可视化统计关系和模型结果。 | `sns.boxplot(data=df, x="group", y="value")` |

```python
# Pair plots for correlation
sns.pairplot(df, hue='target_category')
# Residual plots for regression
plt.figure(figsize=(12, 4))
plt.subplot(1, 2, 1)
plt.scatter(y_pred, y_test - y_pred)
plt.xlabel('Predicted')
plt.ylabel('Residuals')
plt.subplot(1, 2, 2)
plt.scatter(y_test, y_pred)
plt.plot([y_test.min(), y_test.max()], [y_test.min(),
y_test.max()], 'r--')
# ROC Curve for classification
from sklearn.metrics import roc_curve, auc
fpr, tpr, _ = roc_curve(y_test, y_prob)
roc_auc = auc(fpr, tpr)
plt.plot(fpr, tpr, label=f'ROC Curve (AUC = {roc_auc:.2f})')
```

### 自定义与样式

| 操作 | 语法 |
| --- | --- |
| 专业的视觉格式化。 | `plt.tight_layout()` |

```python
# Set style and colors
plt.style.use('seaborn-v0_8')
sns.set_palette("husl")
# Custom figure settings
plt.figure(figsize=(12, 8))
plt.title('专业图表标题', fontsize=16,
fontweight='bold')
plt.xlabel('X 轴标签', fontsize=14)
plt.ylabel('Y 轴标签', fontsize=14)
plt.legend(loc='best')
plt.grid(True, alpha=0.3)
plt.tight_layout()
# Save high-quality plots
plt.savefig('analysis_plot.png', dpi=300,
bbox_inches='tight')
```

## 模型部署与 MLOps

### 模型持久化

| 操作 | 语法 |
| --- | --- |
| 保存和加载训练好的模型以供生产使用。 | `joblib.dump(model, "model.joblib")` |

```python
# Save models with pickle
import pickle
with open('model.pkl', 'wb') as f:
    pickle.dump(trained_model, f)
# Load saved model
with open('model.pkl', 'rb') as f:
    loaded_model = pickle.load(f)
# Using joblib for sklearn models
import joblib
joblib.dump(trained_model, 'model.joblib')
loaded_model = joblib.load('model.joblib')
# Model versioning with timestamps
import datetime
timestamp =
datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
model_name = f'model_{timestamp}.pkl'
```

### 交叉验证与超参数调优

| 操作 | 语法 |
| --- | --- |
| 优化模型性能并防止过拟合。 | `cross_val_score(model, X, y, cv=5)` |

```python
# Cross-validation
from sklearn.model_selection import cross_val_score,
StratifiedKFold
cv_scores = cross_val_score(model, X, y, cv=5,
scoring='accuracy')
print(f"CV Accuracy: {cv_scores.mean():.3f} (+/-
{cv_scores.std() * 2:.3f})")
# Grid Search for hyperparameter tuning
from sklearn.model_selection import GridSearchCV
param_grid = {
    'n_estimators': [100, 200, 300],
    'max_depth': [3, 5, 7],
    'min_samples_split': [2, 5, 10]
}
grid_search = GridSearchCV(RandomForestClassifier(),
param_grid, cv=5)
grid_search.fit(X_train, y_train)
best_model = grid_search.best_estimator_
```

### 性能监控

| 操作 | 语法 |
| --- | --- |
| 测量预测耗时 | `timeit.timeit(lambda: model.predict(X_test), number=1)` |

```python
# Model performance tracking
import time
start_time = time.time()
predictions = model.predict(X_test)
inference_time = time.time() - start_time
print(f"Inference time: {inference_time:.4f} seconds")
# Memory usage monitoring
import psutil
process = psutil.Process()
memory_usage = process.memory_info().rss / 1024 / 1024  # MB
print(f"Memory usage: {memory_usage:.2f} MB")
# Feature importance analysis
feature_importance = model.feature_importances_
importance_df = pd.DataFrame({
    'feature': X.columns,
    'importance': feature_importance
}).sort_values('importance', ascending=False)
```

### 模型文档

| 操作 | 语法 |
| --- | --- |
| 记录模型的假设、性能和用法。 | `model.get_params()` |

```python
# Create model report
model_report = {
    'model_type': type(model).__name__,
    'training_data_shape': X_train.shape,
    'features_used': list(X.columns),
    'performance_metrics': {
        'accuracy': accuracy_score(y_test, y_pred),
        'precision': precision_score(y_test, y_pred,
average='weighted'),
        'recall': recall_score(y_test, y_pred,
average='weighted')
    },
    'training_date': datetime.datetime.now().isoformat(),
    'model_version': '1.0'
}
# Save model metadata
import json
with open('model_metadata.json', 'w') as f:
    json.dump(model_report, f, indent=2)
```

## 最佳实践与技巧

### 代码组织

| 操作 | 语法 |
| --- | --- |
| 为可重现性和协作组织项目。 | `def load_data(path): return pd.read_csv(path)` |

```python
# Project structure
project/
├── data/
│   ├── raw/
│   └── processed/
├── notebooks/
├── src/
│   ├── data_processing.py
│   ├── modeling.py
│   └── visualization.py
├── models/
├── reports/
└── requirements.txt
# Version control with git
git init
git add .
git commit -m "Initial data
science project setup"
```

### 环境管理

| 操作 | 语法 |
| --- | --- |
| 创建虚拟环境 | `python -m venv ds_env` |

```bash
# Create virtual environment
python -m venv ds_env
source ds_env/bin/activate  # Linux/Mac
# ds_env\Scripts\activate   # Windows
# Requirements file
pip freeze > requirements.txt
# Conda environment
conda create -n ds_project
python=3.9
conda activate ds_project
conda install pandas numpy
scikit-learn matplotlib seaborn
jupyter
```

### 数据质量检查

| 操作 | 语法 |
| --- | --- |
| 在整个管道中验证数据完整性。 | `df.duplicated().sum()` |

```python
# Data validation functions
def validate_data(df):
    checks = {
        'shape': df.shape,
        'missing_values':
df.isnull().sum().sum(),
        'duplicates':
df.duplicated().sum(),
        'data_types':
df.dtypes.to_dict()
    }
    return checks
# Automated data quality report
def data_quality_report(df):
    print(f"数据集形状:
{df.shape}")
    print(f"缺失值数量:
{df.isnull().sum().sum()}")
    print(f"重复行数:
{df.duplicated().sum()}")
    print("\n列数据类型：")
    print(df.dtypes)
```

## 相关链接

- [Python 速查表](https://labex.io/pythoncheatsheet/zh)
- [Pandas 速查表](./pandas.md)
- [NumPy 速查表](./numpy.md)
- [Matplotlib 速查表](./matplotlib.md)
- [Scikit-learn 速查表](./sklearn.md)
- [数据库速查表](./database.md)
- [JavaScript 速查表](./javascript.md)
- [DevOps 速查表](./devops.md)
- [Conda 速查表](./conda.md)
