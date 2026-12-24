---
reference: commands
title: "Conda 速查表：环境与包管理 | LabEx"
description: "创建和激活 Conda 环境，指定 Python 版本、安装包、导出 environment.yml 并恢复历史版本。"
pdfUrl: '/cheatsheets/pdf/conda-cheatsheet.pdf'
---

# Conda 速查表

> [LabEx 实验 · Conda](https://labex.io/tutorials/python-python-virtual-environments-633669)
>
> 创建和激活 Conda 环境，指定 Python 版本、安装包、导出 environment.yml 并恢复历史版本。

## Conda 环境

### 创建与列出

<!-- quick: conda create -n demo python=3.12 -->

| 命令 | 操作 |
| --- | --- |
| `conda --version` | Conda CLI |
| `conda create -n demo python=3.12` | demo + Python 3.12.x |
| `conda env list` | * = 当前环境 |
| `conda info` | 平台和路径 |

### 激活或直接运行

<!-- quick: conda activate demo -->

| 命令 | 操作 |
| --- | --- |
| `conda activate demo` | 切换到 demo |
| `python -c "import sys; print(sys.executable)"` | Python 路径 |
| `conda deactivate` | 退出当前环境 |
| `conda run -n demo python -V` | 无需激活 |

:::quiz conda-run
如何不切换环境就显示 demo 中的 Python 版本？

- [ ] `conda activate demo`
- [ ] `conda list -n demo`
- [x] `conda run -n demo python -V`
- [ ] `conda --version`

`conda run -n demo` + `python -V`.
:::

## 包与频道

### 安装前检查

<!-- quick: conda install -n demo numpy --dry-run -->

| 命令 | 操作 |
| --- | --- |
| `conda config --show channels` | 频道顺序 |
| `conda search -c conda-forge numpy` | 包含 conda-forge |
| `conda install -n demo numpy --dry-run` | 预览改动 |

### 安装和更新

<!-- quick: conda install -n demo numpy pandas -->

| 命令 | 操作 |
| --- | --- |
| `conda install -n demo numpy pandas` | 一起安装 |
| `conda list -n demo` | 已安装包 |
| `conda update -n demo numpy` | 更新 NumPy |
| `conda remove -n demo pandas --dry-run` | 预览卸载 |

:::quiz conda-preview
哪个选项只预览安装计划？

- [ ] `--quiet`
- [x] `--dry-run`
- [ ] `--yes`
- [ ] `--offline`

`conda install -n demo numpy --dry-run`
:::

## 导出与重建

### environment.yml

<!-- quick: conda env export -n demo --from-history > environment.yml -->

跨系统优先导出主动指定的包。分享前检查 YAML 中的本机路径和平台专属构建。

| 命令 | 操作 |
| --- | --- |
| `conda env export -n demo --from-history > environment.yml` | 主动指定的依赖 |
| `conda env export -n demo > full.yml` | 完整 YAML |
| `conda env create -n copy -f environment.yml` | 新建 copy |
| `conda env update -n copy -f environment.yml` | 更新 copy |

### 相同平台

<!-- quick: conda list -n demo --explicit > specs.txt -->

| 命令 | 操作 |
| --- | --- |
| `conda list -n demo --explicit > specs.txt` | 精确的 Conda 构建 |
| `conda create -n replica --file specs.txt` | 重建包集合 |

显式清单只覆盖 Conda 构建。请单独记录仅通过 pip 安装的包。

## 修订历史

### 回滚

<!-- quick: conda list -n demo --revisions -->

| 命令 | 操作 |
| --- | --- |
| `conda list -n demo --revisions` | 查找修订编号 |
| `conda install -n demo --revision 1 --dry-run` | 预览修订 1 |
| `conda install -n demo --revision 1` | 存在时恢复 |

:::quiz conda-share
导出时哪个选项省略自动解析的依赖？

- [ ] `--explicit`
- [ ] `--offline`
- [ ] `--revisions`
- [x] `--from-history`

它读取 Conda 历史中显式指定的需求。
:::

## 相关链接

[Conda 参考资料](https://docs.conda.io/projects/conda/en/stable/user-guide/tasks/manage-environments.html)

- [Python 速查表](./python.md)
- [数据科学速查表](./datascience.md)
- [NumPy 速查表](./numpy.md)
