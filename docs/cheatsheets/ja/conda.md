---
reference: commands
title: "Conda チートシート：環境とパッケージ | LabEx"
description: "Conda 環境の作成と切り替え、Python バージョンの指定、パッケージ導入、environment.yml の出力と復元を確認します。"
pdfUrl: '/cheatsheets/pdf/conda-cheatsheet.pdf'
---

# Conda チートシート

> [LabEx 演習 · Conda](https://labex.io/tutorials/python-python-virtual-environments-633669)
>
> Conda 環境の作成と切り替え、Python バージョンの指定、パッケージ導入、environment.yml の出力と復元を確認します。

## Conda 環境

### 作成と一覧

<!-- quick: conda create -n demo python=3.12 -->

| コマンド | 操作 |
| --- | --- |
| `conda --version` | Conda CLI |
| `conda create -n demo python=3.12` | demo + Python 3.12.x |
| `conda env list` | * = 使用中 |
| `conda info` | 環境とパス |

### 有効化と実行

<!-- quick: conda activate demo -->

| コマンド | 操作 |
| --- | --- |
| `conda activate demo` | demo に切り替え |
| `python -c "import sys; print(sys.executable)"` | Python のパス |
| `conda deactivate` | 環境を抜ける |
| `conda run -n demo python -V` | 有効化せず実行 |

:::quiz conda-run
環境を切り替えず demo の Python バージョンを見るには？

- [ ] `conda activate demo`
- [ ] `conda list -n demo`
- [x] `conda run -n demo python -V`
- [ ] `conda --version`

`conda run -n demo` + `python -V`.
:::

## パッケージとチャネル

### インストール前の確認

<!-- quick: conda install -n demo numpy --dry-run -->

| コマンド | 操作 |
| --- | --- |
| `conda config --show channels` | チャネル順 |
| `conda search -c conda-forge numpy` | conda-forge を含む |
| `conda install -n demo numpy --dry-run` | 変更をプレビュー |

### 導入と更新

<!-- quick: conda install -n demo numpy pandas -->

| コマンド | 操作 |
| --- | --- |
| `conda install -n demo numpy pandas` | 同時に導入 |
| `conda list -n demo` | 導入済み |
| `conda update -n demo numpy` | NumPy を更新 |
| `conda remove -n demo pandas --dry-run` | 削除を確認 |

:::quiz conda-preview
インストール計画だけを確認するには？

- [ ] `--quiet`
- [x] `--dry-run`
- [ ] `--yes`
- [ ] `--offline`

`conda install -n demo numpy --dry-run`
:::

## エクスポートと再作成

### environment.yml

<!-- quick: conda env export -n demo --from-history > environment.yml -->

別 OS では明示したパッケージから始めます。共有前にローカルパスやビルドを確認します。

| コマンド | 操作 |
| --- | --- |
| `conda env export -n demo --from-history > environment.yml` | 明示した依存関係 |
| `conda env export -n demo > full.yml` | 完全な YAML |
| `conda env create -n copy -f environment.yml` | copy を作成 |
| `conda env update -n copy -f environment.yml` | copy を更新 |

### 同じ環境向け

<!-- quick: conda list -n demo --explicit > specs.txt -->

| コマンド | 操作 |
| --- | --- |
| `conda list -n demo --explicit > specs.txt` | 正確な Conda ビルド |
| `conda create -n replica --file specs.txt` | パッケージを再現 |

明示リストは Conda 用です。pip だけで入れたパッケージは別に記録します。

## 変更履歴

### ロールバック

<!-- quick: conda list -n demo --revisions -->

| コマンド | 操作 |
| --- | --- |
| `conda list -n demo --revisions` | 履歴番号を確認 |
| `conda install -n demo --revision 1 --dry-run` | 履歴 1 を確認 |
| `conda install -n demo --revision 1` | 一覧にあれば復元 |

:::quiz conda-share
自動で解決された依存を省くには？

- [ ] `--explicit`
- [ ] `--offline`
- [ ] `--revisions`
- [x] `--from-history`

履歴から明示した指定を読み取ります。
:::

## 関連リンク

[Conda リファレンス](https://docs.conda.io/projects/conda/en/stable/user-guide/tasks/manage-environments.html)

- [Python チートシート](./python.md)
- [データサイエンス チートシート](./datascience.md)
- [NumPy チートシート](./numpy.md)
