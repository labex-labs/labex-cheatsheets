---
reference: syntax
title: 'Python チートシート | LabEx'
description: 'この包括的なチートシートで Python プログラミングを学習。Python の構文、データ構造、関数、クラス、ライブラリ、開発者向けベストプラクティスのクイックリファレンス。'
pdfUrl: '/cheatsheets/pdf/python-cheatsheet.pdf'
---

# Python チートシート

> [Python チートシートにアクセス](https://pythoncheatsheet.org/)
>
> 包括的な Python リファレンス資料、構文例、詳細なドキュメントについては、[pythoncheatsheet.org](https://pythoncheatsheet.org/)にアクセスしてください。この独立したサイトでは、Python 開発者向けの必須コマンド、概念、ベストプラクティスを網羅した広範な Python チートシートを提供しています。

## Python の基本

### 値とコレクション

| 操作 | 構文 |
| --- | --- |
| 整数 | `age = 25` |
| 文字列 | `name = "Alice"` |
| リスト | `items = [1, 2, 3]` |
| 辞書 | `user = {"name": "Alice"}` |

### 基本操作

| 操作 | 構文 |
| --- | --- |
| 要素数 | `len(items)` |
| 最初の要素 | `items[0]` |
| 最後の要素 | `items[-1]` |
| スライス | `items[:2]` |
| 要素を追加 | `items.append(4)` |
| キーで取得 | `user.get("name")` |
| 要素の反復 | `for x in items: print(x)` |
| 正の数を抽出 | `[x for x in items if x > 0]` |

### 関数

| 操作 | 構文 |
| --- | --- |
| 関数の定義 | `def square(x): return x * x` |
| 関数の呼び出し | `square(4)` |
| 無名関数 | `lambda x: x * x` |
| 長さで並べ替え | `sorted(names, key=len)` |

## 関連リンク

- [Pandas チートシート](./pandas.md)
- [JavaScript チートシート](./javascript.md)
- [Git チートシート](./git.md)
- [Linux チートシート](./linux.md)
- [Shell チートシート](./shell.md)
- [Web 開発チートシート](./web-development.md)
- [データサイエンスチートシート](./datascience.md)
- [Docker チートシート](./docker.md)
- [正規表現チートシート](./regex.md)
