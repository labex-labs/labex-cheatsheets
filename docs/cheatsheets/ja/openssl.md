---
reference: commands
title: "OpenSSL チートシート：証明書・CSR・PEM | LabEx"
description: "OpenSSL でローカル TLS 証明書の期限、SAN、ホスト名、信頼チェーンと CSR を確認し、PEM と DER を相互変換します。"
pdfUrl: '/cheatsheets/pdf/openssl-cheatsheet.pdf'
---

# OpenSSL チートシート

> [LabEx 演習 · TLS](https://labex.io/tutorials/inspect-ssl-certificates-663389)
>
> OpenSSL でローカル TLS 証明書の期限、SAN、ホスト名、信頼チェーンと CSR を確認し、PEM と DER を相互変換します。

## OpenSSL CLI

### バージョンとヘルプ

<!-- quick: openssl version -a -->

| コマンド | 操作 |
| --- | --- |
| `openssl version -a` | ビルド情報 |
| `openssl list -providers` | プロバイダー (3.0+) |
| `openssl x509 -help` | 証明書オプション |
| `openssl verify -help` | 検証オプション |

## X.509 証明書

### 主体と発行者

<!-- quick: openssl x509 -in leaf.pem -noout -subject -issuer -->

`leaf.pem` は手元のサーバー証明書です。`-noout` は符号化された証明書を省略します。

| コマンド | 操作 |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -subject -issuer` | 主体と発行者 |
| `openssl x509 -in leaf.pem -noout -serial` | シリアル番号 |
| `openssl x509 -in leaf.pem -noout -text` | 全フィールド |
| `openssl x509 -in leaf.pem -noout -fingerprint -sha256` | SHA-256 指紋 |

### SAN とホスト名

<!-- quick: openssl x509 -in leaf.pem -noout -ext subjectAltName -->

| コマンド | 操作 |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -ext subjectAltName` | Subject Alternative Name (SAN) |
| `openssl x509 -in leaf.pem -noout -checkhost example.org` | DNS 名のみ |
| `openssl x509 -in leaf.pem -noout -ext keyUsage` | Key Usage |
| `openssl x509 -in leaf.pem -noout -ext extendedKeyUsage` | Extended Key Usage |

:::quiz openssl-san
証明書の SAN を表示するオプションは？

- [ ] `-serial`
- [x] `-ext subjectAltName`
- [ ] `-dates`
- [ ] `-issuer`

`SAN` = `Subject Alternative Name`.
:::

## 有効期限

### 日付を確認

<!-- quick: openssl x509 -in leaf.pem -noout -dates -->

| コマンド | 操作 |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -dates` | notBefore + notAfter |
| `openssl x509 -in leaf.pem -noout -startdate` | notBefore |
| `openssl x509 -in leaf.pem -noout -enddate` | notAfter |

### 期限までの秒数

<!-- quick: openssl x509 -in leaf.pem -noout -checkend 604800 -->

期間内に失効期限を迎えると `-checkend` は非ゼロを返します。ゼロでも信頼性は保証されません。

| コマンド | 操作 |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -checkend 86400` | 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 604800` | 7 x 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 2592000` | 30 x 24 h |

:::quiz openssl-week
`-checkend` で 1 週間を表す値は？

- [ ] `7`
- [ ] `86400`
- [x] `604800`
- [ ] `2592000`

`7 * 24 * 60 * 60 = 604800`.
:::

## TLS チェーンの検証

### ルート CA と中間証明書

<!-- quick: openssl verify -CAfile ca.pem leaf.pem -->

信頼済みルートを `ca.pem` とします。中間証明書が必要なら例のように `-untrusted` で指定します。

| コマンド | 操作 |
| --- | --- |
| `openssl verify -CAfile ca.pem leaf.pem` | ルートが直接発行 |
| `openssl verify -show_chain -CAfile ca.pem leaf.pem` | チェーン表示 |
| `openssl verify -purpose sslserver -CAfile ca.pem leaf.pem` | TLS サーバー用途 |

```bash
openssl verify -CAfile ca.pem -untrusted intermediate.pem \
  -purpose sslserver -verify_hostname example.org leaf.pem
```

## CSR と形式

### 証明書署名要求

<!-- quick: openssl req -in req.pem -noout -verify -->

| コマンド | 操作 |
| --- | --- |
| `openssl req -in req.pem -noout -subject` | 主体 |
| `openssl req -in req.pem -noout -text` | CSR の詳細 |
| `openssl req -in req.pem -noout -verify` | CSR 署名 |

### PEM / DER

<!-- quick: openssl x509 -in leaf.pem -outform DER -out leaf.der -->

| コマンド | 操作 |
| --- | --- |
| `openssl x509 -in leaf.pem -outform DER -out leaf.der` | PEM -> DER |
| `openssl x509 -inform DER -in leaf.der -out copy.pem` | DER -> PEM |

:::quiz openssl-trust
信頼済み CA を指定するオプションは？

- [ ] `-checkend`
- [ ] `-subject`
- [x] `-CAfile`
- [ ] `-serial`

前者は信頼点を指定し、後者はチェーンを補います。
:::

## 関連リンク

[OpenSSL リファレンス](https://docs.openssl.org/3.5/man1/openssl-x509/)

- [Ubuntu コマンドチートシート](./linux.md)
- [サブネット分割チートシート](./subnetting.md)
- [DevOps チートシート](./devops.md)
