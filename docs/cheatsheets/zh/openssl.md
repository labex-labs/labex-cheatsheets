---
reference: commands
title: "OpenSSL 速查表：X.509 证书、CSR 与 PEM | LabEx"
description: "使用 OpenSSL 检查本地 TLS 证书的有效期、SAN、主机名与信任链，验证 CSR 并转换 PEM 和 DER 格式。"
pdfUrl: '/cheatsheets/pdf/openssl-cheatsheet.pdf'
---

# OpenSSL 速查表

> [LabEx 实验 · TLS](https://labex.io/tutorials/inspect-ssl-certificates-663389)
>
> 使用 OpenSSL 检查本地 TLS 证书的有效期、SAN、主机名与信任链，验证 CSR 并转换 PEM 和 DER 格式。

## OpenSSL CLI

### 版本与帮助

<!-- quick: openssl version -a -->

| 命令 | 操作 |
| --- | --- |
| `openssl version -a` | 构建详情 |
| `openssl list -providers` | 提供程序 (3.0+) |
| `openssl x509 -help` | 证书参数 |
| `openssl verify -help` | 验证参数 |

## X.509 证书

### 主体与签发者

<!-- quick: openssl x509 -in leaf.pem -noout -subject -issuer -->

使用本地服务器证书 `leaf.pem`。`-noout` 省略编码后的证书正文。

| 命令 | 操作 |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -subject -issuer` | 主体和签发者 |
| `openssl x509 -in leaf.pem -noout -serial` | 序列号 |
| `openssl x509 -in leaf.pem -noout -text` | 所有字段 |
| `openssl x509 -in leaf.pem -noout -fingerprint -sha256` | SHA-256 指纹 |

### SAN 与主机名

<!-- quick: openssl x509 -in leaf.pem -noout -ext subjectAltName -->

| 命令 | 操作 |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -ext subjectAltName` | Subject Alternative Name (SAN) |
| `openssl x509 -in leaf.pem -noout -checkhost example.org` | 仅检查 DNS 名称 |
| `openssl x509 -in leaf.pem -noout -ext keyUsage` | Key Usage |
| `openssl x509 -in leaf.pem -noout -ext extendedKeyUsage` | Extended Key Usage |

:::quiz openssl-san
哪个选项显示证书中的 SAN 条目？

- [ ] `-serial`
- [x] `-ext subjectAltName`
- [ ] `-dates`
- [ ] `-issuer`

`SAN` = `Subject Alternative Name`.
:::

## 有效期

### 检查日期

<!-- quick: openssl x509 -in leaf.pem -noout -dates -->

| 命令 | 操作 |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -dates` | notBefore + notAfter |
| `openssl x509 -in leaf.pem -noout -startdate` | notBefore |
| `openssl x509 -in leaf.pem -noout -enddate` | notAfter |

### 到期窗口（秒）

<!-- quick: openssl x509 -in leaf.pem -noout -checkend 604800 -->

若证书将在窗口内到期，`-checkend` 返回非零。返回零也无法单独证明可信。

| 命令 | 操作 |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -checkend 86400` | 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 604800` | 7 x 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 2592000` | 30 x 24 h |

:::quiz openssl-week
哪个 `-checkend` 参数表示一周？

- [ ] `7`
- [ ] `86400`
- [x] `604800`
- [ ] `2592000`

`7 * 24 * 60 * 60 = 604800`.
:::

## 验证 TLS 证书链

### 根 CA 与中间证书

<!-- quick: openssl verify -CAfile ca.pem leaf.pem -->

将已信任的根证书放在 `ca.pem`。若由中间证书签发，按完整示例用 `-untrusted` 提供中间证书。

| 命令 | 操作 |
| --- | --- |
| `openssl verify -CAfile ca.pem leaf.pem` | 根直接签发 |
| `openssl verify -show_chain -CAfile ca.pem leaf.pem` | 显示已验证的链 |
| `openssl verify -purpose sslserver -CAfile ca.pem leaf.pem` | TLS 服务器用途 |

```bash
openssl verify -CAfile ca.pem -untrusted intermediate.pem \
  -purpose sslserver -verify_hostname example.org leaf.pem
```

## CSR 与格式

### 证书签名请求

<!-- quick: openssl req -in req.pem -noout -verify -->

| 命令 | 操作 |
| --- | --- |
| `openssl req -in req.pem -noout -subject` | 主体 |
| `openssl req -in req.pem -noout -text` | CSR 详情 |
| `openssl req -in req.pem -noout -verify` | CSR 签名 |

### PEM / DER

<!-- quick: openssl x509 -in leaf.pem -outform DER -out leaf.der -->

| 命令 | 操作 |
| --- | --- |
| `openssl x509 -in leaf.pem -outform DER -out leaf.der` | PEM -> DER |
| `openssl x509 -inform DER -in leaf.der -out copy.pem` | DER -> PEM |

:::quiz openssl-trust
verify 用哪个参数指定受信任的 CA 证书文件？

- [ ] `-checkend`
- [ ] `-subject`
- [x] `-CAfile`
- [ ] `-serial`

前者提供信任锚，后者仅补充证书链。
:::

## 相关链接

[OpenSSL 参考资料](https://docs.openssl.org/3.5/man1/openssl-x509/)

- [Ubuntu 命令速查表](./linux.md)
- [子网划分速查表](./subnetting.md)
- [DevOps 速查表](./devops.md)
