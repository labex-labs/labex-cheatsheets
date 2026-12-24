---
reference: commands
title: "OpenSSL 치트 시트 · 인증서, CSR, PEM | LabEx"
description: "OpenSSL로 로컬 TLS 인증서의 만료일, SAN, 호스트 이름, 신뢰 체인과 CSR을 확인하고 PEM과 DER을 변환하세요."
pdfUrl: '/cheatsheets/pdf/openssl-cheatsheet.pdf'
---

# OpenSSL 치트 시트

> [LabEx 실습 · TLS](https://labex.io/tutorials/inspect-ssl-certificates-663389)
>
> OpenSSL로 로컬 TLS 인증서의 만료일, SAN, 호스트 이름, 신뢰 체인과 CSR을 확인하고 PEM과 DER을 변환하세요.

## OpenSSL CLI

### 버전과 도움말

<!-- quick: openssl version -a -->

| 명령어 | 작업 |
| --- | --- |
| `openssl version -a` | 빌드 정보 |
| `openssl list -providers` | 공급자 (3.0+) |
| `openssl x509 -help` | 인증서 옵션 |
| `openssl verify -help` | 검증 옵션 |

## X.509 인증서

### 주체와 발급자

<!-- quick: openssl x509 -in leaf.pem -noout -subject -issuer -->

로컬 서버 인증서를 `leaf.pem`으로 사용합니다. `-noout`은 인코딩된 인증서를 생략합니다.

| 명령어 | 작업 |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -subject -issuer` | 주체와 발급자 |
| `openssl x509 -in leaf.pem -noout -serial` | 일련번호 |
| `openssl x509 -in leaf.pem -noout -text` | 전체 필드 |
| `openssl x509 -in leaf.pem -noout -fingerprint -sha256` | SHA-256 지문 |

### SAN과 호스트명

<!-- quick: openssl x509 -in leaf.pem -noout -ext subjectAltName -->

| 명령어 | 작업 |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -ext subjectAltName` | Subject Alternative Name (SAN) |
| `openssl x509 -in leaf.pem -noout -checkhost example.org` | DNS 이름만 |
| `openssl x509 -in leaf.pem -noout -ext keyUsage` | Key Usage |
| `openssl x509 -in leaf.pem -noout -ext extendedKeyUsage` | Extended Key Usage |

:::quiz openssl-san
인증서의 SAN 항목을 표시하는 옵션은?

- [ ] `-serial`
- [x] `-ext subjectAltName`
- [ ] `-dates`
- [ ] `-issuer`

`SAN` = `Subject Alternative Name`.
:::

## 만료일

### 날짜 확인

<!-- quick: openssl x509 -in leaf.pem -noout -dates -->

| 명령어 | 작업 |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -dates` | notBefore + notAfter |
| `openssl x509 -in leaf.pem -noout -startdate` | notBefore |
| `openssl x509 -in leaf.pem -noout -enddate` | notAfter |

### 만료 기준 시간(초)

<!-- quick: openssl x509 -in leaf.pem -noout -checkend 604800 -->

기간 안에 만료되면 `-checkend`는 0 이외의 값을 반환합니다. 0도 신뢰를 보장하지 않습니다.

| 명령어 | 작업 |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -checkend 86400` | 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 604800` | 7 x 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 2592000` | 30 x 24 h |

:::quiz openssl-week
`-checkend`에서 일주일은?

- [ ] `7`
- [ ] `86400`
- [x] `604800`
- [ ] `2592000`

`7 * 24 * 60 * 60 = 604800`.
:::

## TLS 체인 검증

### 루트 CA와 중간 인증서

<!-- quick: openssl verify -CAfile ca.pem leaf.pem -->

신뢰한 루트를 `ca.pem`에 넣으세요. 중간 인증서가 발급했다면 예제처럼 `-untrusted`로 지정하세요.

| 명령어 | 작업 |
| --- | --- |
| `openssl verify -CAfile ca.pem leaf.pem` | 직접 발급 |
| `openssl verify -show_chain -CAfile ca.pem leaf.pem` | 체인 표시 |
| `openssl verify -purpose sslserver -CAfile ca.pem leaf.pem` | TLS 서버 용도 |

```bash
openssl verify -CAfile ca.pem -untrusted intermediate.pem \
  -purpose sslserver -verify_hostname example.org leaf.pem
```

## CSR과 형식

### 인증서 서명 요청

<!-- quick: openssl req -in req.pem -noout -verify -->

| 명령어 | 작업 |
| --- | --- |
| `openssl req -in req.pem -noout -subject` | 주체 |
| `openssl req -in req.pem -noout -text` | CSR 상세 |
| `openssl req -in req.pem -noout -verify` | CSR 서명 |

### PEM / DER

<!-- quick: openssl x509 -in leaf.pem -outform DER -out leaf.der -->

| 명령어 | 작업 |
| --- | --- |
| `openssl x509 -in leaf.pem -outform DER -out leaf.der` | PEM -> DER |
| `openssl x509 -inform DER -in leaf.der -out copy.pem` | DER -> PEM |

:::quiz openssl-trust
신뢰할 CA 인증서를 지정하는 옵션은?

- [ ] `-checkend`
- [ ] `-subject`
- [x] `-CAfile`
- [ ] `-serial`

전자는 신뢰 기준을 제공하고 후자는 체인을 보완합니다.
:::

## 관련 링크

[OpenSSL 참조](https://docs.openssl.org/3.5/man1/openssl-x509/)

- [Ubuntu 명령어 치트 시트](./linux.md)
- [서브넷팅 치트 시트](./subnetting.md)
- [DevOps 치트 시트](./devops.md)
