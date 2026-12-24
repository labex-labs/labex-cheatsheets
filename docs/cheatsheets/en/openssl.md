---
reference: commands
title: "OpenSSL Cheat Sheet: X.509 Certificates, CSR & PEM | LabEx"
description: "Inspect local TLS certificates with OpenSSL. Check expiry, SANs, hostnames and trust chains, verify a CSR and convert X.509 files between PEM and DER."
pdfUrl: '/cheatsheets/pdf/openssl-cheatsheet.pdf'
---

# OpenSSL Cheat Sheet

> [LabEx lab · TLS](https://labex.io/tutorials/inspect-ssl-certificates-663389)
>
> Inspect local TLS certificates with OpenSSL. Check expiry, SANs, hostnames and trust chains, verify a CSR and convert X.509 files between PEM and DER.

## OpenSSL CLI

### Version and help

<!-- quick: openssl version -a -->

| Command | Task |
| --- | --- |
| `openssl version -a` | Build details |
| `openssl list -providers` | Providers (3.0+) |
| `openssl x509 -help` | Certificate options |
| `openssl verify -help` | Verification options |

## X.509 certificate

### Subject and issuer

<!-- quick: openssl x509 -in leaf.pem -noout -subject -issuer -->

Use a local server certificate as `leaf.pem`. `-noout` omits the encoded certificate.

| Command | Task |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -subject -issuer` | Subject + issuer |
| `openssl x509 -in leaf.pem -noout -serial` | Serial number |
| `openssl x509 -in leaf.pem -noout -text` | All fields |
| `openssl x509 -in leaf.pem -noout -fingerprint -sha256` | SHA-256 fingerprint |

### SAN and hostname

<!-- quick: openssl x509 -in leaf.pem -noout -ext subjectAltName -->

| Command | Task |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -ext subjectAltName` | Subject Alternative Name (SAN) |
| `openssl x509 -in leaf.pem -noout -checkhost example.org` | DNS name only |
| `openssl x509 -in leaf.pem -noout -ext keyUsage` | Key Usage |
| `openssl x509 -in leaf.pem -noout -ext extendedKeyUsage` | Extended Key Usage |

:::quiz openssl-san
Which option displays the certificate’s SAN entries?

- [ ] `-serial`
- [x] `-ext subjectAltName`
- [ ] `-dates`
- [ ] `-issuer`

`SAN` = `Subject Alternative Name`.
:::

## Expiration

### Check dates

<!-- quick: openssl x509 -in leaf.pem -noout -dates -->

| Command | Task |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -dates` | notBefore + notAfter |
| `openssl x509 -in leaf.pem -noout -startdate` | notBefore |
| `openssl x509 -in leaf.pem -noout -enddate` | notAfter |

### Expiry in seconds

<!-- quick: openssl x509 -in leaf.pem -noout -checkend 604800 -->

`-checkend` returns nonzero if the certificate expires within the window. A zero result alone does not establish trust.

| Command | Task |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -checkend 86400` | 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 604800` | 7 x 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 2592000` | 30 x 24 h |

:::quiz openssl-week
Which `-checkend` interval covers a week?

- [ ] `7`
- [ ] `86400`
- [x] `604800`
- [ ] `2592000`

`7 * 24 * 60 * 60 = 604800`.
:::

## Verify a TLS chain

### Root CA and intermediate

<!-- quick: openssl verify -CAfile ca.pem leaf.pem -->

Use a trusted root in `ca.pem`. If an intermediate issued the leaf, supply it with `-untrusted` as in the full example.

| Command | Task |
| --- | --- |
| `openssl verify -CAfile ca.pem leaf.pem` | Direct CA |
| `openssl verify -show_chain -CAfile ca.pem leaf.pem` | Show verified chain |
| `openssl verify -purpose sslserver -CAfile ca.pem leaf.pem` | TLS server purpose |

```bash
openssl verify -CAfile ca.pem -untrusted intermediate.pem \
  -purpose sslserver -verify_hostname example.org leaf.pem
```

## CSR and formats

### Certificate signing request

<!-- quick: openssl req -in req.pem -noout -verify -->

| Command | Task |
| --- | --- |
| `openssl req -in req.pem -noout -subject` | Subject |
| `openssl req -in req.pem -noout -text` | CSR details |
| `openssl req -in req.pem -noout -verify` | CSR signature |

### PEM / DER

<!-- quick: openssl x509 -in leaf.pem -outform DER -out leaf.der -->

| Command | Task |
| --- | --- |
| `openssl x509 -in leaf.pem -outform DER -out leaf.der` | PEM -> DER |
| `openssl x509 -inform DER -in leaf.der -out copy.pem` | DER -> PEM |

:::quiz openssl-trust
Which verify option supplies trusted CA certificates?

- [ ] `-checkend`
- [ ] `-subject`
- [x] `-CAfile`
- [ ] `-serial`

`-CAfile ca.pem` = trust anchors. `-untrusted` = chain building.
:::

## Relevant Links

[OpenSSL reference](https://docs.openssl.org/3.5/man1/openssl-x509/)

- [Ubuntu Commands Cheat Sheet](./linux.md)
- [Subnetting Cheat Sheet](./subnetting.md)
- [DevOps Cheat Sheet](./devops.md)
