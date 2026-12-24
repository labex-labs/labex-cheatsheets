---
reference: syntax
title: "Subnetting Cheat Sheet: Subnet Mask & CIDR Chart | LabEx"
description: "Look up every IPv4 subnet mask from /0 to /32. Calculate the subnet, broadcast address and usable host range from a CIDR prefix."
pdfUrl: '/cheatsheets/pdf/subnetting-cheatsheet.pdf'
---

# Subnetting Cheat Sheet

> [LabEx lab · IPv4](https://labex.io/tutorials/linux-perform-ip-subnetting-and-binary-conversion-in-the-linux-terminal-592782)
>
> Look up every IPv4 subnet mask from /0 to /32. Calculate the subnet, broadcast address and usable host range from a CIDR prefix.

## IPv4 subnet mask chart

### CIDR /24 – /32

`/p` counts leading one bits. The total includes every address in the block.

| CIDR | Subnet mask | Addresses |
| --- | --- | --- |
| /24 | 255.255.255.0 | 256 |
| /25 | 255.255.255.128 | 128 |
| /26 | 255.255.255.192 | 64 |
| /27 | 255.255.255.224 | 32 |
| /28 | 255.255.255.240 | 16 |
| /29 | 255.255.255.248 | 8 |
| /30 | 255.255.255.252 | 4 |
| /31 | 255.255.255.254 | 2 |
| /32 | 255.255.255.255 | 1 |

:::quiz subnetting-mask
`/27` = ?

- [ ] `255.255.255.128`
- [ ] `255.255.255.192`
- [x] `255.255.255.224`
- [ ] `255.255.255.240`

`11111111.11111111.11111111.11100000`, `128 + 64 + 32 = 224`.
:::

### CIDR /16 – /23

| CIDR | Subnet mask | Addresses |
| --- | --- | --- |
| /16 | 255.255.0.0 | 65536 |
| /17 | 255.255.128.0 | 32768 |
| /18 | 255.255.192.0 | 16384 |
| /19 | 255.255.224.0 | 8192 |
| /20 | 255.255.240.0 | 4096 |
| /21 | 255.255.248.0 | 2048 |
| /22 | 255.255.252.0 | 1024 |
| /23 | 255.255.254.0 | 512 |

### CIDR /8 – /15

| CIDR | Subnet mask | Addresses |
| --- | --- | --- |
| /8 | 255.0.0.0 | 16777216 |
| /9 | 255.128.0.0 | 8388608 |
| /10 | 255.192.0.0 | 4194304 |
| /11 | 255.224.0.0 | 2097152 |
| /12 | 255.240.0.0 | 1048576 |
| /13 | 255.248.0.0 | 524288 |
| /14 | 255.252.0.0 | 262144 |
| /15 | 255.254.0.0 | 131072 |

### CIDR /0 – /7

| CIDR | Subnet mask | Addresses |
| --- | --- | --- |
| /0 | 0.0.0.0 | 4294967296 |
| /1 | 128.0.0.0 | 2147483648 |
| /2 | 192.0.0.0 | 1073741824 |
| /3 | 224.0.0.0 | 536870912 |
| /4 | 240.0.0.0 | 268435456 |
| /5 | 248.0.0.0 | 134217728 |
| /6 | 252.0.0.0 | 67108864 |
| /7 | 254.0.0.0 | 33554432 |

## Subnet calculation

### Host count

<!-- quick: 2^(32 - p) -->

| Task | Result |
| --- | --- |
| Host bits | `32 - p` |
| Total addresses | `2^(32 - p)` |
| Ordinary LAN through /30 | `2^(32 - p) - 2` |
| /31 point-to-point (RFC 3021) | `2` |
| /32 host route | `1` |

### Usable hosts per subnet

| Task | Result |
| --- | --- |
| /24 | `254` |
| /25 | `126` |
| /26 | `62` |
| /27 | `30` |
| /28 | `14` |
| /29 | `6` |
| /30 | `2` |

### 192.0.2.130/26

<!-- quick: 255.255.255.192 -->

Bitwise AND the address with its mask to find the network. Set every host bit to one for the broadcast address.

| Task | Result |
| --- | --- |
| /26 = 8 + 8 + 8 + 2 | `255.255.255.192` |
| Block size | `256 - 192 = 64` |
| Last octet | `130 AND 192 = 128` |
| Network address | `192.0.2.128` |
| Broadcast (128 + 64 - 1) | `192.0.2.191` |
| 62 hosts | `192.0.2.129 - 192.0.2.190` |

:::quiz subnetting-hosts
How many usable hosts fit in a typical /26 LAN?

- [ ] `30`
- [x] `62`
- [ ] `64`
- [ ] `126`

Six host bits give 64 addresses. Reserve the first and last.
:::

## CIDR block boundaries

### 10.4.37.9/20

<!-- quick: 255.255.240.0 -->

| Task | Result |
| --- | --- |
| /20 | `255.255.240.0` |
| Third octet step | `256 - 240 = 16` |
| 16 x 2 = 32 | `32 <= 37 < 48` |
| 4096 IPs | `10.4.32.0 - 10.4.47.255` |

### 192.0.2.0/24 -> /26

<!-- quick: 2^(26 - 24) = 4 -->

| Task | Result |
| --- | --- |
| Equal subnets | `2^(26 - 24) = 4` |
| .0 – .63 | `192.0.2.0/26` |
| .64 – .127 | `192.0.2.64/26` |
| .128 – .191 | `192.0.2.128/26` |
| .192 – .255 | `192.0.2.192/26` |

:::quiz subnetting-prefix
Smallest ordinary subnet for 25 hosts?

- [ ] `/24`
- [ ] `/26`
- [x] `/27`
- [ ] `/28`

/27 -> 32 - 2 = 30. /28 -> 16 - 2 = 14.
:::

## Relevant Links

[Subnetting reference](https://www.rfc-editor.org/rfc/rfc4632) · [RFC 3021 · IPv4 /31](https://www.rfc-editor.org/rfc/rfc3021)

- [Ubuntu Commands Cheat Sheet](./linux.md)
- [CompTIA Cheat Sheet](./comptia.md)
- [OpenSSL Cheat Sheet](./openssl.md)
