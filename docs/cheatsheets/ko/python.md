---
reference: syntax
title: '파이썬 치트 시트 | LabEx'
description: '이 포괄적인 치트 시트로 파이썬 프로그래밍을 배우세요. 파이썬 구문, 데이터 구조, 함수, 클래스, 라이브러리 및 파이썬 개발자를 위한 모범 사례에 대한 빠른 참조.'
pdfUrl: '/cheatsheets/pdf/python-cheatsheet.pdf'
---

# Python 치트 시트

> [Python 치트 시트 방문](https://pythoncheatsheet.org/)
>
> 포괄적인 Python 참조 자료, 구문 예제 및 자세한 문서는 [pythoncheatsheet.org](https://pythoncheatsheet.org/)를 방문하십시오. 이 독립적인 사이트는 Python 개발자를 위한 필수 명령, 개념 및 모범 사례를 다루는 광범위한 Python 치트 시트를 제공합니다.

## Python 기초

### 값과 컬렉션

| 작업 | 구문 |
| --- | --- |
| 정수 | `age = 25` |
| 문자열 | `name = "Alice"` |
| 리스트 | `items = [1, 2, 3]` |
| 딕셔너리 | `user = {"name": "Alice"}` |

### 기본 연산

| 작업 | 구문 |
| --- | --- |
| 항목 수 | `len(items)` |
| 첫 항목 | `items[0]` |
| 마지막 항목 | `items[-1]` |
| 슬라이싱 | `items[:2]` |
| 항목 추가 | `items.append(4)` |
| 키로 조회 | `user.get("name")` |
| 값 순회 | `for x in items: print(x)` |
| 양수 필터링 | `[x for x in items if x > 0]` |

### 함수

| 작업 | 구문 |
| --- | --- |
| 함수 정의 | `def square(x): return x * x` |
| 함수 호출 | `square(4)` |
| 익명 함수 | `lambda x: x * x` |
| 길이순 정렬 | `sorted(names, key=len)` |

## 관련 링크

- [Pandas 치트 시트](./pandas.md)
- [JavaScript 치트 시트](./javascript.md)
- [Git 치트 시트](./git.md)
- [Linux 치트 시트](./linux.md)
- [Shell 치트 시트](./shell.md)
- [웹 개발 치트 시트](./web-development.md)
- [데이터 과학 치트 시트](./datascience.md)
- [Docker 치트 시트](./docker.md)
- [정규 표현식 치트 시트](./regex.md)
