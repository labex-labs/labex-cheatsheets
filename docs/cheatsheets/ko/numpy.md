---
reference: syntax
title: 'NumPy 치트 시트 | LabEx'
description: '이 포괄적인 치트 시트로 NumPy 수치 계산을 배우세요. 배열, 선형 대수, 수학 연산, 브로드캐스팅 및 Python 과학 컴퓨팅을 위한 빠른 참조.'
pdfUrl: '/cheatsheets/pdf/numpy-cheatsheet.pdf'
---

# NumPy 치트 시트

> [핸즈온 실습으로 NumPy 배우기](https://labex.io/ko/learn/numpy)
>
> 핸즈온 실습과 실제 시나리오를 통해 NumPy 수치 계산을 학습하세요. LabEx 는 필수 배열 연산, 수학 함수, 선형 대수 및 성능 최적화를 다루는 포괄적인 NumPy 과정을 제공합니다. 데이터 과학 워크플로우를 위한 효율적인 수치 계산 및 배열 조작을 마스터하세요.

## 배열 생성 및 초기화

### 리스트로부터: `np.array()`

<!-- quick: np.array([1, 2, 3]) -->

| 작업 | 구문 |
| --- | --- |
| 리스트로부터 1D 배열 생성 | `arr = np.array([1, 2, 3, 4])` |
| 중첩 리스트로부터 2D 배열 생성 | `arr2d = np.array([[1, 2], [3, 4]])` |
| 데이터 타입 지정 | `arr = np.array([1, 2, 3], dtype=float)` |
| 문자열 배열 | `arr_str = np.array(['a', 'b', 'c'])` |

```python
import numpy as np

# 리스트로부터 1D 배열 생성
arr = np.array([1, 2, 3, 4])
# 중첩 리스트로부터 2D 배열 생성
arr2d = np.array([[1, 2], [3, 4]])
# 데이터 타입 지정
arr = np.array([1, 2, 3], dtype=float)
# 문자열 배열
arr_str = np.array(['a', 'b', 'c'])
```

:::quiz numpy-array-1
NumPy 배열이 Python 리스트보다 갖는 주요 장점은 무엇입니까?

- [ ] 문자열을 저장할 수 있다
- [ ] 생성하기가 더 쉽다
- [x] 수치 연산에 대해 더 빠르고 메모리 효율적이다
- [ ] 혼합된 데이터 타입을 저장할 수 있다

NumPy 배열은 수치 계산에 최적화되어 있어, 특히 대규모 데이터셋 및 수학적 연산에서 Python 리스트보다 더 빠른 연산과 효율적인 메모리 사용을 제공합니다.
:::

### 0 과 1 로 채우기: `np.zeros()` / `np.ones()`

<!-- quick: np.zeros((2, 3)) -->

| 작업 | 구문 |
| --- | --- |
| 1 로 채워진 배열 | `ones = np.ones((2, 3))` |
| 데이터 타입 지정 | `zeros_int = np.zeros(5, dtype=int)` |

```python
# 0 으로 채워진 배열
zeros = np.zeros(5)  # 1D
zeros2d = np.zeros((3, 4))  # 2D
# 1 로 채워진 배열
ones = np.ones((2, 3))
# 데이터 타입 지정
zeros_int = np.zeros(5, dtype=int)
```

### 항등 행렬: `np.eye()` / `np.identity()`

| 작업 | 구문 |
| --- | --- |
| 3x3 항등 행렬 | `identity = np.eye(3)` |
| 대체 방법 | `identity2 = np.identity(4)` |

### 범위 배열: `np.arange()` / `np.linspace()`

<!-- quick: np.arange(0, 10, 2) -->

| 작업 | 구문 |
| --- | --- |
| 균일하게 간격이 지정된 값 | `arr = np.linspace(0, 1, 5)  # 0 부터 1 까지 5 개의 값` |
| 끝점 포함 | `arr = np.linspace(0, 10, 11)` |

```python
# Python range 와 유사
arr = np.arange(10)  # 0 부터 9 까지
arr = np.arange(2, 10, 2)  # 2, 4, 6, 8
# 균일하게 간격이 지정된 값
arr = np.linspace(0, 1, 5)  # 0 부터 1 까지 5 개의 값
# 끝점 포함
arr = np.linspace(0, 10, 11)
```

### 랜덤 배열: `np.random`

| 작업 | 구문 |
| --- | --- |
| 0 과 1 사이의 랜덤 값 | `rand = np.random.random((2, 3))` |
| 랜덤 정수 | `rand_int = np.random.randint(0, 10, size=(3, 3))` |
| 정규 분포 | `normal = np.random.normal(0, 1, size=5)` |
| 재현성을 위한 랜덤 시드 설정 | `np.random.seed(42)` |

### 특수 배열: `np.full()` / `np.empty()`

| 작업 | 구문 |
| --- | --- |
| 특정 값으로 채우기 | `full_arr = np.full((2, 3), 7)` |
| 빈 배열 (초기화되지 않음) | `empty_arr = np.empty((2, 2))` |
| 기존 배열 모양과 동일하게 | `like_arr = np.zeros_like(arr)` |

## 배열 속성 및 구조

### 기본 속성: `shape` / `size` / `ndim`

| 작업 | 구문 |
| --- | --- |
| 배열 차원 (튜플) | `arr.shape` |
| 요소의 총 개수 | `arr.size` |
| 차원 수 | `arr.ndim` |
| 요소의 데이터 타입 | `arr.dtype` |
| 각 요소의 바이트 크기 | `arr.itemsize` |

### 배열 정보: 메모리 사용량

| 작업 | 구문 |
| --- | --- |
| 바이트 단위 메모리 사용량 | `arr.nbytes` |
| 배열 정보 (디버깅용) | `arr.flags` |
| 배열이 데이터를 소유하는지 확인 | `arr.owndata` |
| (배열이 뷰인 경우) 기본 객체 | `arr.base` |

### 데이터 타입: `astype()`

| 작업 | 구문 |
| --- | --- |
| 다른 데이터 타입 간에 효율적으로 변환합니다. | `arr.astype(np.float64)` |

```python
# 다른 타입으로 변환
arr.astype(float)
arr.astype(int)
arr.astype(str)
# 더 구체적인 타입
arr.astype(np.float32)
arr.astype(np.int16)
```

## 배열 인덱싱 및 슬라이싱

### 기본 인덱싱: `arr[index]`

| 작업 | 구문 |
| --- | --- |
| 개별 요소와 슬라이스에 접근합니다. | `arr[1:4]` |

```python
# 단일 요소
arr[0]  # 첫 번째 요소
arr[-1]  # 마지막 요소
# 2D 배열 인덱싱
arr2d[0, 1]  # 0 행, 1 열
arr2d[1]  # 전체 1 행
# 슬라이싱
arr[1:4]  # 1 번째부터 3 번째 요소까지
arr[::2]  # 두 번째 요소마다
arr[::-1]  # 배열 역순
```

### 불리언 인덱싱: `arr[condition]`

<!-- quick: a[a > 0] -->

| 작업 | 구문 |
| --- | --- |
| 조건을 기반으로 배열을 필터링합니다. | `a[a > 0]` |

```python
# 간단한 조건
arr[arr > 5]
# 다중 조건
arr[(arr > 2) & (arr < 8)]
arr[(arr < 2) | (arr > 8)]
# 불리언 배열
mask = arr > 3
filtered = arr[mask]
```

:::quiz numpy-boolean-1
불리언 인덱싱 `arr[arr > 5]`는 무엇을 반환합니까?

- [ ] 불리언 배열
- [ ] 원본 배열
- [x] 5 보다 큰 요소만 포함하는 배열
- [ ] 오류

불리언 인덱싱은 조건을 필터링하여 조건이 참인 요소만 반환합니다. `arr[arr > 5]`는 5 보다 큰 값만 포함하는 새 배열을 반환합니다.
:::

### 고급 인덱싱: Fancy Indexing

| 작업 | 구문 |
| --- | --- |
| 2D 팬시 인덱싱 | `arr2d[[0, 1], [1, 2]]  # (0,1) 및 (1,2) 요소` |
| 슬라이싱과 결합 | `arr2d[1:, [0, 2]]` |

```python
# 인덱스 배열로 인덱싱
indices = [0, 2, 4]
arr[indices]
# 2D 팬시 인덱싱
arr2d[[0, 1], [1, 2]]  # (0,1) 및 (1,2) 요소
# 슬라이싱과 결합
arr2d[1:, [0, 2]]
```

### Where 함수: `np.where()`

| 작업 | 구문 |
| --- | --- |
| 조건이 참인 인덱스 찾기 | `indices = np.where(arr > 5)` |
| 조건부 대체 | `result = np.where(arr > 5, arr, 0)  # 5 보다 큰 값은 0 으로 대체` |
| 다중 조건 | `result = np.where(arr > 5, 'high', 'low')` |

## 배열 조작 및 재구성

### 재구성: `reshape()` / `resize()` / `flatten()`

<!-- quick: np.arange(6).reshape(2, 3) -->

| 작업 | 구문 |
| --- | --- |
| 데이터를 보존하면서 배열 차원을 변경합니다. | `np.arange(6).reshape(2, 3)` |

```python
# 재구성 (가능하면 뷰 생성)
arr.reshape(2, 3)
arr.reshape(-1, 1)  # -1 은 차원 추론
# 크기 조정 (원본 배열 수정)
arr.resize((2, 3))
# 1D 로 평탄화
arr.flatten()  # 복사본 반환
arr.ravel()  # 가능하면 뷰 반환
```

:::quiz numpy-reshape-1
`arr.reshape(-1, 1)`에서 `-1` 은 무엇을 의미합니까?

- [ ] 오류를 생성한다
- [x] 배열 크기에 따라 차원을 자동으로 추론한다
- [ ] 1D 배열을 생성한다
- [ ] 배열을 역순으로 만든다

재구성에서 `-1` 을 사용하면 NumPy 에게 배열의 총 크기와 지정된 다른 차원을 기반으로 해당 차원을 자동으로 계산하도록 지시합니다. 이는 하나의 차원은 알지만 다른 차원은 NumPy 가 알아내도록 할 때 유용합니다.
:::

:::quiz numpy-reshape-1
`arr.reshape(-1, 1)`에서 `-1` 은 무엇을 의미합니까?

- [ ] 오류를 생성한다
- [x] NumPy 가 차원을 자동으로 추론한다
- [ ] 해당 차원을 제거한다
- [ ] 차원을 1 로 설정한다

재구성에서 `-1` 을 사용하면 NumPy 에게 배열의 총 크기와 지정된 다른 차원을 기반으로 해당 차원을 자동으로 계산하도록 지시합니다. 이는 하나의 차원은 알지만 다른 차원은 NumPy 가 알아내도록 할 때 유용합니다.
:::

### 전치: `T` / `transpose()`

| 작업 | 구문 |
| --- | --- |
| 간단한 전치 | `arr2d.T` |
| 고차원용 | `arr3d.transpose(2, 0, 1)` |

```python
# 간단한 전치
arr2d.T
# 축 지정 전치
arr.transpose()
np.transpose(arr)
# 고차원용
arr3d.transpose(2, 0, 1)
```

### 요소 추가/제거

| 작업 | 구문 |
| --- | --- |
| 요소 추가 | `np.append(arr, [4, 5])` |
| 특정 위치에 삽입 | `np.insert(arr, 1, 99)` |
| 요소 삭제 | `np.delete(arr, [1, 3])` |

```python
# 요소 추가
np.append(arr, [4, 5])
# 특정 위치에 삽입
np.insert(arr, 1, 99)
# 요소 삭제
np.delete(arr, [1, 3])
# 요소 반복
np.repeat(arr, 3)
np.tile(arr, 2)
```

### 배열 결합: `concatenate()` / `stack()`

| 작업 | 구문 |
| --- | --- |
| 여러 배열을 함께 연결합니다. | `np.concatenate([a, b], axis=0)` |

```python
# 기존 축을 따라 연결
np.concatenate([arr1, arr2])
np.concatenate([arr1, arr2], axis=1)
# 배열 스택 (새로운 축 생성)
np.vstack([arr1, arr2])  # 수직으로
np.hstack([arr1, arr2])  # 수평으로
np.dstack([arr1, arr2])  # 깊이 방향으로
```

## 수학 연산

### 기본 산술: `+`, `-`, `*`, `/`

| 작업 | 구문 |
| --- | --- |
| 배열에 대한 요소별 산술 연산. | `np.add(a, b)` |

```python
# 요소별 연산
arr1 + arr2
arr1 - arr2
arr1 * arr2  # 요소별 곱셈
arr1 / arr2
arr1 ** 2  # 제곱
arr1 % 3  # 모듈로 연산
```

### 범용 함수 (ufuncs)

| 작업 | 구문 |
| --- | --- |
| 수학 함수를 요소별로 적용합니다. | `np.sqrt(arr)` |

```python
# 삼각 함수
np.sin(arr)
np.cos(arr)
np.tan(arr)
# 지수 및 로그
np.exp(arr)
np.log(arr)
np.log10(arr)
# 제곱근 및 거듭제곱
np.sqrt(arr)
np.power(arr, 3)
```

### 집계 함수

<!-- quick: np.mean(a, axis=0) -->

| 작업 | 구문 |
| --- | --- |
| 배열 차원에 걸쳐 요약 통계를 계산합니다. | `np.mean(a, axis=0)` |

```python
# 기본 통계
np.sum(arr)
np.mean(arr)
np.std(arr)  # 표준 편차
np.var(arr)  # 분산
np.min(arr)
np.max(arr)
# 특정 축을 따라
np.sum(arr2d, axis=0)  # 행을 따라 합계
np.mean(arr2d, axis=1)  # 열을 따라 평균
```

### 비교 연산

| 작업 | 구문 |
| --- | --- |
| 불리언 배열을 반환하는 요소별 비교. | `np.equal(a, b)` |

```python
# 비교 연산자
arr > 5
arr == 3
arr != 0
# 배열 비교
np.array_equal(arr1, arr2)
np.allclose(arr1, arr2)  # 허용 오차 내에서
# Any/all 연산
np.any(arr > 5)
np.all(arr > 0)
```

## 선형 대수

### 행렬 연산: `np.dot()` / `@`

| 작업 | 구문 |
| --- | --- |
| 요소별 곱셈 | `A * B` |
| 행렬 거듭제곱 | `np.linalg.matrix_power(A, 3)` |

```python
# 행렬 곱셈
np.dot(A, B)
A @ B  # Python 3.5+ 연산자
# 요소별 곱셈
A * B
# 행렬 거듭제곱
np.linalg.matrix_power(A, 3)
```

### 분해: `np.linalg`

| 작업 | 구문 |
| --- | --- |
| 고윳값 및 고유벡터 | `eigenvals, eigenvecs = np.linalg.eig(A)` |
| 특이값 분해 | `U, s, Vt = np.linalg.svd(A)` |
| QR 분해 | `Q, R = np.linalg.qr(A)` |

### 행렬 속성

| 작업 | 구문 |
| --- | --- |
| 행렬식 | `np.linalg.det(A)` |
| 행렬 역행렬 | `np.linalg.inv(A)` |
| 유사 역행렬 | `np.linalg.pinv(A)` |
| 행렬 랭크 | `np.linalg.matrix_rank(A)` |
| 트레이스 (대각선 합) | `np.trace(A)` |

### 선형 시스템 풀기: `np.linalg.solve()`

| 작업 | 구문 |
| --- | --- |
| 최소 제곱 해 | `x = np.linalg.lstsq(A, b, rcond=None)[0]` |

```python
# Ax = b 풀기
x = np.linalg.solve(A, b)
# 최소 제곱 해
x = np.linalg.lstsq(A, b, rcond=None)[0]
```

## 배열 입출력

### NumPy 바이너리: `np.save()` / `np.load()`

| 작업 | 구문 |
| --- | --- |
| 단일 배열 저장 | `np.save('array.npy', arr)` |
| 배열 로드 | `loaded_arr = np.load('array.npy')` |
| 다중 배열 저장 | `np.savez('arrays.npz', a=arr1, b=arr2)` |

```python
# 단일 배열 저장
np.save('array.npy', arr)
# 배열 로드
loaded_arr = np.load('array.npy')
# 다중 배열 저장
np.savez('arrays.npz', a=arr1, b=arr2)
# 다중 배열 로드
data = np.load('arrays.npz')
arr1_loaded = data['a']
```

### 텍스트 파일: `np.loadtxt()` / `np.savetxt()`

| 작업 | 구문 |
| --- | --- |
| CSV/텍스트 파일에서 로드 | `arr = np.loadtxt('data.csv', delimiter=',')` |
| 헤더 행 건너뛰기 | `arr = np.loadtxt('data.csv', delimiter=',', skiprows=1)` |
| 텍스트 파일에 저장 | `np.savetxt('output.csv', arr, delimiter=',', fmt='%.2f')` |

### 구조화된 데이터용 CSV: `np.genfromtxt()`

| 작업 | 구문 |
| --- | --- |
| 누락된 값 처리 | `arr = np.genfromtxt('data.csv', delimiter=',', missing_values='N/A', filling_values=0)` |
| 이름 붙여진 열 | `data = np.genfromtxt('data.csv', delimiter=',', names=True, dtype=None)` |

### 메모리 매핑: `np.memmap()`

| 작업 | 구문 |
| --- | --- |
| 메모리 매핑된 배열 생성 | `mmap_arr = np.memmap('large_array.dat', dtype='float32', mode='w+', shape=(1000000,))` |
| 디스크에 저장된 것처럼 일반 배열처럼 접근 | `mmap_arr[0:10] = np.random.random(10)` |

## 성능 및 브로드캐스팅

### 브로드캐스팅 규칙

| 작업 | 구문 |
| --- | --- |
| 서로 다른 모양의 배열에 대해 NumPy 가 연산을 처리하는 방식을 이해합니다. | `arr + np.array([1, 2, 3])` |

```python
# 브로드캐스팅 예시
arr1 = np.array([[1, 2, 3]])  # 모양 (1, 3)
arr2 = np.array([[1], [2]])   # 모양 (2, 1)
result = arr1 + arr2          # 모양 (2, 3)
# 스칼라 브로드캐스팅
arr + 5  # 모든 요소에 5 를 더함
arr * 2  # 모든 요소를 2 로 곱함
```

### 벡터화된 연산

| 작업 | 구문 |
| --- | --- |
| Python 루프 대신 NumPy 의 내장 함수를 사용합니다. | `arr * 2` |

```python
# 루프 대신 벡터화된 연산 사용
# 나쁨: for 루프
result = []
for x in arr:
    result.append(x ** 2)
# 좋음: 벡터화됨
result = arr ** 2
# 사용자 정의 벡터화 함수
def custom_func(x):
    return x ** 2 + 2 * x + 1
vec_func = np.vectorize(custom_func)
result = vec_func(arr)
```

### 메모리 최적화

| 작업 | 구문 |
| --- | --- |
| 대규모 배열에 대한 효율적인 메모리 사용 기술. | `arr.astype(np.float32)` |

```python
# 적절한 데이터 타입 사용
arr_int8 = arr.astype(np.int8)  # 요소당 1 바이트
arr_float32 = arr.astype(np.float32)  # float64 에 비해 4 바이트 대 8 바이트
# 뷰 대 복사본
view = arr[::2]  # 뷰 생성 (메모리 공유)
copy = arr[::2].copy()  # 복사본 생성 (새 메모리)
# 배열이 뷰인지 복사본인지 확인
view.base is arr  # 뷰인 경우 True
```

### 성능 팁

| 작업 | 구문 |
| --- | --- |
| 빠른 NumPy 코드를 위한 모범 사례. | `np.sum(arr, axis=0)` |

```python
# 가능한 경우 인플레이스 연산 사용
arr += 5  # arr = arr + 5 대신
np.add(arr, 5, out=arr)  # 명시적 인플레이스
# 배열 생성을 최소화
# 나쁨: 중간 배열 생성
result = ((arr + 1) * 2) ** 2
# 더 좋음: 가능한 경우 복합 연산 사용
```

## 난수 생성

### 기본 난수: `np.random`

| 작업 | 구문 |
| --- | --- |
| 랜덤 실수 [0, 1) | `np.random.random(5)` |
| 랜덤 정수 | `np.random.randint(0, 10, size=5)` |
| 정규 분포 | `np.random.normal(mu=0, sigma=1, size=5)` |
| 균등 분포 | `np.random.uniform(-1, 1, size=5)` |

### 샘플링: `choice()` / `shuffle()`

| 작업 | 구문 |
| --- | --- |
| 배열에서 랜덤 선택 | `np.random.choice(arr, size=3)` |
| 비복원 추출 | `np.random.choice(arr, size=3, replace=False)` |
| 배열을 인플레이스로 섞기 | `np.random.shuffle(arr)` |
| 랜덤 순열 | `np.random.permutation(arr)` |

### 시드 및 생성기

| 작업 | 구문 |
| --- | --- |
| 재현성을 위해 무작위성을 제어합니다. | `rng = np.random.default_rng(42)` |

```python
# 재현성을 위한 시드 설정
np.random.seed(42)
# 최신 접근 방식: 생성기
rng = np.random.default_rng(42)
rng.random(5)
rng.integers(0, 10, size=5)
rng.normal(0, 1, size=5)
```

## 통계 함수

### 기술 통계

| 작업 | 구문 |
| --- | --- |
| 중심 경향 및 퍼짐에 대한 기본 통계 측정값. | `np.mean(arr)` |

```python
# 중심 경향
np.mean(arr)
np.median(arr)
# 퍼짐 측정값
np.std(arr)  # 표준 편차
np.var(arr)  # 분산
np.ptp(arr)  # 범위 (max - min)
# 백분위수
np.percentile(arr, [25, 50, 75])
np.quantile(arr, [0.25, 0.5, 0.75])
```

### 상관 관계 및 공분산

| 작업 | 구문 |
| --- | --- |
| 상관 계수 | `np.corrcoef(x, y)` |
| 공분산 | `np.cov(x, y)` |
| 상호 상관 관계 | `np.correlate(x, y, mode='full')` |

### 히스토그램 및 비닝

| 작업 | 구문 |
| --- | --- |
| 히스토그램 | `counts, bins = np.histogram(arr, bins=10)` |
| 2D 히스토그램 | `H, xedges, yedges = np.histogram2d(x, y, bins=10)` |
| 이산화 (비인덱스 할당) | `bin_indices = np.digitize(arr, bins)` |

### 특수 통계 함수

| 작업 | 구문 |
| --- | --- |
| 가중 통계 | `np.average(arr, weights=weights)` |
| 고유 값 및 개수 | `unique_vals, counts = np.unique(arr, return_counts=True)` |
| Bincount (정수 배열용) | `np.bincount(int_arr)` |

## NumPy 설치 및 설정

### Pip: `pip install numpy`

| 작업 | 구문 |
| --- | --- |
| NumPy 설치 | `pip install numpy` |
| 최신 버전으로 업그레이드 | `pip install numpy --upgrade` |
| 특정 버전 설치 | `pip install numpy==1.21.0` |
| 패키지 정보 표시 | `pip show numpy` |

### Conda: `conda install numpy`

| 작업 | 구문 |
| --- | --- |
| 현재 환경에 NumPy 설치 | `conda install numpy` |
| NumPy 업데이트 | `conda update numpy` |
| conda-forge에서 설치 | `conda install -c conda-forge numpy` |
| 환경 생성 및 NumPy 설치 | `conda create -n myenv numpy` |

### 설치 확인 및 가져오기

| 작업 | 구문 |
| --- | --- |
| 표준 가져오기 | `import numpy as np` |
| 버전 확인 | `print(np.__version__)` |
| 빌드 정보 표시 | `np.show_config()` |
| 출력 옵션 설정 | `np.set_printoptions(precision=2, suppress=True)` |

## 고급 기능

### 구조화된 배열

| 작업 | 구문 |
| --- | --- |
| 구조화된 데이터 타입 정의 | `dt = np.dtype([('name', 'U10'), ('age', 'i4'), ('weight', 'f4')])` |
| 구조화된 배열 생성 | `people = np.array([('Alice', 25, 55.0), ('Bob', 30, 70.5)], dtype=dt)` |

```python
# 구조화된 데이터 타입 정의
dt = np.dtype([('name', 'U10'), ('age', 'i4'), ('weight', 'f4')])
# 구조화된 배열 생성
people = np.array([('Alice', 25, 55.0), ('Bob', 30, 70.5)], dtype=dt)
# 필드 접근
people['name']
people['age']
```

### 마스크 배열: `np.ma`

| 작업 | 구문 |
| --- | --- |
| 마스크 배열 생성 | `masked_arr = np.ma.array([1, 2, 3, 4, 5], mask=[0, 0, 1, 0, 0])` |
| 마스크된 값 무시 연산 | `np.ma.mean(masked_arr)` |
| 마스크된 값 채우기 | `filled = masked_arr.filled(0)` |

### 다항식: `np.poly1d`

| 작업 | 구문 |
| --- | --- |
| 다항식 생성 (내림차순 계수) | `p = np.poly1d([1, -2, 1])  # x² - 2x + 1` |
| 다항식 평가 | `p(5)  # x=5 에서 평가` |
| 근 찾기 | `np.roots([1, -2, 1])` |
| 다항식 피팅 | `coeff = np.polyfit(x, y, degree=2)` |

### 고속 푸리에 변환: `np.fft`

| 작업 | 구문 |
| --- | --- |
| 1D FFT | `fft_result = np.fft.fft(signal)` |
| 주파수 | `freqs = np.fft.fftfreq(len(signal))` |
| 역 FFT | `reconstructed = np.fft.ifft(fft_result)` |
| 이미지용 2D FFT | `fft2d = np.fft.fft2(image)` |

## 관련 링크

- [Python 치트 시트](./python.md)
- [Pandas 치트 시트](./pandas.md)
- [Matplotlib 치트 시트](./matplotlib.md)
- [scikit-learn 치트 시트](./sklearn.md)
- [데이터 과학 치트 시트](./datascience.md)
