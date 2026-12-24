---
reference: commands
title: "Conda 치트 시트 · 환경과 패키지 | LabEx"
description: "Conda 환경 생성과 활성화, Python 버전 지정, 패키지 설치, environment.yml 내보내기와 이전 버전 복원을 확인하세요."
pdfUrl: '/cheatsheets/pdf/conda-cheatsheet.pdf'
---

# Conda 치트 시트

> [LabEx 실습 · Conda](https://labex.io/tutorials/python-python-virtual-environments-633669)
>
> Conda 환경 생성과 활성화, Python 버전 지정, 패키지 설치, environment.yml 내보내기와 이전 버전 복원을 확인하세요.

## Conda 환경

### 생성과 목록

<!-- quick: conda create -n demo python=3.12 -->

| 명령어 | 작업 |
| --- | --- |
| `conda --version` | Conda CLI |
| `conda create -n demo python=3.12` | demo + Python 3.12.x |
| `conda env list` | * = 활성 |
| `conda info` | 플랫폼과 경로 |

### 활성화와 실행

<!-- quick: conda activate demo -->

| 명령어 | 작업 |
| --- | --- |
| `conda activate demo` | demo로 전환 |
| `python -c "import sys; print(sys.executable)"` | Python 경로 |
| `conda deactivate` | 현재 환경 종료 |
| `conda run -n demo python -V` | 활성화 없이 실행 |

:::quiz conda-run
환경을 전환하지 않고 demo의 Python 버전을 보려면?

- [ ] `conda activate demo`
- [ ] `conda list -n demo`
- [x] `conda run -n demo python -V`
- [ ] `conda --version`

`conda run -n demo` + `python -V`.
:::

## 패키지와 채널

### 설치 전 확인

<!-- quick: conda install -n demo numpy --dry-run -->

| 명령어 | 작업 |
| --- | --- |
| `conda config --show channels` | 채널 순서 |
| `conda search -c conda-forge numpy` | conda-forge 포함 |
| `conda install -n demo numpy --dry-run` | 변경 미리 보기 |

### 설치와 업데이트

<!-- quick: conda install -n demo numpy pandas -->

| 명령어 | 작업 |
| --- | --- |
| `conda install -n demo numpy pandas` | 함께 설치 |
| `conda list -n demo` | 설치된 패키지 |
| `conda update -n demo numpy` | NumPy 업데이트 |
| `conda remove -n demo pandas --dry-run` | 삭제 미리 보기 |

:::quiz conda-preview
설치 계획만 보려면?

- [ ] `--quiet`
- [x] `--dry-run`
- [ ] `--yes`
- [ ] `--offline`

`conda install -n demo numpy --dry-run`
:::

## 내보내기와 재생성

### environment.yml

<!-- quick: conda env export -n demo --from-history > environment.yml -->

다른 OS에는 직접 요청한 패키지부터 사용하세요. 공유 전에 로컬 경로와 빌드를 확인하세요.

| 명령어 | 작업 |
| --- | --- |
| `conda env export -n demo --from-history > environment.yml` | 직접 지정한 패키지 |
| `conda env export -n demo > full.yml` | 전체 YAML |
| `conda env create -n copy -f environment.yml` | copy 생성 |
| `conda env update -n copy -f environment.yml` | copy 업데이트 |

### 동일 플랫폼

<!-- quick: conda list -n demo --explicit > specs.txt -->

| 명령어 | 작업 |
| --- | --- |
| `conda list -n demo --explicit > specs.txt` | 정확한 Conda 빌드 |
| `conda create -n replica --file specs.txt` | 패키지 재생성 |

명시적 목록은 Conda 빌드용입니다. pip로만 설치한 패키지는 따로 기록하세요.

## 변경 이력

### 롤백

<!-- quick: conda list -n demo --revisions -->

| 명령어 | 작업 |
| --- | --- |
| `conda list -n demo --revisions` | 이력 번호 찾기 |
| `conda install -n demo --revision 1 --dry-run` | 이력 1 미리 보기 |
| `conda install -n demo --revision 1` | 목록에 있으면 복원 |

:::quiz conda-share
자동으로 결정된 의존성을 제외하려면?

- [ ] `--explicit`
- [ ] `--offline`
- [ ] `--revisions`
- [x] `--from-history`

기록에서 직접 지정한 항목을 가져옵니다.
:::

## 관련 링크

[Conda 참조](https://docs.conda.io/projects/conda/en/stable/user-guide/tasks/manage-environments.html)

- [Python 치트 시트](./python.md)
- [데이터 과학 치트 시트](./datascience.md)
- [NumPy 치트 시트](./numpy.md)
