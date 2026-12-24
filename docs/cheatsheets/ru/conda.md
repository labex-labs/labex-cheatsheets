---
reference: commands
title: "Шпаргалка по Conda: Окружения и пакеты | LabEx"
description: "Создавайте окружения Conda, выбирайте версию Python, устанавливайте пакеты, экспортируйте environment.yml и восстанавливайте ревизии."
pdfUrl: '/cheatsheets/pdf/conda-cheatsheet.pdf'
---

# Шпаргалка по Conda

> [Практика LabEx · Conda](https://labex.io/tutorials/python-python-virtual-environments-633669)
>
> Создавайте окружения Conda, выбирайте версию Python, устанавливайте пакеты, экспортируйте environment.yml и восстанавливайте ревизии.

## Окружения Conda

### Создание и список

<!-- quick: conda create -n demo python=3.12 -->

| Команда | Действие |
| --- | --- |
| `conda --version` | Conda CLI |
| `conda create -n demo python=3.12` | demo + Python 3.12.x |
| `conda env list` | * = активно |
| `conda info` | Платформа и пути |

### Активация и запуск

<!-- quick: conda activate demo -->

| Команда | Действие |
| --- | --- |
| `conda activate demo` | Перейти в demo |
| `python -c "import sys; print(sys.executable)"` | Путь к Python |
| `conda deactivate` | Выйти из окружения |
| `conda run -n demo python -V` | Без активации |

:::quiz conda-run
Как узнать версию Python в demo без смены окружения?

- [ ] `conda activate demo`
- [ ] `conda list -n demo`
- [x] `conda run -n demo python -V`
- [ ] `conda --version`

`conda run -n demo` + `python -V`.
:::

## Пакеты и каналы

### Проверка до установки

<!-- quick: conda install -n demo numpy --dry-run -->

| Команда | Действие |
| --- | --- |
| `conda config --show channels` | Порядок каналов |
| `conda search -c conda-forge numpy` | Включить conda-forge |
| `conda install -n demo numpy --dry-run` | Предпросмотр изменений |

### Установка и обновление

<!-- quick: conda install -n demo numpy pandas -->

| Команда | Действие |
| --- | --- |
| `conda install -n demo numpy pandas` | Установить вместе |
| `conda list -n demo` | Установленные пакеты |
| `conda update -n demo numpy` | Обновить NumPy |
| `conda remove -n demo pandas --dry-run` | Проверить удаление |

:::quiz conda-preview
Как вывести план без установки?

- [ ] `--quiet`
- [x] `--dry-run`
- [ ] `--yes`
- [ ] `--offline`

`conda install -n demo numpy --dry-run`
:::

## Экспорт и воссоздание

### environment.yml

<!-- quick: conda env export -n demo --from-history > environment.yml -->

Для другой ОС начните с явно запрошенных пакетов. Проверьте локальные пути и доступность сборок.

| Команда | Действие |
| --- | --- |
| `conda env export -n demo --from-history > environment.yml` | Запрошенные пакеты |
| `conda env export -n demo > full.yml` | Полный YAML |
| `conda env create -n copy -f environment.yml` | Создать copy |
| `conda env update -n copy -f environment.yml` | Обновить copy |

### Та же платформа

<!-- quick: conda list -n demo --explicit > specs.txt -->

| Команда | Действие |
| --- | --- |
| `conda list -n demo --explicit > specs.txt` | Точные сборки Conda |
| `conda create -n replica --file specs.txt` | Воссоздать набор пакетов |

Явный список включает сборки Conda. Запишите пакеты, установленные только через pip, отдельно.

## История ревизий

### Откат

<!-- quick: conda list -n demo --revisions -->

| Команда | Действие |
| --- | --- |
| `conda list -n demo --revisions` | Узнать номер |
| `conda install -n demo --revision 1 --dry-run` | Проверить ревизию 1 |
| `conda install -n demo --revision 1` | Восстановить при наличии |

:::quiz conda-share
Как исключить автоматически выбранные зависимости?

- [ ] `--explicit`
- [ ] `--offline`
- [ ] `--revisions`
- [x] `--from-history`

Берутся явные запросы из истории.
:::

## Полезные ссылки

[Conda справочник](https://docs.conda.io/projects/conda/en/stable/user-guide/tasks/manage-environments.html)

- [Шпаргалка по Python](./python.md)
- [Шпаргалка по Data Science](./datascience.md)
- [Шпаргалка по NumPy](./numpy.md)
