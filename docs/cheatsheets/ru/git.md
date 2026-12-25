---
reference: commands
title: 'Шпаргалка по командам Git | LabEx'
description: 'Проверьте изменения перед коммитом, сравните ветки и просмотрите историю. Уберите файл из индекса, сохранив правки в рабочем каталоге.'
pdfUrl: '/cheatsheets/pdf/git-cheatsheet.pdf'
---

# Шпаргалка по командам Git

> [Практикуйте команды Git в лабораториях](https://labex.io/ru/learn/git)
>
> Используйте эту шпаргалку по командам Git как быстрый справочник для ежедневного контроля версий. Она охватывает настройку репозитория, staging, коммиты, ветки, слияния, rebase, remotes, stash, просмотр истории, команды отмены и совместную работу в GitHub.

## Настройка и Конфигурация Репозитория

### Инициализация Репозитория: `git init`

| Команда | Действие |
| --- | --- |
| `git init` | Инициализировать новый репозиторий |
| `git init project-name` | Инициализировать в новом каталоге |
| `git init --bare` | Инициализировать "голый" репозиторий (без рабочей директории) |
| `git init --template=path` | Использовать пользовательский каталог шаблонов |

### Клонирование Репозитория: `git clone`

| Команда | Действие |
| --- | --- |
| `git clone https://github.com/user/repo.git` | Клонировать через HTTPS |
| `git clone git@github.com:user/repo.git` | Клонировать через SSH |
| `git clone repo.git local-name` | Клонировать с пользовательским именем |
| `git clone --depth 1 repo.git` | Неполное клонирование (только последний коммит) |

### Глобальная Конфигурация: `git config`

| Команда | Действие |
| --- | --- |
| `git config --global user.name "Your Name"` | Имя автора |
| `git config --global user.email "your.email@example.com"` | Почта автора |
| `git config --global init.defaultBranch main` | Основная ветка |
| `git config --list` | Просмотреть все настройки конфигурации |

### Локальная Конфигурация: `git config --local`

| Команда | Действие |
| --- | --- |
| `git config user.name "Project Name"` | Установить только для текущего репозитория |
| `git config user.email "project@example.com"` | Электронная почта для проекта |

### Управление Удаленными Репозиториями: `git remote`

| Команда | Действие |
| --- | --- |
| `git remote add origin https://github.com/user/repo.git` | Добавить удаленный репозиторий |
| `git remote -v` | Вывести список всех удаленных репозиториев с URL |
| `git remote show origin` | Показать подробную информацию об удаленном репозитории |
| `git remote rename origin upstream` | Переименовать удаленный репозиторий |
| `git remote remove upstream` | Удалить удаленный репозиторий |

### Хранение Учетных Данных: `git config credential`

| Команда | Действие |
| --- | --- |
| `git config --global credential.helper cache` | Кэшировать на 15 минут |
| `git config --global credential.helper store` | Хранить открытым текстом |
| `git config --global credential.helper 'cache --timeout=3600'` | Кэшировать на 1 час |

## Информация о Репозитории и Статус

### Проверка Статуса: `git status`

<!-- quick: git status -sb -->

| Команда | Действие |
| --- | --- |
| `git status` | Полная информация о статусе |
| `git status -s` | Короткий формат статуса |
| `git status --porcelain` | Формат, пригодный для машинной обработки |
| `git status --ignored` | Также показывать игнорируемые файлы |

### Просмотр Различий: `git diff`

<!-- quick: git diff -->

| Команда | Действие |
| --- | --- |
| `git diff` | Изменения в рабочей директории по сравнению с областью проиндексированных изменений |
| `git diff --staged` | Изменения в области проиндексированных изменений по сравнению с последним коммитом |
| `git diff HEAD` | Все незафиксированные изменения |
| `git diff file.txt` | Изменения в конкретном файле |

### Просмотр Истории: `git log`

<!-- quick: git log --oneline -10 -->

| Команда | Действие |
| --- | --- |
| `git log` | Полная история коммитов |
| `git log --oneline` | Сжатый однострочный формат |
| `git log -5` | Показать последние 5 коммитов |
| `git log --graph --all` | Визуальный граф ветвей |

## Индексация и Фиксация Изменений

### Индексация Файлов: `git add`

| Команда | Действие |
| --- | --- |
| `git add file.txt` | Индексировать конкретный файл |
| `git add .` | Индексировать все изменения в текущем каталоге |
| `git add -A` | Индексировать все изменения (включая удаления) |
| `git add *.js` | Индексировать все JavaScript файлы |
| `git add -p` | Интерактивная индексация (режим патча) |

### Фиксация Изменений: `git commit`

| Команда | Действие |
| --- | --- |
| `git commit -m "Add user authentication"` | Коммит с сообщением |
| `git commit -a -m "Update docs"` | Индексировать и зафиксировать измененные файлы |
| `git commit --amend` | Изменить последний коммит |
| `git commit --no-edit --amend` | Изменить без изменения сообщения |

:::quiz git-commit-1
Что делает `git commit -m "message"`?

- [x] Создает новый коммит с указанным сообщением
- [ ] Индексирует все изменения в рабочей директории
- [ ] Отправляет изменения в удаленный репозиторий
- [ ] Создает новую ветку

Команда `git commit -m` создает новый коммит с проиндексированными изменениями и сохраняет их в истории репозитория с предоставленным сообщением. Она не отправляет изменения в удаленный репозиторий и не создает ветки.
:::

### Отмена Индексации Файлов: `git reset`

<!-- quick: git restore --staged README.md -->

| Команда | Действие |
| --- | --- |
| `git reset file.txt` | Отменить индексацию конкретного файла |
| `git reset` | Отменить индексацию всех файлов |
| `git reset --soft HEAD~1` | Отменить последний коммит, сохранив изменения проиндексированными |
| `git reset --hard HEAD~1` | Отменить последний коммит, отбросив изменения |

### Отбрасывание Изменений: `git checkout` / `git restore`

| Команда | Действие |
| --- | --- |
| `git checkout -- file.txt` | Отбросить изменения в файле (старый синтаксис) |
| `git restore file.txt` | Отбросить изменения в файле (новый синтаксис) |
| `git restore --staged file.txt` | Отменить индексацию файла (новый синтаксис) |
| `git checkout .` | Отбросить все незафиксированные изменения |

## Операции с Ветками

### Список Ветвей: `git branch`

<!-- quick: git branch -a -->

| Команда | Действие |
| --- | --- |
| `git branch` | Вывести список локальных веток |
| `git branch -a` | Вывести список всех веток (локальных и удаленных) |
| `git branch -r` | Вывести список только удаленных веток |
| `git branch -v` | Показать последний коммит в каждой ветке |

### Создание и Переключение: `git checkout` / `git switch`

<!-- quick: git switch -c feature/login -->

| Команда | Действие |
| --- | --- |
| `git checkout -b feature-branch` | Создать новую ветку и переключиться на нее |
| `git switch -c feature-branch` | Создать и переключиться (новый синтаксис) |
| `git checkout main` | Переключиться на существующую ветку |
| `git switch main` | Переключиться на существующую ветку (новый синтаксис) |

:::quiz git-branch-1
Что делает `git checkout -b feature-branch`?

- [ ] Удаляет ветку feature-branch
- [x] Создает новую ветку с именем feature-branch и переключается на нее
- [ ] Объединяет feature-branch с текущей веткой
- [ ] Показывает историю коммитов feature-branch

Флаг `-b` создает новую ветку, а `checkout` переключается на нее. Эта команда объединяет обе операции: создание ветки и немедленное переключение на нее.
:::

### Слияние Ветвей: `git merge`

| Команда | Действие |
| --- | --- |
| `git merge feature-branch` | Объединить feature-branch с текущей веткой |
| `git merge --no-ff feature-branch` | Принудительное слияние с созданием коммита |
| `git merge --squash feature-branch` | Сжать коммиты перед слиянием |

### Удаление Ветвей: `git branch -d`

| Команда | Действие |
| --- | --- |
| `git branch -d feature-branch` | Удалить объединенную ветку |
| `git branch -D feature-branch` | Принудительное удаление необъединенной ветки |
| `git push origin --delete feature-branch` | Удалить удаленную ветку |

## Операции с Удаленным Репозиторием

### Получение Обновлений: `git fetch`

<!-- quick: git fetch origin -->

| Команда | Действие |
| --- | --- |
| `git fetch` | Получить изменения из удаленного репозитория по умолчанию |
| `git fetch origin` | Получить изменения из конкретного удаленного репозитория |
| `git fetch --all` | Получить изменения из всех удаленных репозиториев |
| `git fetch origin main` | Получить конкретную ветку |

### Загрузка Изменений: `git pull`

| Команда | Действие |
| --- | --- |
| `git pull` | Загрузить из отслеживаемой ветки |
| `git pull origin main` | Загрузить из конкретной удаленной ветки |
| `git pull --rebase` | Загрузить с использованием rebase вместо merge |
| `git pull --ff-only` | Только fast-forward, без коммитов слияния |

:::quiz git-pull-1
В чем разница между `git fetch` и `git pull`?

- [ ] Разницы нет; они делают одно и то же
- [ ] git fetch отправляет изменения, git pull загружает изменения
- [x] git fetch загружает изменения без слияния, git pull загружает и объединяет изменения
- [ ] git fetch работает с локальными репозиториями, git pull работает с удаленными

`git fetch` загружает изменения из удаленного репозитория, но не объединяет их с вашей текущей веткой. `git pull` выполняет обе операции: он получает изменения, а затем объединяет их с вашей текущей веткой.
:::

### Отправка Изменений: `git push`

| Команда | Действие |
| --- | --- |
| `git push` | Отправить в отслеживаемую ветку |
| `git push origin main` | Отправить в конкретную удаленную ветку |
| `git push -u origin feature` | Отправить и установить отслеживание (upstream) |
| `git push --force-with-lease` | Принудительная отправка с безопасной проверкой |

:::quiz git-push-1
Что делает `git push -u origin feature`?

- [ ] Удаляет ветку feature из удаленного репозитория
- [ ] Загружает изменения из ветки feature
- [ ] Объединяет ветку feature с main
- [x] Отправляет ветку feature в origin и настраивает отслеживание

Флаг `-u` (или `--set-upstream`) отправляет ветку в удаленный репозиторий и настраивает отслеживание, чтобы будущие команды `git push` и `git pull` знали, какую удаленную ветку использовать.
:::

### Отслеживание Удаленных Ветвей: `git branch --track`

| Команда | Действие |
| --- | --- |
| `git branch --set-upstream-to=origin/main main` | Установить отслеживание |
| `git checkout -b local-branch origin/remote-branch` | Отслеживать удаленную ветку |

## Стейшинг и Временное Хранение

### Стейшинг Изменений: `git stash`

| Команда | Действие |
| --- | --- |
| `git stash` | Стейшинг текущих изменений |
| `git stash save "Work in progress on feature X"` | Стейшинг с сообщением |
| `git stash -u` | Включая неотслеживаемые файлы |
| `git stash --keep-index` | Стейшинг только не проиндексированных изменений |

### Список Стейшей: `git stash list`

<!-- quick: git stash list -->

| Команда | Действие |
| --- | --- |
| `git stash list` | Показать все стейши |
| `git stash show` | Показать изменения в последнем стейше |
| `git stash show stash@{1}` | Показать изменения в конкретном стейше |

### Применение Стейшей: `git stash apply`

| Команда | Действие |
| --- | --- |
| `git stash apply` | Применить последний стейш |
| `git stash apply stash@{1}` | Применить конкретный стейш |
| `git stash pop` | Применить и удалить последний стейш |
| `git stash drop` | Удалить последний стейш |
| `git stash branch new-branch stash@{1}` | Создать ветку из стейша |
| `git stash clear` | Удалить все стейши |

:::quiz git-stash-1
В чем разница между `git stash apply` и `git stash pop`?

- [ ] git stash apply удаляет стейш, git stash pop оставляет его
- [x] git stash apply оставляет стейш, git stash pop удаляет его после применения
- [ ] git stash apply работает с удаленными репозиториями, git stash pop работает локально
- [ ] Разницы нет; они делают одно и то же

`git stash apply` восстанавливает стейшированные изменения, но оставляет стейш в списке. `git stash pop` применяет стейш, а затем удаляет его из списка стейшей, что полезно, когда стейш больше не нужен.
:::

## Анализ Истории и Лога

### Просмотр Истории Коммитов: `git log`

| Команда | Действие |
| --- | --- |
| `git log --oneline --graph --all` | Визуальная история ветвей |
| `git log --author="John Doe"` | Коммиты от конкретного автора |
| `git log --since="2 weeks ago"` | Недавние коммиты |
| `git log --grep="bug fix"` | Поиск по сообщениям коммитов |

### Аннотация и Авторство: `git blame`

| Команда | Действие |
| --- | --- |
| `git blame file.txt` | Показать авторство построчно |
| `git blame -L 10,20 file.txt` | Аннотация конкретных строк |
| `git annotate file.txt` | Альтернатива blame |

### Поиск по Репозиторию: `git grep`

| Команда | Действие |
| --- | --- |
| `git grep "function"` | Поиск текста в отслеживаемых файлах |
| `git grep -n "TODO"` | Поиск с номерами строк |
| `git grep --cached "bug"` | Поиск в проиндексированных файлах |

### Детали Коммита: `git show`

| Команда | Действие |
| --- | --- |
| `git show` | Показать детали последнего коммита |
| `git show HEAD~1` | Показать предыдущий коммит |
| `git show abc123` | Показать конкретный коммит по хешу |
| `git show --stat` | Показать коммит со статистикой по файлам |

## Отмена Изменений и Редактирование Истории

### Отмена Коммитов: `git revert`

| Команда | Действие |
| --- | --- |
| `git revert HEAD` | Отменить последний коммит |
| `git revert abc123` | Отменить конкретный коммит |
| `git revert HEAD~3..HEAD` | Отменить диапазон коммитов |
| `git revert --no-commit abc123` | Отменить без автоматического создания коммита |

### Сброс Истории: `git reset`

| Команда | Действие |
| --- | --- |
| `git reset --soft HEAD~1` | Отменить коммит, сохранив изменения проиндексированными |
| `git reset --mixed HEAD~1` | Отменить коммит и индексацию |
| `git reset --hard HEAD~1` | Отменить коммит, индексацию и рабочую директорию |

### Интерактивный Rebase: `git rebase -i`

| Команда | Действие |
| --- | --- |
| `git rebase -i HEAD~3` | Интерактивный rebase последних 3 коммитов |
| `git rebase -i main` | Rebase текущей ветки на main |
| `git rebase --continue` | Продолжить после разрешения конфликтов |
| `git rebase --abort` | Отменить операцию rebase |

### Cherry-pick: `git cherry-pick`

| Команда | Действие |
| --- | --- |
| `git cherry-pick abc123` | Применить конкретный коммит к текущей ветке |
| `git cherry-pick abc123..def456` | Применить диапазон коммитов |
| `git cherry-pick -n abc123` | Cherry-pick без создания коммита |

## Разрешение Конфликтов

### Конфликты Слияния: Процесс Разрешения

| Команда | Действие |
| --- | --- |
| `git status` | Проверить конфликтные файлы |
| `git add resolved-file.txt` | Отметить конфликт как разрешенный |
| `git commit` | Завершить слияние |
| `git merge --abort` | Отменить слияние и вернуться к предыдущему состоянию |

### Инструменты Слияния: `git mergetool`

| Команда | Действие |
| --- | --- |
| `git mergetool` | Запустить инструмент слияния по умолчанию |
| `git config --global merge.tool vimdiff` | Установить инструмент слияния по умолчанию |
| `git mergetool --tool=meld` | Использовать конкретный инструмент для этого слияния |

### Маркеры Конфликтов: Понимание Формата

Интерпретация маркеров конфликтов Git в файлах.

```text
<<<<<<< HEAD
Содержимое текущей ветки
=======
Содержимое входящей ветки
>>>>>>> feature-branch
```

После редактирования файла для разрешения:

```bash
git add conflicted-file.txt
git commit
```

### Инструменты Diff: `git difftool`

| Команда | Действие |
| --- | --- |
| `git difftool` | Запустить инструмент diff для изменений |
| `git config --global diff.tool vimdiff` | Установить инструмент diff по умолчанию |

## Тегирование и Релизы

### Создание Тегов: `git tag`

| Команда | Действие |
| --- | --- |
| `git tag v1.0` | Создать легковесный тег |
| `git tag -a v1.0 -m "Version 1.0 release"` | Создать аннотированный тег |
| `git tag -a v1.0 abc123` | Тегировать конкретный коммит |
| `git tag -s v1.0` | Создать подписанный тег |

### Список и Просмотр Тегов: `git tag -l`

| Команда | Действие |
| --- | --- |
| `git tag` | Вывести список всех тегов |
| `git tag -l "v1.*"` | Вывести список тегов, соответствующих шаблону |
| `git show v1.0` | Показать детали тега |

### Отправка Тегов: `git push --tags`

| Команда | Действие |
| --- | --- |
| `git push origin v1.0` | Отправить конкретный тег |
| `git push --tags` | Отправить все теги |
| `git push origin --tags` | Отправить все теги в конкретный удаленный репозиторий |

### Удаление Тегов: `git tag -d`

| Команда | Действие |
| --- | --- |
| `git tag -d v1.0` | Удалить локальный тег |
| `git push origin --delete tag v1.0` | Удалить удаленный тег |
| `git push origin :refs/tags/v1.0` | Альтернативный синтаксис удаления |

## Конфигурация и Псевдонимы Git

### Просмотр Конфигурации: `git config --list`

| Команда | Действие |
| --- | --- |
| `git config --list` | Показать все настройки конфигурации |
| `git config --global --list` | Показать только глобальные настройки |
| `git config --local --list` | Показать настройки, специфичные для репозитория |
| `git config user.name` | Показать конкретную настройку |

### Создание Псевдонимов: `git config alias`

| Команда | Действие |
| --- | --- |
| `git config --global alias.st status` | git st = git status |
| `git config --global alias.co checkout` | git co = git checkout |
| `git config --global alias.br branch` | git br = git branch |
| `git config --global alias.ci commit` | git ci = git commit |

### Сложные Псевдонимы: Комплексные Команды

| Команда | Действие |
| --- | --- |
| `git config --global alias.lg "log --oneline --graph --all"` | git lg |
| `git config --global alias.unstage "reset HEAD --"` | git unstage |
| `git config --global alias.last "log -1 HEAD"` | git last |
| `git config --global alias.visual "!gitk"` | git visual |

### Конфигурация Редактора: `git config core.editor`

| Команда | Действие |
| --- | --- |
| `git config --global core.editor "code --wait"` | VS Code |
| `git config --global core.editor "vim"` | Vim |
| `git config --global core.editor "nano"` | Nano |

## Производительность и Оптимизация

### Обслуживание Репозитория: `git gc`

| Команда | Действие |
| --- | --- |
| `git gc` | Стандартная сборка мусора |
| `git gc --aggressive` | Более тщательная оптимизация |
| `git gc --auto` | Запускать только при необходимости |
| `git fsck` | Проверить целостность репозитория |

### Обработка Больших Файлов: `git lfs`

| Команда | Действие |
| --- | --- |
| `git lfs install` | Установить LFS в репозитории |
| `git lfs track "*.pdf"` | Отслеживать PDF-файлы с помощью LFS |
| `git lfs ls-files` | Показать файлы, отслеживаемые LFS |
| `git lfs migrate import --include="*.zip"` | Миграция существующих файлов |

### Неполные Клоны: Уменьшение Размера Репозитория

| Команда | Действие |
| --- | --- |
| `git clone --depth 1 https://github.com/user/repo.git` | Только последний коммит |
| `git clone --depth 10 repo.git` | Последние 10 коммитов |
| `git fetch --unshallow` | Преобразовать неполный клон в полный |

### Разреженное Извлечение: Работа с Подкаталогами

Извлечение только определенных частей больших репозиториев.

```bash
git config core.sparseCheckout true
echo "src/*" > .git/info/sparse-checkout
# Применить разреженное извлечение
git read-tree -m -u HEAD
```

## Установка и Настройка Git

### Менеджеры Пакетов: `apt`, `yum`, `brew`

| Команда | Действие |
| --- | --- |
| `sudo apt install git` | Ubuntu/Debian |
| `sudo yum install git` | CentOS/RHEL |
| `brew install git` | macOS с Homebrew |
| `winget install Git.Git` | Windows с winget |

### Загрузка и Установка: Официальные Установщики

| Команда | Действие |
| --- | --- |
| `git --version` | Проверить установку |
| `which git` | Показать путь к исполняемому файлу git |

Загрузить с [git-scm.com](https://git-scm.com/downloads)

### Настройка При Первом Запуске: Конфигурация Пользователя

| Команда | Действие |
| --- | --- |
| `git config --global user.name "Your Full Name"` | Имя автора |
| `git config --global user.email "your.email@example.com"` | Почта автора |
| `git config --global init.defaultBranch main` | Основная ветка |
| `git config --global pull.rebase false` | Установить поведение слияния |

## Рабочие Процессы и Лучшие Практики Git

### Рабочий Процесс Ветвей Функций (Feature Branch Workflow)

| Команда | Действие |
| --- | --- |
| `git checkout main` | Начать с ветки main |
| `git pull origin main` | Получить последние изменения |
| `git checkout -b feature/user-auth` | Создать ветку функции |
| `git push -u origin feature/user-auth` | Отправить ветку функции |

### Git Flow: Структурированная Модель Ветвления

| Команда | Действие |
| --- | --- |
| `git flow init` | Инициализировать Git Flow |
| `git flow feature start new-feature` | Начать работу над функцией |
| `git flow feature finish new-feature` | Завершить работу над функцией |
| `git flow release start 1.0.0` | Начать ветку релиза |

### Соглашения о Сообщениях Коммитов

| Команда | Действие |
| --- | --- |
| `git commit -m "feat(auth): add user login functionality"` | feat |
| `git commit -m "fix(api): resolve null pointer exception"` | fix |
| `git commit -m "docs(readme): update installation instructions"` | docs |
| `git commit -m "refactor(utils): simplify date formatting"` | refactor |

`<type>(<scope>): <subject>`

### Атомарные Коммиты: Лучшие Практики

| Команда | Действие |
| --- | --- |
| `git add -p` | Интерактивно индексировать изменения |
| `git commit -m "Add validation to email field"` | Конкретное изменение |

```bash
# Избегать: git commit -m "Fix stuff" # Слишком расплывчато
# Хорошо:  git commit -m "Fix email validation regex pattern"
```

## Устранение Неполадок и Восстановление

### Reflog: Инструмент Восстановления

| Команда | Действие |
| --- | --- |
| `git reflog` | Показать журнал ссылок |
| `git reflog show HEAD` | Показать перемещения HEAD |
| `git checkout abc123` | Восстановить потерянный коммит |
| `git branch recovery-branch abc123` | Создать ветку из потерянного коммита |

### Поврежденный Репозиторий: Ремонт

| Команда | Действие |
| --- | --- |
| `git fsck --full` | Проверить целостность репозитория |
| `git fsck --unreachable` | Поиск недостижимых объектов |
| `git ls-files --stage` | Проверить индекс |

### Проблемы с Аутентификацией

| Команда | Действие |
| --- | --- |
| `git remote set-url origin https://github.com/user/repo.git` | Задать HTTPS-адрес репозитория |
| `ssh-add ~/.ssh/id_rsa` | Добавить SSH ключ в агент |
| `git config --global credential.helper manager-core` | Менеджер учетных данных Windows |

### Проблемы с Производительностью: Отладка

| Команда | Действие |
| --- | --- |
| `git count-objects -vH` | Показать размер репозитория |
| `git log --oneline \| wc -l` | Посчитать общее количество коммитов |
| `git for-each-ref --format='%(refname:short)' \| wc -l` | Посчитать количество веток |

## Соответствующие Ссылки

- [Шпаргалка по командам Linux](https://linux-commands.labex.io/ru)
- [Справочник Shell](./shell.md)
- [Справочник DevOps](./devops.md)
- [Справочник Docker](./docker.md)
- [Справочник Kubernetes](./kubernetes.md)
- [Справочник Ansible](./ansible.md)
- [Справочник Python](https://labex.io/pythoncheatsheet/ru)
- [Справочник JavaScript](./javascript.md)
- [Шпаргалка по Markdown](./markdown.md)
- [Шпаргалка по Claude Code](./claude-code.md)
