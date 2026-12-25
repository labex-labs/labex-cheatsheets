---
reference: commands
title: "Шпаргалка по командам Ubuntu | LabEx"
description: "Как узнать версию Ubuntu, проверить обновления APT, управлять пакетами Snap и искать причины сбоев systemd, Netplan, SSH и UFW."
pdfUrl: '/cheatsheets/pdf/ru/ubuntu-cheatsheet.pdf'
---

# Шпаргалка по командам Ubuntu

> [Шпаргалка по командам Linux](https://linux-commands.labex.io/ru)
>
> Как узнать версию Ubuntu, проверить обновления APT, управлять пакетами Snap и искать причины сбоев systemd, Netplan, SSH и UFW.

## Версия и обновление Ubuntu

<!-- anchors: Информация-о-системе-и-статус Установка-и-настройка-системы ubuntu-centos-debian -->

### Выпуск и ядро

<!-- quick[Версия Ubuntu]: cat /etc/os-release -->

<!-- anchors: uname lscpu-lsblk uptime date-timedatectl -->

| Команда | Задача |
| --- | --- |
| `cat /etc/os-release` | Версия и кодовое имя |
| `uname -a` | Текущее ядро и архитектура |
| `dpkg --print-architecture` | Основная архитектура пакетов |
| `uptime -s` | Время последней загрузки |

### Перед сменой выпуска

<!-- anchors: Обновления-системы:-Патчи-безопасности -->

| Команда | Задача |
| --- | --- |
| `sudo apt update` | Обновить индексы пакетов |
| `apt list --upgradable` | Показать доступные обновления |
| `sudo apt -s full-upgrade` | Проверить, что будет удалено |
| `sudo apt full-upgrade` | Сверить удаления до подтверждения |
| `sudo do-release-upgrade -c` | Найти новый выпуск Ubuntu |
| `sudo do-release-upgrade` | Запустить после обновлений и копирования данных |

:::quiz ubuntu-release-1
Какая команда проверит наличие нового выпуска Ubuntu без начала обновления?

- [ ] `apt list --upgradable`
- [x] `do-release-upgrade -c`
- [ ] `uname -a`
- [ ] `apt update`

Ключ -c только проверяет доступность выпуска. APT работает с пакетами текущего выпуска.
:::

## Пакеты и репозитории

<!-- anchors: Управление-пакетами yumdnf-rhelfedora-yum-dnf -->

### Версии и источники APT

<!-- quick[Версия-кандидат APT]: apt-cache policy curl -->

<!-- anchors: apt-debianubuntu-apt-apt-get -->

| Команда | Задача |
| --- | --- |
| `apt-cache policy curl` | Установленная версия и кандидат |
| `apt show curl` | Зависимости и описание |
| `sudo apt install curl` | Установить или обновить curl |
| `apt-mark showhold` | Пакеты на удержании |
| `ls /etc/apt/sources.list.d/` | Файлы .sources и .list |

### Поиск файлов через dpkg

| Команда | Задача |
| --- | --- |
| `dpkg -S /usr/bin/apt` | Какой пакет содержит файл? |
| `dpkg -L coreutils` | Файлы пакета coreutils |
| `dpkg -s openssh-server` | Статус установки на машине |

### Пакеты Snap

<!-- quick[Обновления Snap]: snap refresh --list -->

<!-- anchors: snap-snap flatpak-flatpak -->

| Команда | Задача |
| --- | --- |
| `snap list` | Установленные Snap и каналы |
| `snap refresh --list` | Доступные обновления Snap |
| `sudo snap refresh firefox` | Обновить Firefox через Snap |
| `snap changes` | Недавние операции |

:::quiz ubuntu-dpkg-1
Как найти установленный пакет, которому принадлежит файл?

- [ ] `dpkg -L coreutils`
- [ ] `apt list --upgradable`
- [x] `dpkg -S /usr/bin/apt`
- [ ] `snap changes`

Ключ -S ищет по пути, а -L выводит файлы пакета.
:::

## Пользователи, sudo и SSH

<!-- anchors: Управление-пользователями-и-правами-доступа -->

### Учётные записи и права

<!-- anchors: who-w useradd-usermod-userdel groupadd-groups su-sudo passwd-chage -->

| Команда | Задача |
| --- | --- |
| `id` | Свой UID и группы |
| `getent group sudo` | Запись группы sudo |
| `sudo -l` | Список разрешённых команд |
| `sudo adduser devuser` | Создать пользователя devuser |

### Ключи SSH и права файлов

<!-- anchors: Операции-с-файлами-и-каталогами ls cd-pwd mkdir-rmdir-rm cat-less-head-tail cp-mv find-locate chmod-chown scp-rsync Оболочка-и-скриптинг history alias Перенаправление-ввода/вывода bashrc-profile env -->

| Команда | Задача |
| --- | --- |
| `pwd` | Текущий каталог |
| `ls -ld ~/.ssh` | Проверить владельца и права |
| `chmod 700 ~/.ssh` | Доступ только владельцу |
| `chmod 600 ~/.ssh/authorized_keys` | Чтение и запись владельцу |

:::quiz linux-cd-pwd-1
Какая команда показывает текущий рабочий каталог?

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

Команда `pwd` (print working directory) отображает полный путь к каталогу, в котором вы находитесь.
:::

:::quiz linux-chmod-1
Что устанавливает `chmod 755 filename` для прав доступа?

- [ ] Чтение, запись, выполнение для владельца; чтение для группы и остальных
- [ ] Чтение, запись для владельца; чтение, выполнение для группы и остальных
- [x] Чтение, запись, выполнение для владельца; чтение, выполнение для группы и остальных
- [ ] Чтение, запись для владельца; чтение для группы и остальных

`chmod 755` устанавливает: владелец = 7 (rwx), группа = 5 (r-x), остальные = 5 (r-x). Это распространенный набор прав для исполняемых файлов и каталогов.
:::

### Проверка OpenSSH до перезагрузки настроек

| Команда | Задача |
| --- | --- |
| `sudo sshd -t` | Проверить синтаксис и ключи хоста |
| `sudo sshd -T` | Вывести действующие настройки |
| `sudo sshd -t && sudo systemctl reload ssh` | Не закрывая сеанс, проверьте второй вход |

## Службы и процессы

<!-- anchors: Управление-процессами htop-systemctl systemctl -->

### Сбои юнитов systemd

<!-- quick[Сбои systemd]: systemctl --failed -->

| Команда | Задача |
| --- | --- |
| `systemctl --failed` | Показать сбои |
| `systemctl status cron` | Состояние и свежие сообщения |
| `systemctl is-enabled cron` | Включён ли автозапуск? |
| `systemctl cat cron` | Файл юнита и дополнения |

### Применение изменений

| Команда | Задача |
| --- | --- |
| `sudo systemctl daemon-reload` | Перечитать файлы юнитов |
| `sudo systemctl restart cron` | Перезапустить планировщик |
| `sudo systemctl enable --now cron` | Запустить и включить автозапуск |
| `systemctl list-timers --all` | Таймеры APT и других служб |

### Проверка процесса

<!-- anchors: ps kill-killall jobs-bg-fg top-htop -->

| Команда | Задача |
| --- | --- |
| `pgrep -a -x cron` | Найти cron по точному имени |
| `ps -C cron -o pid,user,etime,cmd` | Владелец и время работы |
| `kill -l 9` | Узнать имя сигнала 9 без отправки |

:::quiz linux-kill-1
Какой сигнал отправляет команда `kill -9` процессу?

- [ ] SIGTERM (мягкое завершение)
- [ ] SIGHUP (повесить трубку)
- [ ] SIGINT (прерывание)
- [x] SIGKILL (принудительное завершение, нельзя игнорировать)

`kill -9` отправляет SIGKILL, который принудительно немедленно завершает процесс. Этот сигнал не может быть перехвачен или проигнорирован процессом, что полезно для завершения зависших процессов.
:::

## Netplan, IP и DNS

<!-- anchors: Сетевые-операции -->

### Настройка Netplan

<!-- anchors: ip-ifconfig -->

| Команда | Задача |
| --- | --- |
| `ls /etc/netplan/` | Найти файлы YAML |
| `sudo netplan get ethernets` | Объединённые настройки Ethernet |
| `sudo netplan generate` | Создать файлы без применения |
| `sudo netplan try --timeout 120` | В консоли проверьте сеть, затем подтвердите за 120 с |

### Маршруты и DNS

<!-- quick[IP-адреса]: ip -br addr -->

<!-- anchors: ping-traceroute -->

| Команда | Задача |
| --- | --- |
| `ip -br addr` | Адреса по интерфейсам |
| `ip route show default` | Основной маршрут IPv4 |
| `resolvectl status` | Серверы DNS по интерфейсам |
| `resolvectl query ubuntu.com` | Проверить разрешение имени |
| `ping -c 4 127.0.0.1` | Проверить только локальную петлю |

:::quiz linux-ping-1
Что делает команда `ping -c 4`?

- [ ] Пинговать с таймаутом 4 секунды
- [x] Отправить 4 пакета ping и остановиться
- [ ] Пинговать 4 разных хоста
- [ ] Ждать 4 секунды между пингами

Опция `-c` указывает количество отправляемых пакетов. `ping -c 4` отправит ровно 4 пакета ICMP echo request и затем остановится, отобразив результаты.
:::

## Межсетевой экран UFW

<!-- anchors: Безопасность-и-лучшие-практики ufw-iptables -->

### Проверка портов и правил

<!-- quick[Состояние UFW]: sudo ufw status verbose -->

<!-- anchors: netstat-ss -->

| Команда | Задача |
| --- | --- |
| `sudo ss -lntp` | Слушающие сокеты TCP и процессы |
| `sudo ufw status verbose` | Статус и активные политики |
| `sudo ufw status numbered` | Номера активных правил |

### Перед открытием SSH

| Команда | Задача |
| --- | --- |
| `sudo ufw app info OpenSSH` | Проверить порт в профиле |
| `sudo ufw --dry-run allow OpenSSH` | Только проверка. Сверьте порт SSH |
| `sudo ufw show added` | Сохранённые правила даже при отключённом UFW |

:::quiz ubuntu-ufw-1
Какой параметр показывает изменение UFW без его применения?

- [x] `--dry-run`
- [ ] `--force`
- [ ] `--version`
- [ ] `--help`

Пробный запуск показывает изменения, не меняя правила экрана.
:::

## Журналы и восстановление

<!-- anchors: Обработка-текста-и-поиск journalctl-dmesg Мониторинг-журналов:-События-безопасности -->

### Загрузка и журналы SSH

<!-- quick[Ошибки с загрузки]: sudo journalctl -b -p err -->

<!-- anchors: usb grub -->

| Команда | Задача |
| --- | --- |
| `sudo journalctl -b -p err` | Ошибки и более серьёзные события с загрузки |
| `sudo journalctl --list-boots` | Загрузки с доступными логами |
| `sudo journalctl -b -1 -e` | Конец лога прошлой загрузки, если сохранён |
| `sudo journalctl -u ssh -n 50 --no-pager` | Последние 50 сообщений SSH |

### История и восстановление APT

<!-- anchors: grep sed-awk sort-uniq-wc cut-paste -->

| Команда | Задача |
| --- | --- |
| `grep -i 'upgrade:' /var/log/apt/history.log` | Найти обновления в текущем логе |
| `sudo dpkg --audit` | Найти неполные установки |
| `sudo dpkg --configure -a` | Завершить настройку, когда APT свободен |
| `sudo apt-get -s --fix-broken install` | Проверить план исправления зависимостей |

:::quiz linux-grep-1
Какая опция `grep` выполняет поиск без учета регистра?

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

Опция `-i` делает grep нечувствительным к регистру, поэтому она будет соответствовать как заглавным, так и строчным буквам. Например, `grep -i "error" file.txt` найдет "Error", "ERROR" и "error".
:::

## Диски и память

<!-- anchors: Мониторинг-системы-и-производительность Устранение-неполадок-и-восстановление Проблемы-с-производительностью:-Анализ-ресурсов -->

### Поиск нехватки ресурсов

<!-- quick[Свободное место]: df -h / /boot -->

<!-- anchors: du free-vmstat iostat-iotop fsck -->

| Команда | Задача |
| --- | --- |
| `df -h / /boot` | Место перед обновлением ядра |
| `df -i /` | Проверить свободные inode |
| `sudo du -xhd1 /var` | Размеры каталогов одной файловой системы |
| `sudo journalctl --disk-usage` | Размер журнала |
| `free -h` | Доступная память и подкачка |

### Копия настроек APT

<!-- anchors: Архивы-и-сжатие tar gzip-zip tar-1 checksums -->

| Команда | Задача |
| --- | --- |
| `umask 077` | Новые файлы оболочки только для владельца |
| `test ! -e apt.tgz && tar -C /etc/apt -czf apt.tgz sources.list.d` | Хранить отдельно под новым именем |
| `tar -tzf apt.tgz` | Посмотреть без распаковки |

## Соответствующие ссылки

- [Шпаргалка по Shell](./shell.md)
- [Шпаргалка по tmux](./tmux.md)
- [Шпаргалка по Docker](./docker.md)
- [Шпаргалка по Ansible](./ansible.md)
- [Шпаргалка по DevOps](./devops.md)
