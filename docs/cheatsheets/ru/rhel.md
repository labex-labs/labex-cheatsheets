---
reference: commands
title: 'Шпаргалка по Red Hat Enterprise Linux | LabEx'
description: 'Изучите администрирование Red Hat Enterprise Linux (RHEL) с помощью этой комплексной шпаргалки. Быстрый справочник по командам RHEL, управлению системой, SELinux, управлению пакетами и администрированию корпоративного Linux.'
pdfUrl: '/cheatsheets/pdf/red-hat-linux-cheatsheet.pdf'
---

# Шпаргалка по Red Hat Enterprise Linux

> [Изучите Red Hat Enterprise Linux с практическими лабораториями](https://labex.io/ru/learn/rhel)
>
> Изучите Red Hat Enterprise Linux с помощью практических лабораторий и сценариев реального мира. LabEx предлагает комплексные курсы по RHEL, охватывающие основные аспекты системного администрирования, управления пакетами, управления службами, сетевой конфигурации, управления хранилищем и безопасности. Освойте методы работы с корпоративными системами Linux и управления ими.

## Информация о системе и мониторинг

### Версия системы: `cat /etc/redhat-release`

<!-- quick: cat /etc/redhat-release -->

| Команда | Действие |
| --- | --- |
| `cat /etc/redhat-release` | Показать версию RHEL |
| `cat /etc/os-release` | Альтернативный метод |
| `uname -r` | Показать версию ядра |
| `uname -m` | Показать архитектуру системы |

### Производительность системы: `top` / `htop`

| Команда | Действие |
| --- | --- |
| `top` | Монитор процессов в реальном времени |
| `htop` | Улучшенный просмотрщик процессов (если установлен) |
| `pstree` | Показать дерево процессов |
| `ps aux` | Показать все процессы |

### Информация о памяти: `free` / `cat /proc/meminfo`

<!-- quick: free -h -->

| Команда | Действие |
| --- | --- |
| `free -h` | Показать использование памяти в удобочитаемом формате |
| `cat /proc/meminfo` | Показать подробную информацию о памяти |
| `swapon --show` | Показать использование подкачки (swap) |

### Использование диска: `df` / `du`

<!-- quick: df -h -->

| Команда | Действие |
| --- | --- |
| `df -h` | Показать использование файловой системы |
| `du -sh /var/log/*` | Показать размеры каталогов |
| `du -h --max-depth=1 / \| sort -hr` | Показать самые большие каталоги |

### Время работы системы: `uptime` / `who`

| Команда | Действие |
| --- | --- |
| `uptime` | Показать время работы системы и нагрузку |
| `who` | Показать вошедших пользователей |
| `whoami` | Показать текущего пользователя |
| `last` | Показать последние входы |

### Информация об оборудовании: `lscpu` / `lsblk`

| Команда | Действие |
| --- | --- |
| `lscpu` | Показать информацию о ЦП |
| `lsblk` | Показать блочные устройства |
| `lspci` | Показать устройства PCI |
| `lsusb` | Показать устройства USB |

## Управление пакетами

### Установка пакетов: `dnf install` / `yum install`

| Команда | Действие |
| --- | --- |
| `sudo dnf install package-name` | Установить пакет (RHEL 8+) |
| `sudo yum install package-name` | Установить пакет (RHEL 7) |
| `sudo rpm -i package.rpm` | Установить локальный RPM-файл |

```bash
# Установить пакет (RHEL 8+)
sudo dnf install package-name
# Установить пакет (RHEL 7)
sudo yum install package-name
# Установить локальный RPM-файл
sudo rpm -i package.rpm
# Установить из определенного репозитория
sudo dnf install --enablerepo=repo-
name package
```

:::quiz rhel-package-1
В чем разница между `dnf` и `yum` в RHEL?

- [x] dnf — это более новый менеджер пакетов для RHEL 8+, yum используется в RHEL 7
- [ ] dnf предназначен для пакетов разработки, yum — для продакшена
- [ ] Разницы нет, это одно и то же
- [ ] dnf устарел, всегда следует использовать yum

DNF (Dandified YUM) — это версия YUM следующего поколения и менеджер пакетов по умолчанию в RHEL 8 и более поздних версиях. YUM по-прежнему используется в RHEL 7. DNF обеспечивает лучшую производительность и разрешение зависимостей.
:::

### Обновление пакетов: `dnf update` / `yum update`

| Команда | Действие |
| --- | --- |
| `sudo dnf update` | Обновить все пакеты |
| `sudo dnf update package-name` | Обновить конкретный пакет |
| `dnf check-update` | Проверить наличие доступных обновлений |
| `sudo dnf update --security` | Обновить только исправления безопасности |

### Информация о пакетах: `dnf info` / `rpm -q`

<!-- quick: dnf info bash -->

| Команда | Действие |
| --- | --- |
| `dnf info package-name` | Показать информацию о пакете |
| `rpm -qa` | Список установленных пакетов |
| `dnf search keyword` | Поиск пакетов |
| `dnf deplist package-name` | Показать зависимости пакета |

## Операции с файлами и каталогами

### Навигация: `cd` / `pwd` / `ls`

| Команда | Действие |
| --- | --- |
| `cd /path/to/directory` | Сменить каталог |
| `pwd` | Показать текущий каталог |
| `ls -la` | Список файлов и каталогов |
| `ls -lh` | Список с размерами файлов |
| `ls -a` | Показать скрытые файлы |

### Операции с файлами: `cp` / `mv` / `rm`

| Команда | Действие |
| --- | --- |
| `cp source.txt destination.txt` | Скопировать файл |
| `cp -r /source/dir/ /dest/dir/` | Рекурсивно скопировать каталог |
| `mv oldname.txt newname.txt` | Переместить/переименовать файл |
| `rm filename.txt` | Удалить файл |
| `rm -rf directory/` | Рекурсивно удалить каталог |

:::quiz rhel-file-ops-1
Что делает `cp -r`?

- [ ] Копирует только файлы
- [x] Рекурсивно копирует каталоги, включая все подкаталоги и файлы
- [ ] Удаляет файлы
- [ ] Переименовывает файлы

Флаг `-r` (рекурсивный) позволяет `cp` копировать каталоги и их содержимое, включая все подкаталоги и файлы внутри них. Без `-r` команда `cp` не может копировать каталоги.
:::

### Содержимое файла: `cat` / `less` / `head` / `tail`

| Команда | Действие |
| --- | --- |
| `cat filename.txt` | Отобразить содержимое файла |
| `less filename.txt` | Просмотр файла постранично |
| `head filename.txt` | Показать первые 10 строк |
| `tail filename.txt` | Показать последние 10 строк |
| `tail -f /var/log/messages` | Следить за файлом журнала в реальном времени |

:::quiz rhel-tail-1
Что делает `tail -f /var/log/messages`?

- [ ] Показывает только первые 10 строк
- [ ] Удаляет файл журнала
- [x] Отображает последние 10 строк и отслеживает новые записи в реальном времени
- [ ] Архивирует файл журнала

Флаг `-f` заставляет `tail` следить за файлом, отображая новые записи журнала по мере их записи. Это важно для мониторинга журналов в реальном времени и устранения неполадок.
:::

### Разрешения файлов: `chmod` / `chown` / `chgrp`

| Команда | Действие |
| --- | --- |
| `chmod 755 script.sh` | Изменить разрешения файла |
| `sudo chown user:group filename.txt` | Изменить владельца файла |
| `sudo chgrp newgroup filename.txt` | Изменить владельца группы |
| `sudo chmod -R 644 /path/to/directory/` | Рекурсивное изменение разрешений |

### Поиск файлов: `find` / `locate` / `grep`

| Команда | Действие |
| --- | --- |
| `find /path -name "*.txt"` | Найти файлы по имени |
| `find /path -size +100M` | Найти файлы по размеру |
| `grep "pattern" filename.txt` | Поиск текста в файлах |
| `grep -r "pattern" /path/to/directory/` | Рекурсивный поиск текста |

### Архив и сжатие: `tar` / `gzip`

| Команда | Действие |
| --- | --- |
| `tar -czf archive.tar.gz /path/to/directory/` | Создать tar-архив |
| `tar -xzf archive.tar.gz` | Извлечь tar-архив |
| `zip -r archive.zip /path/to/directory/` | Создать zip-архив |
| `unzip archive.zip` | Извлечь zip-архив |

## Управление службами

### Управление службами: `systemctl`

| Команда | Действие |
| --- | --- |
| `sudo systemctl start service-name` | Запустить службу |
| `sudo systemctl stop service-name` | Остановить службу |
| `sudo systemctl restart service-name` | Перезапустить службу |
| `systemctl status service-name` | Проверить статус службы |
| `sudo systemctl enable service-name` | Включить службу при загрузке |
| `sudo systemctl disable service-name` | Отключить службу при загрузке |

### Информация о службах: `systemctl list-units`

<!-- quick: systemctl status sshd -->

| Команда | Действие |
| --- | --- |
| `systemctl list-units --type=service` | Список всех активных служб |
| `systemctl list-unit-files --type=service --state=enabled` | Список всех включенных служб |
| `systemctl list-dependencies service-name` | Показать зависимости службы |

### Системные журналы: `journalctl`

<!-- quick: journalctl -b -p err -->

| Команда | Действие |
| --- | --- |
| `journalctl` | Просмотреть все журналы |
| `journalctl -u service-name` | Просмотреть журналы для определенной службы |
| `journalctl -f` | Следить за журналами в реальном времени |
| `journalctl -b` | Просмотреть журналы с последней загрузки |
| `journalctl --since "2024-01-01" --until "2024-01-31"` | Просмотреть журналы по диапазону дат |

### Управление процессами: `ps` / `kill` / `killall`

| Команда | Действие |
| --- | --- |
| `ps aux` | Показать запущенные процессы |
| `kill 1234` | Убить процесс по PID |
| `killall process-name` | Убить процесс по имени |
| `kill -9 1234` | Принудительно убить процесс |
| `pstree` | Показать иерархию процессов |

## Управление пользователями и группами

### Управление пользователями: `useradd` / `usermod` / `userdel`

| Команда | Действие |
| --- | --- |
| `sudo useradd -m username` | Добавить нового пользователя |
| `sudo passwd username` | Установить пароль пользователя |
| `sudo userdel -r username` | Удалить учетную запись пользователя |
| `sudo usermod -L username` | Заблокировать учетную запись пользователя |

```bash
# Добавить нового пользователя
sudo useradd -m username
# Установить пароль пользователя
sudo passwd username
# Изменить учетную запись пользователя
sudo usermod -aG groupname
username
# Удалить учетную запись пользователя
sudo userdel -r username
# Заблокировать учетную запись пользователя
sudo usermod -L username
```

### Управление группами: `groupadd` / `groupmod` / `groupdel`

| Команда | Действие |
| --- | --- |
| `sudo groupadd groupname` | Добавить новую группу |
| `sudo groupdel groupname` | Удалить группу |
| `groups username` | Показать группы пользователя |

```bash
# Добавить новую группу
sudo groupadd groupname
# Добавить пользователя в группу
sudo usermod -aG groupname
username
# Удалить пользователя из группы
sudo gpasswd -d username
groupname
# Удалить группу
sudo groupdel groupname
# Показать группы пользователя
groups username
```

### Управление доступом: `su` / `sudo`

| Команда | Действие |
| --- | --- |
| `su -` | Сменить на пользователя root |
| `su - username` | Сменить на указанного пользователя |
| `sudo command` | Выполнить команду как root |
| `sudo visudo` | Редактировать файл sudoers |
| `sudo -l` | Проверить разрешения sudo |

## Сетевая конфигурация

### Информация о сети: `ip` / `nmcli`

| Команда | Действие |
| --- | --- |
| `ip addr show` | Показать сетевые интерфейсы |
| `ip route show` | Показать таблицу маршрутизации |
| `nmcli connection show` | Показать соединения Network Manager |
| `nmcli device status` | Показать статус устройства |

### Сетевая конфигурация: `nmtui` / `nmcli`

| Команда | Действие |
| --- | --- |
| `sudo nmtui` | Сетевая конфигурация в текстовом режиме |
| `sudo nmcli connection up "eth0"` | Активировать соединение |

```bash
# Сетевая конфигурация в текстовом режиме
sudo nmtui
# Добавить новое соединение
sudo nmcli connection add type ethernet con-name
"eth0" ifname eth0
# Изменить соединение
sudo nmcli connection modify "eth0" ipv4.addresses
192.168.1.100/24
# Активировать соединение
sudo nmcli connection up "eth0"
```

### Тестирование сети: `ping` / `curl` / `wget`

| Команда | Действие |
| --- | --- |
| `ping google.com` | Проверить связность |
| `telnet hostname 80` | Проверить конкретный порт |
| `wget http://example.com/file.txt` | Скачать файл |
| `curl -I http://example.com` | Тестирование HTTP-запросов |

### Управление брандмауэром: `firewall-cmd`

| Команда | Действие |
| --- | --- |
| `sudo firewall-cmd --state` | Показать статус брандмауэра |
| `sudo firewall-cmd --get-active-zones` | Список активных зон |
| `sudo firewall-cmd --permanent --add-service=http` | Добавить службу в брандмауэр |
| `sudo firewall-cmd --reload` | Перезагрузить правила брандмауэра |

## Управление хранилищем

### Управление дисками: `fdisk` / `parted`

| Команда | Действие |
| --- | --- |
| `sudo fdisk -l` | Список разделов диска |
| `sudo fdisk /dev/sda` | Интерактивный редактор разделов |
| `sudo parted /dev/sda mklabel gpt` | Создать таблицу разделов |
| `sudo parted /dev/sda mkpart primary ext4 1MiB 100GiB` | Создать новый раздел |

### Управление файловыми системами: `mkfs` / `mount`

| Команда | Действие |
| --- | --- |
| `sudo mkfs.ext4 /dev/sda1` | Создать файловую систему ext4 |
| `sudo mount /dev/sda1 /mnt/data` | Смонтировать файловую систему |
| `sudo umount /mnt/data` | Размонтировать файловую систему |
| `sudo fsck /dev/sda1` | Проверить файловую систему |

### Управление LVM: `pvcreate` / `vgcreate` / `lvcreate`

| Команда | Действие |
| --- | --- |
| `sudo pvcreate /dev/sdb` | Создать физический том |
| `sudo vgcreate vg_data /dev/sdb` | Создать группу томов |
| `sudo lvcreate -L 10G -n lv_data vg_data` | Создать логический том |
| `sudo lvextend -L +5G /dev/vg_data/lv_data` | Расширить логический том |

### Конфигурация монтирования: `/etc/fstab`

| Команда | Действие |
| --- | --- |
| `sudo vi /etc/fstab` | Редактировать файл fstab |
| `sudo mount -a` | Проверить записи fstab |
| `mount \| column -t` | Показать смонтированные файловые системы |

## Безопасность и SELinux

### Управление SELinux: `getenforce` / `setenforce`

| Команда | Действие |
| --- | --- |
| `getenforce` | Проверить статус SELinux |
| `sudo setenforce 0` | Установить SELinux в режим Permissive (разрешающий) |
| `sudo setenforce 1` | Установить SELinux в режим Enforcing (принудительный) |
| `ls -Z filename` | Проверить контекст SELinux |
| `sudo chcon -t httpd_exec_t /path/to/file` | Изменить контекст SELinux |

### Инструменты SELinux: `sealert` / `ausearch`

| Команда | Действие |
| --- | --- |
| `sudo sealert -a /var/log/audit/audit.log` | Проверить оповещения SELinux |
| `sudo ausearch -m avc -ts recent` | Поиск в журналах аудита |

```bash
# Проверить оповещения SELinux
sudo sealert -a /var/log/audit/audit.log
# Поиск в журналах аудита
sudo ausearch -m avc -ts recent
# Сгенерировать политику SELinux
sudo audit2allow -M mypolicy < /var/log/audit/audit.log
```

### Конфигурация SSH: `/etc/ssh/sshd_config`

| Команда | Действие |
| --- | --- |
| `sudo vi /etc/ssh/sshd_config` | Редактировать конфигурацию SSH |
| `sudo systemctl restart sshd` | Перезапустить службу SSH |
| `ssh user@hostname` | Проверить SSH-соединение |
| `ssh-copy-id user@hostname` | Скопировать SSH-ключ |

### Обновления системы: `dnf update`

| Команда | Действие |
| --- | --- |
| `sudo dnf update` | Обновить все пакеты |
| `sudo dnf update --security` | Обновить только исправления безопасности |
| `dnf check-update --security` | Проверить наличие доступных обновлений |
| `sudo systemctl enable dnf-automatic.timer` | Включить автоматические обновления |

## Мониторинг производительности

### Мониторинг системы: `iostat` / `vmstat`

| Команда | Действие |
| --- | --- |
| `iostat -x 1` | Показать статистику ввода-вывода |
| `vmstat 1` | Показать статистику виртуальной памяти |
| `ss -tuln` | Показать сетевую статистику |
| `iotop` | Показать дисковый ввод-вывод |

### Использование ресурсов: `sar` / `top`

| Команда | Действие |
| --- | --- |
| `sar -u 1 3` | Отчет о системной активности |
| `sar -r` | Отчет об использовании памяти |
| `sar -n DEV` | Отчет о сетевой активности |
| `uptime` | Мониторинг средней нагрузки |

### Анализ процессов: `strace` / `lsof`

| Команда | Действие |
| --- | --- |
| `strace -p 1234` | Трассировка системных вызовов |
| `lsof` | Список открытых файлов |
| `lsof -p 1234` | Показать файлы, открытые процессом |
| `lsof -i` | Показать сетевые соединения |

### Настройка производительности: `tuned`

| Команда | Действие |
| --- | --- |
| `tuned-adm list` | Список доступных профилей |
| `tuned-adm active` | Показать активный профиль |
| `sudo tuned-adm profile throughput-performance` | Установить профиль производительности |
| `sudo tuned-adm profile_mode` | Создать пользовательский профиль |

## Установка и настройка RHEL

### Регистрация системы: `subscription-manager`

| Команда | Действие |
| --- | --- |
| `subscription-manager status` | Регистрация системы на портале Red Hat Customer Portal. |

```bash
# Зарегистрировать систему
sudo subscription-manager
register --username
your_username
# Автоматическое подключение подписок
sudo subscription-manager
attach --auto
# Список доступных подписок
subscription-manager list --
available
# Показать статус системы
subscription-manager status
```

### Управление репозиториями: `dnf config-manager`

| Команда | Действие |
| --- | --- |
| `dnf repolist` | Управление репозиториями программного обеспечения. |

```bash
# Список включенных репозиториев
dnf repolist
# Включить репозиторий
sudo dnf config-manager --
enable repository-name
# Отключить репозиторий
sudo dnf config-manager --
disable repository-name
# Добавить новый репозиторий
sudo dnf config-manager --add-
repo https://example.com/repo
```

### Конфигурация системы: `hostnamectl` / `timedatectl`

| Команда | Действие |
| --- | --- |
| `hostnamectl` | Показать системную информацию |
| `timedatectl` | Показать настройки времени |

```bash
# Установить имя хоста
sudo hostnamectl set-hostname
new-hostname
# Показать системную информацию
hostnamectl
# Установить часовой пояс
sudo timedatectl set-timezone
America/New_York
# Показать настройки времени
timedatectl
```

## Устранение неполадок и диагностика

### Системные журналы: `/var/log/`

| Команда | Действие |
| --- | --- |
| `sudo tail -f /var/log/messages` | Просмотр системных сообщений |
| `sudo tail -f /var/log/secure` | Просмотр журналов аутентификации |
| `sudo journalctl -b` | Просмотр журналов загрузки |
| `dmesg \| tail` | Просмотр сообщений ядра |

### Диагностика оборудования: `dmidecode` / `lshw`

| Команда | Действие |
| --- | --- |
| `sudo dmidecode -t system` | Показать информацию об оборудовании |
| `sudo lshw -short` | Список аппаратных компонентов |
| `sudo dmidecode -t memory` | Проверить информацию о памяти |
| `lscpu` | Показать информацию о ЦП |

### Устранение сетевых проблем: `netstat` / `ss`

| Команда | Действие |
| --- | --- |
| `ss -tuln` | Показать сетевые соединения |
| `ip route show` | Показать таблицу маршрутизации |
| `nslookup google.com` | Проверить разрешение DNS |
| `traceroute google.com` | Трассировка сетевого пути |

### Восстановление и спасение: `systemctl rescue`

| Команда | Действие |
| --- | --- |
| `sudo systemctl rescue` | Войти в режим восстановления |
| `sudo systemctl emergency` | Войти в аварийный режим |
| `sudo systemctl reset-failed` | Сбросить неудачные службы |
| `sudo grub2-mkconfig -o /boot/grub2/grub.cfg` | Перенастроить загрузчик |

## Автоматизация и скриптинг

### Задания Cron: `crontab`

| Команда | Действие |
| --- | --- |
| `crontab -e` | Редактировать crontab пользователя |
| `crontab -l` | Список crontab пользователя |
| `crontab -r` | Удалить crontab пользователя |
| `0 2 * * * /path/to/script.sh` | Пример: Запускать скрипт ежедневно в 2 часа ночи |

### Скриптинг Shell: `bash`

| Команда | Действие |
| --- | --- |
| `bash -n script.sh` | Создание и выполнение сценариев оболочки для автоматизации. |

```bash
#!/bin/bash
# Простой скрипт резервного копирования
DATE=$(date +%Y%m%d)
tar -czf backup_$DATE.tar.gz /home/user/documents
echo "Backup completed: backup_$DATE.tar.gz"
```

### Переменные окружения: `export` / `env`

| Команда | Действие |
| --- | --- |
| `export MY_VAR="value"` | Установить переменную окружения |
| `env` | Показать все переменные окружения |
| `echo $PATH` | Показать конкретную переменную |
| `export PATH=$PATH:/new/directory` | Добавить в PATH |

### Системная автоматизация: `systemd timers`

| Команда | Действие |
| --- | --- |
| `sudo vi /etc/systemd/system/backup.timer` | Создать файл юнита таймера |
| `systemctl list-timers` | Список активных таймеров |

```bash
# Создать файл юнита таймера
sudo vi /etc/systemd/system/backup.timer
# Включить и запустить таймер
sudo systemctl enable backup.timer
sudo systemctl start backup.timer
# Список активных таймеров
systemctl list-timers
```

## Соответствующие ссылки

- [Шпаргалка по командам Linux](https://linux-commands.labex.io/ru)
- [Шпаргалка по Shell](./shell.md)
- [Шпаргалка по Git](./git.md)
- [Шпаргалка по Docker](./docker.md)
- [Шпаргалка по Kubernetes](./kubernetes.md)
- [Шпаргалка по Ansible](./ansible.md)
- [Шпаргалка по DevOps](./devops.md)
- [Шпаргалка по кибербезопасности](./cybersecurity.md)
