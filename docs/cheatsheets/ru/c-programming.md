---
reference: syntax
title: 'Шпаргалка по C: Синтаксис и Основы | LabEx'
description: 'Изучите программирование на C с помощью этой исчерпывающей шпаргалки. Быстрый справочник по синтаксису C, указателям, управлению памятью, структурам данных и основам системного программирования для разработчиков.'
pdfUrl: '/cheatsheets/pdf/c-programming-cheatsheet.pdf'
---

# Шпаргалка по языку программирования C

> [Изучите программирование на C с практическими лабораториями](https://labex.io/ru/learn/c)
>
> Изучите программирование на C с помощью практических лабораторных работ и сценариев из реального мира. LabEx предлагает комплексные курсы по C, охватывающие основной синтаксис, управление памятью, указатели, структуры данных и продвинутые методы. Освойте мощные возможности C для создания эффективных системных приложений и понимания концепций низкоуровневого программирования.

## Базовый синтаксис и структура

### Программа "Hello World"

| Действие | Синтаксис |
| --- | --- |
| Базовая структура программы на C. | `printf("Hello, World!\n");` |

```c
#include <stdio.h>
int main() {
    printf("Hello, World!\n");
    return 0;
}
```

### Заголовочные файлы и препроцессор

| Действие | Синтаксис |
| --- | --- |
| Подключение библиотек и использование директив препроцессора. | `#include <stdio.h>` |

```c
#include <stdio.h>    // Стандартный ввод/вывод
#include <stdlib.h>   // Стандартная библиотека
#include <string.h>   // Функции для работы со строками
#include <math.h>     // Математические функции
#define PI 3.14159
#define MAX_SIZE 100
```

### Комментарии

| Действие | Синтаксис |
| --- | --- |
| Однострочные и многострочные комментарии. | `/* Comment */` |

```c
// Однострочный комментарий
/*
Многострочный комментарий
занимает несколько строк
*/
// TODO: Реализовать функцию
/* FIXME: Ошибка в этом разделе */
```

### Функция Main

| Действие | Синтаксис |
| --- | --- |
| Точка входа программы с возвращаемыми значениями. | `int main(void) { return 0; }` |

```c
int main() {
    // Код программы здесь
    return 0;  // Успех
}
int main(int argc, char *argv[]) {
    // argc: количество аргументов
    // argv: значения аргументов (командная строка)
    return 0;
}
```

:::quiz c-main-1
Что означает `return 0` в функции main?

- [ ] Программа завершилась с ошибкой
- [ ] Программа все еще выполняется
- [x] Программа выполнилась успешно
- [ ] Программа не вернула никакого значения

В C возврат `return 0` из функции main указывает на успешное выполнение программы. Ненулевые возвращаемые значения обычно указывают на ошибки или ненормальное завершение.
:::

### Базовый вывод

<!-- quick: printf("%d\n", count); -->

| Действие | Синтаксис |
| --- | --- |
| Отображение текста и переменных в консоли. | `printf("%d\n", n);` |

```c
printf("Hello\n");
printf("Value: %d\n", 42);
// Несколько значений в одной строке
printf("Name: %s, Age: %d\n", name, age);
```

### Базовый ввод

| Действие | Синтаксис |
| --- | --- |
| Чтение ввода пользователя из консоли. | `if (scanf("%d", &n) == 1) { printf("%d\n", n); }` |

```c
int age;
char name[50];
scanf("%d", &age);
scanf("%s", name);
// Чтение всей строки с пробелами
fgets(name, sizeof(name), stdin);
```

## Типы данных и переменные

### Примитивные типы

| Действие | Синтаксис |
| --- | --- |
| Основные типы данных для хранения различных видов значений. | `double price = 9.5;` |

```c
// Целочисленные типы
int age = 25;
short small_num = 100;
long large_num = 1000000L;
long long huge_num = 9223372036854775807LL;
// Типы с плавающей точкой
float price = 19.99f;
double precise = 3.14159265359;
// Символьный и булев (используя int)
char grade = 'A';
int is_valid = 1;  // 1 для true, 0 для false
```

### Массивы и строки

<!-- quick: int ids[] = {1, 2, 3}; -->

| Действие | Синтаксис |
| --- | --- |
| Массивы и работа со строками в C. | `char name[] = "Alice";` |

```c
// Массивы
int numbers[5] = {1, 2, 3, 4, 5};
int matrix[3][3] = {{1,2,3}, {4,5,6}, {7,8,9}};
// Строки (массивы символов)
char name[50] = "John Doe";
char greeting[] = "Hello";
char buffer[100];  // Не инициализирован
// Длина и размер строки
int len = strlen(name);
int size = sizeof(buffer);
```

:::quiz c-arrays-1
Как представляются строки в C?

- [ ] Как специальный строковый тип
- [ ] Как целые числа
- [x] Как массивы символов
- [ ] Только как указатели

В C строки представляются как массивы символов (`char`). Строка завершается нулевым символом (`\0`), который отмечает конец строки.
:::

### Константы и модификаторы

| Действие | Синтаксис |
| --- | --- |
| Неизменяемые значения и модификаторы хранения. | `const int limit = 10;` |

```c
// Константы
const int MAX_SIZE = 100;
const double PI = 3.14159;
// Константы препроцессора
#define BUFFER_SIZE 512
#define TRUE 1
#define FALSE 0
// Модификаторы хранения
static int count = 0;     // Статическая переменная
extern int global_var;    // Внешняя переменная
register int fast_var;    // Подсказка для регистра
```

## Структуры потока управления

### Условные операторы

| Действие | Синтаксис |
| --- | --- |
| Принятие решений на основе условий. | `if (n > 0) { puts("positive"); }` |

```c
// Оператор If-else
if (age >= 18) {
    printf("Adult\n");
} else if (age >= 13) {
    printf("Teenager\n");
} else {
    printf("Child\n");
}
// Тернарный оператор
char* status = (age >= 18) ? "Adult" : "Minor";
// Оператор Switch
switch (grade) {
    case 'A':
        printf("Excellent!\n");
        break;
    case 'B':
        printf("Good job!\n");
        break;
    default:
        printf("Keep trying!\n");
}
```

### Циклы For

<!-- quick: for (int i = 0; i < 5; ++i) {} -->

| Действие | Синтаксис |
| --- | --- |
| Итерация с циклами, основанными на счетчике. | `for (int i = 0; i < 5; ++i) { printf("%d\n", i); }` |

```c
// Традиционный цикл for
for (int i = 0; i < 10; i++) {
    printf("%d ", i);
}
// Итерация по массиву
int numbers[] = {1, 2, 3, 4, 5};
int size = sizeof(numbers) / sizeof(numbers[0]);
for (int i = 0; i < size; i++) {
    printf("%d ", numbers[i]);
}
// Вложенные циклы
for (int i = 0; i < 3; i++) {
    for (int j = 0; j < 3; j++) {
        printf("%d,%d ", i, j);
    }
}
```

:::quiz c-for-loop-1
Что вычисляет `sizeof(numbers) / sizeof(numbers[0])`?

- [x] Количество элементов в массиве
- [ ] Общий размер массива в памяти
- [ ] Индекс последнего элемента
- [ ] Размер одного элемента

Это выражение вычисляет длину массива, деля общий размер массива на размер одного элемента. Это распространенный идиом в C, поскольку массивы не хранят свою длину.
:::

### Циклы While

| Действие | Синтаксис |
| --- | --- |
| Итерация на основе условия. | `while (n > 0) { --n; }` |

```c
// Цикл While
int count = 0;
while (count < 5) {
    printf("%d\n", count);
    count++;
}
// Цикл Do-while (выполняется как минимум один раз)
int input;
do {
    printf("Enter a number (0 to quit): ");
    scanf("%d", &input);
} while (input != 0);
```

### Управление циклами

| Действие | Синтаксис |
| --- | --- |
| Операторы break и continue. | `if (done) break;` |

```c
for (int i = 0; i < 10; i++) {
    if (i == 3) {
        continue; // Пропустить итерацию
    }
    if (i == 7) {
        break;    // Выйти из цикла
    }
    printf("%d ", i);
}
// Вложенные циклы с break
for (int i = 0; i < 3; i++) {
    for (int j = 0; j < 3; j++) {
        if (i == j) break; // Прервать только внутренний цикл
        printf("%d,%d ", i, j);
    }
}
```

## Функции

### Объявление и определение функции

| Действие | Синтаксис |
| --- | --- |
| Создание многократно используемых блоков кода. | `int add(int a, int b) { return a + b; }` |

```c
// Объявление функции (прототип)
int add(int a, int b);
void printMessage(char* msg);
// Определение функции
int add(int a, int b) {
    return a + b;
}
void printMessage(char* msg) {
    printf("%s\n", msg);
}
// Вызов функции
int result = add(5, 3);
printMessage("Hello, functions!");
```

### Передача массивов в функции

| Действие | Синтаксис |
| --- | --- |
| Функции, работающие с массивами. | `void print_array(const int a[], size_t n);` |

```c
// Массив как параметр (указатель)
void printArray(int arr[], int size) {
    for (int i = 0; i < size; i++) {
        printf("%d ", arr[i]);
    }
    printf("\n");
}
// Изменение элементов массива
void doubleValues(int arr[], int size) {
    for (int i = 0; i < size; i++) {
        arr[i] *= 2;
    }
}
```

### Рекурсивные функции

| Действие | Синтаксис |
| --- | --- |
| Функции, вызывающие сами себя. | `int fact(int n) { return n < 2 ? 1 : n * fact(n - 1); }` |

```c
// Вычисление факториала
int factorial(int n) {
    if (n <= 1) {
        return 1;  // Базовый случай
    }
    return n * factorial(n - 1);
}
// Последовательность Фибоначчи
int fibonacci(int n) {
    if (n <= 1) {
        return n;
    }
    return fibonacci(n-1) + fibonacci(n-2);
}
```

### Указатели на функции

| Действие | Синтаксис |
| --- | --- |
| Указатели на функции для динамического поведения. | `int (*op)(int, int) = add;` |

```c
// Объявление указателя на функцию
int (*operation)(int, int);
// Присвоение функции указателю
operation = add;
int result = operation(5, 3);
// Массив указателей на функции
int (*operations[])(int, int) = {add, subtract, multiply};
result = operations[0](10, 5);
```

## Указатели и управление памятью

### Основы указателей

<!-- quick: int *ptr = &count; -->

| Действие | Синтаксис |
| --- | --- |
| Объявление и использование указателей для доступа к адресам памяти. | `int *p = &n;` |

```c
int x = 10;
int *ptr = &x;  // Указатель на x
printf("Value of x: %d\n", x);
printf("Address of x: %p\n", &x);
printf("Value of ptr: %p\n", ptr);
printf("Value pointed by ptr: %d\n", *ptr);
// Изменение значения через указатель
*ptr = 20;
printf("New value of x: %d\n", x);
// Нулевой указатель
int *null_ptr = NULL;
```

### Массивы и указатели

| Действие | Синтаксис |
| --- | --- |
| Связь между массивами и указателями. | `int *first = &values[0];` |

```c
int arr[5] = {1, 2, 3, 4, 5};
int *p = arr;  // Указывает на первый элемент
// Нотация массива против арифметики указателей
printf("%d\n", arr[2]);   // Нотация массива
printf("%d\n", *(p + 2)); // Арифметика указателей
printf("%d\n", p[2]);     // Указатель как массив
// Итерация с помощью указателя
for (int i = 0; i < 5; i++) {
    printf("%d ", *(p + i));
}
```

### Динамическое выделение памяти

| Действие | Синтаксис |
| --- | --- |
| Выделение и освобождение памяти во время выполнения. | `int *p = malloc(n * sizeof *p);` |

```c
#include <stdlib.h>
// Выделение памяти для одного целого числа
int *ptr = (int*)malloc(sizeof(int));
if (ptr != NULL) {
    *ptr = 42;
    printf("Value: %d\n", *ptr);
    free(ptr);  // Всегда освобождайте выделенную память
}
// Динамическое выделение массива
int *arr = (int*)malloc(10 * sizeof(int));
if (arr != NULL) {
    for (int i = 0; i < 10; i++) {
        arr[i] = i * i;
    }
    free(arr);
}
```

### Указатели на строки

| Действие | Синтаксис |
| --- | --- |
| Работа со строками и указателями на символы. | `const char *s = "Hello";` |

```c
// Литералы строк и указатели
char *str1 = "Hello";           // Литерал строки
char str2[] = "World";          // Массив символов
char *str3 = (char*)malloc(20); // Динамическая строка
// Функции для работы со строками
strcpy(str3, "Dynamic");
printf("Length: %lu\n", strlen(str1));
printf("Compare: %d\n", strcmp(str1, str2));
strcat(str2, "!");
// Всегда освобождайте динамические строки
free(str3);
```

## Структуры и типы, определяемые пользователем

### Определение структуры

| Действие | Синтаксис |
| --- | --- |
| Определение пользовательских типов данных с несколькими полями. | `struct Point { int x, y; };` |

```c
// Определение структуры
struct Rectangle {
    double width;
    double height;
};
// Структура с typedef
typedef struct {
    char name[50];
    int age;
    double gpa;
} Student;
// Создание и инициализация структур
struct Rectangle rect1 = {5.0, 3.0};
Student student1 = {"Alice", 20, 3.75};
// Доступ к членам структуры
printf("Area: %.2f\n", rect1.width * rect1.height);
printf("Student: %s, Age: %d\n", student1.name, student1.age);
```

### Вложенные структуры

| Действие | Синтаксис |
| --- | --- |
| Структуры, содержащие другие структуры. | `struct Line { struct Point start, end; };` |

```c
typedef struct {
    int day, month, year;
} Date;
typedef struct {
    char name[50];
    Date birthdate;
    double salary;
} Employee;
Employee emp = {
    "John Smith",
    {15, 6, 1985},
    50000.0
};
printf("Born: %d/%d/%d\n",
       emp.birthdate.day,
       emp.birthdate.month,
       emp.birthdate.year);
```

### Указатели на структуры

| Действие | Синтаксис |
| --- | --- |
| Использование указателей для доступа и изменения структур. | `point->x = 10;` |

```c
Student *student_ptr = &student1;
// Доступ через указатель (два способа)
printf("Name: %s\n", (*student_ptr).name);
printf("Age: %d\n", student_ptr->age);
// Изменение через указатель
student_ptr->age = 21;
strcpy(student_ptr->name, "Alice Johnson");
// Динамическое выделение структуры
Student *new_student = (Student*)malloc(sizeof(Student));
if (new_student != NULL) {
    strcpy(new_student->name, "Bob");
    new_student->age = 19;
    new_student->gpa = 3.2;
    free(new_student);
}
```

### Объединения и перечисления

| Действие | Синтаксис |
| --- | --- |
| Альтернативные методы организации данных. | `enum Color { RED, GREEN, BLUE };` |

```c
// Объединение (Union) - общее пространство памяти
union Data {
    int integer;
    float floating;
    char character;
};
union Data data;
data.integer = 42;
printf("Integer: %d\n", data.integer);
// Перечисление (Enum)
enum Weekday {
    MONDAY, TUESDAY, WEDNESDAY,
    THURSDAY, FRIDAY, SATURDAY, SUNDAY
};
enum Weekday today = FRIDAY;
printf("Today is day %d\n", today);
```

## Операции ввода/вывода файлов

### Чтение файлов

| Действие | Синтаксис |
| --- | --- |
| Чтение данных из текстовых файлов. | `FILE *file = fopen("data.txt", "r");` |

```c
#include <stdio.h>
// Чтение файла посимвольно
FILE *file = fopen("data.txt", "r");
if (file != NULL) {
    int ch;
    while ((ch = fgetc(file)) != EOF) {
        putchar(ch);
    }
    fclose(file);
}
// Чтение построчно
FILE *file2 = fopen("lines.txt", "r");
char buffer[256];
while (fgets(buffer, sizeof(buffer), file2) != NULL) {
    printf("Line: %s", buffer);
}
fclose(file2);
// Чтение форматированных данных
FILE *numbers = fopen("numbers.txt", "r");
int num;
while (fscanf(numbers, "%d", &num) == 1) {
    printf("Number: %d\n", num);
}
fclose(numbers);
```

### Проверка ошибок

| Действие | Синтаксис |
| --- | --- |
| Безопасная обработка файловых операций. | `if (!file) { perror("fopen"); return 1; }` |

```c
FILE *file = fopen("data.txt", "r");
if (file == NULL) {
    printf("Error opening file!\n");
    perror("fopen");  // Вывод системного сообщения об ошибке
    return 1;
}
// Проверка ошибок чтения
if (ferror(file)) {
    printf("Error reading file!\n");
}
// Проверка конца файла
if (feof(file)) {
    printf("Reached end of file\n");
}
fclose(file);
```

### Запись в файлы

| Действие | Синтаксис |
| --- | --- |
| Запись данных в текстовые файлы. | `fprintf(file, "%s\n", text);` |

```c
// Запись в файл
FILE *outfile = fopen("output.txt", "w");
if (outfile != NULL) {
    fprintf(outfile, "Hello, file!\n");
    fprintf(outfile, "Number: %d\n", 42);
    fclose(outfile);
}
// Добавление в существующий файл
FILE *appendfile = fopen("log.txt", "a");
if (appendfile != NULL) {
    fprintf(appendfile, "New log entry\n");
    fclose(appendfile);
}
// Запись массива в файл
int numbers[] = {1, 2, 3, 4, 5};
FILE *numfile = fopen("numbers.txt", "w");
for (int i = 0; i < 5; i++) {
    fprintf(numfile, "%d ", numbers[i]);
}
fclose(numfile);
```

### Операции с бинарными файлами

| Действие | Синтаксис |
| --- | --- |
| Эффективное чтение и запись бинарных данных. | `fread(buffer, 1, sizeof buffer, file);` |

```c
// Запись бинарных данных
Student students[3] = {
    {"Alice", 20, 3.75},
    {"Bob", 21, 3.2},
    {"Charlie", 19, 3.9}
};
FILE *binfile = fopen("students.bin", "wb");
fwrite(students, sizeof(Student), 3, binfile);
fclose(binfile);
// Чтение бинарных данных
Student loaded_students[3];
FILE *readbin = fopen("students.bin", "rb");
fread(loaded_students, sizeof(Student), 3, readbin);
fclose(readbin);
```

## Манипуляции со строками

### Функции для работы со строками

<!-- quick: size_t n = strlen(text); -->

| Действие | Синтаксис |
| --- | --- |
| Общие операции со строками из библиотеки string.h. | `size_t len = strlen(text);` |

```c
#include <string.h>
char str1[50] = "Hello";
char str2[] = "World";
char dest[100];
// Длина строки
int len = strlen(str1);
printf("Length: %d\n", len);
// Копирование строки
strcpy(dest, str1);
strncpy(dest, str1, 10); // Копировать первые 10 символов
// Конкатенация строк
strcat(dest, " ");
strcat(dest, str2);
strncat(dest, "!", 1);   // Добавить 1 символ
// Сравнение строк
int result = strcmp(str1, str2);
if (result == 0) {
    printf("Strings are equal\n");
}
```

### Поиск в строках

| Действие | Синтаксис |
| --- | --- |
| Поиск подстрок и символов в строках. | `const char *hit = strstr(text, "abc");` |

```c
char text[] = "The quick brown fox";
char *ptr;
// Найти первое вхождение символа
ptr = strchr(text, 'q');
if (ptr != NULL) {
    printf("Found 'q' at position: %ld\n", ptr - text);
}
// Найти последнее вхождение
ptr = strrchr(text, 'o');
printf("Last 'o' at position: %ld\n", ptr - text);
// Найти подстроку
ptr = strstr(text, "brown");
if (ptr != NULL) {
    printf("Found 'brown' at: %s\n", ptr);
}
```

### Преобразование строк

| Действие | Синтаксис |
| --- | --- |
| Преобразование строк в числа и наоборот. | `long value = strtol(text, &end, 10);` |

```c
#include <stdlib.h>
// Преобразование строки в число
char num_str[] = "12345";
char float_str[] = "3.14159";
int num = atoi(num_str);
long long_num = atol(num_str);
double float_num = atof(float_str);
printf("Integer: %d\n", num);
printf("Long: %ld\n", long_num);
printf("Double: %.2f\n", float_num);
// Число в строку (используя sprintf)
char buffer[50];
sprintf(buffer, "%d", 42);
sprintf(buffer, "%.2f", 3.14159);
printf("String: %s\n", buffer);
```

### Пользовательская обработка строк

| Действие | Синтаксис |
| --- | --- |
| Ручные методы манипулирования строками. | `for (char *p = text; *p; ++p) { putchar(*p); }` |

```c
// Подсчет символов в строке
int countChar(char *str, char target) {
    int count = 0;
    while (*str) {
        if (*str == target) count++;
        str++;
    }
    return count;
}
// Реверс строки на месте
void reverseString(char *str) {
    int len = strlen(str);
    for (int i = 0; i < len/2; i++) {
        char temp = str[i];
        str[i] = str[len-1-i];
        str[len-1-i] = temp;
    }
}
```

## Процесс компиляции и сборки

### Компиляция GCC

<!-- quick: gcc -Wall -Wextra main.c -o app -->

| Действие | Синтаксис |
| --- | --- |
| Базовая компиляция | `gcc -o program main.c` |
| С информацией для отладки | `gcc -g -o program main.c` |
| Уровни оптимизации | `gcc -O2 -o program main.c` |
| Несколько исходных файлов | `gcc -o program main.c utils.c math.c` |
| Включение дополнительных директорий | `gcc -I/usr/local/include -o program main.c` |
| Линковка библиотек | `gcc -o program main.c -lm -lpthread` |

### Стандарты C

| Действие | Синтаксис |
| --- | --- |
| Стандарт C90/C89 (ANSI C) | `gcc -std=c89 -o program main.c` |
| Стандарт C99 | `gcc -std=c99 -o program main.c` |
| Стандарт C11 (рекомендуется) | `gcc -std=c11 -o program main.c` |
| Стандарт C18 (последний) | `gcc -std=c18 -o program main.c` |
| Включить все предупреждения | `gcc -Wall -Wextra -std=c11 -o program main.c` |

### Основы Makefile

| Действие | Синтаксис |
| --- | --- |
| Автоматизация компиляции с помощью утилиты make. | `make` |

```makefile
# Простой Makefile
CC = gcc
CFLAGS = -std=c11 -Wall -g
TARGET = program
SOURCES = main.c utils.c
$(TARGET): $(SOURCES)
$(CC) $(CFLAGS) -o $(TARGET) $(SOURCES)
clean:
rm -f $(TARGET)
.PHONY: clean
```

## Лучшие практики и советы

### Соглашения об именовании

| Действие | Синтаксис |
| --- | --- |
| Последовательное именование делает код более читаемым. | `const int MAX_SIZE = 100;` |

```c
// Переменные и функции: snake_case
int student_count;
double calculate_average(int scores[], int size);
// Константы: UPPER_CASE
#define MAX_BUFFER_SIZE 1024
#define PI 3.14159
// Структуры: PascalCase или snake_case
typedef struct {
    char name[50];
    int age;
} Student;
// Глобальные переменные: префикс g_
int g_total_count = 0;
// Параметры функции: понятные имена
void process_data(int *input_array, int array_size);
```

### Безопасность памяти

| Действие | Синтаксис |
| --- | --- |
| Предотвращение распространенных ошибок, связанных с памятью. | `free(p);` |

```c
// Всегда инициализируйте переменные
int count = 0;        // Хорошо
int count;            // Опасно - неинициализированная
// Проверка возвращаемого значения malloc
int *ptr = malloc(sizeof(int) * 10);
if (ptr == NULL) {
    printf("Memory allocation failed!\n");
    return -1;
}
// Всегда освобождайте выделенную память
free(ptr);
ptr = NULL;  // Предотвращение случайного повторного использования
// Проверка границ массива
for (int i = 0; i < array_size; i++) {
    // Безопасный доступ к массиву
    array[i] = i;
}
```

### Советы по производительности

| Действие | Синтаксис |
| --- | --- |
| Написание эффективного кода на C. | `gcc -O2 main.c -o app` |

```c
// Использование подходящих типов данных
char small_num = 10;   // Для небольших значений
int normal_num = 1000; // Для типичных целых чисел
// Минимизация вызовов функций в циклах
int len = strlen(str); // Вычислить один раз
for (int i = 0; i < len; i++) {
    // Обработка строки
}
// Использование register для часто используемых переменных
register int counter;
// Предпочитайте массивы динамическому выделению, если размер известен
int fixed_array[100];  // Выделение в стеке
// Против
int *dynamic_array = malloc(100 * sizeof(int));
```

### Организация кода

| Действие | Синтаксис |
| --- | --- |
| Структурирование кода для удобства сопровождения. | `#include "utils.h"` |

```c
// Заголовочный файл (utils.h)
#ifndef UTILS_H
#define UTILS_H
// Прототипы функций
double calculate_area(double radius);
int fibonacci(int n);
// Определение структур
typedef struct {
    int x, y;
} Point;
#endif // UTILS_H
// Файл реализации (utils.c)
#include "utils.h"
#include <math.h>
double calculate_area(double radius) {
    return M_PI * radius * radius;
}
```

## Соответствующие ссылки

- [Шпаргалка по C++](./cpp.md)
- [Шпаргалка по Java](./java.md)
- [Шпаргалка по Python](https://labex.io/pythoncheatsheet/ru)
- [Шпаргалка по JavaScript](./javascript.md)
- [Шпаргалка по Golang](./golang.md)
- [Шпаргалка по командам Linux](https://linux-commands.labex.io/ru)
- [Шпаргалка по Shell](./shell.md)
- [Шпаргалка по DevOps](./devops.md)
- [Шпаргалка по GDB](./gdb.md)
