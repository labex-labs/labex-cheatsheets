---
reference: syntax
title: 'Шпаргалка по C++ | LabEx'
description: 'Изучите программирование на C++ с помощью этой исчерпывающей шпаргалки. Быстрый справочник по синтаксису C++, ООП, STL, шаблонам, управлению памятью и функциям современного C++ для разработчиков ПО.'
pdfUrl: '/cheatsheets/pdf/cpp-cheatsheet.pdf'
---

# Шпаргалка по C++

> [Изучите C++ с практическими лабораториями](https://labex.io/ru/learn/cpp)
>
> Изучайте программирование на C++ с помощью практических лабораторных работ и сценариев из реального мира. LabEx предлагает комплексные курсы по C++, охватывающие основной синтаксис, объектно-ориентированное программирование, контейнеры STL, управление памятью и продвинутые методы. Освойте мощные возможности C++ для создания высокопроизводительных приложений и системного программного обеспечения.

## Базовый синтаксис и структура

### Программа "Hello World"

| Действие | Синтаксис |
| --- | --- |
| Базовая структура программы на C++. | `std::cout << "Hello, World!\n";` |

```cpp
#include <iostream>
using namespace std;
int main() {
    cout << "Hello, World!" << endl;
    return 0;
}
```

### Заголовки и пространства имен

| Действие | Синтаксис |
| --- | --- |
| Подключение библиотек и управление пространствами имен. | `#include <iostream>` |

```cpp
#include <iostream>  // Поток ввода/вывода
#include <vector>    // Динамические массивы
#include <string>    // Класс строки
#include <algorithm> // Алгоритмы STL
using namespace std;
// Или указывать индивидуально:
// using std::cout;
// using std::cin;
```

### Комментарии

| Действие | Синтаксис |
| --- | --- |
| Однострочные и многострочные комментарии. | `// Comment` |

```cpp
// Однострочный комментарий
/*
Многострочный комментарий
охватывает несколько строк
*/
// TODO: Реализовать функцию
/* FIXME: Ошибка в этом разделе */
```

### Функция Main

| Действие | Синтаксис |
| --- | --- |
| Точка входа программы с возвращаемыми значениями. | `int main() { return 0; }` |

```cpp
int main() {
    // Код программы здесь
    return 0;  // Успех
}
int main(int argc, char* argv[]) {
    // argc: количество аргументов
    // argv: значения аргументов (командная строка)
    return 0;
}
```

:::quiz cpp-main-1
В чем разница между операторами вывода в C и C++?

- [ ] Разницы нет
- [x] C использует printf(), C++ использует cout с оператором <<
- [ ] C++ не поддерживает вывод
- [ ] C использует cout, C++ использует printf

C использует `printf()` из stdio.h, в то время как C++ использует `cout` из iostream с оператором вставки потока `<<`. C++ также поддерживает printf для совместимости.
:::

### Базовый вывод

<!-- quick: std::cout << "Hello\n"; -->

| Действие | Синтаксис |
| --- | --- |
| Отображение текста и переменных в консоли. | `std::cout << value << '\n';` |

```cpp
cout << "Hello" << endl;
cout << "Value: " << 42 << endl;
// Несколько значений в одной строке
cout << "Name: " << name << ", Age: " << age << endl;
```

### Базовый ввод

| Действие | Синтаксис |
| --- | --- |
| Чтение ввода пользователя из консоли. | `std::getline(std::cin, name);` |

```cpp
int age;
string name;
cin >> age;
cin >> name;
// Чтение всей строки с пробелами
getline(cin, name);
```

## Типы данных и переменные

### Примитивные типы

| Действие | Синтаксис |
| --- | --- |
| Основные типы данных для хранения различных видов значений. | `bool active = true;` |

```cpp
// Целочисленные типы
int age = 25;
short small_num = 100;
long large_num = 1000000L;
long long huge_num = 9223372036854775807LL;
// Типы с плавающей точкой
float price = 19.99f;
double precise = 3.14159265359;
// Символ и булево значение
char grade = 'A';
bool is_valid = true;
```

### Строки и массивы

| Действие | Синтаксис |
| --- | --- |
| Типы данных для текста и коллекций. | `std::string name = "Alice";` |

```cpp
// Строки
string name = "John Doe";
string empty_str;
// Массивы
int numbers[5] = {1, 2, 3, 4, 5};
int matrix[3][3] = {{1,2,3}, {4,5,6}, {7,8,9}};
// Динамические массивы (векторы)
vector<int> dynamic_array = {10, 20, 30};
vector<string> names(5); // Размер 5, пустые строки
```

:::quiz cpp-vector-1
В чем основное преимущество `vector` перед обычными массивами в C++?

- [ ] Векторы работают быстрее
- [x] Векторы могут динамически изменять размер, в то время как массивы имеют фиксированный размер
- [ ] Векторы используют меньше памяти
- [ ] Преимуществ нет

`vector` — это динамический массив, который может расти или уменьшаться во время выполнения, в отличие от обычных массивов, размер которых фиксируется на этапе компиляции. Это делает векторы более гибкими для многих сценариев использования.
:::

### Константы и Auto

<!-- quick: const auto count = 3; -->

| Действие | Синтаксис |
| --- | --- |
| Неизменяемые значения и автоматическое определение типа. | `constexpr auto limit = 10;` |

```cpp
// Константы
const int MAX_SIZE = 100;
const double PI = 3.14159;
// Ключевое слово Auto (C++11+)
auto x = 42;        // int
auto y = 3.14;      // double
auto name = "John"; // const char*
// Псевдонимы типов
typedef unsigned int uint;
using real = double;
```

## Структуры управления потоком

### Условные операторы

| Действие | Синтаксис |
| --- | --- |
| Принятие решений на основе условий. | `if (n > 0) { std::cout << n; }` |

```cpp
// Оператор If-else
if (age >= 18) {
    cout << "Adult" << endl;
} else if (age >= 13) {
    cout << "Teenager" << endl;
} else {
    cout << "Child" << endl;
}
// Тернарный оператор
string status = (age >= 18) ? "Adult" : "Minor";
// Оператор Switch
switch (grade) {
    case 'A':
        cout << "Excellent!" << endl;
        break;
    case 'B':
        cout << "Good job!" << endl;
        break;
    default:
        cout << "Keep trying!" << endl;
}
```

### Циклы For

<!-- quick: for (auto id : ids) {} -->

| Действие | Синтаксис |
| --- | --- |
| Итерация с циклами, основанными на счетчике. | `for (const auto& item : items) { std::cout << item; }` |

```cpp
// Традиционный цикл for
for (int i = 0; i < 10; i++) {
    cout << i << " ";
}
// Цикл for на основе диапазона (C++11+)
vector<int> numbers = {1, 2, 3, 4, 5};
for (int num : numbers) {
    cout << num << " ";
}
// Auto с циклом на основе диапазона
for (auto& item : container) {
    // Обработка элемента
}
```

:::quiz cpp-range-for-1
Что такое цикл for на основе диапазона в C++?

- [ ] Цикл, который работает только с массивами
- [x] Цикл, который автоматически перебирает все элементы в контейнере
- [ ] Цикл, который работает бесконечно
- [ ] Цикл, который требует ручного управления индексами

Циклы for на основе диапазона (введенные в C++11) автоматически перебирают все элементы в контейнере (например, векторах, массивах, строках) без необходимости вручную управлять индексами. Синтаксис: `for (auto item : container)`.
:::

### Циклы While

| Действие | Синтаксис |
| --- | --- |
| Итерация на основе условия. | `while (n > 0) { --n; }` |

```cpp
// Цикл While
int count = 0;
while (count < 5) {
    cout << count << endl;
    count++;
}
// Цикл Do-while (выполняется как минимум один раз)
int input;
do {
    cout << "Enter a number (0 to quit): ";
    cin >> input;
} while (input != 0);
```

### Управление циклами

| Действие | Синтаксис |
| --- | --- |
| Операторы break и continue. | `if (done) break;` |

```cpp
for (int i = 0; i < 10; i++) {
    if (i == 3) {
        continue; // Пропустить итерацию
    }
    if (i == 7) {
        break;    // Выйти из цикла
    }
    cout << i << " ";
}
// Вложенные циклы с именованным break
for (int i = 0; i < 3; i++) {
    for (int j = 0; j < 3; j++) {
        if (i == j) break; // Прерывается только внутренний цикл
        cout << i << "," << j << " ";
    }
}
```

## Функции

### Объявление и определение функции

| Действие | Синтаксис |
| --- | --- |
| Создание многократно используемых блоков кода. | `int add(int a, int b) { return a + b; }` |

```cpp
// Объявление функции (прототип)
int add(int a, int b);
void printMessage(string msg);
// Определение функции
int add(int a, int b) {
    return a + b;
}
void printMessage(string msg) {
    cout << msg << endl;
}
// Вызов функции
int result = add(5, 3);
printMessage("Hello, functions!");
```

### Перегрузка функций

| Действие | Синтаксис |
| --- | --- |
| Несколько функций с одинаковым именем. | `double add(double a, double b) { return a + b; }` |

```cpp
// Разные типы параметров
int multiply(int a, int b) {
    return a * b;
}
double multiply(double a, double b) {
    return a * b;
}
// Разное количество параметров
int multiply(int a, int b, int c) {
    return a * b * c;
}
```

### Параметры по умолчанию

| Действие | Синтаксис |
| --- | --- |
| Предоставление значений по умолчанию для параметров функции. | `void greet(std::string name = "World");` |

```cpp
void greet(string name, string greeting = "Hello") {
    cout << greeting << ", " << name << "!" << endl;
}
// Вызовы функций
greet("Alice");              // Используется значение по умолчанию "Hello"
greet("Bob", "Good morning"); // Используется настраиваемое приветствие
```

### Передача по ссылке

| Действие | Синтаксис |
| --- | --- |
| Изменение переменных через параметры функции. | `void increment(int& n) { ++n; }` |

```cpp
// Передача по значению (копия)
void changeValue(int x) {
    x = 100; // Оригинальная переменная не изменится
}
// Передача по ссылке
void changeReference(int& x) {
    x = 100; // Оригинальная переменная изменится
}
// Константная ссылка (только для чтения, эффективно)
void processLargeData(const vector<int>& data) {
    // Можно читать данные, но не изменять
}
```

## Объектно-ориентированное программирование

### Определение класса

| Действие | Синтаксис |
| --- | --- |
| Определение пользовательских типов данных с атрибутами и методами. | `class Point { public: int x, y; };` |

```cpp
class Rectangle {
private:
    double width, height;
public:
    // Конструктор
    Rectangle(double w, double h) : width(w), height(h) {}

    // Конструктор по умолчанию
    Rectangle() : width(0), height(0) {}

    // Функции-члены
    double area() const {
        return width * height;
    }

    void setDimensions(double w, double h) {
        width = w;
        height = h;
    }

    // Функции-получатели (геттеры)
    double getWidth() const { return width; }
    double getHeight() const { return height; }
};
```

### Создание и использование объектов

| Действие | Синтаксис |
| --- | --- |
| Создание экземпляров и использование объектов класса. | `Point point{1, 2};` |

```cpp
// Создание объектов
Rectangle rect1(5.0, 3.0);
Rectangle rect2; // Конструктор по умолчанию
// Использование функций-членов
cout << "Area: " << rect1.area() << endl;
rect2.setDimensions(4.0, 2.0);
// Динамическое выделение
Rectangle* rect3 = new Rectangle(6.0, 4.0);
cout << rect3->area() << endl;
delete rect3; // Освобождение памяти
```

### Наследование

| Действие | Синтаксис |
| --- | --- |
| Создание специализированных классов на основе базовых классов. | `class Dog : public Animal {};` |

```cpp
class Shape {
protected:
    string color;

public:
    Shape(string c) : color(c) {}
    virtual double area() const = 0; // Чисто виртуальная функция
    string getColor() const { return color; }
};
class Circle : public Shape {
private:
    double radius;

public:
    Circle(double r, string c) : Shape(c), radius(r) {}

    double area() const override {
        return 3.14159 * radius * radius;
    }
};
```

### Полиморфизм

| Действие | Синтаксис |
| --- | --- |
| Использование указателей базового класса для доступа к объектам производного класса. | `virtual void draw() const = 0;` |

```cpp
// Виртуальные функции и полиморфизм
vector<Shape*> shapes;
shapes.push_back(new Circle(5.0, "red"));
shapes.push_back(new Rectangle(4.0, 6.0));
for (Shape* shape : shapes) {
    cout << "Area: " << shape->area() << endl;
    // Вызывается соответствующий метод производного класса
}
```

## Управление памятью

### Динамическое выделение памяти

| Действие | Синтаксис |
| --- | --- |
| Выделение и освобождение памяти во время выполнения. | `auto data = std::make_unique<int[]>(n);` |

```cpp
// Один объект
int* ptr = new int(42);
cout << *ptr << endl;
delete ptr;
ptr = nullptr;
// Выделение массива
int* arr = new int[10];
for (int i = 0; i < 10; i++) {
    arr[i] = i * i;
}
delete[] arr;
// Проверка на сбой выделения
int* large_array = new(nothrow) int[1000000];
if (large_array == nullptr) {
    cout << "Allocation failed!" << endl;
}
```

### Умные указатели (C++11+)

| Действие | Синтаксис |
| --- | --- |
| Автоматическое управление памятью с помощью RAII. | `auto ptr = std::make_shared<int>(42);` |

```cpp
#include <memory>
// unique_ptr (эксклюзивное владение)
unique_ptr<int> ptr1 = make_unique<int>(42);
unique_ptr<int> ptr2 = move(ptr1); // Передача владения
// shared_ptr (совместное владение)
shared_ptr<int> sptr1 = make_shared<int>(100);
shared_ptr<int> sptr2 = sptr1; // Совместное владение
cout << sptr1.use_count() << endl; // Счетчик ссылок
```

### Ссылки против указателей

| Действие | Синтаксис |
| --- | --- |
| Два способа косвенного доступа к объектам. | `int& ref = value;` |

```cpp
int x = 10;
// Ссылка (псевдоним)
int& ref = x;  // Должна быть инициализирована
ref = 20;      // Изменяет x на 20
// Указатель
int* ptr = &x; // Указывает на адрес x
*ptr = 30;     // Разыменование и изменение x
ptr = nullptr; // Может указывать на ничто
// Вариации с const
const int* ptr1 = &x;    // Нельзя изменять значение
int* const ptr2 = &x;    // Нельзя изменять адрес
const int* const ptr3 = &x; // Нельзя изменять ни то, ни другое
```

### Стек против Кучи

| Действие | Синтаксис |
| --- | --- |
| Стратегии выделения памяти. | `auto heap = std::make_unique<int>(42);` |

```cpp
// Выделение в стеке (автоматическое)
int stack_var = 42;
int stack_array[100];
// Выделение в куче (динамическое)
int* heap_var = new int(42);
int* heap_array = new int[100];
// Объекты в стеке очищаются автоматически
// Объекты в куче должны быть удалены вручную
delete heap_var;
delete[] heap_array;
```

## Стандартная библиотека шаблонов (STL)

### Контейнеры: Vector и String

<!-- quick: std::vector<int> ids{3, 1, 2}; -->

| Действие | Синтаксис |
| --- | --- |
| Динамические массивы и манипуляции со строками. | `std::vector<int> ids{1, 2, 3};` |

```cpp
#include <vector>
#include <string>
// Операции с вектором
vector<int> nums = {1, 2, 3};
nums.push_back(4);        // Добавить элемент
nums.pop_back();          // Удалить последний
nums.insert(nums.begin() + 1, 10); // Вставить по позиции
nums.erase(nums.begin()); // Удалить первый
// Операции со строками
string text = "Hello";
text += " World";         // Конкатенация
text.append("!");         // Добавить в конец
cout << text.substr(0, 5) << endl; // Подстрока
text.replace(6, 5, "C++"); // Заменить "World" на "C++"
```

### Контейнеры: Map и Set

| Действие | Синтаксис |
| --- | --- |
| Ассоциативные контейнеры для пар ключ-значение и уникальных элементов. | `std::map<std::string, int> scores;` |

```cpp
#include <map>
#include <set>
// Map (пары ключ-значение)
map<string, int> ages;
ages["Alice"] = 25;
ages["Bob"] = 30;
ages.insert({"Charlie", 35});
// Set (уникальные элементы)
set<int> unique_nums = {3, 1, 4, 1, 5, 9};
unique_nums.insert(2);
unique_nums.erase(1);
// Автоматически отсортировано: {2, 3, 4, 5, 9}
```

### Алгоритмы

<!-- quick: std::sort(ids.begin(), ids.end()); -->

| Действие | Синтаксис |
| --- | --- |
| Алгоритмы STL для общих операций. | `std::sort(ids.begin(), ids.end());` |

```cpp
#include <algorithm>
vector<int> nums = {64, 34, 25, 12, 22, 11, 90};
// Сортировка
sort(nums.begin(), nums.end());
sort(nums.rbegin(), nums.rend()); // Обратная сортировка
// Поиск
auto it = find(nums.begin(), nums.end(), 25);
if (it != nums.end()) {
    cout << "Found at position: " << it - nums.begin();
}
// Другие полезные алгоритмы
reverse(nums.begin(), nums.end());
int max_val = *max_element(nums.begin(), nums.end());
int count = count_if(nums.begin(), nums.end(),
                    [](int x) { return x > 50; });
```

### Итераторы

| Действие | Синтаксис |
| --- | --- |
| Навигация по контейнерам эффективно. | `auto it = ids.begin();` |

```cpp
vector<string> words = {"hello", "world", "cpp"};
// Типы итераторов
vector<string>::iterator it;
auto it2 = words.begin(); // Auto в C++11
// Итерация по контейнеру
for (it = words.begin(); it != words.end(); ++it) {
    cout << *it << " ";
}
// Цикл на основе диапазона (предпочтительнее)
for (const auto& word : words) {
    cout << word << " ";
}
```

## Операции ввода/вывода

### Файловый ввод: Чтение файлов

| Действие | Синтаксис |
| --- | --- |
| Чтение данных из текстовых файлов. | `std::ifstream in("data.txt");` |

```cpp
#include <fstream>
#include <sstream>
// Чтение всего файла
ifstream file("data.txt");
if (file.is_open()) {
    string line;
    while (getline(file, line)) {
        cout << line << endl;
    }
    file.close();
}
// Чтение по словам
ifstream file2("numbers.txt");
int number;
while (file2 >> number) {
    cout << number << " ";
}
// Чтение с проверкой ошибок
if (!file.good()) {
    cerr << "Error reading file!" << endl;
}
```

### Обработка строковых потоков

| Действие | Синтаксис |
| --- | --- |
| Разбор и манипулирование строками как потоками. | `std::istringstream in(text);` |

```cpp
#include <sstream>
// Разбор значений, разделенных запятыми
string data = "apple,banana,cherry";
stringstream ss(data);
string item;
vector<string> fruits;
while (getline(ss, item, ',')) {
    fruits.push_back(item);
}
// Преобразование строк в числа
string num_str = "123";
int num = stoi(num_str);
double d = stod("3.14159");
string back_to_str = to_string(num);
```

### Файловый вывод: Запись в файлы

| Действие | Синтаксис |
| --- | --- |
| Запись данных в текстовые файлы. | `std::ofstream out("data.txt");` |

```cpp
// Запись в файл
ofstream outfile("output.txt");
if (outfile.is_open()) {
    outfile << "Hello, file!" << endl;
    outfile << "Number: " << 42 << endl;
    outfile.close();
}
// Добавление в существующий файл
ofstream appendfile("log.txt", ios::app);
appendfile << "New log entry" << endl;
// Запись вектора в файл
vector<int> numbers = {1, 2, 3, 4, 5};
ofstream numfile("numbers.txt");
for (int num : numbers) {
    numfile << num << " ";
}
```

### Форматирование потока

| Действие | Синтаксис |
| --- | --- |
| Управление форматом и точностью вывода. | `std::cout << std::fixed << std::setprecision(2) << price;` |

```cpp
#include <iomanip>
double pi = 3.14159265;
cout << fixed << setprecision(2) << pi << endl; // 3.14
cout << setw(10) << "Right" << endl;          // Выравнивание по правому краю
cout << left << setw(10) << "Left" << endl;     // Выравнивание по левому краю
cout << hex << 255 << endl;                    // Шестнадцатеричный формат: ff
```

## Обработка ошибок

### Блоки Try-Catch

| Действие | Синтаксис |
| --- | --- |
| Обработка исключений, которые могут возникнуть во время выполнения. | `try { run(); } catch (const std::exception& e) { log(e.what()); }` |

```cpp
try {
    int result = 10 / 0; // Это может вызвать исключение
    vector<int> vec(5);
    vec.at(10) = 100;    // Доступ за пределами диапазона

} catch (const exception& e) {
    cout << "Exception caught: " << e.what() << endl;
} catch (...) {
    cout << "Unknown exception caught!" << endl;
}
// Конкретные типы исключений
try {
    string str = "abc";
    int num = stoi(str); // Вызывает invalid_argument
} catch (const invalid_argument& e) {
    cout << "Invalid argument: " << e.what() << endl;
} catch (const out_of_range& e) {
    cout << "Out of range: " << e.what() << endl;
}
```

### Генерация пользовательских исключений

| Действие | Синтаксис |
| --- | --- |
| Создание и генерация собственных исключений. | `throw std::invalid_argument("Invalid input");` |

```cpp
// Класс пользовательского исключения
class CustomException : public exception {
    string message;
public:
    CustomException(const string& msg) : message(msg) {}
    const char* what() const noexcept override {
        return message.c_str();
    }
};
// Функция, которая генерирует исключение
void validateAge(int age) {
    if (age < 0 || age > 150) {
        throw CustomException("Invalid age range!");
    }
}
// Использование
try {
    validateAge(-5);
} catch (const CustomException& e) {
    cout << e.what() << endl;
}
```

### Паттерн RAII

| Действие | Синтаксис |
| --- | --- |
| Инициализация ресурсов при приобретении для безопасного управления ресурсами. | `std::lock_guard<std::mutex> lock(mutex);` |

```cpp
// RAII с умными указателями
{
    unique_ptr<int[]> arr = make_unique<int[]>(1000);
    // Массив будет автоматически удален при выходе из области видимости
}
// RAII с файловым вводом/выводом
{
    ifstream file("data.txt");
    // Файл будет автоматически закрыт при выходе из области видимости
    if (file.is_open()) {
        // Обработка файла
    }
}
// Пользовательский класс RAII
class FileHandler {
    FILE* file;
public:
    FileHandler(const char* filename) {
        file = fopen(filename, "r");
    }
    ~FileHandler() {
        if (file) fclose(file);
    }
    FILE* get() { return file; }
};
```

### Утверждения и отладка

| Действие | Синтаксис |
| --- | --- |
| Отладка и проверка предположений программы. | `assert(n > 0);` |

```cpp
#include <cassert>
#include <iostream>
void processArray(int* arr, int size) {
    assert(arr != nullptr);  // Утверждение отладчика
    assert(size > 0);        // Проверка предположения

    // Обработка массива...
}
// Условная компиляция для отладочного вывода
#ifdef DEBUG
    #define DBG_PRINT(x) cout << "DEBUG: " << x << endl
#else
    #define DBG_PRINT(x)
#endif
// Использование
DBG_PRINT("Starting function");
```

## Компиляция и сборка

### Компиляция GCC/G++

<!-- quick: g++ -std=c++17 main.cpp -o app -->

| Действие | Синтаксис |
| --- | --- |
| Базовая компиляция | `g++ -o program main.cpp` |
| С отладочной информацией | `g++ -g -o program main.cpp` |
| Уровни оптимизации | `g++ -O2 -o program main.cpp` |
| Несколько исходных файлов | `g++ -o program main.cpp utils.cpp math.cpp` |
| Включение дополнительных каталогов | `g++ -I/usr/local/include -o program main.cpp` |
| Линковка библиотек | `g++ -o program main.cpp -lm -lpthread` |

### Стандарты современного C++

| Действие | Синтаксис |
| --- | --- |
| Стандарт C++11 | `g++ -std=c++11 -o program main.cpp` |
| Стандарт C++14 | `g++ -std=c++14 -o program main.cpp` |
| Стандарт C++17 (рекомендуется) | `g++ -std=c++17 -o program main.cpp` |
| Стандарт C++20 (последний) | `g++ -std=c++20 -o program main.cpp` |
| Включить все предупреждения | `g++ -Wall -Wextra -std=c++17 -o program main.cpp` |

### Основы Makefile

| Действие | Синтаксис |
| --- | --- |
| Автоматизация компиляции с помощью утилиты make. | `make` |

```makefile
# Простой Makefile
CXX = g++
CXXFLAGS = -std=c++17 -Wall -g
TARGET = program
SOURCES = main.cpp utils.cpp
$(TARGET): $(SOURCES)
$(CXX) $(CXXFLAGS) -o $(TARGET) $(SOURCES)
clean:
rm -f $(TARGET)
.PHONY: clean
```

## Рекомендации и советы

### Соглашения об именовании

| Действие | Синтаксис |
| --- | --- |
| Последовательное именование делает код более читаемым. | `constexpr int MaxSize = 100;` |

```cpp
// Переменные и функции: snake_case или camelCase
int student_count;
int studentCount;
void calculateAverage();
// Константы: UPPER_CASE
const int MAX_BUFFER_SIZE = 1024;
const double PI = 3.14159;
// Классы: PascalCase
class StudentRecord {
    // Переменные-члены: префикс m_ или суффикс _
    string m_name;
    int age_;

public:
    // Публичный интерфейс
    void setName(const string& name);
    string getName() const;
};
```

### Безопасность памяти

| Действие | Синтаксис |
| --- | --- |
| Предотвращение распространенных ошибок, связанных с памятью. | `auto ptr = std::make_unique<int>(0);` |

```cpp
// Используйте умные указатели вместо сырых указателей
auto ptr = make_unique<int>(42);
auto shared = make_shared<vector<int>>(10);
// Инициализируйте переменные
int count = 0;        // Хорошо
int count;            // Опасно - неинициализировано
// Циклы на основе диапазона более безопасны
for (const auto& item : container) {
    // Безопасная обработка элемента
}
// Проверка допустимости указателя
if (ptr != nullptr) {
    // Безопасно разыменовывать
}
```

### Советы по производительности

| Действие | Синтаксис |
| --- | --- |
| Пишите эффективный код на C++. | `items.reserve(100);` |

```cpp
// Передавайте большие объекты по const-ссылке
void processData(const vector<int>& data) {
    // Избегайте копирования больших объектов
}
// Используйте префиксный инкремент для итераторов
for (auto it = vec.begin(); it != vec.end(); ++it) {
    // ++it часто быстрее, чем it++
}
// Резервируйте емкость вектора, когда размер известен
vector<int> numbers;
numbers.reserve(1000); // Избегайте повторного выделения
// Используйте emplace вместо push для объектов
vector<string> words;
words.emplace_back("Hello"); // Конструирование на месте
words.push_back(string("World")); // Конструирование, затем копирование
```

### Организация кода

| Действие | Синтаксис |
| --- | --- |
| Структурируйте код для удобства сопровождения. | `#include "utils.hpp"` |

```cpp
// Заголовочный файл (utils.h)
#ifndef UTILS_H
#define UTILS_H
class MathUtils {
public:
    static double calculateArea(double radius);
    static int fibonacci(int n);
};
#endif // UTILS_H
// Файл реализации (utils.cpp)
#include "utils.h"
#include <cmath>
double MathUtils::calculateArea(double radius) {
    return M_PI * radius * radius;
}
// Используйте const-функции-члены, когда это возможно
double getRadius() const { return radius; }
```

## Соответствующие ссылки

- [Шпаргалка по программированию на C](./c-programming.md)
- [Шпаргалка по Java](./java.md)
- [Шпаргалка по Python](https://labex.io/pythoncheatsheet/ru)
- [Шпаргалка по JavaScript](./javascript.md)
- [Шпаргалка по Golang](./golang.md)
- [Шпаргалка по командам Linux](https://linux-commands.labex.io/ru)
- [Шпаргалка по Shell](./shell.md)
- [Шпаргалка по DevOps](./devops.md)
- [Шпаргалка по GDB](./gdb.md)
- [Шпаргалка по Rust](./rust.md)
