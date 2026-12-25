---
reference: syntax
title: 'C++ 速查表 | LabEx'
description: '查阅 vector 的初始化、遍历与排序写法。编译示例使用 C++17，排序函数 std::sort 需要引入 algorithm。'
pdfUrl: '/cheatsheets/pdf/cpp-cheatsheet.pdf'
---

# C++ 速查表

> [通过动手实验学习 C++](https://labex.io/zh/learn/cpp)
>
> 通过动手实验和真实场景学习 C++ 编程。LabEx 提供全面的 C++ 课程，涵盖基本语法、面向对象编程、STL 容器、内存管理和高级技术。掌握 C++ 的强大功能，以构建高性能应用程序和系统软件。

## 基本语法与结构

### Hello World 程序

| 操作 | 语法 |
| --- | --- |
| C++ 程序的结构基础。 | `std::cout << "Hello, World!\n";` |

```cpp
#include <iostream>
using namespace std;
int main() {
    cout << "Hello, World!" << endl;
    return 0;
}
```

### 头文件与命名空间

| 操作 | 语法 |
| --- | --- |
| 包含库和管理命名空间。 | `#include <iostream>` |

```cpp
#include <iostream>  // 输入/输出流
#include <vector>    // 动态数组
#include <string>    // 字符串类
#include <algorithm> // STL 算法
using namespace std;
// 或单独指定：
// using std::cout;
// using std::cin;
```

### 注释

| 操作 | 语法 |
| --- | --- |
| 单行和多行注释。 | `// Comment` |

```cpp
// 单行注释
/*
多行注释
跨越多行
*/
// TODO: 实现功能
/* FIXME: 此处有 Bug */
```

### 主函数

| 操作 | 语法 |
| --- | --- |
| 程序的入口点及返回值。 | `int main() { return 0; }` |

```cpp
int main() {
    // 程序代码在此处
    return 0;  // 成功
}
int main(int argc, char* argv[]) {
    // argc: 参数数量
    // argv: 参数值 (命令行)
    return 0;
}
```

:::quiz cpp-main-1
C 和 C++ 的输出语句有什么区别？

- [ ] 没有区别
- [x] C 使用 printf()，C++ 使用带 << 运算符的 cout
- [ ] C++ 不支持输出
- [ ] C 使用 cout，C++ 使用 printf

C 使用 stdio.h 中的 `printf()`，而 C++ 使用 iostream 中的 `cout` 和流插入运算符 `<<`。C++ 也支持 `printf` 以保持兼容性。
:::

### 基本输出

<!-- quick: std::cout << "Hello\n"; -->

| 操作 | 语法 |
| --- | --- |
| 向控制台显示文本和变量。 | `std::cout << value << '\n';` |

```cpp
cout << "Hello" << endl;
cout << "Value: " << 42 << endl;
// 一行中的多个值
cout << "Name: " << name << ", Age: " << age << endl;
```

### 基本输入

| 操作 | 语法 |
| --- | --- |
| 从控制台读取用户输入。 | `std::getline(std::cin, name);` |

```cpp
int age;
string name;
cin >> age;
cin >> name;
// 读取包含空格的整行
getline(cin, name);
```

## 数据类型与变量

### 基本类型

| 操作 | 语法 |
| --- | --- |
| 用于存储不同种类值的基本数据类型。 | `bool active = true;` |

```cpp
// 整数类型
int age = 25;
short small_num = 100;
long large_num = 1000000L;
long long huge_num = 9223372036854775807LL;
// 浮点类型
float price = 19.99f;
double precise = 3.14159265359;
// 字符和布尔值
char grade = 'A';
bool is_valid = true;
```

### 字符串与数组

| 操作 | 语法 |
| --- | --- |
| 文本和集合数据类型。 | `std::string name = "Alice";` |

```cpp
// 字符串
string name = "John Doe";
string empty_str;
// 数组
int numbers[5] = {1, 2, 3, 4, 5};
int matrix[3][3] = {{1,2,3}, {4,5,6}, {7,8,9}};
// 动态数组 (向量)
vector<int> dynamic_array = {10, 20, 30};
vector<string> names(5); // 大小为 5，空字符串
```

:::quiz cpp-vector-1
`vector` 相较于普通数组在 C++ 中的主要优势是什么？

- [ ] Vector 速度更快
- [x] Vector 可以动态调整大小，而数组大小固定
- [ ] Vector 使用更少的内存
- [ ] 没有优势

`vector` 是一个动态数组，可以在运行时增长或收缩，与在编译时确定固定大小的常规数组不同。这使得 vector 在许多用例中更具灵活性。
:::

### 常量与 Auto

<!-- quick: const auto count = 3; -->

| 操作 | 语法 |
| --- | --- |
| 不可变值和自动类型推导。 | `constexpr auto limit = 10;` |

```cpp
// 常量
const int MAX_SIZE = 100;
const double PI = 3.14159;
// Auto 关键字 (C++11+)
auto x = 42;        // int
auto y = 3.14;      // double
auto name = "John"; // const char*
// 类型别名
typedef unsigned int uint;
using real = double;
```

## 控制流结构

### 条件语句

| 操作 | 语法 |
| --- | --- |
| 根据条件做出决策。 | `if (n > 0) { std::cout << n; }` |

```cpp
// If-else 语句
if (age >= 18) {
    cout << "Adult" << endl;
} else if (age >= 13) {
    cout << "Teenager" << endl;
} else {
    cout << "Child" << endl;
}
// 三元运算符
string status = (age >= 18) ? "Adult" : "Minor";
// Switch 语句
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

### For 循环

<!-- quick: for (auto id : ids) {} -->

| 操作 | 语法 |
| --- | --- |
| 使用基于计数器的循环进行迭代。 | `for (const auto& item : items) { std::cout << item; }` |

```cpp
// 传统 for 循环
for (int i = 0; i < 10; i++) {
    cout << i << " ";
}
// 基于范围的 for 循环 (C++11+)
vector<int> numbers = {1, 2, 3, 4, 5};
for (int num : numbers) {
    cout << num << " ";
}
// 带有范围的循环和 auto
for (auto& item : container) {
    // 处理 item
}
```

:::quiz cpp-range-for-1
C++ 中的基于范围的 for 循环是什么？

- [ ] 只适用于数组的循环
- [x] 自动遍历容器中所有元素的循环
- [ ] 永远运行的循环
- [ ] 需要手动管理索引的循环

基于范围的 for 循环（C++11 引入）会自动遍历容器（如 vector、数组、字符串）中的所有元素，而无需手动管理索引。语法是 `for (auto item : container)`。
:::

### While 循环

| 操作 | 语法 |
| --- | --- |
| 基于条件的迭代。 | `while (n > 0) { --n; }` |

```cpp
// While 循环
int count = 0;
while (count < 5) {
    cout << count << endl;
    count++;
}
// Do-while 循环 (至少执行一次)
int input;
do {
    cout << "Enter a number (0 to quit): ";
    cin >> input;
} while (input != 0);
```

### 循环控制

| 操作 | 语法 |
| --- | --- |
| Break 和 continue 语句。 | `if (done) break;` |

```cpp
for (int i = 0; i < 10; i++) {
    if (i == 3) {
        continue; // 跳过本次迭代
    }
    if (i == 7) {
        break;    // 退出循环
    }
    cout << i << " ";
}
// 带有标签的嵌套循环的 break
for (int i = 0; i < 3; i++) {
    for (int j = 0; j < 3; j++) {
        if (i == j) break; // 只跳出内层循环
        cout << i << "," << j << " ";
    }
}
```

## 函数

### 函数声明与定义

| 操作 | 语法 |
| --- | --- |
| 创建可重用代码块。 | `int add(int a, int b) { return a + b; }` |

```cpp
// 函数声明 (原型)
int add(int a, int b);
void printMessage(string msg);
// 函数定义
int add(int a, int b) {
    return a + b;
}
void printMessage(string msg) {
    cout << msg << endl;
}
// 函数调用
int result = add(5, 3);
printMessage("Hello, functions!");
```

### 函数重载

| 操作 | 语法 |
| --- | --- |
| 多个同名函数。 | `double add(double a, double b) { return a + b; }` |

```cpp
// 不同参数类型
int multiply(int a, int b) {
    return a * b;
}
double multiply(double a, double b) {
    return a * b;
}
// 不同参数数量
int multiply(int a, int b, int c) {
    return a * b * c;
}
```

### 默认参数

| 操作 | 语法 |
| --- | --- |
| 为函数参数提供默认值。 | `void greet(std::string name = "World");` |

```cpp
void greet(string name, string greeting = "Hello") {
    cout << greeting << ", " << name << "!" << endl;
}
// 函数调用
greet("Alice");              // 使用默认的 "Hello"
greet("Bob", "Good morning"); // 使用自定义的问候语
```

### 按引用传递

| 操作 | 语法 |
| --- | --- |
| 通过函数参数修改变量。 | `void increment(int& n) { ++n; }` |

```cpp
// 按值传递 (复制)
void changeValue(int x) {
    x = 100; // 原始变量未改变
}
// 按引用传递
void changeReference(int& x) {
    x = 100; // 原始变量被修改
}
// const 引用 (只读，高效)
void processLargeData(const vector<int>& data) {
    // 可以读取数据但不能修改
}
```

## 面向对象编程

### 类定义

| 操作 | 语法 |
| --- | --- |
| 定义具有属性和方法的自定义数据类型。 | `class Point { public: int x, y; };` |

```cpp
class Rectangle {
private:
    double width, height;
public:
    // 构造函数
    Rectangle(double w, double h) : width(w), height(h) {}

    // 默认构造函数
    Rectangle() : width(0), height(0) {}

    // 成员函数
    double area() const {
        return width * height;
    }

    void setDimensions(double w, double h) {
        width = w;
        height = h;
    }

    // Getter 函数
    double getWidth() const { return width; }
    double getHeight() const { return height; }
};
```

### 对象创建与使用

| 操作 | 语法 |
| --- | --- |
| 实例化和使用类对象。 | `Point point{1, 2};` |

```cpp
// 创建对象
Rectangle rect1(5.0, 3.0);
Rectangle rect2; // 默认构造函数
// 使用成员函数
cout << "Area: " << rect1.area() << endl;
rect2.setDimensions(4.0, 2.0);
// 动态分配
Rectangle* rect3 = new Rectangle(6.0, 4.0);
cout << rect3->area() << endl;
delete rect3; // 清理内存
```

### 继承

| 操作 | 语法 |
| --- | --- |
| 从基类创建派生类。 | `class Dog : public Animal {};` |

```cpp
class Shape {
protected:
    string color;

public:
    Shape(string c) : color(c) {}
    virtual double area() const = 0; // 纯虚函数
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

### 多态性

| 操作 | 语法 |
| --- | --- |
| 使用基类指针访问派生对象。 | `virtual void draw() const = 0;` |

```cpp
// 虚函数和多态性
vector<Shape*> shapes;
shapes.push_back(new Circle(5.0, "red"));
shapes.push_back(new Rectangle(4.0, 6.0));
for (Shape* shape : shapes) {
    cout << "Area: " << shape->area() << endl;
    // 调用相应的派生类方法
}
```

## 内存管理

### 动态内存分配

| 操作 | 语法 |
| --- | --- |
| 在运行时分配和释放内存。 | `auto data = std::make_unique<int[]>(n);` |

```cpp
// 单个对象
int* ptr = new int(42);
cout << *ptr << endl;
delete ptr;
ptr = nullptr;
// 数组分配
int* arr = new int[10];
for (int i = 0; i < 10; i++) {
    arr[i] = i * i;
}
delete[] arr;
// 检查分配失败
int* large_array = new(nothrow) int[1000000];
if (large_array == nullptr) {
    cout << "Allocation failed!" << endl;
}
```

### 智能指针 (C++11+)

| 操作 | 语法 |
| --- | --- |
| 使用 RAII 进行自动内存管理。 | `auto ptr = std::make_shared<int>(42);` |

```cpp
#include <memory>
// unique_ptr (独占所有权)
unique_ptr<int> ptr1 = make_unique<int>(42);
unique_ptr<int> ptr2 = move(ptr1); // 转移所有权
// shared_ptr (共享所有权)
shared_ptr<int> sptr1 = make_shared<int>(100);
shared_ptr<int> sptr2 = sptr1; // 共享所有权
cout << sptr1.use_count() << endl; // 引用计数
```

### 引用与指针

| 操作 | 语法 |
| --- | --- |
| 间接访问对象的两种方式。 | `int& ref = value;` |

```cpp
int x = 10;
// 引用 (别名)
int& ref = x;  // 必须初始化
ref = 20;      // 改变 x 为 20
// 指针
int* ptr = &x; // 指向 x 的地址
*ptr = 30;     // 解引用并改变 x
ptr = nullptr; // 可以指向空
// Const 变体
const int* ptr1 = &x;    // 不能改变值
int* const ptr2 = &x;    // 不能改变地址
const int* const ptr3 = &x; // 两者都不能改变
```

### 栈与堆

| 操作 | 语法 |
| --- | --- |
| 内存分配策略。 | `auto heap = std::make_unique<int>(42);` |

```cpp
// 栈分配 (自动)
int stack_var = 42;
int stack_array[100];
// 堆分配 (动态)
int* heap_var = new int(42);
int* heap_array = new int[100];
// 栈对象自动清理
// 堆对象必须手动删除
delete heap_var;
delete[] heap_array;
```

## 标准模板库 (STL)

### 容器：Vector 与 String

<!-- quick: std::vector<int> ids{3, 1, 2}; -->

| 操作 | 语法 |
| --- | --- |
| 动态数组和字符串操作。 | `std::vector<int> ids{1, 2, 3};` |

```cpp
#include <vector>
#include <string>
// Vector 操作
vector<int> nums = {1, 2, 3};
nums.push_back(4);        // 添加元素
nums.pop_back();          // 移除最后一个
nums.insert(nums.begin() + 1, 10); // 在位置插入
nums.erase(nums.begin()); // 移除第一个
// String 操作
string text = "Hello";
text += " World";         // 拼接
text.append("!");         // 追加
cout << text.substr(0, 5) << endl; // 子字符串
text.replace(6, 5, "C++"); // 将 "World" 替换为 "C++"
```

### 容器：Map 与 Set

| 操作 | 语法 |
| --- | --- |
| 用于键值对和唯一元素的关联容器。 | `std::map<std::string, int> scores;` |

```cpp
#include <map>
#include <set>
// Map (键值对)
map<string, int> ages;
ages["Alice"] = 25;
ages["Bob"] = 30;
ages.insert({"Charlie", 35});
// Set (唯一元素)
set<int> unique_nums = {3, 1, 4, 1, 5, 9};
unique_nums.insert(2);
unique_nums.erase(1);
// 自动排序：{2, 3, 4, 5, 9}
```

### 算法

<!-- quick: std::sort(ids.begin(), ids.end()); -->

| 操作 | 语法 |
| --- | --- |
| 用于常见操作的 STL 算法。 | `std::sort(ids.begin(), ids.end());` |

```cpp
#include <algorithm>
vector<int> nums = {64, 34, 25, 12, 22, 11, 90};
// 排序
sort(nums.begin(), nums.end());
sort(nums.rbegin(), nums.rend()); // 降序排序
// 查找
auto it = find(nums.begin(), nums.end(), 25);
if (it != nums.end()) {
    cout << "Found at position: " << it - nums.begin();
}
// 其他有用算法
reverse(nums.begin(), nums.end());
int max_val = *max_element(nums.begin(), nums.end());
int count = count_if(nums.begin(), nums.end(),
                    [](int x) { return x > 50; });
```

### 迭代器

| 操作 | 语法 |
| --- | --- |
| 高效地遍历容器。 | `auto it = ids.begin();` |

```cpp
vector<string> words = {"hello", "world", "cpp"};
// 迭代器类型
vector<string>::iterator it;
auto it2 = words.begin(); // C++11 auto
// 遍历容器
for (it = words.begin(); it != words.end(); ++it) {
    cout << *it << " ";
}
// 基于范围的循环 (首选)
for (const auto& word : words) {
    cout << word << " ";
}
```

## 输入/输出操作

### 文件输入：读取文件

| 操作 | 语法 |
| --- | --- |
| 从文本文件读取数据。 | `std::ifstream in("data.txt");` |

```cpp
#include <fstream>
#include <sstream>
// 读取整个文件
ifstream file("data.txt");
if (file.is_open()) {
    string line;
    while (getline(file, line)) {
        cout << line << endl;
    }
    file.close();
}
// 按单词读取
ifstream file2("numbers.txt");
int number;
while (file2 >> number) {
    cout << number << " ";
}
// 带错误检查
if (!file.good()) {
    cerr << "Error reading file!" << endl;
}
```

### 字符串流处理

| 操作 | 语法 |
| --- | --- |
| 将字符串作为流进行解析和操作。 | `std::istringstream in(text);` |

```cpp
#include <sstream>
// 解析逗号分隔的值
string data = "apple,banana,cherry";
stringstream ss(data);
string item;
vector<string> fruits;
while (getline(ss, item, ',')) {
    fruits.push_back(item);
}
// 字符串转数字
string num_str = "123";
int num = stoi(num_str);
double d = stod("3.14159");
string back_to_str = to_string(num);
```

### 文件输出：写入文件

| 操作 | 语法 |
| --- | --- |
| 将数据写入文本文件。 | `std::ofstream out("data.txt");` |

```cpp
// 写入文件
ofstream outfile("output.txt");
if (outfile.is_open()) {
    outfile << "Hello, file!" << endl;
    outfile << "Number: " << 42 << endl;
    outfile.close();
}
// 追加到现有文件
ofstream appendfile("log.txt", ios::app);
appendfile << "New log entry" << endl;
// 将 vector 写入文件
vector<int> numbers = {1, 2, 3, 4, 5};
ofstream numfile("numbers.txt");
for (int num : numbers) {
    numfile << num << " ";
}
```

### 流格式化

| 操作 | 语法 |
| --- | --- |
| 控制输出格式和精度。 | `std::cout << std::fixed << std::setprecision(2) << price;` |

```cpp
#include <iomanip>
double pi = 3.14159265;
cout << fixed << setprecision(2) << pi << endl; // 3.14
cout << setw(10) << "Right" << endl;          // 右对齐
cout << left << setw(10) << "Left" << endl;     // 左对齐
cout << hex << 255 << endl;                    // 十六进制：ff
```

## 错误处理

### Try-Catch 块

| 操作 | 语法 |
| --- | --- |
| 处理执行期间可能发生的异常。 | `try { run(); } catch (const std::exception& e) { log(e.what()); }` |

```cpp
try {
    int result = 10 / 0; // 这可能会抛出异常
    vector<int> vec(5);
    vec.at(10) = 100;    // 越界访问

} catch (const exception& e) {
    cout << "Exception caught: " << e.what() << endl;
} catch (...) {
    cout << "Unknown exception caught!" << endl;
}
// 特定异常类型
try {
    string str = "abc";
    int num = stoi(str); // 抛出 invalid_argument
} catch (const invalid_argument& e) {
    cout << "Invalid argument: " << e.what() << endl;
} catch (const out_of_range& e) {
    cout << "Out of range: " << e.what() << endl;
}
```

### 抛出自定义异常

| 操作 | 语法 |
| --- | --- |
| 创建并抛出自己的异常。 | `throw std::invalid_argument("Invalid input");` |

```cpp
// 自定义异常类
class CustomException : public exception {
    string message;
public:
    CustomException(const string& msg) : message(msg) {}
    const char* what() const noexcept override {
        return message.c_str();
    }
};
// 抛出异常的函数
void validateAge(int age) {
    if (age < 0 || age > 150) {
        throw CustomException("Invalid age range!");
    }
}
// 用法
try {
    validateAge(-5);
} catch (const CustomException& e) {
    cout << e.what() << endl;
}
```

### RAII 模式

| 操作 | 语法 |
| --- | --- |
| 用于安全资源管理的资源获取即初始化。 | `std::lock_guard<std::mutex> lock(mutex);` |

```cpp
// 智能指针的 RAII
{
    unique_ptr<int[]> arr = make_unique<int[]>(1000);
    // 数组在超出作用域时自动删除
}
// 文件处理的 RAII
{
    ifstream file("data.txt");
    // 文件在超出作用域时自动关闭
    if (file.is_open()) {
        // 处理文件
    }
}
// 自定义 RAII 类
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

### 断言与调试

| 操作 | 语法 |
| --- | --- |
| 调试和验证程序假设。 | `assert(n > 0);` |

```cpp
#include <cassert>
#include <iostream>
void processArray(int* arr, int size) {
    assert(arr != nullptr);  // 调试断言
    assert(size > 0);        // 验证假设

    // 处理数组...
}
// 条件编译用于调试输出
#ifdef DEBUG
    #define DBG_PRINT(x) cout << "DEBUG: " << x << endl
#else
    #define DBG_PRINT(x)
#endif
// 用法
DBG_PRINT("Starting function");
```

## 编译与构建过程

### GCC/G++ 编译

<!-- quick: g++ -std=c++17 main.cpp -o app -->

| 操作 | 语法 |
| --- | --- |
| 基本编译 | `g++ -o program main.cpp` |
| 包含调试信息 | `g++ -g -o program main.cpp` |
| 优化级别 | `g++ -O2 -o program main.cpp` |
| 多个源文件 | `g++ -o program main.cpp utils.cpp math.cpp` |
| 包含附加目录 | `g++ -I/usr/local/include -o program main.cpp` |
| 链接库 | `g++ -o program main.cpp -lm -lpthread` |

### 现代 C++ 标准

| 操作 | 语法 |
| --- | --- |
| C++11 标准 | `g++ -std=c++11 -o program main.cpp` |
| C++14 标准 | `g++ -std=c++14 -o program main.cpp` |
| C++17 标准 (推荐) | `g++ -std=c++17 -o program main.cpp` |
| C++20 标准 (最新) | `g++ -std=c++20 -o program main.cpp` |
| 启用所有警告 | `g++ -Wall -Wextra -std=c++17 -o program main.cpp` |

### Makefile 基础

| 操作 | 语法 |
| --- | --- |
| 使用 make 工具自动化编译。 | `make` |

```makefile
# 简单的 Makefile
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

## 最佳实践与技巧

### 命名约定

| 操作 | 语法 |
| --- | --- |
| 一致的命名使代码更具可读性。 | `constexpr int MaxSize = 100;` |

```cpp
// 变量和函数：snake_case 或 camelCase
int student_count;
int studentCount;
void calculateAverage();
// 常量：UPPER_CASE
const int MAX_BUFFER_SIZE = 1024;
const double PI = 3.14159;
// 类：PascalCase
class StudentRecord {
    // 成员变量：前缀 m_ 或后缀 _
    string m_name;
    int age_;

public:
    // 公共接口
    void setName(const string& name);
    string getName() const;
};
```

### 内存安全

| 操作 | 语法 |
| --- | --- |
| 防止常见的内存相关错误。 | `auto ptr = std::make_unique<int>(0);` |

```cpp
// 使用智能指针代替原始指针
auto ptr = make_unique<int>(42);
auto shared = make_shared<vector<int>>(10);
// 初始化变量
int count = 0;        // 好
int count;            // 危险 - 未初始化
// 基于范围的循环更安全
for (const auto& item : container) {
    // 安全地处理 item
}
// 检查指针有效性
if (ptr != nullptr) {
    // 可以安全地解引用
}
```

### 性能提示

| 操作 | 语法 |
| --- | --- |
| 编写高效的 C++ 代码。 | `items.reserve(100);` |

```cpp
// 按 const 引用传递大对象
void processData(const vector<int>& data) {
    // 避免复制大对象
}
// 对迭代器使用前缀递增
for (auto it = vec.begin(); it != vec.end(); ++it) {
    // ++it 通常比 it++ 更快
}
// 预留 vector 容量，当知道大小时
vector<int> numbers;
numbers.reserve(1000); // 避免重新分配
// 对对象使用 emplace 而不是 push
vector<string> words;
words.emplace_back("Hello"); // 原位构造
words.push_back(string("World")); // 构造后复制
```

### 代码组织

| 操作 | 语法 |
| --- | --- |
| 构建可维护的代码结构。 | `#include "utils.hpp"` |

```cpp
// 头文件 (utils.h)
#ifndef UTILS_H
#define UTILS_H
class MathUtils {
public:
    static double calculateArea(double radius);
    static int fibonacci(int n);
};
#endif // UTILS_H
// 实现文件 (utils.cpp)
#include "utils.h"
#include <cmath>
double MathUtils::calculateArea(double radius) {
    return M_PI * radius * radius;
}
// 尽可能使用 const 成员函数
double getRadius() const { return radius; }
```

## 相关链接

- [C 编程速查表](./c-programming.md)
- [Java 速查表](./java.md)
- [Python 速查表](https://labex.io/pythoncheatsheet/zh)
- [JavaScript 速查表](./javascript.md)
- [Golang 速查表](./golang.md)
- [Linux 命令速查表](https://linux-commands.labex.io/zh)
- [Shell 速查表](./shell.md)
- [DevOps 速查表](./devops.md)
- [GDB 速查表](./gdb.md)
- [Rust 速查表](./rust.md)
