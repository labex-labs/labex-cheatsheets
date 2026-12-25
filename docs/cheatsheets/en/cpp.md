---
reference: syntax
title: 'C++ Cheat Sheet | LabEx'
description: 'Declare a vector, iterate over its elements and sort it with the standard library. The build example targets C++17.'
pdfUrl: '/cheatsheets/pdf/cpp-cheatsheet.pdf'
---

# C++ Cheat Sheet

> [Learn C++ with Hands-On Labs](https://labex.io/learn/cpp)
>
> Learn C++ programming through hands-on labs and real-world scenarios. LabEx provides comprehensive C++ courses covering essential syntax, object-oriented programming, STL containers, memory management, and advanced techniques. Master C++'s powerful features to build high-performance applications and systems software.

## Basic Syntax & Structure

### Hello World Program

| Task | Syntax |
| --- | --- |
| Basic structure of a C++ program. | `std::cout << "Hello, World!\n";` |

```cpp
#include <iostream>
using namespace std;
int main() {
    cout << "Hello, World!" << endl;
    return 0;
}
```

### Headers & Namespaces

| Task | Syntax |
| --- | --- |
| Include libraries and manage namespaces. | `#include <iostream>` |

```cpp
#include <iostream>  // Input/output stream
#include <vector>    // Dynamic arrays
#include <string>    // String class
#include <algorithm> // STL algorithms
using namespace std;
// Or specify individually:
// using std::cout;
// using std::cin;
```

### Comments

| Task | Syntax |
| --- | --- |
| Single-line and multi-line comments. | `// Comment` |

```cpp
// Single-line comment
/*
Multi-line comment
spans multiple lines
*/
// TODO: Implement feature
/* FIXME: Bug in this section */
```

### Main Function

| Task | Syntax |
| --- | --- |
| Program entry point with return values. | `int main() { return 0; }` |

```cpp
int main() {
    // Program code here
    return 0;  // Success
}
int main(int argc, char* argv[]) {
    // argc: argument count
    // argv: argument values (command line)
    return 0;
}
```

:::quiz cpp-main-1
What is the difference between C and C++ output statements?

- [ ] There is no difference
- [x] C uses printf(), C++ uses cout with << operator
- [ ] C++ doesn't support output
- [ ] C uses cout, C++ uses printf

C uses `printf()` from stdio.h, while C++ uses `cout` from iostream with the stream insertion operator `<<`. C++ also supports printf for compatibility.
:::

### Basic Output

<!-- quick: std::cout << "Hello\n"; -->

| Task | Syntax |
| --- | --- |
| Display text and variables to console. | `std::cout << value << '\n';` |

```cpp
cout << "Hello" << endl;
cout << "Value: " << 42 << endl;
// Multiple values in one line
cout << "Name: " << name << ", Age: " << age << endl;
```

### Basic Input

| Task | Syntax |
| --- | --- |
| Read user input from console. | `std::getline(std::cin, name);` |

```cpp
int age;
string name;
cin >> age;
cin >> name;
// Read entire line with spaces
getline(cin, name);
```

## Data Types & Variables

### Primitive Types

| Task | Syntax |
| --- | --- |
| Basic data types for storing different kinds of values. | `bool active = true;` |

```cpp
// Integer types
int age = 25;
short small_num = 100;
long large_num = 1000000L;
long long huge_num = 9223372036854775807LL;
// Floating-point types
float price = 19.99f;
double precise = 3.14159265359;
// Character and boolean
char grade = 'A';
bool is_valid = true;
```

### String & Arrays

| Task | Syntax |
| --- | --- |
| Text and collection data types. | `std::string name = "Alice";` |

```cpp
// Strings
string name = "John Doe";
string empty_str;
// Arrays
int numbers[5] = {1, 2, 3, 4, 5};
int matrix[3][3] = {{1,2,3}, {4,5,6}, {7,8,9}};
// Dynamic arrays (vectors)
vector<int> dynamic_array = {10, 20, 30};
vector<string> names(5); // Size 5, empty strings
```

:::quiz cpp-vector-1
What is the main advantage of `vector` over regular arrays in C++?

- [ ] Vectors are faster
- [x] Vectors can dynamically resize, while arrays have fixed size
- [ ] Vectors use less memory
- [ ] There is no advantage

`vector` is a dynamic array that can grow or shrink at runtime, unlike regular arrays which have a fixed size determined at compile time. This makes vectors more flexible for many use cases.
:::

### Constants & Auto

<!-- quick: const auto count = 3; -->

| Task | Syntax |
| --- | --- |
| Immutable values and automatic type deduction. | `constexpr auto limit = 10;` |

```cpp
// Constants
const int MAX_SIZE = 100;
const double PI = 3.14159;
// Auto keyword (C++11+)
auto x = 42;        // int
auto y = 3.14;      // double
auto name = "John"; // const char*
// Type aliases
typedef unsigned int uint;
using real = double;
```

## Control Flow Structures

### Conditional Statements

| Task | Syntax |
| --- | --- |
| Make decisions based on conditions. | `if (n > 0) { std::cout << n; }` |

```cpp
// If-else statement
if (age >= 18) {
    cout << "Adult" << endl;
} else if (age >= 13) {
    cout << "Teenager" << endl;
} else {
    cout << "Child" << endl;
}
// Ternary operator
string status = (age >= 18) ? "Adult" : "Minor";
// Switch statement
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

### For Loops

<!-- quick: for (auto id : ids) {} -->

| Task | Syntax |
| --- | --- |
| Iterate with counter-based loops. | `for (const auto& item : items) { std::cout << item; }` |

```cpp
// Traditional for loop
for (int i = 0; i < 10; i++) {
    cout << i << " ";
}
// Range-based for loop (C++11+)
vector<int> numbers = {1, 2, 3, 4, 5};
for (int num : numbers) {
    cout << num << " ";
}
// Auto with range-based loop
for (auto& item : container) {
    // Process item
}
```

:::quiz cpp-range-for-1
What is a range-based for loop in C++?

- [ ] A loop that only works with arrays
- [x] A loop that iterates over all elements in a container automatically
- [ ] A loop that runs forever
- [ ] A loop that requires manual index management

Range-based for loops (introduced in C++11) automatically iterate over all elements in a container (like vectors, arrays, strings) without needing to manage indices manually. The syntax is `for (auto item : container)`.
:::

### While Loops

| Task | Syntax |
| --- | --- |
| Condition-based iteration. | `while (n > 0) { --n; }` |

```cpp
// While loop
int count = 0;
while (count < 5) {
    cout << count << endl;
    count++;
}
// Do-while loop (executes at least once)
int input;
do {
    cout << "Enter a number (0 to quit): ";
    cin >> input;
} while (input != 0);
```

### Loop Control

| Task | Syntax |
| --- | --- |
| Break and continue statements. | `if (done) break;` |

```cpp
for (int i = 0; i < 10; i++) {
    if (i == 3) {
        continue; // Skip iteration
    }
    if (i == 7) {
        break;    // Exit loop
    }
    cout << i << " ";
}
// Nested loops with labeled break
for (int i = 0; i < 3; i++) {
    for (int j = 0; j < 3; j++) {
        if (i == j) break; // Break inner loop only
        cout << i << "," << j << " ";
    }
}
```

## Functions

### Function Declaration & Definition

| Task | Syntax |
| --- | --- |
| Create reusable code blocks. | `int add(int a, int b) { return a + b; }` |

```cpp
// Function declaration (prototype)
int add(int a, int b);
void printMessage(string msg);
// Function definition
int add(int a, int b) {
    return a + b;
}
void printMessage(string msg) {
    cout << msg << endl;
}
// Function call
int result = add(5, 3);
printMessage("Hello, functions!");
```

### Function Overloading

| Task | Syntax |
| --- | --- |
| Multiple functions with the same name. | `double add(double a, double b) { return a + b; }` |

```cpp
// Different parameter types
int multiply(int a, int b) {
    return a * b;
}
double multiply(double a, double b) {
    return a * b;
}
// Different number of parameters
int multiply(int a, int b, int c) {
    return a * b * c;
}
```

### Default Parameters

| Task | Syntax |
| --- | --- |
| Provide default values for function parameters. | `void greet(std::string name = "World");` |

```cpp
void greet(string name, string greeting = "Hello") {
    cout << greeting << ", " << name << "!" << endl;
}
// Function calls
greet("Alice");              // Uses default "Hello"
greet("Bob", "Good morning"); // Uses custom greeting
```

### Pass by Reference

| Task | Syntax |
| --- | --- |
| Modify variables through function parameters. | `void increment(int& n) { ++n; }` |

```cpp
// Pass by value (copy)
void changeValue(int x) {
    x = 100; // Original variable unchanged
}
// Pass by reference
void changeReference(int& x) {
    x = 100; // Original variable modified
}
// Const reference (read-only, efficient)
void processLargeData(const vector<int>& data) {
    // Can read data but not modify
}
```

## Object-Oriented Programming

### Class Definition

| Task | Syntax |
| --- | --- |
| Define custom data types with attributes and methods. | `class Point { public: int x, y; };` |

```cpp
class Rectangle {
private:
    double width, height;
public:
    // Constructor
    Rectangle(double w, double h) : width(w), height(h) {}

    // Default constructor
    Rectangle() : width(0), height(0) {}

    // Member functions
    double area() const {
        return width * height;
    }

    void setDimensions(double w, double h) {
        width = w;
        height = h;
    }

    // Getter functions
    double getWidth() const { return width; }
    double getHeight() const { return height; }
};
```

### Object Creation & Usage

| Task | Syntax |
| --- | --- |
| Instantiate and use class objects. | `Point point{1, 2};` |

```cpp
// Create objects
Rectangle rect1(5.0, 3.0);
Rectangle rect2; // Default constructor
// Use member functions
cout << "Area: " << rect1.area() << endl;
rect2.setDimensions(4.0, 2.0);
// Dynamic allocation
Rectangle* rect3 = new Rectangle(6.0, 4.0);
cout << rect3->area() << endl;
delete rect3; // Clean up memory
```

### Inheritance

| Task | Syntax |
| --- | --- |
| Create specialized classes from base classes. | `class Dog : public Animal {};` |

```cpp
class Shape {
protected:
    string color;

public:
    Shape(string c) : color(c) {}
    virtual double area() const = 0; // Pure virtual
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

### Polymorphism

| Task | Syntax |
| --- | --- |
| Use base class pointers to access derived objects. | `virtual void draw() const = 0;` |

```cpp
// Virtual functions and polymorphism
vector<Shape*> shapes;
shapes.push_back(new Circle(5.0, "red"));
shapes.push_back(new Rectangle(4.0, 6.0));
for (Shape* shape : shapes) {
    cout << "Area: " << shape->area() << endl;
    // Calls appropriate derived class method
}
```

## Memory Management

### Dynamic Memory Allocation

| Task | Syntax |
| --- | --- |
| Allocate and deallocate memory at runtime. | `auto data = std::make_unique<int[]>(n);` |

```cpp
// Single object
int* ptr = new int(42);
cout << *ptr << endl;
delete ptr;
ptr = nullptr;
// Array allocation
int* arr = new int[10];
for (int i = 0; i < 10; i++) {
    arr[i] = i * i;
}
delete[] arr;
// Check for allocation failure
int* large_array = new(nothrow) int[1000000];
if (large_array == nullptr) {
    cout << "Allocation failed!" << endl;
}
```

### Smart Pointers (C++11+)

| Task | Syntax |
| --- | --- |
| Automatic memory management with RAII. | `auto ptr = std::make_shared<int>(42);` |

```cpp
#include <memory>
// unique_ptr (exclusive ownership)
unique_ptr<int> ptr1 = make_unique<int>(42);
unique_ptr<int> ptr2 = move(ptr1); // Transfer ownership
// shared_ptr (shared ownership)
shared_ptr<int> sptr1 = make_shared<int>(100);
shared_ptr<int> sptr2 = sptr1; // Share ownership
cout << sptr1.use_count() << endl; // Reference count
```

### References vs Pointers

| Task | Syntax |
| --- | --- |
| Two ways to indirectly access objects. | `int& ref = value;` |

```cpp
int x = 10;
// Reference (alias)
int& ref = x;  // Must be initialized
ref = 20;      // Changes x to 20
// Pointer
int* ptr = &x; // Points to address of x
*ptr = 30;     // Dereference and change x
ptr = nullptr; // Can point to nothing
// Const variations
const int* ptr1 = &x;    // Can't change value
int* const ptr2 = &x;    // Can't change address
const int* const ptr3 = &x; // Can't change either
```

### Stack vs Heap

| Task | Syntax |
| --- | --- |
| Memory allocation strategies. | `auto heap = std::make_unique<int>(42);` |

```cpp
// Stack allocation (automatic)
int stack_var = 42;
int stack_array[100];
// Heap allocation (dynamic)
int* heap_var = new int(42);
int* heap_array = new int[100];
// Stack objects cleaned up automatically
// Heap objects must be deleted manually
delete heap_var;
delete[] heap_array;
```

## Standard Template Library (STL)

### Containers: Vector & String

<!-- quick: std::vector<int> ids{3, 1, 2}; -->

| Task | Syntax |
| --- | --- |
| Dynamic arrays and string manipulation. | `std::vector<int> ids{1, 2, 3};` |

```cpp
#include <vector>
#include <string>
// Vector operations
vector<int> nums = {1, 2, 3};
nums.push_back(4);        // Add element
nums.pop_back();          // Remove last
nums.insert(nums.begin() + 1, 10); // Insert at position
nums.erase(nums.begin()); // Remove first
// String operations
string text = "Hello";
text += " World";         // Concatenation
text.append("!");         // Append
cout << text.substr(0, 5) << endl; // Substring
text.replace(6, 5, "C++"); // Replace "World" with "C++"
```

### Containers: Map & Set

| Task | Syntax |
| --- | --- |
| Associative containers for key-value pairs and unique elements. | `std::map<std::string, int> scores;` |

```cpp
#include <map>
#include <set>
// Map (key-value pairs)
map<string, int> ages;
ages["Alice"] = 25;
ages["Bob"] = 30;
ages.insert({"Charlie", 35});
// Set (unique elements)
set<int> unique_nums = {3, 1, 4, 1, 5, 9};
unique_nums.insert(2);
unique_nums.erase(1);
// Automatically sorted: {2, 3, 4, 5, 9}
```

### Algorithms

<!-- quick: std::sort(ids.begin(), ids.end()); -->

| Task | Syntax |
| --- | --- |
| STL algorithms for common operations. | `std::sort(ids.begin(), ids.end());` |

```cpp
#include <algorithm>
vector<int> nums = {64, 34, 25, 12, 22, 11, 90};
// Sorting
sort(nums.begin(), nums.end());
sort(nums.rbegin(), nums.rend()); // Reverse sort
// Searching
auto it = find(nums.begin(), nums.end(), 25);
if (it != nums.end()) {
    cout << "Found at position: " << it - nums.begin();
}
// Other useful algorithms
reverse(nums.begin(), nums.end());
int max_val = *max_element(nums.begin(), nums.end());
int count = count_if(nums.begin(), nums.end(),
                    [](int x) { return x > 50; });
```

### Iterators

| Task | Syntax |
| --- | --- |
| Navigate through containers efficiently. | `auto it = ids.begin();` |

```cpp
vector<string> words = {"hello", "world", "cpp"};
// Iterator types
vector<string>::iterator it;
auto it2 = words.begin(); // C++11 auto
// Iterate through container
for (it = words.begin(); it != words.end(); ++it) {
    cout << *it << " ";
}
// Range-based loop (preferred)
for (const auto& word : words) {
    cout << word << " ";
}
```

## Input/Output Operations

### File Input: Reading Files

| Task | Syntax |
| --- | --- |
| Read data from text files. | `std::ifstream in("data.txt");` |

```cpp
#include <fstream>
#include <sstream>
// Read entire file
ifstream file("data.txt");
if (file.is_open()) {
    string line;
    while (getline(file, line)) {
        cout << line << endl;
    }
    file.close();
}
// Read word by word
ifstream file2("numbers.txt");
int number;
while (file2 >> number) {
    cout << number << " ";
}
// Read with error checking
if (!file.good()) {
    cerr << "Error reading file!" << endl;
}
```

### String Stream Processing

| Task | Syntax |
| --- | --- |
| Parse and manipulate strings as streams. | `std::istringstream in(text);` |

```cpp
#include <sstream>
// Parse comma-separated values
string data = "apple,banana,cherry";
stringstream ss(data);
string item;
vector<string> fruits;
while (getline(ss, item, ',')) {
    fruits.push_back(item);
}
// Convert strings to numbers
string num_str = "123";
int num = stoi(num_str);
double d = stod("3.14159");
string back_to_str = to_string(num);
```

### File Output: Writing Files

| Task | Syntax |
| --- | --- |
| Write data to text files. | `std::ofstream out("data.txt");` |

```cpp
// Write to file
ofstream outfile("output.txt");
if (outfile.is_open()) {
    outfile << "Hello, file!" << endl;
    outfile << "Number: " << 42 << endl;
    outfile.close();
}
// Append to existing file
ofstream appendfile("log.txt", ios::app);
appendfile << "New log entry" << endl;
// Write vector to file
vector<int> numbers = {1, 2, 3, 4, 5};
ofstream numfile("numbers.txt");
for (int num : numbers) {
    numfile << num << " ";
}
```

### Stream Formatting

| Task | Syntax |
| --- | --- |
| Control output format and precision. | `std::cout << std::fixed << std::setprecision(2) << price;` |

```cpp
#include <iomanip>
double pi = 3.14159265;
cout << fixed << setprecision(2) << pi << endl; // 3.14
cout << setw(10) << "Right" << endl;          // Right-aligned
cout << left << setw(10) << "Left" << endl;     // Left-aligned
cout << hex << 255 << endl;                    // Hexadecimal: ff
```

## Error Handling

### Try-Catch Blocks

| Task | Syntax |
| --- | --- |
| Handle exceptions that may occur during execution. | `try { run(); } catch (const std::exception& e) { log(e.what()); }` |

```cpp
try {
    int result = 10 / 0; // This might throw an exception
    vector<int> vec(5);
    vec.at(10) = 100;    // Out of bounds access

} catch (const exception& e) {
    cout << "Exception caught: " << e.what() << endl;
} catch (...) {
    cout << "Unknown exception caught!" << endl;
}
// Specific exception types
try {
    string str = "abc";
    int num = stoi(str); // Throws invalid_argument
} catch (const invalid_argument& e) {
    cout << "Invalid argument: " << e.what() << endl;
} catch (const out_of_range& e) {
    cout << "Out of range: " << e.what() << endl;
}
```

### Throwing Custom Exceptions

| Task | Syntax |
| --- | --- |
| Create and throw your own exceptions. | `throw std::invalid_argument("Invalid input");` |

```cpp
// Custom exception class
class CustomException : public exception {
    string message;
public:
    CustomException(const string& msg) : message(msg) {}
    const char* what() const noexcept override {
        return message.c_str();
    }
};
// Function that throws exception
void validateAge(int age) {
    if (age < 0 || age > 150) {
        throw CustomException("Invalid age range!");
    }
}
// Usage
try {
    validateAge(-5);
} catch (const CustomException& e) {
    cout << e.what() << endl;
}
```

### RAII Pattern

| Task | Syntax |
| --- | --- |
| Resource Acquisition Is Initialization for safe resource management. | `std::lock_guard<std::mutex> lock(mutex);` |

```cpp
// RAII with smart pointers
{
    unique_ptr<int[]> arr = make_unique<int[]>(1000);
    // Array automatically deleted when out of scope
}
// RAII with file handling
{
    ifstream file("data.txt");
    // File automatically closed when out of scope
    if (file.is_open()) {
        // Process file
    }
}
// Custom RAII class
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

### Assertions & Debugging

| Task | Syntax |
| --- | --- |
| Debug and validate program assumptions. | `assert(n > 0);` |

```cpp
#include <cassert>
#include <iostream>
void processArray(int* arr, int size) {
    assert(arr != nullptr);  // Debug assertion
    assert(size > 0);        // Validates assumption

    // Process array...
}
// Conditional compilation for debug output
#ifdef DEBUG
    #define DBG_PRINT(x) cout << "DEBUG: " << x << endl
#else
    #define DBG_PRINT(x)
#endif
// Usage
DBG_PRINT("Starting function");
```

## Compilation & Build Process

### GCC/G++ Compilation

<!-- quick: g++ -std=c++17 main.cpp -o app -->

| Task | Syntax |
| --- | --- |
| Basic compilation | `g++ -o program main.cpp` |
| With debugging information | `g++ -g -o program main.cpp` |
| Optimization levels | `g++ -O2 -o program main.cpp` |
| Multiple source files | `g++ -o program main.cpp utils.cpp math.cpp` |
| Include additional directories | `g++ -I/usr/local/include -o program main.cpp` |
| Link libraries | `g++ -o program main.cpp -lm -lpthread` |

### Modern C++ Standards

| Task | Syntax |
| --- | --- |
| C++11 standard | `g++ -std=c++11 -o program main.cpp` |
| C++14 standard | `g++ -std=c++14 -o program main.cpp` |
| C++17 standard (recommended) | `g++ -std=c++17 -o program main.cpp` |
| C++20 standard (latest) | `g++ -std=c++20 -o program main.cpp` |
| Enable all warnings | `g++ -Wall -Wextra -std=c++17 -o program main.cpp` |

### Makefile Basics

| Task | Syntax |
| --- | --- |
| Automate compilation with make utility. | `make` |

```makefile
# Simple Makefile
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

## Best Practices & Tips

### Naming Conventions

| Task | Syntax |
| --- | --- |
| Consistent naming makes code more readable. | `constexpr int MaxSize = 100;` |

```cpp
// Variables and functions: snake_case or camelCase
int student_count;
int studentCount;
void calculateAverage();
// Constants: UPPER_CASE
const int MAX_BUFFER_SIZE = 1024;
const double PI = 3.14159;
// Classes: PascalCase
class StudentRecord {
    // Member variables: prefix with m_ or trailing _
    string m_name;
    int age_;

public:
    // Public interface
    void setName(const string& name);
    string getName() const;
};
```

### Memory Safety

| Task | Syntax |
| --- | --- |
| Prevent common memory-related bugs. | `auto ptr = std::make_unique<int>(0);` |

```cpp
// Use smart pointers instead of raw pointers
auto ptr = make_unique<int>(42);
auto shared = make_shared<vector<int>>(10);
// Initialize variables
int count = 0;        // Good
int count;            // Dangerous - uninitialized
// Range-based loops are safer
for (const auto& item : container) {
    // Process item safely
}
// Check pointer validity
if (ptr != nullptr) {
    // Safe to dereference
}
```

### Performance Tips

| Task | Syntax |
| --- | --- |
| Write efficient C++ code. | `items.reserve(100);` |

```cpp
// Pass large objects by const reference
void processData(const vector<int>& data) {
    // Avoid copying large objects
}
// Use pre-increment for iterators
for (auto it = vec.begin(); it != vec.end(); ++it) {
    // ++it is often faster than it++
}
// Reserve vector capacity when size is known
vector<int> numbers;
numbers.reserve(1000); // Avoid reallocations
// Use emplace instead of push for objects
vector<string> words;
words.emplace_back("Hello"); // Construct in-place
words.push_back(string("World")); // Construct then copy
```

### Code Organization

| Task | Syntax |
| --- | --- |
| Structure code for maintainability. | `#include "utils.hpp"` |

```cpp
// Header file (utils.h)
#ifndef UTILS_H
#define UTILS_H
class MathUtils {
public:
    static double calculateArea(double radius);
    static int fibonacci(int n);
};
#endif // UTILS_H
// Implementation file (utils.cpp)
#include "utils.h"
#include <cmath>
double MathUtils::calculateArea(double radius) {
    return M_PI * radius * radius;
}
// Use const member functions when possible
double getRadius() const { return radius; }
```

## Relevant Links

- [C Programming Cheat Sheet](./c-programming.md)
- [Java Cheat Sheet](./java.md)
- [Python Cheat Sheet](https://labex.io/pythoncheatsheet/)
- [JavaScript Cheat Sheet](./javascript.md)
- [Golang Cheat Sheet](./golang.md)
- [Linux Commands Cheat Sheet](https://linux-commands.labex.io/)
- [Shell Cheat Sheet](./shell.md)
- [DevOps Cheat Sheet](./devops.md)
- [GDB Cheat Sheet](./gdb.md)
- [Rust Cheat Sheet](./rust.md)
