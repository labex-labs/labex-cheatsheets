---
reference: syntax
title: 'C++ チートシート | LabEx'
description: 'この包括的なチートシートで C++ プログラミングを習得しましょう。C++ 構文、OOP、STL、テンプレート、メモリ管理、およびソフトウェア開発者向けのモダン C++ 機能のクイックリファレンス。'
pdfUrl: '/cheatsheets/pdf/cpp-cheatsheet.pdf'
---

# C++ チートシート

> [ハンズオンラボで C++ を学ぶ](https://labex.io/ja/learn/cpp)
>
> ハンズオンラボと実世界のシナリオを通じて C++ プログラミングを学びましょう。LabEx は、必須の構文、オブジェクト指向プログラミング、STL コンテナ、メモリ管理、高度なテクニックを網羅した包括的な C++ コースを提供します。C++ の強力な機能を習得し、高性能なアプリケーションとシステムソフトウェアを構築しましょう。

## 基本構文と構造

### Hello World プログラム

| 操作 | 構文 |
| --- | --- |
| C++ プログラムの基本構造。 | `std::cout << "Hello, World!\n";` |

```cpp
#include <iostream>
using namespace std;
int main() {
    cout << "Hello, World!" << endl;
    return 0;
}
```

### ヘッダーと名前空間

| 操作 | 構文 |
| --- | --- |
| ライブラリのインクルードと名前空間の管理。 | `#include <iostream>` |

```cpp
#include <iostream>  // 入出力ストリーム
#include <vector>    // 動的配列
#include <string>    // 文字列クラス
#include <algorithm> // STL アルゴリズム
using namespace std;
// 個別に指定することも可能：
// using std::cout;
// using std::cin;
```

### コメント

| 操作 | 構文 |
| --- | --- |
| 一行コメントと複数行コメント。 | `// Comment` |

```cpp
// 一行コメント
/*
複数行コメント
複数行にまたがる
*/
// TODO: 機能の実装
/* FIXME: このセクションのバグ */
```

### main 関数

| 操作 | 構文 |
| --- | --- |
| 戻り値を持つプログラムのエントリーポイント。 | `int main() { return 0; }` |

```cpp
int main() {
    // プログラムコードをここに記述
    return 0;  // 成功
}
int main(int argc, char* argv[]) {
    // argc: 引数の数
    // argv: 引数の値 (コマンドライン)
    return 0;
}
```

:::quiz cpp-main-1
C と C++ の出力ステートメントの違いは何ですか？

- [ ] 違いはありません
- [x] C は printf() を使用し、C++ は<<演算子を持つ cout を使用します
- [ ] C++ は出力をサポートしていません
- [ ] C は cout を使用し、C++ は printf を使用します

C は stdio.h から`printf()`を使用するのに対し、C++ は iostream から`cout`とストリーム挿入演算子`<<`を使用します。C++ は互換性のために printf もサポートしています。
:::

### 基本的な出力

<!-- quick: std::cout << "Hello\n"; -->

| 操作 | 構文 |
| --- | --- |
| コンソールへのテキストと変数の表示。 | `std::cout << value << '\n';` |

```cpp
cout << "Hello" << endl;
cout << "Value: " << 42 << endl;
// 1 行に複数の値
cout << "Name: " << name << ", Age: " << age << endl;
```

### 基本的な入力

| 操作 | 構文 |
| --- | --- |
| コンソールからのユーザー入力の読み取り。 | `std::getline(std::cin, name);` |

```cpp
int age;
string name;
cin >> age;
cin >> name;
// スペースを含む行全体を読み取る
getline(cin, name);
```

## データ型と変数

### プリミティブ型

| 操作 | 構文 |
| --- | --- |
| さまざまな種類の値を格納するための基本的なデータ型。 | `bool active = true;` |

```cpp
// 整数型
int age = 25;
short small_num = 100;
long large_num = 1000000L;
long long huge_num = 9223372036854775807LL;
// 浮動小数点型
float price = 19.99f;
double precise = 3.14159265359;
// 文字とブール値
char grade = 'A';
bool is_valid = true;
```

### 文字列と配列

| 操作 | 構文 |
| --- | --- |
| テキストとコレクションのデータ型。 | `std::string name = "Alice";` |

```cpp
// 文字列
string name = "John Doe";
string empty_str;
// 配列
int numbers[5] = {1, 2, 3, 4, 5};
int matrix[3][3] = {{1,2,3}, {4,5,6}, {7,8,9}};
// 動的配列 (ベクター)
vector<int> dynamic_array = {10, 20, 30};
vector<string> names(5); // サイズ 5、空の文字列
```

:::quiz cpp-vector-1
通常の配列と比較した場合、`vector` の主な利点は何ですか？

- [ ] ベクターの方が高速
- [x] ベクターは動的にサイズ変更できますが、配列はサイズが固定されています
- [ ] ベクターはメモリを少なく使用します
- [ ] 利点はありません

`vector` は実行時に増減できる動的配列であり、コンパイル時にサイズが決定される通常の配列とは異なります。これにより、多くのユースケースでベクターはより柔軟になります。
:::

### 定数と Auto

<!-- quick: const auto count = 3; -->

| 操作 | 構文 |
| --- | --- |
| 不変の値と自動的な型推論。 | `constexpr auto limit = 10;` |

```cpp
// 定数
const int MAX_SIZE = 100;
const double PI = 3.14159;
// Auto キーワード (C++11 以降)
auto x = 42;        // int
auto y = 3.14;      // double
auto name = "John"; // const char*
// 型エイリアス
typedef unsigned int uint;
using real = double;
```

## 制御フロー構造

### 条件分岐文

| 操作 | 構文 |
| --- | --- |
| 条件に基づいた意思決定。 | `if (n > 0) { std::cout << n; }` |

```cpp
// If-else 文
if (age >= 18) {
    cout << "Adult" << endl;
} else if (age >= 13) {
    cout << "Teenager" << endl;
} else {
    cout << "Child" << endl;
}
// 三項演算子
string status = (age >= 18) ? "Adult" : "Minor";
// Switch 文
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

### For ループ

<!-- quick: for (auto id : ids) {} -->

| 操作 | 構文 |
| --- | --- |
| カウンターベースのループによる反復処理。 | `for (const auto& item : items) { std::cout << item; }` |

```cpp
// 従来の for ループ
for (int i = 0; i < 10; i++) {
    cout << i << " ";
}
// 範囲ベース for ループ (C++11 以降)
vector<int> numbers = {1, 2, 3, 4, 5};
for (int num : numbers) {
    cout << num << " ";
}
// 範囲ベースループと auto
for (auto& item : container) {
    // item を処理
}
```

:::quiz cpp-range-for-1
C++ における範囲ベース for ループとは何ですか？

- [ ] 配列でのみ機能するループ
- [x] コンテナ内のすべての要素を自動的に反復処理するループ
- [ ] 無限に実行されるループ
- [ ] 手動でのインデックス管理が必要なループ

範囲ベース for ループ（C++11 で導入）は、コンテナ（vector、配列、文字列など）内のすべての要素を、インデックスを手動で管理することなく自動的に反復処理します。構文は`for (auto item : container)`です。
:::

### While ループ

| 操作 | 構文 |
| --- | --- |
| 条件ベースの反復処理。 | `while (n > 0) { --n; }` |

```cpp
// While ループ
int count = 0;
while (count < 5) {
    cout << count << endl;
    count++;
}
// Do-while ループ (少なくとも 1 回実行される)
int input;
do {
    cout << "Enter a number (0 to quit): ";
    cin >> input;
} while (input != 0);
```

### ループ制御

| 操作 | 構文 |
| --- | --- |
| Break と continue ステートメント。 | `if (done) break;` |

```cpp
for (int i = 0; i < 10; i++) {
    if (i == 3) {
        continue; // このイテレーションをスキップ
    }
    if (i == 7) {
        break;    // ループを終了
    }
    cout << i << " ";
}
// ラベル付き break を持つネストされたループ
for (int i = 0; i < 3; i++) {
    for (int j = 0; j < 3; j++) {
        if (i == j) break; // 内側のループのみを終了
        cout << i << "," << j << " ";
    }
}
```

## 関数

### 関数宣言と定義

| 操作 | 構文 |
| --- | --- |
| 再利用可能なコードブロックの作成。 | `int add(int a, int b) { return a + b; }` |

```cpp
// 関数宣言 (プロトタイプ)
int add(int a, int b);
void printMessage(string msg);
// 関数定義
int add(int a, int b) {
    return a + b;
}
void printMessage(string msg) {
    cout << msg << endl;
}
// 関数呼び出し
int result = add(5, 3);
printMessage("Hello, functions!");
```

### 関数オーバーロード

| 操作 | 構文 |
| --- | --- |
| 同じ名前を持つ複数の関数。 | `double add(double a, double b) { return a + b; }` |

```cpp
// パラメータの型が異なる
int multiply(int a, int b) {
    return a * b;
}
double multiply(double a, double b) {
    return a * b;
}
// パラメータの数が異なる
int multiply(int a, int b, int c) {
    return a * b * c;
}
```

### デフォルトパラメータ

| 操作 | 構文 |
| --- | --- |
| 関数パラメータにデフォルト値を指定する。 | `void greet(std::string name = "World");` |

```cpp
void greet(string name, string greeting = "Hello") {
    cout << greeting << ", " << name << "!" << endl;
}
// 関数呼び出し
greet("Alice");              // デフォルトの "Hello" を使用
greet("Bob", "Good morning"); // カスタムの挨拶を使用
```

### 参照渡し

| 操作 | 構文 |
| --- | --- |
| 関数パラメータを介した変数の変更。 | `void increment(int& n) { ++n; }` |

```cpp
// 値渡し (コピー)
void changeValue(int x) {
    x = 100; // 元の変数は変更されない
}
// 参照渡し
void changeReference(int& x) {
    x = 100; // 元の変数が変更される
}
// const 参照 (読み取り専用、効率的)
void processLargeData(const vector<int>& data) {
    // データを読み取ることはできるが、変更はできない
}
```

## オブジェクト指向プログラミング

### クラス定義

| 操作 | 構文 |
| --- | --- |
| 属性とメソッドを持つカスタムデータ型の定義。 | `class Point { public: int x, y; };` |

```cpp
class Rectangle {
private:
    double width, height;
public:
    // コンストラクタ
    Rectangle(double w, double h) : width(w), height(h) {}

    // デフォルトコンストラクタ
    Rectangle() : width(0), height(0) {}

    // メンバ関数
    double area() const {
        return width * height;
    }

    void setDimensions(double w, double h) {
        width = w;
        height = h;
    }

    // ゲッター関数
    double getWidth() const { return width; }
    double getHeight() const { return height; }
};
```

### オブジェクトの作成と使用

| 操作 | 構文 |
| --- | --- |
| クラスオブジェクトのインスタンス化と使用。 | `Point point{1, 2};` |

```cpp
// オブジェクトの作成
Rectangle rect1(5.0, 3.0);
Rectangle rect2; // デフォルトコンストラクタ
// メンバ関数の使用
cout << "Area: " << rect1.area() << endl;
rect2.setDimensions(4.0, 2.0);
// 動的割り当て
Rectangle* rect3 = new Rectangle(6.0, 4.0);
cout << rect3->area() << endl;
delete rect3; // メモリの解放
```

### 継承

| 操作 | 構文 |
| --- | --- |
| 基底クラスから派生クラスを作成する。 | `class Dog : public Animal {};` |

```cpp
class Shape {
protected:
    string color;

public:
    Shape(string c) : color(c) {}
    virtual double area() const = 0; // 純粋仮想関数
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

### ポリモーフィズム

| 操作 | 構文 |
| --- | --- |
| 派生オブジェクトにアクセスするために基底クラスのポインタを使用する。 | `virtual void draw() const = 0;` |

```cpp
// 仮想関数とポリモーフィズム
vector<Shape*> shapes;
shapes.push_back(new Circle(5.0, "red"));
shapes.push_back(new Rectangle(4.0, 6.0));
for (Shape* shape : shapes) {
    cout << "Area: " << shape->area() << endl;
    // 適切な派生クラスのメソッドが呼び出される
}
```

## メモリ管理

### 動的メモリ割り当て

| 操作 | 構文 |
| --- | --- |
| 実行時におけるメモリの割り当てと解放。 | `auto data = std::make_unique<int[]>(n);` |

```cpp
// 単一オブジェクト
int* ptr = new int(42);
cout << *ptr << endl;
delete ptr;
ptr = nullptr;
// 配列の割り当て
int* arr = new int[10];
for (int i = 0; i < 10; i++) {
    arr[i] = i * i;
}
delete[] arr;
// 割り当て失敗のチェック
int* large_array = new(nothrow) int[1000000];
if (large_array == nullptr) {
    cout << "Allocation failed!" << endl;
}
```

### スマートポインタ (C++11 以降)

| 操作 | 構文 |
| --- | --- |
| RAII による自動メモリ管理。 | `auto ptr = std::make_shared<int>(42);` |

```cpp
#include <memory>
// unique_ptr (排他的所有権)
unique_ptr<int> ptr1 = make_unique<int>(42);
unique_ptr<int> ptr2 = move(ptr1); // 所有権を移動
// shared_ptr (共有所有権)
shared_ptr<int> sptr1 = make_shared<int>(100);
shared_ptr<int> sptr2 = sptr1; // 所有権を共有
cout << sptr1.use_count() << endl; // 参照カウント
```

### 参照とポインタ

| 操作 | 構文 |
| --- | --- |
| オブジェクトに間接的にアクセスする 2 つの方法。 | `int& ref = value;` |

```cpp
int x = 10;
// 参照 (エイリアス)
int& ref = x;  // 初期化が必要
ref = 20;      // x を 20 に変更
// ポインタ
int* ptr = &x; // x のアドレスを指す
*ptr = 30;     // 間接参照して x を変更
ptr = nullptr; // 何も指さないようにできる
// const のバリエーション
const int* ptr1 = &x;    // 値を変更不可
int* const ptr2 = &x;    // アドレスを変更不可
const int* const ptr3 = &x; // 両方変更不可
```

### スタックとヒープ

| 操作 | 構文 |
| --- | --- |
| メモリ割り当て戦略。 | `auto heap = std::make_unique<int>(42);` |

```cpp
// スタック割り当て (自動)
int stack_var = 42;
int stack_array[100];
// ヒープ割り当て (動的)
int* heap_var = new int(42);
int* heap_array = new int[100];
// スタックオブジェクトは自動的にクリーンアップされる
// ヒープオブジェクトは手動で削除する必要がある
delete heap_var;
delete[] heap_array;
```

## 標準テンプレートライブラリ (STL)

### コンテナ：Vector と String

<!-- quick: std::vector<int> ids{3, 1, 2}; -->

| 操作 | 構文 |
| --- | --- |
| 動的配列と文字列操作。 | `std::vector<int> ids{1, 2, 3};` |

```cpp
#include <vector>
#include <string>
// Vector の操作
vector<int> nums = {1, 2, 3};
nums.push_back(4);        // 要素の追加
nums.pop_back();          // 最後の要素の削除
nums.insert(nums.begin() + 1, 10); // 位置を指定して挿入
nums.erase(nums.begin()); // 最初の要素の削除
// String の操作
string text = "Hello";
text += " World";         // 連結
text.append("!");         // 追加
cout << text.substr(0, 5) << endl; // 部分文字列
text.replace(6, 5, "C++"); // "World"を"C++"に置換
```

### コンテナ：Map と Set

| 操作 | 構文 |
| --- | --- |
| キーと値のペア、および一意の要素のための連想コンテナ。 | `std::map<std::string, int> scores;` |

```cpp
#include <map>
#include <set>
// Map (キーと値のペア)
map<string, int> ages;
ages["Alice"] = 25;
ages["Bob"] = 30;
ages.insert({"Charlie", 35});
// Set (一意の要素)
set<int> unique_nums = {3, 1, 4, 1, 5, 9};
unique_nums.insert(2);
unique_nums.erase(1);
// 自動的にソートされる：{2, 3, 4, 5, 9}
```

### アルゴリズム

<!-- quick: std::sort(ids.begin(), ids.end()); -->

| 操作 | 構文 |
| --- | --- |
| 一般的な操作のための STL アルゴリズム。 | `std::sort(ids.begin(), ids.end());` |

```cpp
#include <algorithm>
vector<int> nums = {64, 34, 25, 12, 22, 11, 90};
// ソート
sort(nums.begin(), nums.end());
sort(nums.rbegin(), nums.rend()); // 降順ソート
// 検索
auto it = find(nums.begin(), nums.end(), 25);
if (it != nums.end()) {
    cout << "Found at position: " << it - nums.begin();
}
// その他の便利なアルゴリズム
reverse(nums.begin(), nums.end());
int max_val = *max_element(nums.begin(), nums.end());
int count = count_if(nums.begin(), nums.end(),
                    [](int x) { return x > 50; });
```

### イテレータ

| 操作 | 構文 |
| --- | --- |
| コンテナ内を効率的に移動するためのナビゲーション。 | `auto it = ids.begin();` |

```cpp
vector<string> words = {"hello", "world", "cpp"};
// イテレータの型
vector<string>::iterator it;
auto it2 = words.begin(); // C++11 の auto
// コンテナの反復処理
for (it = words.begin(); it != words.end(); ++it) {
    cout << *it << " ";
}
// 範囲ベースループ (推奨)
for (const auto& word : words) {
    cout << word << " ";
}
```

## 入出力操作

### ファイル入力：ファイルの読み取り

| 操作 | 構文 |
| --- | --- |
| テキストファイルからのデータ読み取り。 | `std::ifstream in("data.txt");` |

```cpp
#include <fstream>
#include <sstream>
// ファイル全体を読み取る
ifstream file("data.txt");
if (file.is_open()) {
    string line;
    while (getline(file, line)) {
        cout << line << endl;
    }
    file.close();
}
// 単語ごとに読み取る
ifstream file2("numbers.txt");
int number;
while (file2 >> number) {
    cout << number << " ";
}
// エラーチェック付きの読み取り
if (!file.good()) {
    cerr << "Error reading file!" << endl;
}
```

### 文字列ストリーム処理

| 操作 | 構文 |
| --- | --- |
| 文字列をストリームとして解析および操作する。 | `std::istringstream in(text);` |

```cpp
#include <sstream>
// カンマ区切りの値の解析
string data = "apple,banana,cherry";
stringstream ss(data);
string item;
vector<string> fruits;
while (getline(ss, item, ',')) {
    fruits.push_back(item);
}
// 文字列から数値への変換
string num_str = "123";
int num = stoi(num_str);
double d = stod("3.14159");
string back_to_str = to_string(num);
```

### ファイル出力：ファイルへの書き込み

| 操作 | 構文 |
| --- | --- |
| テキストファイルへのデータ書き込み。 | `std::ofstream out("data.txt");` |

```cpp
// ファイルへの書き込み
ofstream outfile("output.txt");
if (outfile.is_open()) {
    outfile << "Hello, file!" << endl;
    outfile << "Number: " << 42 << endl;
    outfile.close();
}
// 既存のファイルへの追記
ofstream appendfile("log.txt", ios::app);
appendfile << "New log entry" << endl;
// ベクターをファイルに書き込む
vector<int> numbers = {1, 2, 3, 4, 5};
ofstream numfile("numbers.txt");
for (int num : numbers) {
    numfile << num << " ";
}
```

### ストリームの書式設定

| 操作 | 構文 |
| --- | --- |
| 出力形式と精度を制御する。 | `std::cout << std::fixed << std::setprecision(2) << price;` |

```cpp
#include <iomanip>
double pi = 3.14159265;
cout << fixed << setprecision(2) << pi << endl; // 3.14
cout << setw(10) << "Right" << endl;          // 右寄せ
cout << left << setw(10) << "Left" << endl;     // 左寄せ
cout << hex << 255 << endl;                    // 16 進数：ff
```

## エラー処理

### Try-Catch ブロック

| 操作 | 構文 |
| --- | --- |
| 実行中に発生する可能性のある例外を処理する。 | `try { run(); } catch (const std::exception& e) { log(e.what()); }` |

```cpp
try {
    int result = 10 / 0; // 例外をスローする可能性がある
    vector<int> vec(5);
    vec.at(10) = 100;    // 範囲外アクセス

} catch (const exception& e) {
    cout << "Exception caught: " << e.what() << endl;
} catch (...) {
    cout << "Unknown exception caught!" << endl;
}
// 特定の例外型
try {
    string str = "abc";
    int num = stoi(str); // invalid_argument をスロー
} catch (const invalid_argument& e) {
    cout << "Invalid argument: " << e.what() << endl;
} catch (const out_of_range& e) {
    cout << "Out of range: " << e.what() << endl;
}
```

### カスタム例外のスロー

| 操作 | 構文 |
| --- | --- |
| 独自の例外を作成してスローする。 | `throw std::invalid_argument("Invalid input");` |

```cpp
// カスタム例外クラス
class CustomException : public exception {
    string message;
public:
    CustomException(const string& msg) : message(msg) {}
    const char* what() const noexcept override {
        return message.c_str();
    }
};
// 例外をスローする関数
void validateAge(int age) {
    if (age < 0 || age > 150) {
        throw CustomException("Invalid age range!");
    }
}
// 使用例
try {
    validateAge(-5);
} catch (const CustomException& e) {
    cout << e.what() << endl;
}
```

### RAII パターン

| 操作 | 構文 |
| --- | --- |
| 安全なリソース管理のためのリソース取得は初期化。 | `std::lock_guard<std::mutex> lock(mutex);` |

```cpp
// スマートポインタによる RAII
{
    unique_ptr<int[]> arr = make_unique<int[]>(1000);
    // スコープを抜けると配列は自動的に削除される
}
// ファイルハンドリングによる RAII
{
    ifstream file("data.txt");
    // スコープを抜けるとファイルは自動的に閉じられる
    if (file.is_open()) {
        // ファイルを処理
    }
}
// カスタム RAII クラス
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

### アサーションとデバッグ

| 操作 | 構文 |
| --- | --- |
| プログラムの前提条件の検証とデバッグ。 | `assert(n > 0);` |

```cpp
#include <cassert>
#include <iostream>
void processArray(int* arr, int size) {
    assert(arr != nullptr);  // デバッグアサーション
    assert(size > 0);        // 前提条件の検証

    // 配列を処理...
}
// 条件付きコンパイルによるデバッグ出力
#ifdef DEBUG
    #define DBG_PRINT(x) cout << "DEBUG: " << x << endl
#else
    #define DBG_PRINT(x)
#endif
// 使用例
DBG_PRINT("Starting function");
```

## コンパイルとビルドプロセス

### GCC/G++ コンパイル

<!-- quick: g++ -std=c++17 main.cpp -o app -->

| 操作 | 構文 |
| --- | --- |
| 基本的なコンパイル | `g++ -o program main.cpp` |
| デバッグ情報付き | `g++ -g -o program main.cpp` |
| 最適化レベル | `g++ -O2 -o program main.cpp` |
| 複数のソースファイル | `g++ -o program main.cpp utils.cpp math.cpp` |
| 追加のディレクトリを含める | `g++ -I/usr/local/include -o program main.cpp` |
| ライブラリのリンク | `g++ -o program main.cpp -lm -lpthread` |

### モダン C++ 標準

| 操作 | 構文 |
| --- | --- |
| C++11標準 | `g++ -std=c++11 -o program main.cpp` |
| C++14標準 | `g++ -std=c++14 -o program main.cpp` |
| C++17標準 (推奨) | `g++ -std=c++17 -o program main.cpp` |
| C++20標準 (最新) | `g++ -std=c++20 -o program main.cpp` |
| すべての警告を有効にする | `g++ -Wall -Wextra -std=c++17 -o program main.cpp` |

### Makefile の基本

| 操作 | 構文 |
| --- | --- |
| make ユーティリティによるコンパイルの自動化。 | `make` |

```makefile
# シンプルなMakefile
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

## ベストプラクティスとヒント

### 名前付け規則

| 操作 | 構文 |
| --- | --- |
| 一貫した名前付けはコードの可読性を高めます。 | `constexpr int MaxSize = 100;` |

```cpp
// 変数と関数：snake_case または camelCase
int student_count;
int studentCount;
void calculateAverage();
// 定数：UPPER_CASE
const int MAX_BUFFER_SIZE = 1024;
const double PI = 3.14159;
// クラス：PascalCase
class StudentRecord {
    // メンバ変数：m_ または末尾の _ をプレフィックスとして使用
    string m_name;
    int age_;

public:
    // 公開インターフェース
    void setName(const string& name);
    string getName() const;
};
```

### メモリ安全性

| 操作 | 構文 |
| --- | --- |
| 一般的なメモリ関連のバグを防ぐ。 | `auto ptr = std::make_unique<int>(0);` |

```cpp
// 生ポインタの代わりにスマートポインタを使用
auto ptr = make_unique<int>(42);
auto shared = make_shared<vector<int>>(10);
// 変数を初期化する
int count = 0;        // 良い
int count;            // 危険 - 未初期化
// 範囲ベースループの方が安全
for (const auto& item : container) {
    // item を安全に処理
}
// ポインタの有効性をチェック
if (ptr != nullptr) {
    // 安全に間接参照できる
}
```

### パフォーマンスのヒント

| 操作 | 構文 |
| --- | --- |
| 効率的な C++ コードの記述。 | `items.reserve(100);` |

```cpp
// 大きなオブジェクトは const 参照で渡す
void processData(const vector<int>& data) {
    // 大きなオブジェクトのコピーを避ける
}
// イテレータには前置インクリメントを使用する
for (auto it = vec.begin(); it != vec.end(); ++it) {
    // ++it は it++ よりも高速な場合がある
}
// サイズがわかっている場合はベクターの容量を予約する
vector<int> numbers;
numbers.reserve(1000); // 再割り当てを回避
// オブジェクトには emplace を使用し、push よりもインプレースで構築する
vector<string> words;
words.emplace_back("Hello"); // インプレースで構築
words.push_back(string("World")); // 構築してからコピー
```

### コードの整理

| 操作 | 構文 |
| --- | --- |
| 保守性のためのコード構造。 | `#include "utils.hpp"` |

```cpp
// ヘッダーファイル (utils.h)
#ifndef UTILS_H
#define UTILS_H
class MathUtils {
public:
    static double calculateArea(double radius);
    static int fibonacci(int n);
};
#endif // UTILS_H
// 実装ファイル (utils.cpp)
#include "utils.h"
#include <cmath>
double MathUtils::calculateArea(double radius) {
    return M_PI * radius * radius;
}
// 可能な場合は const メンバ関数を使用する
double getRadius() const { return radius; }
```

## 関連リンク

- [C 言語 チートシート](./c-programming.md)
- [Java チートシート](./java.md)
- [Python チートシート](https://labex.io/pythoncheatsheet/ja)
- [JavaScript チートシート](./javascript.md)
- [Golang チートシート](./golang.md)
- [Linux コマンドチートシート](https://linux-commands.labex.io/ja)
- [Shell チートシート](./shell.md)
- [DevOps チートシート](./devops.md)
- [GDB チートシート](./gdb.md)
- [Rust チートシート](./rust.md)
