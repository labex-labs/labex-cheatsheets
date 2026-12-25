---
reference: syntax
title: 'Golang チートシート | LabEx'
description: 'この包括的なチートシートで Go 言語を習得。Go の構文、ゴルーチン、チャネル、インターフェース、エラー処理、バックエンド開発者向けの並行処理プログラミングのクイックリファレンス。'
pdfUrl: '/cheatsheets/pdf/golang-cheatsheet.pdf'
---

# Golang チートシート

> [ハンズオンラボで Golang を学ぶ](https://labex.io/ja/learn/golang)
>
> ハンズオンラボと実世界のシナリオを通じて Go プログラミングを学びましょう。LabEx は、必須の構文、並行処理パターン、エラー処理、高度なテクニックを網羅した包括的な Go コースを提供します。goroutine、channel、interface といった Go 独自の機能を習得し、効率的で並行性の高いアプリケーションを構築します。

## インストールとセットアップ

### Go のインストール：ダウンロードと展開

| 操作 | 構文 |
| --- | --- |
| 公式ウェブサイトから Go をダウンロードしてインストールします。 | `go version` |

```bash
# https://golang.org/dl/ からダウンロード
# Linux/macOS - /usr/local に展開
sudo tar -C /usr/local -xzf go1.21.5.linux-amd64.tar.gz
# ~/.bashrc または ~/.zshrc に PATH を追加
export PATH=$PATH:/usr/local/go/bin
# インストールを確認
go version
```

### パッケージマネージャ：Homebrew の使用 (macOS)

| 操作 | 構文 |
| --- | --- |
| macOS で Homebrew を使用して Go をインストールします。 | `brew install go` |

```bash
# HomebrewでGoをインストール
brew install go
# インストールを確認
go version
go env GOPATH
```

### Windows のインストール

| 操作 | 構文 |
| --- | --- |
| Windows システムに Go をインストールします。 | `go version` |

```bash
# https://golang.org/dl/ から .msi インストーラをダウンロード
# インストーラを実行し、プロンプトに従う
# コマンドプロンプトで確認
go version
echo %GOPATH%
```

### ワークスペースのセットアップ：`go mod init`

| 操作 | 構文 |
| --- | --- |
| 新しい Go モジュールとワークスペースを初期化します。 | `go mod init example.com/app` |

```bash
# 新しいディレクトリを作成し、モジュールを初期化
mkdir my-go-project
cd my-go-project
go mod init my-go-project
# main.go を作成
echo 'package main
import "fmt"
func main() {
    fmt.Println("Hello, World!")
}' > main.go
# プログラムを実行
go run main.go
```

### 環境変数

| 操作 | 構文 |
| --- | --- |
| 重要な Go 環境変数。 | `go env GOPATH` |

```bash
# すべてのGo環境変数を表示
go env
# 主要な変数
go env GOROOT    # Goのインストールディレクトリ
go env GOPATH    # ワークスペースディレクトリ
go env GOOS      # オペレーティングシステム
go env GOARCH    # アーキテクチャ
```

### IDE のセットアップ：VS Code

| 操作 | 構文 |
| --- | --- |
| Go 開発のために VS Code を設定します。 | `code --install-extension golang.go` |

```bash
# VS CodeでGo拡張機能をインストール
# Ctrl+Shift+P -> Go: Install/Update Tools
# 有効になる主な機能:
# - 構文ハイライト
# - IntelliSense
# - デバッグ
# - テスト統合
```

## 基本構文と型

### パッケージとインポート

| 操作 | 構文 |
| --- | --- |
| すべての Go ファイルはパッケージ宣言とインポートから始まります。 | `import "fmt"` |

```go
package main
import (
    "fmt"
    "strings"
    "time"
)
// 単一インポート
import "os"
```

### 変数と定数

<!-- quick: count := 0 -->

| 操作 | 構文 |
| --- | --- |
| 変数と定数を宣言および初期化します。 | `count := 42` |

```go
// 変数宣言
var name string = "Go"
var age int = 15
var isOpen bool
// 短縮宣言
name := "Golang"
count := 42
// 定数
const Pi = 3.14159
const Message = "Hello, Go!"
```

:::quiz golang-variables-1
`var name string = "Go"` と `name := "Go"` の違いは何ですか？

- [ ] 違いはありません
- [x] `:=` は型を推論する短縮宣言であり、`var` は型を明示的に宣言します
- [ ] `:=` は定数にのみ使用できます
- [ ] `var` は関数内でのみ使用できます

`:=` 演算子は変数宣言と初期化のショートカットであり、Go が自動的に型を推論します。`var` は変数の型を明示的に宣言し、パッケージレベルまたは関数レベルで使用できます。
:::

### 基本データ型

| 操作 | 構文 |
| --- | --- |
| Go で利用可能な基本的な型。 | `var name string` |

```go
// 数値型
var i int = 42
var f float64 = 3.14
var c complex64 = 1 + 2i
// テキスト型
var s string = "Hello"
var r rune = 'A'
// ブール値
var b bool = true
```

## 制御フロー

### 条件分岐：`if` / `else` / `switch`

| 操作 | 構文 |
| --- | --- |
| 条件文でプログラムの流れを制御します。 | `if n > 0 { fmt.Println(n) }` |

```go
// If 文
if age >= 18 {
    fmt.Println("Adult")
} else if age >= 13 {
    fmt.Println("Teenager")
} else {
    fmt.Println("Child")
}
// Switch 文
switch day {
case "Monday":
    fmt.Println("Start of work week")
case "Friday":
    fmt.Println("TGIF")
default:
    fmt.Println("Regular day")
}
```

### ループ：`for` / `range`

| 操作 | 構文 |
| --- | --- |
| 様々なループ構造を使用して反復処理を行います。 | `for i := 0; i < 5; i++ { fmt.Println(i) }` |

```go
// 従来の for ループ
for i := 0; i < 10; i++ {
    fmt.Println(i)
}
// While スタイルのループ
for condition {
    // ループ本体
}
// 無限ループ
for {
    // 必要なときに break
}
```

### Range による反復処理

<!-- quick: for i, v := range items { fmt.Println(i, v) } -->

| 操作 | 構文 |
| --- | --- |
| スライス、配列、マップ、文字列を反復処理します。 | `for i, v := range items { fmt.Println(i, v) }` |

```go
// スライスを反復処理
numbers := []int{1, 2, 3, 4, 5}
for index, value := range numbers {
    fmt.Printf("Index: %d, Value: %d\n", index, value)
}
// マップを反復処理
colors := map[string]string{"red": "#FF0000", "green": "#00FF00"}
for key, value := range colors {
    fmt.Printf("%s: %s\n", key, value)
}
// 文字列を反復処理
for i, char := range "Hello" {
    fmt.Printf("%d: %c\n", i, char)
}
```

:::quiz golang-range-1
Go でスライスを反復処理する際、`range` は何を返しますか？

- [ ] 値のみ
- [x] インデックスと値の両方
- [ ] インデックスのみ
- [ ] スライスの長さ

スライスに対して `range`を使用すると、インデックス（位置）と、そのインデックスにある値の 2 つの値が返されます。不要な場合は、どちらの値も`_` を使用して無視できます。
:::

### 制御ステートメント：`break` / `continue`

| 操作 | 構文 |
| --- | --- |
| ループの実行フローを制御します。 | `if done { break }` |

```go
// ループから抜ける
for i := 0; i < 10; i++ {
    if i == 5 {
        break
    }
    fmt.Println(i)
}
// 現在のイテレーションをスキップ
for i := 0; i < 5; i++ {
    if i == 2 {
        continue
    }
    fmt.Println(i)
}
```

:::quiz golang-control-1
Go のループにおける `break`と`continue` の違いは何ですか？

- [ ] 違いはありません
- [ ] break は現在のイテレーションをスキップし、continue はループを終了します
- [x] break はループを完全に終了し、continue は次のイテレーションにスキップします
- [ ] 両方ともループを終了します

`break`はループを即座に終了し、ループ後の実行を継続します。`continue` は現在のイテレーションの残りをスキップし、ループの次のイテレーションに進みます。
:::

## 関数

### 関数の宣言：`func`

| 操作 | 構文 |
| --- | --- |
| パラメータと戻り値を指定して関数を定義します。 | `func add(a, b int) int { return a + b }` |

```go
// 基本的な関数
func greet(name string) {
    fmt.Printf("Hello, %s!\n", name)
}
// 戻り値のある関数
func add(a, b int) int {
    return a + b
}
// 複数の戻り値
func divide(a, b float64) (float64, error) {
    if b == 0 {
        return 0, errors.New("division by zero")
    }
    return a / b, nil
}
```

### 名前付き戻り値と可変長引数関数 (Variadic Functions)

| 操作 | 構文 |
| --- | --- |
| 高度な関数機能とパターン。 | `func sum(nums ...int) (total int) { for _, n := range nums { total += n }; return }` |

```go
// 名前付き戻り値
func split(sum int) (x, y int) {
    x = sum * 4 / 9
    y = sum - x
    return // ネイキッドリターン
}
// 可変長引数関数
func sum(nums ...int) int {
    total := 0
    for _, num := range nums {
        total += num
    }
    return total
}
// 使用例
result := sum(1, 2, 3, 4, 5)
```

### 関数型とクロージャ

| 操作 | 構文 |
| --- | --- |
| 関数は Go では第一級オブジェクトです。 | `square := func(x int) int { return x * x }` |

```go
// 変数としての関数
var multiply func(int, int) int
multiply = func(a, b int) int {
    return a * b
}
// 無名関数
square := func(x int) int {
    return x * x
}
// クロージャ
func counter() func() int {
    count := 0
    return func() int {
        count++
        return count
    }
}
// 使用例
c := counter()
fmt.Println(c()) // 1
fmt.Println(c()) // 2
```

### Defer ステートメント

| 操作 | 構文 |
| --- | --- |
| 関数が返されるまで関数の実行を遅延させます。 | `defer file.Close()` |

```go
func processFile(filename string) {
    file, err := os.Open(filename)
    if err != nil {
        log.Fatal(err)
    }
    defer file.Close() // 関数が返るときに実行される

    // ファイル内容の処理
    // file.Close() は自動的に呼び出される
}
```

## データ構造

### 配列とスライス

<!-- quick: ids := []int{1, 2, 3} -->

| 操作 | 構文 |
| --- | --- |
| 要素の固定長および動的なシーケンス。 | `ids := []int{1, 2, 3}` |

```go
// 配列 (固定サイズ)
var arr [5]int = [5]int{1, 2, 3, 4, 5}
shortArr := [3]string{"a", "b", "c"}
// スライス (動的)
var slice []int
slice = append(slice, 1, 2, 3)
// 容量を指定してスライスを作成
numbers := make([]int, 5, 10) // 長さ 5、容量 10
// スライスの操作
slice2 := slice[1:3]  // [2, 3]
copy(slice2, slice)   // 要素をコピー
```

### マップ

<!-- quick: counts := map[string]int{} -->

| 操作 | 構文 |
| --- | --- |
| 効率的なルックアップのためのキーと値のペア。 | `scores := map[string]int{"Ada": 10}` |

```go
// マップの宣言と初期化
var m map[string]int
m = make(map[string]int)
// 短縮宣言
ages := map[string]int{
    "Alice": 30,
    "Bob":   25,
    "Carol": 35,
}
// マップ操作
ages["David"] = 40        // 追加/更新
delete(ages, "Bob")       // 削除
age, exists := ages["Alice"] // 存在チェック
```

### 構造体 (Structs)

| 操作 | 構文 |
| --- | --- |
| カスタム型に関連付けられたデータをグループ化します。 | `type Point struct { X, Y int }` |

```go
// 構造体の定義
type Person struct {
    Name    string
    Age     int
    Email   string
}
// 構造体インスタンスの作成
p1 := Person{
    Name:  "Alice",
    Age:   30,
    Email: "alice@example.com",
}
p2 := Person{"Bob", 25, "bob@example.com"}
// フィールドへのアクセス
fmt.Println(p1.Name)
p1.Age = 31
```

### ポインタ

| 操作 | 構文 |
| --- | --- |
| 変数のメモリアドレスへの参照。 | `p := &value` |

```go
// ポインタ宣言
var p *int
num := 42
p = &num  // num のアドレス
// 間接参照 (Dereferencing)
fmt.Println(*p) // アドレスにある値 (42)
*p = 100        // ポインタ経由で値を変更
// 構造体とポインタ
person := &Person{Name: "Alice", Age: 30}
person.Age = 31  // 自動的な間接参照
```

## メソッドとインターフェース

### メソッド

| 操作 | 構文 |
| --- | --- |
| カスタム型に機能（メソッド）を関連付けます。 | `func (p Point) Sum() int { return p.X + p.Y }` |

```go
type Rectangle struct {
    Width, Height float64
}
// 値レシーバを持つメソッド
func (r Rectangle) Area() float64 {
    return r.Width * r.Height
}
// ポインタレシーバ (変更可能)
func (r *Rectangle) Scale(factor float64) {
    r.Width *= factor
    r.Height *= factor
}
// 使用例
rect := Rectangle{Width: 10, Height: 5}
fmt.Println(rect.Area()) // 50
rect.Scale(2)            // rect を変更する
```

### インターフェース

| 操作 | 構文 |
| --- | --- |
| 型が満たすべき契約を定義します。 | `type Stringer interface { String() string }` |

```go
// インターフェースの定義
type Shape interface {
    Area() float64
    Perimeter() float64
}
// Rectangle に対するインターフェースの実装
func (r Rectangle) Perimeter() float64 {
    return 2 * (r.Width + r.Height)
}
// Rectangle は Shape インターフェースを実装した
func printShapeInfo(s Shape) {
    fmt.Printf("Area: %.2f, Perimeter: %.2f\n",
               s.Area(), s.Perimeter())
}
```

### 空のインターフェースと型アサーション

| 操作 | 構文 |
| --- | --- |
| 未知の型の値の扱い。 | `s, ok := value.(string)` |

```go
// 空のインターフェースはあらゆる値を保持できる
var i interface{}
i = 42
i = "hello"
i = []int{1, 2, 3}
// 型アサーション
str, ok := i.(string)
if ok {
    fmt.Printf("String value: %s\n", str)
}
// 型スイッチ
switch v := i.(type) {
case int:
    fmt.Printf("Integer: %d\n", v)
case string:
    fmt.Printf("String: %s\n", v)
default:
    fmt.Printf("Unknown type: %T\n", v)
}
```

### 埋め込み (Embedding)

| 操作 | 構文 |
| --- | --- |
| 他の型を埋め込むことで型を合成します。 | `type Admin struct { User }` |

```go
type Person struct {
    Name string
    Age  int
}
type Employee struct {
    Person    // 埋め込み構造体
    Company   string
    Salary    float64
}
// 使用例
emp := Employee{
    Person:  Person{Name: "Alice", Age: 30},
    Company: "TechCorp",
    Salary:  75000,
}
// 埋め込みフィールドに直接アクセス
fmt.Println(emp.Name) // "Alice"
```

## エラー処理

### 基本的なエラー処理

| 操作 | 構文 |
| --- | --- |
| 組み込みの error インターフェースを使用してエラーを処理します。 | `if err != nil { return err }` |

```go
import "errors"
// エラーを返す関数
func divide(a, b float64) (float64, error) {
    if b == 0 {
        return 0, errors.New("division by zero")
    }
    return a / b, nil
}
// エラーチェック
result, err := divide(10, 2)
if err != nil {
    log.Fatal(err)
}
fmt.Printf("Result: %.2f\n", result)
```

### カスタムエラー

| 操作 | 構文 |
| --- | --- |
| 特定のエラー条件のためにカスタムエラー型を作成します。 | `var ErrNotFound = errors.New("not found")` |

```go
// カスタムエラー型
type ValidationError struct {
    Field   string
    Message string
}
func (e ValidationError) Error() string {
    return fmt.Sprintf("validation error in %s: %s",
                       e.Field, e.Message)
}
// カスタムエラーを使用する関数
func validateAge(age int) error {
    if age < 0 {
        return ValidationError{
            Field:   "age",
            Message: "must be non-negative",
        }
    }
    return nil
}
```

### エラーのラップ (Error Wrapping)

| 操作 | 構文 |
| --- | --- |
| 元のエラーを保持しながら、エラーにコンテキストを追加します。 | `return fmt.Errorf("read: %w", err)` |

```go
import "fmt"
// 追加のコンテキストでエラーをラップ
func processFile(filename string) error {
    file, err := os.Open(filename)
    if err != nil {
        return fmt.Errorf("failed to open file %s: %w",
                          filename, err)
    }
    defer file.Close()

    // ファイル処理...
    return nil
}
// エラーのアンラップ
err := processFile("missing.txt")
if err != nil {
    var pathErr *os.PathError
    if errors.As(err, &pathErr) {
        fmt.Println("Path error:", pathErr)
    }
}
```

### Panic と Recovery

| 操作 | 構文 |
| --- | --- |
| panic と recover を使用して例外的な状況を処理します。 | `defer func() { if r := recover(); r != nil { log.Print(r) } }()` |

```go
// panic する可能性のある関数
func riskyOperation() {
    defer func() {
        if r := recover(); r != nil {
            fmt.Println("Recovered from panic:", r)
        }
    }()

    // これが panic を引き起こす
    panic("something went wrong!")
}
// 使用例
riskyOperation() // panic 後もプログラムは続行する
```

## 並行処理 (Concurrency)

### Goroutine

| 操作 | 構文 |
| --- | --- |
| Go のランタイムによって管理される軽量スレッド。 | `go process(item)` |

```go
import "time"
// シンプルな goroutine
func sayHello() {
    fmt.Println("Hello from goroutine!")
}
func main() {
    // goroutine を開始
    go sayHello()

    // 無名 goroutine
    go func() {
        fmt.Println("Anonymous goroutine")
    }()

    // goroutine が完了するのを待つ
    time.Sleep(time.Second)
}
```

### Channel

| 操作 | 構文 |
| --- | --- |
| チャネルを使用した goroutine 間の通信。 | `ch := make(chan int)` |

```go
// チャネルの作成
ch := make(chan int)
// バッファ付きチャネル
buffered := make(chan string, 3)
// 送信と受信
go func() {
    ch <- 42  // 値を送信
}()
value := <-ch  // 値を受信
// チャネルを閉じる
close(ch)
```

### Channel パターン

| 操作 | 構文 |
| --- | --- |
| チャネル通信の一般的なパターン。 | `for v := range ch { fmt.Println(v) }` |

```go
// ワーカーパターン
func worker(id int, jobs <-chan int, results chan<- int) {
    for job := range jobs {
        fmt.Printf("Worker %d processing job %d\n", id, job)
        results <- job * 2
    }
}
// Fan-out パターン
jobs := make(chan int, 100)
results := make(chan int, 100)
// ワーカーの開始
for w := 1; w <= 3; w++ {
    go worker(w, jobs, results)
}
// ジョブの送信
for j := 1; j <= 5; j++ {
    jobs <- j
}
close(jobs)
```

### Select ステートメント

| 操作 | 構文 |
| --- | --- |
| 複数のチャネル操作を同時に処理します。 | `select { case v := <-ch: fmt.Println(v); default: }` |

```go
func main() {
    ch1 := make(chan string)
    ch2 := make(chan string)

    go func() {
        time.Sleep(time.Second)
        ch1 <- "from ch1"
    }()

    go func() {
        time.Sleep(2 * time.Second)
        ch2 <- "from ch2"
    }()

    // 最初に利用可能になったチャネルを処理
    select {
    case msg1 := <-ch1:
        fmt.Println(msg1)
    case msg2 := <-ch2:
        fmt.Println(msg2)
    case <-time.After(3 * time.Second):
        fmt.Println("timeout")
    }
}
```

## ファイル I/O と JSON

### ファイル操作

| 操作 | 構文 |
| --- | --- |
| 様々なメソッドを使用したファイルの読み書き。 | `data, err := os.ReadFile("data.txt")` |

```go
import (
    "io/ioutil"
    "os"
)
// ファイル全体を読み込む
data, err := ioutil.ReadFile("file.txt")
if err != nil {
    log.Fatal(err)
}
content := string(data)
// ファイルへの書き込み
text := "Hello, World!"
err = ioutil.WriteFile("output.txt", []byte(text), 0644)
// より詳細な制御でファイルを開く
file, err := os.Open("data.txt")
if err != nil {
    log.Fatal(err)
}
defer file.Close()
```

### CSV の処理

| 操作 | 構文 |
| --- | --- |
| CSV ファイルの読み書き。 | `records, err := csv.NewReader(file).ReadAll()` |

```go
import (
    "encoding/csv"
    "os"
)
// CSV の読み込み
file, _ := os.Open("data.csv")
defer file.Close()
reader := csv.NewReader(file)
records, _ := reader.ReadAll()
// CSV の書き込み
file, _ = os.Create("output.csv")
defer file.Close()
writer := csv.NewWriter(file)
defer writer.Flush()
writer.Write([]string{"Name", "Age", "City"})
writer.Write([]string{"Alice", "30", "NYC"})
```

### JSON 処理

| 操作 | 構文 |
| --- | --- |
| JSON データのエンコードとデコード。 | `data, err := json.Marshal(user)` |

```go
import "encoding/json"
// JSON マッピング用の構造体
type Person struct {
    Name  string `json:"name"`
    Age   int    `json:"age"`
    Email string `json:"email,omitempty"`
}
// マーシャリング (Go から JSON へ)
person := Person{Name: "Alice", Age: 30}
jsonData, err := json.Marshal(person)
if err != nil {
    log.Fatal(err)
}
// アンマーシャリング (JSON から Go へ)
var p Person
err = json.Unmarshal(jsonData, &p)
```

### HTTP リクエスト

| 操作 | 構文 |
| --- | --- |
| HTTP リクエストの実行と応答の処理。 | `resp, err := http.Get(url)` |

```go
import "net/http"
// GET リクエスト
resp, err := http.Get("https://api.github.com/users/octocat")
if err != nil {
    log.Fatal(err)
}
defer resp.Body.Close()
body, _ := ioutil.ReadAll(resp.Body)
// JSON を伴う POST リクエスト
jsonData := []byte(`{"name":"Alice","age":30}`)
resp, err = http.Post("https://api.example.com/users",
                      "application/json",
                      bytes.NewBuffer(jsonData))
```

## テスト

### 単体テスト：`go test`

<!-- quick: go test ./... -->

| 操作 | 構文 |
| --- | --- |
| Go のテストフレームワークを使用してテストを記述および実行します。 | `go test ./...` |

```go
// math.go
package main
func Add(a, b int) int {
    return a + b
}
// math_test.go
package main
import "testing"
func TestAdd(t *testing.T) {
    result := Add(2, 3)
    expected := 5

    if result != expected {
        t.Errorf("Add(2, 3) = %d; want %d", result, expected)
    }
}
// テストの実行
// go test
// go test -v (詳細表示)
```

### テーブル駆動テスト (Table-Driven Tests)

| 操作 | 構文 |
| --- | --- |
| 複数のケースを効率的にテストします。 | `for _, tc := range tests { t.Run(tc.name, tc.run) }` |

```go
func TestAddMultiple(t *testing.T) {
    tests := []struct {
        name     string
        a, b     int
        expected int
    }{
        {"positive numbers", 2, 3, 5},
        {"with zero", 0, 5, 5},
        {"negative numbers", -1, -2, -3},
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            result := Add(tt.a, tt.b)
            if result != tt.expected {
                t.Errorf("got %d, want %d", result, tt.expected)
            }
        })
    }
}
```

### ベンチマーク (Benchmarking)

| 操作 | 構文 |
| --- | --- |
| 関数のパフォーマンスを測定します。 | `go test -bench=. ./...` |

```go
func BenchmarkAdd(b *testing.B) {
    for i := 0; i < b.N; i++ {
        Add(2, 3)
    }
}
// ベンチマークの実行
// go test -bench=.
// go test -bench=BenchmarkAdd -benchmem
```

### 例外テスト (Example Tests)

| 操作 | 構文 |
| --- | --- |
| ドキュメントとして機能する実行可能な例を作成します。 | `func ExampleAdd() { fmt.Println(add(2, 3)) }` |

```go
import "fmt"
func ExampleAdd() {
    result := Add(2, 3)
    fmt.Printf("2 + 3 = %d", result)
    // Output: 2 + 3 = 5
}
func ExampleAdd_negative() {
    result := Add(-1, -2)
    fmt.Printf("(-1) + (-2) = %d", result)
    // Output: (-1) + (-2) = -3
}
// 例の実行
// go test -run Example
```

## Go モジュールとパッケージ

### モジュール管理

| 操作 | 構文 |
| --- | --- |
| 依存関係管理のために Go モジュールを初期化および管理します。 | `go mod tidy` |

```bash
# 新しいモジュールを初期化
go mod init github.com/username/project
# 依存関係の取得
go get github.com/gorilla/mux
go get -u github.com/gin-gonic/gin  # 最新版に更新
# 不要な依存関係の削除
go mod tidy
# 依存関係のダウンロード
go mod download
# 依存関係をローカルにベンダー化
go mod vendor
```

### go.mod ファイル

| 操作 | 構文 |
| --- | --- |
| モジュール定義ファイルの理解。 | `go mod edit -json` |

```go
module github.com/username/myproject
go 1.21
require (
    github.com/gorilla/mux v1.8.0
    github.com/stretchr/testify v1.8.4
)
require (
    github.com/davecgh/go-spew v1.1.1 // indirect
    github.com/pmezard/go-difflib v1.0.0 // indirect
)
```

### パッケージの作成

| 操作 | 構文 |
| --- | --- |
| コードを再利用可能なパッケージに構造化します。 | `package utils` |

```go
// パッケージ構造
// myproject/
//   ├── go.mod
//   ├── main.go
//   └── utils/
//       ├── math.go
//       └── string.go
// utils/math.go
package utils
// エクスポートされる関数 (大文字で始まる)
func Add(a, b int) int {
    return a + b
}
// プライベート関数 (小文字で始まる)
func multiply(a, b int) int {
    return a * b
}
// main.go
package main
import (
    "fmt"
    "github.com/username/myproject/utils"
)
func main() {
    result := utils.Add(5, 3)
    fmt.Println(result)
}
```

### 一般的な Go コマンド

<!-- quick: go run . -->

| 操作 | 構文 |
| --- | --- |
| Go 開発のための必須コマンド。 | `go fmt ./...` |

```bash
# Goプログラムの実行
go run main.go
# 実行可能ファイルのビルド
go build
go build -o myapp  # カスタム名
# バイナリをGOPATH/binにインストール
go install
# コードのフォーマット
go fmt ./...
# 問題がないかコードをベッティング (vet)
go vet ./...
# ビルドキャッシュのクリーンアップ
go clean -cache
```

## 関連リンク

- [Linux コマンドチートシート](https://linux-commands.labex.io/ja)
- [Shell チートシート](./shell.md)
- [DevOps チートシート](./devops.md)
- [Docker チートシート](./docker.md)
- [Kubernetes チートシート](./kubernetes.md)
- [Python チートシート](https://labex.io/pythoncheatsheet/ja)
- [JavaScript チートシート](./javascript.md)
- [Java チートシート](./java.md)
- [Rust チートシート](./rust.md)
