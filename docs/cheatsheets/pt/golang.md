---
reference: syntax
title: 'Cheat Sheet Golang | LabEx'
description: 'Aprenda programação Go com este cheatsheet abrangente. Referência rápida para sintaxe Go, goroutines, canais, interfaces, tratamento de erros e programação concorrente para desenvolvedores backend.'
pdfUrl: '/cheatsheets/pdf/golang-cheatsheet.pdf'
---

# Folha de Dicas Golang

> [Aprenda Golang com Laboratórios Práticos](https://labex.io/pt/learn/golang)
>
> Aprenda programação Go através de laboratórios práticos e cenários do mundo real. O LabEx oferece cursos abrangentes de Go que cobrem sintaxe essencial, padrões de concorrência, tratamento de erros e técnicas avançadas. Domine os recursos exclusivos do Go, como goroutines, canais e interfaces, para construir aplicações eficientes e concorrentes.

## Instalação e Configuração

### Instalar Go: Download e Extração

| Ação | Sintaxe |
| --- | --- |
| Baixe e instale o Go do site oficial. | `go version` |

```bash
# Baixar de https://golang.org/dl/
# Linux/macOS - extrair para /usr/local
sudo tar -C /usr/local -xzf go1.21.5.linux-amd64.tar.gz
# Adicionar ao PATH em ~/.bashrc ou ~/.zshrc
export PATH=$PATH:/usr/local/go/bin
# Verificar instalação
go version
```

### Gerenciador de Pacotes: Usando Homebrew (macOS)

| Ação | Sintaxe |
| --- | --- |
| Instalar Go usando Homebrew no macOS. | `brew install go` |

```bash
# Instalar Go com Homebrew
brew install go
# Verificar instalação
go version
go env GOPATH
```

### Instalação no Windows

| Ação | Sintaxe |
| --- | --- |
| Instalar Go em sistemas Windows. | `go version` |

```bash
# Baixar o instalador .msi de https://golang.org/dl/
# Executar o instalador e seguir as instruções
# Verificar no Prompt de Comando
go version
echo %GOPATH%
```

### Configuração do Espaço de Trabalho: `go mod init`

| Ação | Sintaxe |
| --- | --- |
| Inicializar um novo módulo e espaço de trabalho Go. | `go mod init example.com/app` |

```bash
# Criar novo diretório e inicializar módulo
mkdir my-go-project
cd my-go-project
go mod init my-go-project
# Criar main.go
echo 'package main
import "fmt"
func main() {
    fmt.Println("Hello, World!")
}' > main.go
# Executar o programa
go run main.go
```

### Variáveis de Ambiente

| Ação | Sintaxe |
| --- | --- |
| Variáveis de ambiente Go importantes. | `go env GOPATH` |

```bash
# Visualizar todas as variáveis de ambiente Go
go env
# Variáveis chave
go env GOROOT    # Diretório de instalação do Go
go env GOPATH    # Diretório do espaço de trabalho
go env GOOS      # Sistema operacional
go env GOARCH    # Arquitetura
```

### Configuração do IDE: VS Code

| Ação | Sintaxe |
| --- | --- |
| Configurar o VS Code para desenvolvimento Go. | `code --install-extension golang.go` |

```bash
# Instalar a extensão Go no VS Code
# Ctrl+Shift+P -> Go: Install/Update Tools
# Recursos chave ativados:
# - Realce de sintaxe
# - IntelliSense
# - Debugging
# - Integração de testes
```

## Sintaxe Básica e Tipos

### Pacote e Imports

| Ação | Sintaxe |
| --- | --- |
| Todo arquivo Go começa com uma declaração de pacote e imports. | `import "fmt"` |

```go
package main
import (
    "fmt"
    "strings"
    "time"
)
// Importação única
import "os"
```

### Variáveis e Constantes

<!-- quick: count := 0 -->

| Ação | Sintaxe |
| --- | --- |
| Declarar e inicializar variáveis e constantes. | `count := 42` |

```go
// Declarações de variáveis
var name string = "Go"
var age int = 15
var isOpen bool
// Declaração curta
name := "Golang"
count := 42
// Constantes
const Pi = 3.14159
const Message = "Hello, Go!"
```

:::quiz golang-variables-1
Qual é a diferença entre `var name string = "Go"` e `name := "Go"`?

- [ ] Não há diferença
- [x] `:=` é declaração curta que infere o tipo, `var` declara explicitamente o tipo
- [ ] `:=` só pode ser usado para constantes
- [ ] `var` só pode ser usado dentro de funções

O operador `:=` é um atalho para declaração e inicialização de variáveis, e Go infere o tipo automaticamente. `var` declara explicitamente o tipo da variável e pode ser usado no nível do pacote ou da função.
:::

### Tipos de Dados Básicos

| Ação | Sintaxe |
| --- | --- |
| Tipos fundamentais disponíveis em Go. | `var name string` |

```go
// Tipos numéricos
var i int = 42
var f float64 = 3.14
var c complex64 = 1 + 2i
// Tipos de texto
var s string = "Hello"
var r rune = 'A'
// Booleano
var b bool = true
```

## Fluxo de Controle

### Condicionais: `if` / `else` / `switch`

| Ação | Sintaxe |
| --- | --- |
| Controlar o fluxo do programa com declarações condicionais. | `if n > 0 { fmt.Println(n) }` |

```go
// Declarações If
if age >= 18 {
    fmt.Println("Adulto")
} else if age >= 13 {
    fmt.Println("Adolescente")
} else {
    fmt.Println("Criança")
}
// Declarações Switch
switch day {
case "Monday":
    fmt.Println("Início da semana de trabalho")
case "Friday":
    fmt.Println("Sextou")
default:
    fmt.Println("Dia normal")
}
```

### Loops: `for` / `range`

| Ação | Sintaxe |
| --- | --- |
| Iterar usando várias construções de loop. | `for i := 0; i < 5; i++ { fmt.Println(i) }` |

```go
// Loop for tradicional
for i := 0; i < 10; i++ {
    fmt.Println(i)
}
// Loop estilo While
for condition {
    // corpo do loop
}
// Loop infinito
for {
    // quebrar quando necessário
}
```

### Iteração com Range

<!-- quick: for i, v := range items { fmt.Println(i, v) } -->

| Ação | Sintaxe |
| --- | --- |
| Iterar sobre slices, arrays, mapas e strings. | `for i, v := range items { fmt.Println(i, v) }` |

```go
// Iterar sobre slice
numbers := []int{1, 2, 3, 4, 5}
for index, value := range numbers {
    fmt.Printf("Índice: %d, Valor: %d\n", index, value)
}
// Iterar sobre mapa
colors := map[string]string{"red": "#FF0000", "green": "#00FF00"}
for key, value := range colors {
    fmt.Printf("%s: %s\n", key, value)
}
// Iterar sobre string
for i, char := range "Hello" {
    fmt.Printf("%d: %c\n", i, char)
}
```

:::quiz golang-range-1
O que `range` retorna ao iterar sobre um slice em Go?

- [ ] Apenas o valor
- [x] Tanto o índice quanto o valor
- [ ] Apenas o índice
- [ ] O comprimento do slice

Ao usar `range` com um slice, ele retorna dois valores: o índice (posição) e o valor naquele índice. Você pode usar `_` para ignorar qualquer valor se não precisar dele.
:::

### Declarações de Controle: `break` / `continue`

| Ação | Sintaxe |
| --- | --- |
| Controlar o fluxo de execução do loop. | `if done { break }` |

```go
// Sair do loop
for i := 0; i < 10; i++ {
    if i == 5 {
        break
    }
    fmt.Println(i)
}
// Pular iteração atual
for i := 0; i < 5; i++ {
    if i == 2 {
        continue
    }
    fmt.Println(i)
}
```

:::quiz golang-control-1
Qual é a diferença entre `break` e `continue` em loops Go?

- [ ] Não há diferença
- [ ] break pula a iteração atual, continue sai do loop
- [x] break sai completamente do loop, continue pula para a próxima iteração
- [ ] Ambos saem do loop

`break` sai imediatamente do loop e continua a execução após o loop. `continue` pula o restante da iteração atual e avança para a próxima iteração do loop.
:::

## Funções

### Declaração de Função: `func`

| Ação | Sintaxe |
| --- | --- |
| Definir funções com parâmetros e valores de retorno. | `func add(a, b int) int { return a + b }` |

```go
// Função básica
func greet(name string) {
    fmt.Printf("Olá, %s!\n", name)
}
// Função com valor de retorno
func add(a, b int) int {
    return a + b
}
// Múltiplos valores de retorno
func divide(a, b float64) (float64, error) {
    if b == 0 {
        return 0, errors.New("divisão por zero")
    }
    return a / b, nil
}
```

### Retornos Nomeados e Funções Variádicas

| Ação | Sintaxe |
| --- | --- |
| Recursos avançados de funções e padrões. | `func sum(nums ...int) (total int) { for _, n := range nums { total += n }; return }` |

```go
// Valores de retorno nomeados
func split(sum int) (x, y int) {
    x = sum * 4 / 9
    y = sum - x
    return // retorno nu
}
// Função Variádica
func sum(nums ...int) int {
    total := 0
    for _, num := range nums {
        total += num
    }
    return total
}
// Uso
result := sum(1, 2, 3, 4, 5)
```

### Tipos de Função e Fechamentos (Closures)

| Ação | Sintaxe |
| --- | --- |
| Funções como cidadãos de primeira classe em Go. | `square := func(x int) int { return x * x }` |

```go
// Função como variável
var multiply func(int, int) int
multiply = func(a, b int) int {
    return a * b
}
// Função anônima
square := func(x int) int {
    return x * x
}
// Closure
func counter() func() int {
    count := 0
    return func() int {
        count++
        return count
    }
}
// Uso
c := counter()
fmt.Println(c()) // 1
fmt.Println(c()) // 2
```

### Declaração Defer

| Ação | Sintaxe |
| --- | --- |
| Adiar a execução de funções até que a função circundante retorne. | `defer file.Close()` |

```go
func processFile(filename string) {
    file, err := os.Open(filename)
    if err != nil {
        log.Fatal(err)
    }
    defer file.Close() // Executado quando a função retorna

    // Processar conteúdo do arquivo
    // file.Close() será chamado automaticamente
}
```

## Estruturas de Dados

### Arrays e Slices

<!-- quick: ids := []int{1, 2, 3} -->

| Ação | Sintaxe |
| --- | --- |
| Sequências fixas e dinâmicas de elementos. | `ids := []int{1, 2, 3}` |

```go
// Arrays (tamanho fixo)
var arr [5]int = [5]int{1, 2, 3, 4, 5}
shortArr := [3]string{"a", "b", "c"}
// Slices (dinâmicos)
var slice []int
slice = append(slice, 1, 2, 3)
// Criar slice com capacidade
numbers := make([]int, 5, 10) // comprimento 5, capacidade 10
// Operações de Slice
slice2 := slice[1:3]  // [2, 3]
copy(slice2, slice)   // Copiar elementos
```

### Mapas (Maps)

<!-- quick: counts := map[string]int{} -->

| Ação | Sintaxe |
| --- | --- |
| Pares chave-valor para buscas eficientes. | `scores := map[string]int{"Ada": 10}` |

```go
// Declaração e inicialização de Mapa
var m map[string]int
m = make(map[string]int)
// Declaração curta
ages := map[string]int{
    "Alice": 30,
    "Bob":   25,
    "Carol": 35,
}
// Operações de Mapa
ages["David"] = 40        // Adicionar/atualizar
delete(ages, "Bob")       // Deletar
age, exists := ages["Alice"] // Verificar existência
```

### Structs

| Ação | Sintaxe |
| --- | --- |
| Agrupar dados relacionados com tipos personalizados. | `type Point struct { X, Y int }` |

```go
// Definição de Struct
type Person struct {
    Name    string
    Age     int
    Email   string
}
// Criar instâncias de struct
p1 := Person{
    Name:  "Alice",
    Age:   30,
    Email: "alice@example.com",
}
p2 := Person{"Bob", 25, "bob@example.com"}
// Acessar campos
fmt.Println(p1.Name)
p1.Age = 31
```

### Ponteiros (Pointers)

| Ação | Sintaxe |
| --- | --- |
| Referenciar endereços de memória de variáveis. | `p := &value` |

```go
// Declaração de Ponteiro
var p *int
num := 42
p = &num  // Endereço de num
// Desreferenciação
fmt.Println(*p) // Valor no endereço (42)
*p = 100        // Mudar valor através do ponteiro
// Ponteiros com structs
person := &Person{Name: "Alice", Age: 30}
person.Age = 31  // Desreferenciação automática
```

## Métodos e Interfaces

### Métodos

| Ação | Sintaxe |
| --- | --- |
| Anexar funcionalidade a tipos personalizados. | `func (p Point) Sum() int { return p.X + p.Y }` |

```go
type Rectangle struct {
    Width, Height float64
}
// Método com receptor
func (r Rectangle) Area() float64 {
    return r.Width * r.Height
}
// Receptor de ponteiro (pode modificar)
func (r *Rectangle) Scale(factor float64) {
    r.Width *= factor
    r.Height *= factor
}
// Uso
rect := Rectangle{Width: 10, Height: 5}
fmt.Println(rect.Area()) // 50
rect.Scale(2)            // Modifica rect
```

### Interfaces

| Ação | Sintaxe |
| --- | --- |
| Definir contratos que os tipos devem satisfazer. | `type Stringer interface { String() string }` |

```go
// Definição de Interface
type Shape interface {
    Area() float64
    Perimeter() float64
}
// Implementar interface para Rectangle
func (r Rectangle) Perimeter() float64 {
    return 2 * (r.Width + r.Height)
}
// Rectangle agora implementa a interface Shape
func printShapeInfo(s Shape) {
    fmt.Printf("Área: %.2f, Perímetro: %.2f\n",
               s.Area(), s.Perimeter())
}
```

### Interface Vazia e Asserções de Tipo

| Ação | Sintaxe |
| --- | --- |
| Trabalhar com valores de tipos desconhecidos. | `s, ok := value.(string)` |

```go
// Interface vazia pode conter qualquer valor
var i interface{}
i = 42
i = "hello"
i = []int{1, 2, 3}
// Asserção de tipo
str, ok := i.(string)
if ok {
    fmt.Printf("Valor da string: %s\n", str)
}
// Type switch
switch v := i.(type) {
case int:
    fmt.Printf("Inteiro: %d\n", v)
case string:
    fmt.Printf("String: %s\n", v)
default:
    fmt.Printf("Tipo desconhecido: %T\n", v)
}
```

### Incorporação (Embedding)

| Ação | Sintaxe |
| --- | --- |
| Compor tipos incorporando outros tipos. | `type Admin struct { User }` |

```go
type Person struct {
    Name string
    Age  int
}
type Employee struct {
    Person    // Struct incorporada
    Company   string
    Salary    float64
}
// Uso
emp := Employee{
    Person:  Person{Name: "Alice", Age: 30},
    Company: "TechCorp",
    Salary:  75000,
}
// Acessar campos incorporados diretamente
fmt.Println(emp.Name) // "Alice"
```

## Tratamento de Erros

### Tratamento Básico de Erros

| Ação | Sintaxe |
| --- | --- |
| Usar a interface de erro embutida para tratamento de erros. | `if err != nil { return err }` |

```go
import "errors"
// Função que retorna um erro
func divide(a, b float64) (float64, error) {
    if b == 0 {
        return 0, errors.New("divisão por zero")
    }
    return a / b, nil
}
// Verificação de Erro
result, err := divide(10, 2)
if err != nil {
    log.Fatal(err)
}
fmt.Printf("Resultado: %.2f\n", result)
```

### Erros Personalizados

| Ação | Sintaxe |
| --- | --- |
| Criar tipos de erro personalizados para condições de erro específicas. | `var ErrNotFound = errors.New("not found")` |

```go
// Tipo de erro personalizado
type ValidationError struct {
    Field   string
    Message string
}
func (e ValidationError) Error() string {
    return fmt.Sprintf("erro de validação em %s: %s",
                       e.Field, e.Message)
}
// Função usando erro personalizado
func validateAge(age int) error {
    if age < 0 {
        return ValidationError{
            Field:   "age",
            Message: "deve ser não negativo",
        }
    }
    return nil
}
```

### Encadeamento de Erros (Error Wrapping)

| Ação | Sintaxe |
| --- | --- |
| Adicionar contexto a erros preservando o erro original. | `return fmt.Errorf("read: %w", err)` |

```go
import "fmt"
// Encadeia um erro com contexto adicional
func processFile(filename string) error {
    file, err := os.Open(filename)
    if err != nil {
        return fmt.Errorf("falha ao abrir o arquivo %s: %w",
                          filename, err)
    }
    defer file.Close()

    // Processar arquivo...
    return nil
}
// Desencadear erros
err := processFile("missing.txt")
if err != nil {
    var pathErr *os.PathError
    if errors.As(err, &pathErr) {
        fmt.Println("Erro de caminho:", pathErr)
    }
}
```

### Panic e Recovery

| Ação | Sintaxe |
| --- | --- |
| Lidar com situações excepcionais com panic e recover. | `defer func() { if r := recover(); r != nil { log.Print(r) } }()` |

```go
// Função que pode entrar em pânico
func riskyOperation() {
    defer func() {
        if r := recover(); r != nil {
            fmt.Println("Recuperado de pânico:", r)
        }
    }()

    // Isso causará um pânico
    panic("algo deu errado!")
}
// Uso
riskyOperation() // O programa continua após o pânico
```

## Concorrência

### Goroutines

| Ação | Sintaxe |
| --- | --- |
| Threads leves gerenciadas pelo runtime Go. | `go process(item)` |

```go
import "time"
// Goroutine simples
func sayHello() {
    fmt.Println("Olá da goroutine!")
}
func main() {
    // Iniciar goroutine
    go sayHello()

    // Goroutine anônima
    go func() {
        fmt.Println("Goroutine anônima")
    }()

    // Esperar as goroutines terminarem
    time.Sleep(time.Second)
}
```

### Canais (Channels)

| Ação | Sintaxe |
| --- | --- |
| Comunicação entre goroutines usando canais. | `ch := make(chan int)` |

```go
// Criar canal
ch := make(chan int)
// Canal com buffer
buffered := make(chan string, 3)
// Enviar e receber
go func() {
    ch <- 42  // Enviar valor
}()
value := <-ch  // Receber valor
// Fechar canal
close(ch)
```

### Padrões de Canal

| Ação | Sintaxe |
| --- | --- |
| Padrões comuns para comunicação de canal. | `for v := range ch { fmt.Println(v) }` |

```go
// Padrão Worker
func worker(id int, jobs <-chan int, results chan<- int) {
    for job := range jobs {
        fmt.Printf("Trabalhador %d processando trabalho %d\n", id, job)
        results <- job * 2
    }
}
// Padrão Fan-out
jobs := make(chan int, 100)
results := make(chan int, 100)
// Iniciar trabalhadores
for w := 1; w <= 3; w++ {
    go worker(w, jobs, results)
}
// Enviar trabalhos
for j := 1; j <= 5; j++ {
    jobs <- j
}
close(jobs)
```

### Declaração Select

| Ação | Sintaxe |
| --- | --- |
| Lidar com múltiplas operações de canal simultaneamente. | `select { case v := <-ch: fmt.Println(v); default: }` |

```go
func main() {
    ch1 := make(chan string)
    ch2 := make(chan string)

    go func() {
        time.Sleep(time.Second)
        ch1 <- "de ch1"
    }()

    go func() {
        time.Sleep(2 * time.Second)
        ch2 <- "de ch2"
    }()

    // Selecionar o primeiro canal disponível
    select {
    case msg1 := <-ch1:
        fmt.Println(msg1)
    case msg2 := <-ch2:
        fmt.Println(msg2)
    case <-time.After(3 * time.Second):
        fmt.Println("tempo esgotado")
    }
}
```

## E/S de Arquivos e JSON

### Operações de Arquivo

| Ação | Sintaxe |
| --- | --- |
| Ler e escrever arquivos usando vários métodos. | `data, err := os.ReadFile("data.txt")` |

```go
import (
    "io/ioutil"
    "os"
)
// Ler arquivo inteiro
data, err := ioutil.ReadFile("file.txt")
if err != nil {
    log.Fatal(err)
}
content := string(data)
// Escrever em arquivo
text := "Hello, World!"
err = ioutil.WriteFile("output.txt", []byte(text), 0644)
// Abrir arquivo com mais controle
file, err := os.Open("data.txt")
if err != nil {
    log.Fatal(err)
}
defer file.Close()
```

### Manipulação de CSV

| Ação | Sintaxe |
| --- | --- |
| Ler e escrever arquivos CSV. | `records, err := csv.NewReader(file).ReadAll()` |

```go
import (
    "encoding/csv"
    "os"
)
// Ler CSV
file, _ := os.Open("data.csv")
defer file.Close()
reader := csv.NewReader(file)
records, _ := reader.ReadAll()
// Escrever CSV
file, _ = os.Create("output.csv")
defer file.Close()
writer := csv.NewWriter(file)
defer writer.Flush()
writer.Write([]string{"Nome", "Idade", "Cidade"})
writer.Write([]string{"Alice", "30", "NYC"})
```

### Processamento JSON

| Ação | Sintaxe |
| --- | --- |
| Codificar e decodificar dados JSON. | `data, err := json.Marshal(user)` |

```go
import "encoding/json"
// Struct para mapeamento JSON
type Person struct {
    Name  string `json:"name"`
    Age   int    `json:"age"`
    Email string `json:"email,omitempty"`
}
// Marshal (Go para JSON)
person := Person{Name: "Alice", Age: 30}
jsonData, err := json.Marshal(person)
if err != nil {
    log.Fatal(err)
}
// Unmarshal (JSON para Go)
var p Person
err = json.Unmarshal(jsonData, &p)
```

### Requisições HTTP

| Ação | Sintaxe |
| --- | --- |
| Fazer requisições HTTP e lidar com respostas. | `resp, err := http.Get(url)` |

```go
import "net/http"
// Requisição GET
resp, err := http.Get("https://api.github.com/users/octocat")
if err != nil {
    log.Fatal(err)
}
defer resp.Body.Close()
body, _ := ioutil.ReadAll(resp.Body)
// Requisição POST com JSON
jsonData := []byte(`{"name":"Alice","age":30}`)
resp, err = http.Post("https://api.example.com/users",
                      "application/json",
                      bytes.NewBuffer(jsonData))
```

## Testes

### Teste Unitário: `go test`

<!-- quick: go test ./... -->

| Ação | Sintaxe |
| --- | --- |
| Escrever e executar testes usando o framework de testes do Go. | `go test ./...` |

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
        t.Errorf("Add(2, 3) = %d; esperado %d", result, expected)
    }
}
// Executar testes
// go test
// go test -v (verbose)
```

### Testes Orientados a Tabela

| Ação | Sintaxe |
| --- | --- |
| Testar múltiplos casos de forma eficiente. | `for _, tc := range tests { t.Run(tc.name, tc.run) }` |

```go
func TestAddMultiple(t *testing.T) {
    tests := []struct {
        name     string
        a, b     int
        expected int
    }{
        {"números positivos", 2, 3, 5},
        {"com zero", 0, 5, 5},
        {"números negativos", -1, -2, -3},
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            result := Add(tt.a, tt.b)
            if result != tt.expected {
                t.Errorf("obtido %d, esperado %d", result, tt.expected)
            }
        })
    }
}
```

### Benchmarking

| Ação | Sintaxe |
| --- | --- |
| Medir o desempenho de funções. | `go test -bench=. ./...` |

```go
func BenchmarkAdd(b *testing.B) {
    for i := 0; i < b.N; i++ {
        Add(2, 3)
    }
}
// Executar benchmarks
// go test -bench=.
// go test -bench=BenchmarkAdd -benchmem
```

### Testes de Exemplo

| Ação | Sintaxe |
| --- | --- |
| Criar exemplos executáveis que servem como documentação. | `func ExampleAdd() { fmt.Println(add(2, 3)) }` |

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
// Executar exemplos
// go test -run Example
```

## Módulos e Pacotes Go

### Gerenciamento de Módulos

| Ação | Sintaxe |
| --- | --- |
| Inicializar e gerenciar módulos Go para gerenciamento de dependências. | `go mod tidy` |

```bash
# Inicializar novo módulo
go mod init github.com/username/project
# Adicionar dependências
go get github.com/gorilla/mux
go get -u github.com/gin-gonic/gin  # Atualizar para a mais recente
# Remover dependências não utilizadas
go mod tidy
# Baixar dependências
go mod download
# Fornecer dependências localmente
go mod vendor
```

### Arquivo go.mod

| Ação | Sintaxe |
| --- | --- |
| Compreendendo o arquivo de definição de módulo. | `go mod edit -json` |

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

### Criação de Pacotes

| Ação | Sintaxe |
| --- | --- |
| Estruturar código em pacotes reutilizáveis. | `package utils` |

```go
// Estrutura do Pacote
// myproject/
//   ├── go.mod
//   ├── main.go
//   └── utils/
//       ├── math.go
//       └── string.go
// utils/math.go
package utils
// Função Exportada (começa com letra maiúscula)
func Add(a, b int) int {
    return a + b
}
// Função Privada (começa com letra minúscula)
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

### Comandos Go Comuns

<!-- quick: go run . -->

| Ação | Sintaxe |
| --- | --- |
| Comandos essenciais para o desenvolvimento Go. | `go fmt ./...` |

```bash
# Executar programa Go
go run main.go
# Construir executável
go build
go build -o myapp  # Nome personalizado
# Instalar binário em GOPATH/bin
go install
# Formatar código
go fmt ./...
# Verificar código em busca de problemas
go vet ./...
# Limpar cache de compilação
go clean -cache
```

## Links Relevantes

- [Guia rápido de comandos do Linux](https://linux-commands.labex.io/pt)
- [Folha de Dicas Shell](./shell.md)
- [Folha de Dicas DevOps](./devops.md)
- [Folha de Dicas Docker](./docker.md)
- [Folha de Dicas Kubernetes](./kubernetes.md)
- [Folha de Dicas Python](https://labex.io/pythoncheatsheet/pt)
- [Folha de Dicas JavaScript](./javascript.md)
- [Folha de Dicas Java](./java.md)
- [Guia rápido de Rust](./rust.md)
