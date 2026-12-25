---
reference: syntax
title: 'C Programmierung Spickzettel | LabEx'
description: 'C-Programmierung lernen mit diesem umfassenden Spickzettel. Schnelle Referenz für C-Syntax, Zeiger, Speicherverwaltung, Datenstrukturen und Systemprogrammierung für Entwickler.'
pdfUrl: '/cheatsheets/pdf/c-programming-cheatsheet.pdf'
---

# C Programmier-Spickzettel

> [C-Programmierung mit praktischen Übungen lernen](https://labex.io/de/learn/c)
>
> Lernen Sie C-Programmierung durch praktische Übungen und reale Szenarien. LabEx bietet umfassende C-Kurse, die wesentliche Syntax, Speicherverwaltung, Zeiger, Datenstrukturen und fortgeschrittene Techniken abdecken. Meistern Sie die leistungsstarken Funktionen von C, um effiziente Systemanwendungen zu erstellen und Konzepte der Low-Level-Programmierung zu verstehen.

## Grundlegende Syntax & Struktur

### Hallo Welt Programm

| Aufgabe | Syntax |
| --- | --- |
| Grundstruktur eines C-Programms. | `printf("Hello, World!\n");` |

```c
#include <stdio.h>
int main() {
    printf("Hallo, Welt!\n");
    return 0;
}
```

### Header und Präprozessor

| Aufgabe | Syntax |
| --- | --- |
| Bibliotheken einbinden und Präprozessor-Direktiven verwenden. | `#include <stdio.h>` |

```c
#include <stdio.h>    // Standard Ein-/Ausgabe
#include <stdlib.h>   // Standardbibliothek
#include <string.h>   // String-Funktionen
#include <math.h>     // Mathe-Funktionen
#define PI 3.14159
#define MAX_SIZE 100
```

### Kommentare

| Aufgabe | Syntax |
| --- | --- |
| Einzeilige und mehrzeilige Kommentare. | `/* Comment */` |

```c
// Einzeiliger Kommentar
/*
Mehrzeiliger Kommentar
erstreckt sich über mehrere Zeilen
*/
// TODO: Funktion implementieren
/* FIXME: Fehler in diesem Abschnitt */
```

### Main Funktion

| Aufgabe | Syntax |
| --- | --- |
| Einstiegspunkt des Programms mit Rückgabewerten. | `int main(void) { return 0; }` |

```c
int main() {
    // Programmcode hier
    return 0;  // Erfolg
}
int main(int argc, char *argv[]) {
    // argc: Argumentanzahl
    // argv: Argumentwerte (Kommandozeile)
    return 0;
}
```

:::quiz c-main-1
Was signalisiert `return 0` in der main-Funktion?

- [ ] Das Programm ist fehlgeschlagen
- [ ] Das Programm läuft noch
- [x] Programm erfolgreich ausgeführt
- [ ] Das Programm gab keinen Wert zurück

In C signalisiert `return 0` von der main-Funktion eine erfolgreiche Programmausführung. Rückgabewerte ungleich Null deuten typischerweise auf Fehler oder eine abnormale Beendigung hin.
:::

### Grundlegende Ausgabe

<!-- quick: printf("%d\n", count); -->

| Aufgabe | Syntax |
| --- | --- |
| Text und Variablen auf der Konsole anzeigen. | `printf("%d\n", n);` |

```c
printf("Hallo\n");
printf("Wert: %d\n", 42);
// Mehrere Werte in einer Zeile
printf("Name: %s, Alter: %d\n", name, age);
```

### Grundlegende Eingabe

| Aufgabe | Syntax |
| --- | --- |
| Benutzereingaben von der Konsole lesen. | `if (scanf("%d", &n) == 1) { printf("%d\n", n); }` |

```c
int age;
char name[50];
scanf("%d", &age);
scanf("%s", name);
// Ganze Zeile mit Leerzeichen lesen
fgets(name, sizeof(name), stdin);
```

## Datentypen & Variablen

### Primitive Typen

| Aufgabe | Syntax |
| --- | --- |
| Grundlegende Datentypen zur Speicherung verschiedener Wertarten. | `double price = 9.5;` |

```c
// Ganzzahltypen
int age = 25;
short small_num = 100;
long large_num = 1000000L;
long long huge_num = 9223372036854775807LL;
// Gleitkommatypen
float price = 19.99f;
double precise = 3.14159265359;
// Zeichen und Boolescher Wert (mittels int)
char grade = 'A';
int is_valid = 1;  // 1 für wahr, 0 für falsch
```

### Arrays & Strings

<!-- quick: int ids[] = {1, 2, 3}; -->

| Aufgabe | Syntax |
| --- | --- |
| Arrays und String-Verarbeitung in C. | `char name[] = "Alice";` |

```c
// Arrays
int numbers[5] = {1, 2, 3, 4, 5};
int matrix[3][3] = {{1,2,3}, {4,5,6}, {7,8,9}};
// Strings (Zeichen-Arrays)
char name[50] = "John Doe";
char greeting[] = "Hello";
char buffer[100];  // Nicht initialisiert
// String-Länge und Größe
int len = strlen(name);
int size = sizeof(buffer);
```

:::quiz c-arrays-1
Wie werden Strings in C dargestellt?

- [ ] Als spezieller String-Typ
- [ ] Als Ganzzahlen
- [x] Als Zeichen-Arrays
- [ ] Nur als Zeiger

In C werden Strings als Zeichen-Arrays (`char`) dargestellt. Der String wird durch ein Nullzeichen (`\0`) terminiert, das das Ende des Strings markiert.
:::

### Konstanten & Modifikatoren

| Aufgabe | Syntax |
| --- | --- |
| Unveränderliche Werte und Speicher-Modifikatoren. | `const int limit = 10;` |

```c
// Konstanten
const int MAX_SIZE = 100;
const double PI = 3.14159;
// Präprozessor-Konstanten
#define BUFFER_SIZE 512
#define TRUE 1
#define FALSE 0
// Speicher-Modifikatoren
static int count = 0;     // Statische Variable
extern int global_var;    // Externe Variable
register int fast_var;    // Register-Hinweis
```

## Kontrollflussstrukturen

### Bedingte Anweisungen

| Aufgabe | Syntax |
| --- | --- |
| Entscheidungen basierend auf Bedingungen treffen. | `if (n > 0) { puts("positive"); }` |

```c
// If-else Anweisung
if (age >= 18) {
    printf("Erwachsen\n");
} else if (age >= 13) {
    printf("Teenager\n");
} else {
    printf("Kind\n");
}
// Ternärer Operator
char* status = (age >= 18) ? "Erwachsen" : "Minderjährig";
// Switch Anweisung
switch (grade) {
    case 'A':
        printf("Ausgezeichnet!\n");
        break;
    case 'B':
        printf("Gut gemacht!\n");
        break;
    default:
        printf("Weiter versuchen!\n");
}
```

### For Schleifen

<!-- quick: for (int i = 0; i < 5; ++i) {} -->

| Aufgabe | Syntax |
| --- | --- |
| Iteration mit zählerbasierten Schleifen. | `for (int i = 0; i < 5; ++i) { printf("%d\n", i); }` |

```c
// Traditionelle for-Schleife
for (int i = 0; i < 10; i++) {
    printf("%d ", i);
}
// Array-Iteration
int numbers[] = {1, 2, 3, 4, 5};
int size = sizeof(numbers) / sizeof(numbers[0]);
for (int i = 0; i < size; i++) {
    printf("%d ", numbers[i]);
}
// Geschachtelte Schleifen
for (int i = 0; i < 3; i++) {
    for (int j = 0; j < 3; j++) {
        printf("%d,%d ", i, j);
    }
}
```

:::quiz c-for-loop-1
Was berechnet `sizeof(numbers) / sizeof(numbers[0])`?

- [x] Die Anzahl der Elemente im Array
- [ ] Die Gesamtgröße des Arrays im Speicher
- [ ] Der Index des letzten Elements
- [ ] Die Größe eines Elements

Dieser Ausdruck berechnet die Array-Länge, indem die Gesamtgröße des Arrays durch die Größe eines Elements geteilt wird. Dies ist ein gängiges C-Idiom, da Arrays ihre Länge nicht speichern.
:::

### While Schleifen

| Aufgabe | Syntax |
| --- | --- |
| Zustandsbasierte Iteration. | `while (n > 0) { --n; }` |

```c
// While-Schleife
int count = 0;
while (count < 5) {
    printf("%d\n", count);
    count++;
}
// Do-while-Schleife (wird mindestens einmal ausgeführt)
int input;
do {
    printf("Geben Sie eine Zahl ein (0 zum Beenden): ");
    scanf("%d", &input);
} while (input != 0);
```

### Schleifensteuerung

| Aufgabe | Syntax |
| --- | --- |
| break und continue Anweisungen. | `if (done) break;` |

```c
for (int i = 0; i < 10; i++) {
    if (i == 3) {
        continue; // Iteration überspringen
    }
    if (i == 7) {
        break;    // Schleife verlassen
    }
    printf("%d ", i);
}
// Geschachtelte Schleifen mit break
for (int i = 0; i < 3; i++) {
    for (int j = 0; j < 3; j++) {
        if (i == j) break; // Nur innere Schleife verlassen
        printf("%d,%d ", i, j);
    }
}
```

## Funktionen

### Funktionsdeklaration & Definition

| Aufgabe | Syntax |
| --- | --- |
| Wiederverwendbare Codeblöcke erstellen. | `int add(int a, int b) { return a + b; }` |

```c
// Funktionsdeklaration (Prototyp)
int add(int a, int b);
void printMessage(char* msg);
// Funktionsdefinition
int add(int a, int b) {
    return a + b;
}
void printMessage(char* msg) {
    printf("%s\n", msg);
}
// Funktionsaufruf
int result = add(5, 3);
printMessage("Hallo, Funktionen!");
```

### Arrays an Funktionen übergeben

| Aufgabe | Syntax |
| --- | --- |
| Funktionen, die mit Arrays arbeiten. | `void print_array(const int a[], size_t n);` |

```c
// Array als Parameter (Zeiger)
void printArray(int arr[], int size) {
    for (int i = 0; i < size; i++) {
        printf("%d ", arr[i]);
    }
    printf("\n");
}
// Array-Elemente modifizieren
void doubleValues(int arr[], int size) {
    for (int i = 0; i < size; i++) {
        arr[i] *= 2;
    }
}
```

### Rekursive Funktionen

| Aufgabe | Syntax |
| --- | --- |
| Funktionen, die sich selbst aufrufen. | `int fact(int n) { return n < 2 ? 1 : n * fact(n - 1); }` |

```c
// Fakultätsberechnung
int factorial(int n) {
    if (n <= 1) {
        return 1;  // Basisfall
    }
    return n * factorial(n - 1);
}
// Fibonacci-Folge
int fibonacci(int n) {
    if (n <= 1) {
        return n;
    }
    return fibonacci(n-1) + fibonacci(n-2);
}
```

### Funktionszeiger

| Aufgabe | Syntax |
| --- | --- |
| Zeiger auf Funktionen für dynamisches Verhalten. | `int (*op)(int, int) = add;` |

```c
// Funktionszeiger-Deklaration
int (*operation)(int, int);
// Funktion dem Zeiger zuweisen
operation = add;
int result = operation(5, 3);
// Array von Funktionszeigern
int (*operations[])(int, int) = {add, subtract, multiply};
result = operations[0](10, 5);
```

## Zeiger & Speicherverwaltung

### Zeiger-Grundlagen

<!-- quick: int *ptr = &count; -->

| Aufgabe | Syntax |
| --- | --- |
| Zeiger deklarieren und verwenden, um auf Speicheradressen zuzugreifen. | `int *p = &n;` |

```c
int x = 10;
int *ptr = &x;  // Zeiger auf x
printf("Wert von x: %d\n", x);
printf("Adresse von x: %p\n", &x);
printf("Wert von ptr: %p\n", ptr);
printf("Wert, auf den ptr zeigt: %d\n", *ptr);
// Wert über Zeiger ändern
*ptr = 20;
printf("Neuer Wert von x: %d\n", x);
// Null-Zeiger
int *null_ptr = NULL;
```

### Arrays und Zeiger

| Aufgabe | Syntax |
| --- | --- |
| Beziehung zwischen Arrays und Zeigern. | `int *first = &values[0];` |

```c
int arr[5] = {1, 2, 3, 4, 5};
int *p = arr;  // Zeigt auf das erste Element
// Array-Notation vs Zeigerarithmetik
printf("%d\n", arr[2]);   // Array-Notation
printf("%d\n", *(p + 2)); // Zeigerarithmetik
printf("%d\n", p[2]);     // Zeiger als Array
// Iteration mittels Zeiger
for (int i = 0; i < 5; i++) {
    printf("%d ", *(p + i));
}
```

### Dynamische Speicherzuweisung

| Aufgabe | Syntax |
| --- | --- |
| Speicher zur Laufzeit zuweisen und freigeben. | `int *p = malloc(n * sizeof *p);` |

```c
#include <stdlib.h>
// Speicher für einzelne Ganzzahl zuweisen
int *ptr = (int*)malloc(sizeof(int));
if (ptr != NULL) {
    *ptr = 42;
    printf("Wert: %d\n", *ptr);
    free(ptr);  // Immer zugewiesenen Speicher freigeben
}
// Array dynamisch zuweisen
int *arr = (int*)malloc(10 * sizeof(int));
if (arr != NULL) {
    for (int i = 0; i < 10; i++) {
        arr[i] = i * i;
    }
    free(arr);
}
```

### String-Zeiger

| Aufgabe | Syntax |
| --- | --- |
| Arbeiten mit Strings und Zeichenzeigern. | `const char *s = "Hello";` |

```c
// String-Literale und Zeiger
char *str1 = "Hello";           // String-Literal
char str2[] = "World";          // Zeichen-Array
char *str3 = (char*)malloc(20); // Dynamischer String
// String-Funktionen
strcpy(str3, "Dynamic");
printf("Länge: %lu\n", strlen(str1));
printf("Vergleich: %d\n", strcmp(str1, str2));
strcat(str2, "!");
// Dynamische Strings immer freigeben
free(str3);
```

## Strukturen und benutzerdefinierte Typen

### Strukturdefinition

| Aufgabe | Syntax |
| --- | --- |
| Benutzerdefinierte Datentypen mit mehreren Feldern definieren. | `struct Point { int x, y; };` |

```c
// Strukturdefinition
struct Rectangle {
    double width;
    double height;
};
// Struktur mit typedef
typedef struct {
    char name[50];
    int age;
    double gpa;
} Student;
// Strukturen erstellen und initialisieren
struct Rectangle rect1 = {5.0, 3.0};
Student student1 = {"Alice", 20, 3.75};
// Auf Strukturmitglieder zugreifen
printf("Fläche: %.2f\n", rect1.width * rect1.height);
printf("Student: %s, Alter: %d\n", student1.name, student1.age);
```

### Geschachtelte Strukturen

| Aufgabe | Syntax |
| --- | --- |
| Strukturen, die andere Strukturen enthalten. | `struct Line { struct Point start, end; };` |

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
printf("Geboren: %d/%d/%d\n",
       emp.birthdate.day,
       emp.birthdate.month,
       emp.birthdate.year);
```

### Zeiger auf Strukturen

| Aufgabe | Syntax |
| --- | --- |
| Zeiger verwenden, um auf Strukturen zuzugreifen und diese zu modifizieren. | `point->x = 10;` |

```c
Student *student_ptr = &student1;
// Zugriff mittels Zeiger (zwei Methoden)
printf("Name: %s\n", (*student_ptr).name);
printf("Alter: %d\n", student_ptr->age);
// Modifikation über Zeiger
student_ptr->age = 21;
strcpy(student_ptr->name, "Alice Johnson");
// Dynamische Strukturzuweisung
Student *new_student = (Student*)malloc(sizeof(Student));
if (new_student != NULL) {
    strcpy(new_student->name, "Bob");
    new_student->age = 19;
    new_student->gpa = 3.2;
    free(new_student);
}
```

### Unions und Enums

| Aufgabe | Syntax |
| --- | --- |
| Alternative Methoden zur Datenorganisation. | `enum Color { RED, GREEN, BLUE };` |

```c
// Union - gemeinsamer Speicherbereich
union Data {
    int integer;
    float floating;
    char character;
};
union Data data;
data.integer = 42;
printf("Integer: %d\n", data.integer);
// Enumeration
enum Weekday {
    MONDAY, TUESDAY, WEDNESDAY,
    THURSDAY, FRIDAY, SATURDAY, SUNDAY
};
enum Weekday today = FRIDAY;
printf("Heute ist Tag %d\n", today);
```

## Datei Ein-/Ausgabe Operationen

### Datei Lesen

| Aufgabe | Syntax |
| --- | --- |
| Daten aus Textdateien lesen. | `FILE *file = fopen("data.txt", "r");` |

```c
#include <stdio.h>
// Ganze Datei Zeichen für Zeichen lesen
FILE *file = fopen("data.txt", "r");
if (file != NULL) {
    int ch;
    while ((ch = fgetc(file)) != EOF) {
        putchar(ch);
    }
    fclose(file);
}
// Zeile für Zeile lesen
FILE *file2 = fopen("lines.txt", "r");
char buffer[256];
while (fgets(buffer, sizeof(buffer), file2) != NULL) {
    printf("Zeile: %s", buffer);
}
fclose(file2);
// Formatierte Daten lesen
FILE *numbers = fopen("numbers.txt", "r");
int num;
while (fscanf(numbers, "%d", &num) == 1) {
    printf("Zahl: %d\n", num);
}
fclose(numbers);
```

### Fehlerprüfung

| Aufgabe | Syntax |
| --- | --- |
| Dateivorgänge sicher behandeln. | `if (!file) { perror("fopen"); return 1; }` |

```c
FILE *file = fopen("data.txt", "r");
if (file == NULL) {
    printf("Fehler beim Öffnen der Datei!\n");
    perror("fopen");  // Systemfehlermeldung ausgeben
    return 1;
}
// Auf Lesefehler prüfen
if (ferror(file)) {
    printf("Fehler beim Lesen der Datei!\n");
}
// Auf Dateiende prüfen
if (feof(file)) {
    printf("Dateiende erreicht\n");
}
fclose(file);
```

### Datei Schreiben

| Aufgabe | Syntax |
| --- | --- |
| Daten in Textdateien schreiben. | `fprintf(file, "%s\n", text);` |

```c
// In Datei schreiben
FILE *outfile = fopen("output.txt", "w");
if (outfile != NULL) {
    fprintf(outfile, "Hallo, Datei!\n");
    fprintf(outfile, "Zahl: %d\n", 42);
    fclose(outfile);
}
// An bestehende Datei anhängen
FILE *appendfile = fopen("log.txt", "a");
if (appendfile != NULL) {
    fprintf(appendfile, "Neuer Log-Eintrag\n");
    fclose(appendfile);
}
// Array in Datei schreiben
int numbers[] = {1, 2, 3, 4, 5};
FILE *numfile = fopen("numbers.txt", "w");
for (int i = 0; i < 5; i++) {
    fprintf(numfile, "%d ", numbers[i]);
}
fclose(numfile);
```

### Binäre Dateioperationen

| Aufgabe | Syntax |
| --- | --- |
| Binärdaten effizient lesen und schreiben. | `fread(buffer, 1, sizeof buffer, file);` |

```c
// Binärdaten schreiben
Student students[3] = {
    {"Alice", 20, 3.75},
    {"Bob", 21, 3.2},
    {"Charlie", 19, 3.9}
};
FILE *binfile = fopen("students.bin", "wb");
fwrite(students, sizeof(Student), 3, binfile);
fclose(binfile);
// Binärdaten lesen
Student loaded_students[3];
FILE *readbin = fopen("students.bin", "rb");
fread(loaded_students, sizeof(Student), 3, readbin);
fclose(readbin);
```

## String-Manipulation

### String-Funktionen

<!-- quick: size_t n = strlen(text); -->

| Aufgabe | Syntax |
| --- | --- |
| Häufige String-Operationen aus der string.h Bibliothek. | `size_t len = strlen(text);` |

```c
#include <string.h>
char str1[50] = "Hello";
char str2[] = "World";
char dest[100];
// String-Länge
int len = strlen(str1);
printf("Länge: %d\n", len);
// String kopieren
strcpy(dest, str1);
strncpy(dest, str1, 10); // Erste 10 Zeichen kopieren
// String-Verkettung
strcat(dest, " ");
strcat(dest, str2);
strncat(dest, "!", 1);   // 1 Zeichen anhängen
// String-Vergleich
int result = strcmp(str1, str2);
if (result == 0) {
    printf("Strings sind gleich\n");
}
```

### String-Suche

| Aufgabe | Syntax |
| --- | --- |
| Teilstrings und Zeichen in Strings finden. | `const char *hit = strstr(text, "abc");` |

```c
char text[] = "The quick brown fox";
char *ptr;
// Erstes Vorkommen eines Zeichens finden
ptr = strchr(text, 'q');
if (ptr != NULL) {
    printf(" 'q' gefunden an Position: %ld\n", ptr - text);
}
// Letztes Vorkommen
ptr = strrchr(text, 'o');
printf("Letztes 'o' an Position: %ld\n", ptr - text);
// Teilstring suchen
ptr = strstr(text, "brown");
if (ptr != NULL) {
    printf(" 'brown' gefunden bei: %s\n", ptr);
}
```

### String-Konvertierung

| Aufgabe | Syntax |
| --- | --- |
| Strings in Zahlen und umgekehrt konvertieren. | `long value = strtol(text, &end, 10);` |

```c
#include <stdlib.h>
// String zu Zahl Konvertierung
char num_str[] = "12345";
char float_str[] = "3.14159";
int num = atoi(num_str);
long long_num = atol(num_str);
double float_num = atof(float_str);
printf("Ganzzahl: %d\n", num);
printf("Long: %ld\n", long_num);
printf("Double: %.2f\n", float_num);
// Zahl zu String (mittels sprintf)
char buffer[50];
sprintf(buffer, "%d", 42);
sprintf(buffer, "%.2f", 3.14159);
printf("String: %s\n", buffer);
```

### Benutzerdefinierte String-Verarbeitung

| Aufgabe | Syntax |
| --- | --- |
| Manuelle Techniken zur String-Manipulation. | `for (char *p = text; *p; ++p) { putchar(*p); }` |

```c
// Zeichen im String zählen
int countChar(char *str, char target) {
    int count = 0;
    while (*str) {
        if (*str == target) count++;
        str++;
    }
    return count;
}
// String an Ort und Stelle umkehren
void reverseString(char *str) {
    int len = strlen(str);
    for (int i = 0; i < len/2; i++) {
        char temp = str[i];
        str[i] = str[len-1-i];
        str[len-1-i] = temp;
    }
}
```

## Kompilierung & Build-Prozess

### GCC Kompilierung

<!-- quick: gcc -Wall -Wextra main.c -o app -->

| Aufgabe | Syntax |
| --- | --- |
| Grundlegende Kompilierung | `gcc -o program main.c` |
| Mit Debugging-Informationen | `gcc -g -o program main.c` |
| Optimierungsstufen | `gcc -O2 -o program main.c` |
| Mehrere Quelldateien | `gcc -o program main.c utils.c math.c` |
| Zusätzliche Verzeichnisse einbeziehen | `gcc -I/usr/local/include -o program main.c` |
| Bibliotheken verlinken | `gcc -o program main.c -lm -lpthread` |

### C-Standards

| Aufgabe | Syntax |
| --- | --- |
| C90/C89 Standard (ANSI C) | `gcc -std=c89 -o program main.c` |
| C99 Standard | `gcc -std=c99 -o program main.c` |
| C11 Standard (empfohlen) | `gcc -std=c11 -o program main.c` |
| C18 Standard (neueste) | `gcc -std=c18 -o program main.c` |
| Alle Warnungen aktivieren | `gcc -Wall -Wextra -std=c11 -o program main.c` |

### Makefile Grundlagen

| Aufgabe | Syntax |
| --- | --- |
| Kompilierung mit dem make-Dienstprogramm automatisieren. | `make` |

```makefile
# Einfaches Makefile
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

## Best Practices & Tipps

### Namenskonventionen

| Aufgabe | Syntax |
| --- | --- |
| Konsistente Benennung macht Code lesbarer. | `const int MAX_SIZE = 100;` |

```c
// Variablen und Funktionen: snake_case
int student_count;
double calculate_average(int scores[], int size);
// Konstanten: UPPER_CASE
#define MAX_BUFFER_SIZE 1024
#define PI 3.14159
// Strukturen: PascalCase oder snake_case
typedef struct {
    char name[50];
    int age;
} Student;
// Globale Variablen: Präfix mit g_
int g_total_count = 0;
// Funktionsparameter: klare Namen
void process_data(int *input_array, int array_size);
```

### Speichersicherheit

| Aufgabe | Syntax |
| --- | --- |
| Häufige speicherbezogene Fehler vermeiden. | `free(p);` |

```c
// Variablen immer initialisieren
int count = 0;        // Gut
int count;            // Gefährlich - nicht initialisiert
// malloc Rückgabewert prüfen
int *ptr = malloc(sizeof(int) * 10);
if (ptr == NULL) {
    printf("Speicherzuweisung fehlgeschlagen!\n");
    return -1;
}
// Zugewiesenen Speicher immer freigeben
free(ptr);
ptr = NULL;  // Versehentliche Wiederverwendung verhindern
// Array-Grenzenprüfung
for (int i = 0; i < array_size; i++) {
    // Sicherer Array-Zugriff
    array[i] = i;
}
```

### Performance-Tipps

| Aufgabe | Syntax |
| --- | --- |
| Effizienten C-Code schreiben. | `gcc -O2 main.c -o app` |

```c
// Geeignete Datentypen verwenden
char small_num = 10;   // Für kleine Werte
int normal_num = 1000; // Für typische Ganzzahlen
// Funktionsaufrufe in Schleifen minimieren
int len = strlen(str); // Einmal berechnen
for (int i = 0; i < len; i++) {
    // String verarbeiten
}
// 'register' für häufig verwendete Variablen bevorzugen
register int counter;
// Arrays gegenüber dynamischer Zuweisung bevorzugen, wenn die Größe bekannt ist
int fixed_array[100];  // Stack-Zuweisung
// vs
int *dynamic_array = malloc(100 * sizeof(int));
```

### Code-Organisation

| Aufgabe | Syntax |
| --- | --- |
| Code für Wartbarkeit strukturieren. | `#include "utils.h"` |

```c
// Header-Datei (utils.h)
#ifndef UTILS_H
#define UTILS_H
// Funktionsprototypen
double calculate_area(double radius);
int fibonacci(int n);
// Strukturdefinitionen
typedef struct {
    int x, y;
} Point;
#endif // UTILS_H
// Implementierungsdatei (utils.c)
#include "utils.h"
#include <math.h>
double calculate_area(double radius) {
    return M_PI * radius * radius;
}
```

## Relevante Links

- [C++ Spickzettel](./cpp.md)
- [Java Spickzettel](./java.md)
- [Python Spickzettel](https://labex.io/pythoncheatsheet/de)
- [JavaScript Spickzettel](./javascript.md)
- [Golang Spickzettel](./golang.md)
- [Linux-Befehle im Überblick](https://linux-commands.labex.io/de)
- [Shell Spickzettel](./shell.md)
- [DevOps Spickzettel](./devops.md)
- [GDB Spickzettel](./gdb.md)
