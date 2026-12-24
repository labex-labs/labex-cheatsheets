---
reference: syntax
title: 'Java Spickzettel | LabEx'
description: 'Lernen Sie Java-Programmierung mit diesem umfassenden Spickzettel. Schnelle Referenz für Java-Syntax, OOP, Collections, Streams, Spring Framework und Grundlagen der Unternehmensentwicklung.'
pdfUrl: '/cheatsheets/pdf/java-cheatsheet.pdf'
---

# Java Spickzettel

> [Java mit praktischen Übungen lernen](https://labex.io/de/learn/java)
>
> Lernen Sie die Java-Programmierung durch praktische Übungen und reale Szenarien. LabEx bietet umfassende Java-Kurse, die grundlegende Syntax, objektorientierte Programmierung, Collections, Ausnahmebehandlung und Best Practices abdecken. Meistern Sie die Grundlagen der Java-Entwicklung und erstellen Sie robuste Anwendungen.

## Programmstruktur & Grundlegende Syntax

### Hallo Welt: Einfaches Programm

| Aufgabe | Syntax |
| --- | --- |
| Das einfachste Java-Programm, das "Hello, World!" auf dem Bildschirm anzeigt. | `System.out.println("Hello, World!");` |

```java
public class HelloWorld {
    public static void main(String[] args) {
        System.out.println("Hello, World!");
    }
}
```

### Klassendeklaration: `public class`

| Aufgabe | Syntax |
| --- | --- |
| Eine Klasse ist eine Vorlage/ein Bauplan, der das Verhalten/den Zustand beschreibt, den Objekte unterstützen. | `public class MyClass { int value; }` |

```java
public class MyClass {
    // Klasseninhalt kommt hierher
    int myVariable;

    public void myMethod() {
        System.out.println("Hello from method!");
    }
}
```

### Main-Methode: Einstiegspunkt des Programms

| Aufgabe | Syntax |
| --- | --- |
| Die Main-Methode ist der Beginn der Java-Programmausführung. | `public static void main(String[] args) { }` |

```java
public static void main(String[] args) {
    // Programmcode hier
    System.out.println("Program starts here");
}
```

:::quiz java-main-1
Was ist die korrekte Signatur für die Main-Methode in Java?

- [ ] public void main(String[] args)
- [ ] static void main(String[] args)
- [x] public static void main(String[] args)
- [ ] public static int main(String[] args)

Die Main-Methode muss `public static void main(String[] args)` sein. `public` erlaubt der JVM den Zugriff, `static` bedeutet, dass sie zur Klasse gehört, `void` bedeutet, dass sie nichts zurückgibt, und `String[] args` empfängt Kommandozeilenargumente.
:::

### Kommentare: Code-Dokumentation

| Aufgabe | Syntax |
| --- | --- |
| Verwenden Sie einzeilige (//) und mehrzeilige (/* */) Kommentare, um den Code verständlicher und wartbarer zu machen. | `// Comment` |

```java
// Einzeiliger Kommentar
System.out.println("Hello");

/* Mehrzeiliger Kommentar
   Kann sich über mehrere Zeilen erstrecken
   Wird für detaillierte Erklärungen verwendet */
```

### Anweisungen & Semikolons

| Aufgabe | Syntax |
| --- | --- |
| Jede Anweisung in Java muss mit einem Semikolon enden. | `int total = 2 + 3;` |

```java
int number = 10;
String name = "Java";
System.out.println(name);
```

### Codeblöcke: Geschweifte Klammern

| Aufgabe | Syntax |
| --- | --- |
| Codeblöcke werden in geschweifte Klammern {} eingeschlossen und markieren den Anfang und das Ende von Codeabschnitten. | `{ int local = 1; }` |

```java
public class Example {
    public void method() {
        if (true) {
            System.out.println("Inside if block");
        }
    }
}
```

## Datentypen & Variablen

### Primitive Datentypen

| Aufgabe | Syntax |
| --- | --- |
| Grundlegende, in die Java-Sprache eingebaute Datentypen. | `int count = 42;` |

```java
// Integer-Typen
byte smallNum = 127;        // -128 bis 127
short shortNum = 32000;     // -32.768 bis 32.767
int number = 100;           // -2^31 bis 2^31-1
long bigNum = 10000L;       // -2^63 bis 2^63-1

// Gleitkommatypen
float decimal = 3.14f;      // Einfache Genauigkeit
double precision = 3.14159; // Doppelte Genauigkeit

// Andere Typen
char letter = 'A';          // Einzelnes Zeichen
boolean flag = true;        // true oder false
```

### Variablendeklaration & Initialisierung

<!-- quick: int count = 0; -->

| Aufgabe | Syntax |
| --- | --- |
| Erstellen und Zuweisen von Werten zu Variablen. | `String name = "Alice";` |

```java
// Nur Deklaration
int age;
String name;

// Deklaration mit Initialisierung
int age = 25;
String name = "John";

// Mehrere Deklarationen
int x = 10, y = 20, z = 30;

// Final-Variablen (Konstanten)
final double PI = 3.14159;
```

### String-Operationen

<!-- quick: String name = "LabEx".trim(); -->

| Aufgabe | Syntax |
| --- | --- |
| Strings stellen Zeichenketten dar und sind unveränderlich (immutable), was bedeutet, dass ihr Wert nach der Erstellung nicht geändert werden kann. | `String greeting = "Hello, " + name;` |

```java
String greeting = "Hello";
String name = "World";

// String-Verkettung
String message = greeting + " " + name;
System.out.println(message); // "Hello World"

// String-Methoden
int length = message.length();
boolean isEmpty = message.isEmpty();
String uppercase = message.toUpperCase();
```

:::quiz java-string-1
Was bedeutet es, dass Java-Strings unveränderlich (immutable) sind?

- [x] Sobald ein String erstellt wurde, kann sein Wert nicht geändert werden
- [ ] Strings können nicht erstellt werden
- [ ] Strings können nur Zahlen speichern
- [ ] Strings werden automatisch gelöscht

Unveränderlichkeit bedeutet, dass der Wert eines String-Objekts nach seiner Erstellung nicht mehr geändert werden kann. Operationen wie `toUpperCase()` geben ein neues String-Objekt zurück, anstatt das ursprüngliche zu modifizieren.
:::

## Kontrollflussanweisungen

### Bedingte Anweisungen: `if`, `else if`, `else`

| Aufgabe | Syntax |
| --- | --- |
| Führen unterschiedliche Codeblöcke basierend auf Bedingungen aus. | `if (n > 0) { System.out.println(n); }` |

```java
int score = 85;
if (score >= 90) {
    System.out.println("Grade A");
} else if (score >= 80) {
    System.out.println("Grade B");
} else if (score >= 70) {
    System.out.println("Grade C");
} else {
    System.out.println("Grade F");
}
```

### Switch-Anweisung

| Aufgabe | Syntax |
| --- | --- |
| Mehrfachverzweigung basierend auf Variablenwerten. | `switch (n) { case 1: break; default: break; }` |

```java
int day = 3;
switch (day) {
    case 1:
        System.out.println("Monday");
        break;
    case 2:
        System.out.println("Tuesday");
        break;
    case 3:
        System.out.println("Wednesday");
        break;
    default:
        System.out.println("Other day");
}
```

### For-Schleife: Gezählte Wiederholung

<!-- quick: for (int i = 0; i < 5; i++) {} -->

| Aufgabe | Syntax |
| --- | --- |
| Wiederholt Code eine bestimmte Anzahl von Malen. | `for (int i = 0; i < 5; i++) { System.out.println(i); }` |

```java
// Standard-For-Schleife
for (int i = 0; i < 5; i++) {
    System.out.println("Count: " + i);
}

// Erweiterte For-Schleife (For-Each)
int[] numbers = {1, 2, 3, 4, 5};
for (int num : numbers) {
    System.out.println("Number: " + num);
}
```

:::quiz java-for-loop-1
Wofür wird die erweiterte For-Schleife (For-Each) verwendet?

- [ ] Iteration mit einer Zählervariable
- [ ] Endlosschleifen
- [x] Iteration durch Arrays und Collections ohne Index
- [ ] Nur für verschachtelte Schleifen

Die erweiterte For-Schleife (For-Each) vereinfacht die Iteration durch Arrays und Collections, indem sie den Index automatisch verwaltet, was den Code lesbarer und weniger fehleranfällig macht.
:::

### While- & Do-While-Schleifen

| Aufgabe | Syntax |
| --- | --- |
| Wiederholt Code, solange eine Bedingung wahr ist. | `while (n > 0) { n--; }` |

```java
// While-Schleife
int i = 0;
while (i < 3) {
    System.out.println("While: " + i);
    i++;
}

// Do-While-Schleife (wird mindestens einmal ausgeführt)
int j = 0;
do {
    System.out.println("Do-while: " + j);
    j++;
} while (j < 3);
```

:::quiz java-while-1
Was ist der Hauptunterschied zwischen `while`- und `do-while`-Schleifen?

- [ ] Es gibt keinen Unterschied
- [x] do-while wird mindestens einmal ausgeführt, während while möglicherweise gar nicht ausgeführt wird
- [ ] while ist schneller
- [ ] do-while funktioniert nur mit Arrays

Die `do-while`-Schleife prüft die Bedingung nach der Ausführung des Schleifenkörpers, läuft also immer mindestens einmal. Die `while`-Schleife prüft die Bedingung zuerst, sodass sie nicht ausgeführt wird, wenn die Bedingung anfänglich falsch ist.
:::

## Objektorientierte Programmierung

### Klassen & Objekte

| Aufgabe | Syntax |
| --- | --- |
| Objekte haben Zustände und Verhaltensweisen. Ein Objekt ist eine Instanz einer Klasse. | `User user = new User();` |

```java
public class Car {
    // Instanzvariablen (Zustand)
    String color;
    String model;
    int year;

    // Konstruktor
    public Car(String color, String model, int year) {
        this.color = color;
        this.model = model;
        this.year = year;
    }

    // Methode (Verhalten)
    public void start() {
        System.out.println("Car is starting...");
    }
}

// Objekte erstellen
Car myCar = new Car("Red", "Toyota", 2022);
myCar.start();
```

### Konstruktoren

| Aufgabe | Syntax |
| --- | --- |
| Spezielle Methoden zur Initialisierung von Objekten. | `User(String name) { this.name = name; }` |

```java
public class Person {
    String name;
    int age;

    // Standardkonstruktor
    public Person() {
        name = "Unknown";
        age = 0;
    }

    // Parametrisierter Konstruktor
    public Person(String name, int age) {
        this.name = name;
        this.age = age;
    }
}
```

### Vererbung: `extends`

| Aufgabe | Syntax |
| --- | --- |
| Vererbung ermöglicht Code-Wiederverwendung und schafft hierarchische Beziehungen zwischen Klassen. | `class Dog extends Animal { }` |

```java
public class Animal {
    protected String name;

    public void eat() {
        System.out.println(name + " is eating");
    }
}

public class Dog extends Animal {
    public Dog(String name) {
        this.name = name;
    }

    public void bark() {
        System.out.println(name + " is barking");
    }
}

Dog myDog = new Dog("Buddy");
myDog.eat();  // Geerbte Methode
myDog.bark(); // Eigene Methode
```

### Zugriffsmodifikatoren

| Aufgabe | Syntax |
| --- | --- |
| Modifikatoren steuern den Zugriff auf Klassen, Methoden und Variablen. | `private int count;` |

```java
public class Example {
    public int publicVar;      // Überall zugänglich
    private int privateVar;    // Nur innerhalb dieser Klasse
    protected int protectedVar; // Innerhalb des Pakets + Unterklassen
    int defaultVar;            // Nur innerhalb des Pakets

    private void privateMethod() {
        // Nur innerhalb dieser Klasse zugänglich
    }
}
```

## Methoden & Funktionen

### Methodendeklaration

| Aufgabe | Syntax |
| --- | --- |
| Eine Methode ist im Grunde ein Verhalten, in dem Logik geschrieben, Daten manipuliert und Aktionen ausgeführt werden. | `int add(int a, int b) { return a + b; }` |

```java
public class Calculator {
    // Methode mit Parametern und Rückgabewert
    public int add(int a, int b) {
        return a + b;
    }

    // Methode ohne Rückgabewert
    public void printSum(int a, int b) {
        int result = add(a, b);
        System.out.println("Sum: " + result);
    }

    // Statische Methode (gehört zur Klasse)
    public static int multiply(int a, int b) {
        return a * b;
    }
}
```

### Methodenüberladung (Overloading)

| Aufgabe | Syntax |
| --- | --- |
| Mehrere Methoden mit gleichem Namen, aber unterschiedlichen Parametern. | `double add(double a, double b) { return a + b; }` |

```java
public class MathUtils {
    public int add(int a, int b) {
        return a + b;
    }

    public double add(double a, double b) {
        return a + b;
    }

    public int add(int a, int b, int c) {
        return a + b + c;
    }
}
```

### Methodenparameter & Rückgabetypen

| Aufgabe | Syntax |
| --- | --- |
| Daten an Methoden übergeben und Ergebnisse zurückgeben. | `int square(int x) { return x * x; }` |

```java
public class StringHelper {
    // Methode mit String-Parameter und Rückgabe
    public String formatName(String firstName, String lastName) {
        return firstName + " " + lastName;
    }

    // Methode mit Array-Parameter
    public int findMax(int[] numbers) {
        int max = numbers[0];
        for (int num : numbers) {
            if (num > max) {
                max = num;
            }
        }
        return max;
    }
}
```

### Rekursive Methoden

| Aufgabe | Syntax |
| --- | --- |
| Methoden, die sich selbst aufrufen, um Probleme zu lösen. | `int fact(int n) { return n < 2 ? 1 : n * fact(n - 1); }` |

```java
public class RecursiveExamples {
    // Fakultät berechnen
    public int factorial(int n) {
        if (n <= 1) {
            return 1;
        }
        return n * factorial(n - 1);
    }

    // Fibonacci-Folge
    public int fibonacci(int n) {
        if (n <= 1) {
            return n;
        }
        return fibonacci(n - 1) + fibonacci(n - 2);
    }
}
```

## Arrays & Collections

### Array-Deklaration & Initialisierung

<!-- quick: int[] ids = {1, 2, 3}; -->

| Aufgabe | Syntax |
| --- | --- |
| Arrays verschiedener Typen erstellen und initialisieren. | `int[] ids = {1, 2, 3};` |

```java
// Array-Deklaration und Initialisierung
int[] numbers = {1, 2, 3, 4, 5};
String[] names = {"Alice", "Bob", "Charlie"};

// Array mit angegebener Größe
int[] scores = new int[10];
scores[0] = 95;
scores[1] = 87;

// Array-Länge abrufen
int length = numbers.length;
System.out.println("Length: " + length);

// Durch Array iterieren
for (int i = 0; i < numbers.length; i++) {
    System.out.println("Element " + i + ": " + numbers[i]);
}
```

### Mehrdimensionale Arrays

| Aufgabe | Syntax |
| --- | --- |
| Arrays von Arrays für matrixähnliche Datenstrukturen. | `int[][] grid = new int[2][3];` |

```java
// 2D-Array-Deklaration
int[][] matrix = {
    {1, 2, 3},
    {4, 5, 6},
    {7, 8, 9}
};

// Elemente abrufen
int element = matrix[1][2]; // Holt 6

// Durch 2D-Array iterieren
for (int i = 0; i < matrix.length; i++) {
    for (int j = 0; j < matrix[i].length; j++) {
        System.out.print(matrix[i][j] + " ");
    }
    System.out.println();
}
```

### ArrayList: Dynamische Arrays

<!-- quick: var items = new java.util.ArrayList<String>(); -->

| Aufgabe | Syntax |
| --- | --- |
| Größenveränderbare Arrays, die dynamisch wachsen und schrumpfen können. | `List<String> names = new ArrayList<>();` |

```java
import java.util.ArrayList;

// ArrayList erstellen
ArrayList<String> list = new ArrayList<>();

// Elemente hinzufügen
list.add("Apple");
list.add("Banana");
list.add("Orange");

// Element abrufen
String fruit = list.get(0); // Holt "Apple"

// Element entfernen
list.remove(1); // Entfernt "Banana"

// Größe und Iteration
System.out.println("Size: " + list.size());
for (String item : list) {
    System.out.println(item);
}
```

### HashMap: Schlüssel-Wert-Paare

| Aufgabe | Syntax |
| --- | --- |
| Speichert Daten als Schlüssel-Wert-Paare für schnellen Zugriff. | `Map<String, Integer> scores = new HashMap<>();` |

```java
import java.util.HashMap;

// HashMap erstellen
HashMap<String, Integer> ages = new HashMap<>();

// Schlüssel-Wert-Paare hinzufügen
ages.put("Alice", 25);
ages.put("Bob", 30);
ages.put("Charlie", 35);

// Wert anhand des Schlüssels abrufen
int aliceAge = ages.get("Alice");

// Prüfen, ob Schlüssel existiert
if (ages.containsKey("Bob")) {
    System.out.println("Bob's age: " + ages.get("Bob"));
}
```

## Ausnahmebehandlung (Exception Handling)

### Try-Catch-Blöcke

| Aufgabe | Syntax |
| --- | --- |
| Behandeln von Ausnahmen, um Programmabstürze zu verhindern. | `try { run(); } catch (Exception e) { e.printStackTrace(); }` |

```java
public class ExceptionExample {
    public static void main(String[] args) {
        try {
            int result = 10 / 0; // Dies löst ArithmeticException aus
            System.out.println("Result: " + result);
        } catch (ArithmeticException e) {
            System.out.println("Cannot divide by zero!");
            System.out.println("Error: " + e.getMessage());
        } finally {
            System.out.println("This always executes");
        }
    }
}
```

### Mehrere Catch-Blöcke

| Aufgabe | Syntax |
| --- | --- |
| Behandeln verschiedener Ausnahmetypen separat. | `catch (IOException \| SecurityException e) { log(e); }` |

```java
public void processArray(String[] arr, int index) {
    try {
        int number = Integer.parseInt(arr[index]);
        int result = 100 / number;
        System.out.println("Result: " + result);
    } catch (ArrayIndexOutOfBoundsException e) {
        System.out.println("Invalid array index");
    } catch (NumberFormatException e) {
        System.out.println("Invalid number format");
    } catch (ArithmeticException e) {
        System.out.println("Cannot divide by zero");
    }
}
```

### Auslösen benutzerdefinierter Ausnahmen

| Aufgabe | Syntax |
| --- | --- |
| Eigene Ausnahmen erstellen und auslösen. | `throw new IllegalArgumentException("Invalid value");` |

```java
public class AgeValidator {
    public void validateAge(int age) throws IllegalArgumentException {
        if (age < 0) {
            throw new IllegalArgumentException("Age cannot be negative");
        }
        if (age > 150) {
            throw new IllegalArgumentException("Age seems unrealistic");
        }
        System.out.println("Valid age: " + age);
    }

    public static void main(String[] args) {
        AgeValidator validator = new AgeValidator();
        try {
            validator.validateAge(-5);
        } catch (IllegalArgumentException e) {
            System.out.println("Error: " + e.getMessage());
        }
    }
}
```

### Häufige Ausnahmetypen

| Aufgabe | Syntax |
| --- | --- |
| Häufig auftretende Ausnahmen in Java-Programmen. | `NumberFormatException` |

```java
// NullPointerException
String str = null;
// str.length(); // Löst NullPointerException aus

// ArrayIndexOutOfBoundsException
int[] arr = {1, 2, 3};
// int val = arr[5]; // Löst ArrayIndexOutOfBoundsException aus

// NumberFormatException
// int num = Integer.parseInt("abc"); // Löst NumberFormatException aus

// FileNotFoundException (bei der Arbeit mit Dateien)
// IOException (allgemeine I/O-Operationen)
```

## Eingabe-/Ausgabeoperationen (Input/Output)

### Konsoleneingabe: Scanner-Klasse

| Aufgabe | Syntax |
| --- | --- |
| Eingaben von der Tastatur mithilfe von Scanner lesen. | `Scanner in = new Scanner(System.in);` |

```java
import java.util.Scanner;

public class InputExample {
    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);

        System.out.print("Enter your name: ");
        String name = scanner.nextLine();

        System.out.print("Enter your age: ");
        int age = scanner.nextInt();

        System.out.print("Enter your height: ");
        double height = scanner.nextDouble();

        System.out.println("Name: " + name);
        System.out.println("Age: " + age);
        System.out.println("Height: " + height);

        scanner.close();
    }
}
```

### Konsolenausgabe: System.out

<!-- quick: System.out.println("Hello"); -->

| Aufgabe | Syntax |
| --- | --- |
| Ausgabe auf der Konsole in verschiedenen Formaten anzeigen. | `System.out.printf("%s%n", name);` |

```java
public class OutputExample {
    public static void main(String[] args) {
        // Grundlegende Ausgabe
        System.out.println("Hello, World!");
        System.out.print("No newline");
        System.out.print(" continues here\n");

        // Formatierte Ausgabe
        String name = "Java";
        int version = 17;
        System.out.printf("Welcome to %s %d!%n", name, version);

        // Variablen ausgeben
        int x = 10, y = 20;
        System.out.println("x = " + x + ", y = " + y);
        System.out.println("Sum = " + (x + y));
    }
}
```

### Dateilesen: BufferedReader

| Aufgabe | Syntax |
| --- | --- |
| Textdateien zeilenweise effizient lesen. | `BufferedReader in = Files.newBufferedReader(path);` |

```java
import java.io.*;

public class FileReadExample {
    public static void readFile(String filename) {
        try (BufferedReader reader = new BufferedReader(new FileReader(filename))) {
            String line;
            int lineNumber = 1;

            while ((line = reader.readLine()) != null) {
                System.out.println(lineNumber + ": " + line);
                lineNumber++;
            }
        } catch (IOException e) {
            System.out.println("Error reading file: " + e.getMessage());
        }
    }
}
```

### Dateischreiben: PrintWriter

| Aufgabe | Syntax |
| --- | --- |
| Textdaten mit ordnungsgemäßer Ausnahmebehandlung in Dateien schreiben. | `try (PrintWriter out = new PrintWriter(file)) { out.println(text); }` |

```java
import java.io.*;

public class FileWriteExample {
    public static void writeFile(String filename, String[] data) {
        try (PrintWriter writer = new PrintWriter(new FileWriter(filename))) {
            writer.println("# Data File");
            writer.println("Generated on: " + new java.util.Date());
            writer.println();

            for (int i = 0; i < data.length; i++) {
                writer.println("Line " + (i + 1) + ": " + data[i]);
            }

            System.out.println("File written successfully!");
        } catch (IOException e) {
            System.out.println("Error writing file: " + e.getMessage());
        }
    }
}
```

## Java Entwicklungsumgebung

### JDK-Installation

| Aufgabe | Syntax |
| --- | --- |
| JDK (Java Development Kit) = JRE + Entwicklungswerkzeuge. Erforderlich für die Entwicklung von Java-Anwendungen. | `javac -version` |

```bash
# JDK von Oracle oder OpenJDK herunterladen
# JDK auf Ihrem System installieren
# JAVA_HOME Umgebungsvariable setzen
export JAVA_HOME=/path/to/jdk
export PATH=$JAVA_HOME/bin:$PATH

# Installation überprüfen
java -version
javac -version
```

### Java-Programme kompilieren & ausführen

| Aufgabe | Syntax |
| --- | --- |
| Java-Quelldatei kompilieren | `javac MyProgram.java` |
| Kompiliertes Java-Programm ausführen | `java MyProgram` |
| Kompilieren mit Classpath | `javac -cp .:mylib.jar MyProgram.java` |
| Ausführen mit Classpath | `java -cp .:mylib.jar MyProgram` |

### IDE-Setup & Entwicklung

| Aufgabe | Syntax |
| --- | --- |
| Beliebte Integrierte Entwicklungsumgebungen (IDEs) für die Java-Entwicklung. | `java -version` |

```bash
# Beliebte Java-IDEs:
# - IntelliJ IDEA (JetBrains)
# - Eclipse IDE
# - Visual Studio Code mit Java-Erweiterungen
# - NetBeans

# Kommandozeilenkompilierung
javac -d bin src/*.java
java -cp bin MainClass

# JAR-Datei erstellen
jar cf myapp.jar -C bin .
```

## Best Practices & Gängige Muster

### Benennungskonventionen

| Aufgabe | Syntax |
| --- | --- |
| Java-Namensstandards für bessere Code-Lesbarkeit befolgen. | `static final int MAX_SIZE = 100;` |

```java
// Klassen: PascalCase
public class StudentManager { }
public class BankAccount { }

// Methoden und Variablen: camelCase
int studentAge;
String firstName;
public void calculateGrade() { }
public boolean isValidEmail() { }

// Konstanten: UPPER_CASE
public static final int MAX_SIZE = 100;
public static final String DEFAULT_NAME = "Unknown";

// Pakete: Kleinbuchstaben
package com.company.project;
package utils.database;
package com.example.myapp;
```

### Code-Organisation

| Aufgabe | Syntax |
| --- | --- |
| Java-Programme wartbar strukturieren. | `package com.example.app;` |

```java
import java.util.ArrayList;
import java.util.Scanner;

/**
 * Diese Klasse demonstriert gute Java-Code-Organisation
 * @author Your Name
 * @version 1.0
 */
public class WellOrganizedClass {
    // Konstanten zuerst
    private static final int MAX_ATTEMPTS = 3;

    // Instanzvariablen
    private String name;
    private int value;

    // Konstruktor
    public WellOrganizedClass(String name) {
        this.name = name;
        this.value = 0;
    }

    // Öffentliche Methoden
    public void doSomething() {
        // Implementierung
    }

    // Private Hilfsmethoden
    private boolean isValid() {
        return value > 0;
    }
}
```

### Fehlervermeidung

| Aufgabe | Syntax |
| --- | --- |
| Gängige Praktiken zur Vermeidung von Fehlern und Verbesserung der Codequalität. | `Objects.requireNonNull(input);` |

```java
public class BestPractices {
    public void safeDivision(int a, int b) {
        // Prüfung auf Division durch Null
        if (b == 0) {
            throw new IllegalArgumentException("Cannot divide by zero");
        }
        int result = a / b;
        System.out.println("Result: " + result);
    }

    public void safeStringOperations(String input) {
        // Null-Prüfung vor der Verwendung von Strings
        if (input != null && !input.isEmpty()) {
            System.out.println("Length: " + input.length());
            System.out.println("Uppercase: " + input.toUpperCase());
        } else {
            System.out.println("Invalid input string");
        }
    }

    public void safeArrayAccess(int[] array, int index) {
        // Bereichsprüfung
        if (array != null && index >= 0 && index < array.length) {
            System.out.println("Value: " + array[index]);
        } else {
            System.out.println("Invalid array access");
        }
    }
}
```

### Ressourcenverwaltung

| Aufgabe | Syntax |
| --- | --- |
| Ressourcen ordnungsgemäß verwalten, um Speicherlecks zu vermeiden. | `try (var in = Files.newBufferedReader(path)) { return in.readLine(); }` |

```java
import java.io.*;

public class ResourceManagement {
    // Try-with-resources (automatische Bereinigung)
    public void readFileProper(String filename) {
        try (BufferedReader reader = new BufferedReader(new FileReader(filename))) {
            String line = reader.readLine();
            System.out.println(line);
        } catch (IOException e) {
            System.out.println("Error: " + e.getMessage());
        }
        // Reader wird automatisch geschlossen
    }

    // Manuelle Ressourcenbereinigung (nicht empfohlen)
    public void readFileManual(String filename) {
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new FileReader(filename));
            String line = reader.readLine();
            System.out.println(line);
        } catch (IOException e) {
            System.out.println("Error: " + e.getMessage());
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (IOException e) {
                    System.out.println("Error closing reader");
                }
            }
        }
    }
}
```

## Relevante Links

- [Python Spickzettel](https://labex.io/pythoncheatsheet/de)
- [JavaScript Spickzettel](./javascript.md)
- [C++ Spickzettel](./cpp.md)
- [Go Spickzettel](./golang.md)
- [Webentwicklung Spickzettel](./web-development.md)
- [DevOps Spickzettel](./devops.md)
- [Docker Spickzettel](./docker.md)
- [Kubernetes Spickzettel](./kubernetes.md)
- [Big-O-Notation Spickzettel](./big-o-notation.md)
