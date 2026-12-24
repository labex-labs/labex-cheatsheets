---
pdfUrl: /cheatsheets/pdf/python-cheatsheet.pdf
---

# Python Cheat Sheet

## Quick reference

### [Numbers](https://labex.io/pythoncheatsheet/cheatsheet/basics)

```python
7 / 2           # 3.5
7 // 2          # 3
7 % 2           # 1
2 ** 8          # 256
abs(-3)         # 3
round(3.14, 1)  # 3.1
int("42")       # 42
float("1.5")    # 1.5
```

### [Strings](https://labex.io/pythoncheatsheet/cheatsheet/manipulating-strings)

```python
s = "Python"
s[:3]           # 'Pyt'
s[-2:]          # 'on'
s.lower()       # 'python'
"  a ".strip()  # 'a'
"a,b".split(",")
"-".join("ab")  # 'a-b'
f"{3.14:.1f}"   # '3.1'
```

### [Lists](https://labex.io/pythoncheatsheet/cheatsheet/lists-and-tuples)

```python
a = [3, 1, 2]
a[-1]        # 2
a[1:]        # [1, 2]
a[::-1]      # [2, 1, 3]
sorted(a)    # [1, 2, 3]
a.append(4)
a.pop()      # 4
len(a)       # 3
```

### [Dictionaries](https://labex.io/pythoncheatsheet/cheatsheet/dictionaries)

```python
d = {"x": 3}
d["x"]           # 3
d.get("y", 0)    # 0
d["y"] = 5
"x" in d         # True
for k, v in d.items():
    print(k, v)
d.pop("y")       # 5
```

### [Sets](https://labex.io/pythoncheatsheet/cheatsheet/sets)

```python
a, b = {1, 2}, {2, 3}
a & b     # {2}
a | b     # {1, 2, 3}
a - b     # {1}
a ^ b     # {1, 3}
a.add(4)
a.discard(2)
1 in a    # True
```

### [Built-ins](https://labex.io/pythoncheatsheet/cheatsheet/built-in-functions)

```python
a = [4, 0, 2]
min(a)        # 0
max(a)        # 4
sum(a)        # 6
any(a)        # True
all(a)        # False
list(range(3))
# [0, 1, 2]
```

### [Conditions](https://labex.io/pythoncheatsheet/cheatsheet/control-flow)

```python
n = 7
if n < 0:
    sign = "negative"
elif n == 0:
    sign = "zero"
else:
    sign = "positive"
odd = n % 2 == 1
```

### [Loops](https://labex.io/pythoncheatsheet/cheatsheet/control-flow)

```python
for i in range(1, 4):
    print(i)  # 1 to 3

for i, x in enumerate("ab"):
    print(i, x)

for x, y in zip("ab", "12"):
    print(x, y)
```

### [Comprehensions](https://labex.io/pythoncheatsheet/cheatsheet/comprehensions)

```python
a = [1, 2, 3]
[x * x for x in a]
# [1, 4, 9]
[x for x in a if x > 1]
# [2, 3]
{x: x * x for x in a}
# {1: 1, 2: 4, 3: 9}
sum(x * x for x in a)  # 14
```

### [Functions](https://labex.io/pythoncheatsheet/cheatsheet/functions)

```python
def greet(name="Ada"):
    return f"Hi, {name}"

greet()       # 'Hi, Ada'
greet("Jo")   # 'Hi, Jo'

def total(*xs):
    return sum(xs)
```

### [Exceptions](https://labex.io/pythoncheatsheet/cheatsheet/exception-handling)

```python
def parse(s):
    try:
        return int(s)
    except ValueError:
        return None

parse("42")   # 42
parse("?")    # None
```

### [Files](https://labex.io/pythoncheatsheet/cheatsheet/reading-and-writing-files)

```python
from pathlib import Path

p = Path("notes.txt")
if p.is_file():
    text = p.read_text(
        encoding="utf-8"
    )
    print(text.splitlines())
```

## Numbers & types

### [Operator precedence](https://labex.io/pythoncheatsheet/cheatsheet/basics)

Powers group from the right. Use parentheses to make the order explicit.

```python
2 + 3 * 4       # 14
(2 + 3) * 4     # 20
2 ** 3 ** 2     # 512
-2 ** 2         # -4
(-2) ** 2       # 4
1 + 2 > 2       # True
```

### [Division & remainders](https://labex.io/pythoncheatsheet/cheatsheet/basics)

Floor division rounds down, even for negative numbers. divmod returns both results.

```python
17 / 5          # 3.4
17 // 5         # 3
17 % 5          # 2
divmod(17, 5)   # (3, 2)

-7 // 2         # -4
-7 % 2          # 1
```

### [Convert a value](https://labex.io/pythoncheatsheet/cheatsheet/basics)

int truncates a float toward zero. To parse a decimal string such as "1.25", use float.

```python
int("42")          # 42
int("ff", 16)      # 255
float("1.25")      # 1.25
str(42)            # '42'
list("hi")         # ['h', 'i']
tuple([1, 2])      # (1, 2)
set([1, 1, 2])     # {1, 2}
```

### [Test a type](https://labex.io/pythoncheatsheet/cheatsheet/basics)

isinstance accepts subclasses. Python treats bool as a subclass of int.

```python
x = 3.5
type(x)                  # float
isinstance(x, float)     # True
isinstance(x, (int, float))
# True

isinstance(True, int)    # True
type(True) is int        # False
```

### [Truth & missing values](https://labex.io/pythoncheatsheet/cheatsheet/control-flow)

Use is None when zero or an empty string is a valid value. The or operator skips falsy values.

```python
bool(0)            # False
bool([])           # False
bool("False")      # True

name = ""
name or "guest"    # 'guest'
n = 0
n if n is not None else 1  # 0
```

### [Compare floats](https://labex.io/pythoncheatsheet/modules/math-module)

Set an absolute tolerance near zero. Choose it in the same units as your measurements.

```python
from math import isclose

x = 0.1 + 0.2
x == 0.3             # False
isclose(x, 0.3)      # True

isclose(1e-10, 0, abs_tol=1e-9)
# True
```

## Strings & patterns

### [Index & slice](https://labex.io/pythoncheatsheet/cheatsheet/manipulating-strings)

Slices use start, stop and step. The stop index is excluded. Negative indices count from the end.

```python
s = "Python"
s[0]          # 'P'
s[-1]         # 'n'
s[1:4]        # 'yth'
s[:3]         # 'Pyt'
s[::2]        # 'Pto'
s[::-1]       # 'nohtyP'
```

### [Clean & compare](https://labex.io/pythoncheatsheet/cheatsheet/manipulating-strings)

String methods return new strings. Use casefold on both sides for caseless comparisons.

```python
s = "  Blue Sky  "
t = s.strip()
t.lower()            # 'blue sky'
t.replace(" ", "-")  # 'Blue-Sky'
t.startswith("B")    # True
t.endswith("y")      # True
"SKY".casefold() in t.casefold()
# True
```

### [Split & join](https://labex.io/pythoncheatsheet/cheatsheet/manipulating-strings)

split() groups whitespace. With an explicit separator, adjacent delimiters keep empty fields.

```python
" a  b ".split()     # ['a', 'b']
"a,,b".split(",")    # ['a', '', 'b']
"Ada,Liu,5".split(",", 1)
# ['Ada', 'Liu,5']

"/".join(["src", "main.py"])
# 'src/main.py'
```

### [Format with f-strings](https://labex.io/pythoncheatsheet/cheatsheet/string-formatting)

Put the format after the colon. A percent format multiplies the value by 100 before rounding.

```python
user, n = "Ada", 7
f"{user} #{n}"       # 'Ada #7'
f"{user:>5}"         # '  Ada'
f"{n:03d}"           # '007'
f"{12345:,}"         # '12,345'
f"{3.14159:.2f}"     # '3.14'
f"{0.125:.1%}"       # '12.5%'
```

### [Find & capture](https://labex.io/pythoncheatsheet/cheatsheet/regular-expressions)

search returns the first match or None. With one capture group, findall returns the captured text.

```python
import re

s = "id=42; id=8"
re.findall(r"id=(\d+)", s)
# ['42', '8']

m = re.search(r"id=(\d+)", s)
if m:
    print(m.group(1))  # 42
```

### [Validate & replace](https://labex.io/pythoncheatsheet/modules/re-module)

fullmatch checks the whole string. Raw strings keep regex backslashes intact.

```python
import re

code = re.compile(r"[A-Z]{2}\d{3}")
bool(code.fullmatch("AB123"))  # True
bool(code.fullmatch("AB12"))   # False

re.sub(r"\s+", "-", "blue   sky")
# 'blue-sky'
```

## Collections

### [Edit a list](https://labex.io/pythoncheatsheet/cheatsheet/lists-and-tuples)

sorted returns a new list. list.sort mutates the original and returns None.

```python
a = [3, 1]
a.append(4)
a                 # [3, 1, 4]
a.extend([2, 5])
a.pop()           # 5
a.remove(1)
a                 # [3, 4, 2]

b = sorted(a)     # [2, 3, 4]
a.sort()          # changes a
```

### [Unpack a tuple](https://labex.io/pythoncheatsheet/cheatsheet/lists-and-tuples)

A trailing comma makes a one-item tuple. A starred target collects extra values in a list.

```python
point = (4, 9)
x, y = point
x, y = y, x       # swap

first, *rest = (1, 2, 3)
rest              # [2, 3]

single = (42,)
len(single)       # 1
```

### [Read & update a dictionary](https://labex.io/pythoncheatsheet/cheatsheet/dictionaries)

get leaves missing keys alone. Use setdefault to insert a fallback when the key is absent.

```python
stock = {"tea": 2}
stock.get("milk", 0)       # 0
stock["tea"] += 1
stock.update(milk=4)

for name, qty in stock.items():
    print(name, qty)

stock.pop("tea")           # 3
```

### [Compare sets](https://labex.io/pythoncheatsheet/cheatsheet/sets)

Sets have no guaranteed iteration order. Create an empty set with set(). Empty braces make a dict.

```python
a = set("aab")      # {'a', 'b'}
b = {"b", "c"}
a & b               # {'b'}
a - b               # {'a'}
sorted(a | b)       # ['a', 'b', 'c']
sorted(a ^ b)       # ['a', 'c']
a <= b              # False
a.isdisjoint(b)     # False
```

### [Copy nested data](https://labex.io/pythoncheatsheet/modules/copy-module)

A shallow copy shares the inner lists. Use a deep copy when nested edits need to stay separate.

```python
from copy import deepcopy

a = [[1], [2]]
b = a.copy()
c = deepcopy(a)
a[0].append(3)

b[0]              # [1, 3]
c[0]              # [1]
```

### [Count & group](https://labex.io/pythoncheatsheet/modules/collections-module)

Counter counts occurrences. defaultdict calls its factory when you access a missing key with [].

```python
from collections import Counter
from collections import defaultdict

Counter("banana").most_common(1)
# [('a', 3)]

groups = defaultdict(list)
for word in ["a", "to", "on"]:
    groups[len(word)].append(word)
groups[2]         # ['to', 'on']
```

## Control flow

### [Choose a branch](https://labex.io/pythoncheatsheet/cheatsheet/control-flow)

A chained comparison checks both bounds. The first return exits the function.

```python
def grade(score):
    if not 0 <= score <= 100:
        raise ValueError(score)
    if score >= 90:
        return "A"
    elif score >= 80:
        return "B"
    return "Below B"

grade(87)        # 'B'
```

### [Loop over a range](https://labex.io/pythoncheatsheet/cheatsheet/control-flow)

range excludes its stop value. Use a negative step to count down.

```python
list(range(4))         # [0, 1, 2, 3]
list(range(2, 8, 2))   # [2, 4, 6]
list(range(3, 0, -1))  # [3, 2, 1]

total = 0
for n in range(1, 5):
    total += n
total                 # 10
```

### [Pair values with zip](https://labex.io/pythoncheatsheet/cheatsheet/built-in-functions)

zip normally stops at the shortest input. In Python 3.10+, strict=True detects unequal lengths.

```python
names = ["Ada", "Lin"]
scores = [9, 7]

for i, name in enumerate(names, 1):
    print(i, name)

dict(zip(names, scores, strict=True))
# {'Ada': 9, 'Lin': 7}
```

### [Stop or skip](https://labex.io/pythoncheatsheet/cheatsheet/control-flow)

continue skips the rest of this iteration. break exits the innermost loop.

```python
pending = [2, 0, 5]
while pending:
    n = pending.pop()
    if n == 0:
        continue
    if n < 0:
        break
    print(n)
# Prints 5 then 2
```

### [Build a collection](https://labex.io/pythoncheatsheet/cheatsheet/comprehensions)

Use brackets for a list and braces for a set. A key and value separated by a colon make a dict.

```python
xs = [1, 2, 3, 4]
[n * n for n in xs if n % 2 == 0]
# [4, 16]

{n: n * n for n in xs[:2]}
# {1: 1, 2: 4}

{n % 2 for n in xs}
# {0, 1}
```

### [Stream values](https://labex.io/pythoncheatsheet/cheatsheet/comprehensions)

A generator yields values on demand. Once consumed, it stays empty. Create a new one to start over.

```python
squares = (x * x for x in range(4))
next(squares)        # 0
next(squares)        # 1
sum(squares)         # 13
list(squares)        # []

any(x < 0 for x in [1, -2])  # True
all(x > 0 for x in [1, -2])  # False
```

## Functions

### [Parameters & defaults](https://labex.io/pythoncheatsheet/cheatsheet/functions)

After a bare star, callers must name each argument. Here tax is keyword-only.

```python
def price(qty, rate=5, *, tax=0):
    return qty * rate * (1 + tax)

price(2)                  # 10
price(2, 8)               # 16
price(2, tax=0.2)         # 12.0
price(qty=2, rate=7)      # 14
```

### [Collect & unpack arguments](https://labex.io/pythoncheatsheet/cheatsheet/args-and-kwargs)

The stars collect arguments into a tuple and a dict. At a call site, they unpack them.

```python
def order(*items, **options):
    return items, options

order("tea", "cake", table=2)
# (('tea', 'cake'), {'table': 2})

foods = ["tea", "cake"]
info = {"table": 2}
order(*foods, **info)  # same result
```

### [Avoid shared defaults](https://labex.io/pythoncheatsheet/cheatsheet/functions)

Python evaluates defaults once when defining a function. Create a fresh list inside the function.

```python
def add(item, basket=None):
    if basket is None:
        basket = []
    basket.append(item)
    return basket

add("tea")       # ['tea']
add("cake")      # ['cake']
```

### [Sort with a lambda](https://labex.io/pythoncheatsheet/cheatsheet/functions)

A key function maps each item to a sort value. Use a named function for more complex logic.

```python
rows = [("Lin", 2), ("Ada", 5)]
sorted(rows, key=lambda row: row[1],
       reverse=True)
# [('Ada', 5), ('Lin', 2)]

words = ["Beta", "alpha"]
sorted(words, key=str.casefold)
# ['alpha', 'Beta']
```

### [Yield from a function](https://labex.io/pythoncheatsheet/cheatsheet/functions)

yield pauses the function. The next request resumes it with its local variables intact.

```python
def countdown(n):
    while n > 0:
        yield n
        n -= 1

steps = countdown(3)
next(steps)       # 3
list(steps)       # [2, 1]
next(steps, 0)    # 0
```

### [Wrap a function](https://labex.io/pythoncheatsheet/cheatsheet/decorators)

hello() now returns "HELLO". Using wraps keeps the original name and docstring.

```python
from functools import wraps
def loud(fn):
    @wraps(fn)
    def wrap(*args, **kw):
        return fn(*args, **kw).upper()
    return wrap

@loud
def hello():
    return "hello"
```

## Classes & errors

### [Create an instance](https://labex.io/pythoncheatsheet/cheatsheet/oop-basics)

A property controls attribute access. A leading underscore marks internal use by convention.

```python
class Account:
    def __init__(self, balance):
        self._balance = balance

    @property
    def balance(self):
        return self._balance

a = Account(40)
a.balance           # 40
```

### [Override a method](https://labex.io/pythoncheatsheet/cheatsheet/oop-basics)

Cat inherits from Pet. The same call to speak runs a different method on each object.

```python
class Pet:
    def speak(self):
        return "?"

class Cat(Pet):
    def speak(self):
        return "meow"

[p.speak() for p in (Pet(), Cat())]
# ['?', 'meow']
```

### [Define a dataclass](https://labex.io/pythoncheatsheet/cheatsheet/dataclasses)

A dataclass generates an initializer, a representation and equality checks from annotated fields.

```python
from dataclasses import dataclass

@dataclass
class Point:
    x: int
    y: int = 0

Point(4)            # Point(x=4, y=0)
Point(4) == Point(4, 0)  # True
```

### [Give each object a list](https://labex.io/pythoncheatsheet/cheatsheet/dataclasses)

The factory creates a new default list for each Cart. Pass the callable list without parentheses.

```python
from dataclasses import dataclass, field
@dataclass
class Cart:
    items: list[str] = field(
        default_factory=list
    )

a, b = Cart(), Cart()
a.items.append("tea")
b.items             # []
```

### [Catch a specific error](https://labex.io/pythoncheatsheet/cheatsheet/exception-handling)

Catch errors you can handle. A finally clause runs on the way out, even after a return.

```python
def ratio(s):
    try:
        n = int(s)
        return 1 / n
    except ValueError:
        return "Invalid number"
    except ZeroDivisionError:
        return "Zero divisor"

ratio("0")          # 'Zero divisor'
```

### [Raise a custom error](https://labex.io/pythoncheatsheet/cheatsheet/exception-handling)

Use raise ... from to retain the underlying cause when translating an exception.

```python
class BadPort(ValueError):
    pass

def port(text):
    try:
        return int(text)
    except ValueError as err:
        raise BadPort(text) from err

port("8080")        # 8080
```

## Files & data

### [Build a path](https://labex.io/pythoncheatsheet/cheatsheet/file-directory-path)

The / operator joins path components. with_suffix builds a new path without renaming a file.

```python
from pathlib import Path

p = Path("data") / "sales.csv"
p.name          # 'sales.csv'
p.stem          # 'sales'
p.suffix        # '.csv'
p.parent.name   # 'data'
p.with_suffix(".json").name
# 'sales.json'
```

### [Read & write text](https://labex.io/pythoncheatsheet/cheatsheet/reading-and-writing-files)

write_text replaces existing contents. This example writes inside a temporary directory.

```python
from pathlib import Path
from tempfile import TemporaryDirectory

with TemporaryDirectory() as folder:
    p = Path(folder) / "list.txt"
    p.write_text("a\nb", encoding="utf-8")
    text = p.read_text(encoding="utf-8")
    print(text.splitlines())
    # ['a', 'b']
```

### [Process one line at a time](https://labex.io/pythoncheatsheet/cheatsheet/context-manager)

The with block closes the stream. For files, use open("names.txt", encoding="utf-8").

```python
from io import StringIO

with StringIO("Ada\nLin\n") as f:
    for line in f:
        print(line.rstrip("\n"))

f.closed        # True
```

### [Encode & decode JSON](https://labex.io/pythoncheatsheet/cheatsheet/json-yaml)

Use dumps and loads with strings. Use dump and load with open file objects.

```python
import json

data = {"id": 3, "active": True}
text = json.dumps(data)
# '{"id": 3, "active": true}'

obj = json.loads(text)
obj["active"]   # True
obj == data     # True
```

### [Read YAML with PyYAML](https://labex.io/pythoncheatsheet/cheatsheet/json-yaml)

Install PyYAML separately. safe_load reads ordinary data without building arbitrary Python objects.

```python
import yaml

text = "name: Ada\nscore: 9"
data = yaml.safe_load(text)
data["score"]          # 9

out = yaml.safe_dump(data)
yaml.safe_load(out) == data
# True
```

### [Parse CSV records](https://labex.io/pythoncheatsheet/modules/csv-module)

DictReader uses the first row as keys. Open CSV files with newline="" and specify the text encoding.

```python
import csv

rows = ["name,score", "Ada,9", "Lin,7"]
reader = csv.DictReader(rows)
scores = {
    r["name"]: int(r["score"])
    for r in reader
}
scores          # {'Ada': 9, 'Lin': 7}
```

## Scripts & tools

### [Run as a script](https://labex.io/pythoncheatsheet/cheatsheet/main)

Save as app.py and run python app.py. Importing the module defines main without calling it.

```python
def main():
    print("Ready")

if __name__ == "__main__":
    main()
```

### [Create an environment](https://labex.io/pythoncheatsheet/cheatsheet/virtual-environments)

PowerShell: .\.venv\Scripts\Activate.ps1. For virtualenv, install it first.

```sh
python -m venv .venv
# Or: python -m virtualenv .venv

# macOS or Linux (bash)
source .venv/bin/activate

python -m pip install PyYAML
python -m pip show PyYAML
deactivate
```

### [Run a project with uv](https://labex.io/pythoncheatsheet/cheatsheet/packaging)

uv add records a dependency in pyproject.toml. Commit uv.lock to share the resolved versions.

```sh
uv init demo
cd demo
uv add pyyaml
uv run python -c "import yaml"

# Restore from the lockfile
uv sync --locked
```

### [Manage packages with Poetry](https://labex.io/pythoncheatsheet/cheatsheet/virtual-environments)

Poetry keeps resolved versions in poetry.lock. Commit it with pyproject.toml.

```sh
poetry new demo
cd demo
poetry add pyyaml

poetry run python -c "import yaml"
poetry show pyyaml
poetry install
```

### [Check assumptions](https://labex.io/pythoncheatsheet/cheatsheet/debugging)

Python can skip assertions with -O. Validate inputs with explicit checks and exceptions.

```python
def midpoint(low, high):
    if low > high:
        raise ValueError("Invalid range")
    mid = (low + high) // 2
    assert low <= mid <= high
    return mid

midpoint(2, 9)        # 5
```

### [Log a useful message](https://labex.io/pythoncheatsheet/cheatsheet/debugging)

Configure logging once in the application. Use a module logger so callers can filter messages by source.

```python
import logging

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s %(message)s"
)
log = logging.getLogger(__name__)
log.info("Read %d rows", 12)
# INFO Read 12 rows
```
