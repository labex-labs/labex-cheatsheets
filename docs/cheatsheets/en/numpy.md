---
reference: syntax
title: 'NumPy Cheat Sheet | LabEx'
description: 'Create arrays, filter values and change shapes with NumPy. In the examples, np is NumPy and a is an array.'
pdfUrl: '/cheatsheets/pdf/numpy-cheatsheet.pdf'
---

# NumPy Cheat Sheet

> [Learn NumPy with Hands-On Labs](https://labex.io/learn/numpy)
>
> Learn NumPy numerical computing through hands-on labs and real-world scenarios. LabEx provides comprehensive NumPy courses covering essential array operations, mathematical functions, linear algebra, and performance optimization. Master efficient numerical computing and array manipulation for data science workflows.

## Array Creation & Initialization

### From Lists: `np.array()`

<!-- quick: np.array([1, 2, 3]) -->

| Task | Syntax |
| --- | --- |
| 1D array from list | `arr = np.array([1, 2, 3, 4])` |
| 2D array from nested lists | `arr2d = np.array([[1, 2], [3, 4]])` |
| Specify data type | `arr = np.array([1, 2, 3], dtype=float)` |
| Array of strings | `arr_str = np.array(['a', 'b', 'c'])` |

```python
import numpy as np

# 1D array from list
arr = np.array([1, 2, 3, 4])
# 2D array from nested lists
arr2d = np.array([[1, 2], [3, 4]])
# Specify data type
arr = np.array([1, 2, 3], dtype=float)
# Array of strings
arr_str = np.array(['a', 'b', 'c'])
```

:::quiz numpy-array-1
What is the main advantage of NumPy arrays over Python lists?

- [ ] They can store strings
- [ ] They are easier to create
- [x] They are faster and more memory-efficient for numerical operations
- [ ] They can store mixed data types

NumPy arrays are optimized for numerical computations, providing faster operations and more efficient memory usage compared to Python lists, especially for large datasets and mathematical operations.
:::

### Zeros and Ones: `np.zeros()` / `np.ones()`

<!-- quick: np.zeros((2, 3)) -->

| Task | Syntax |
| --- | --- |
| Array of ones | `ones = np.ones((2, 3))` |
| Specify data type | `zeros_int = np.zeros(5, dtype=int)` |

```python
# Array of zeros
zeros = np.zeros(5)  # 1D
zeros2d = np.zeros((3, 4))  # 2D
# Array of ones
ones = np.ones((2, 3))
# Specify data type
zeros_int = np.zeros(5, dtype=int)
```

### Identity Matrix: `np.eye()` / `np.identity()`

| Task | Syntax |
| --- | --- |
| 3x3 identity matrix | `identity = np.eye(3)` |
| Alternative method | `identity2 = np.identity(4)` |

### Range Arrays: `np.arange()` / `np.linspace()`

<!-- quick: np.arange(0, 10, 2) -->

| Task | Syntax |
| --- | --- |
| Evenly spaced values | `arr = np.linspace(0, 1, 5)  # 5 values from 0 to 1` |
| Including endpoint | `arr = np.linspace(0, 10, 11)` |

```python
# Similar to Python range
arr = np.arange(10)  # 0 to 9
arr = np.arange(2, 10, 2)  # 2, 4, 6, 8
# Evenly spaced values
arr = np.linspace(0, 1, 5)  # 5 values from 0 to 1
# Including endpoint
arr = np.linspace(0, 10, 11)
```

### Random Arrays: `np.random`

| Task | Syntax |
| --- | --- |
| Random values between 0 and 1 | `rand = np.random.random((2, 3))` |
| Random integers | `rand_int = np.random.randint(0, 10, size=(3, 3))` |
| Normal distribution | `normal = np.random.normal(0, 1, size=5)` |
| Set random seed for reproducibility | `np.random.seed(42)` |

### Special Arrays: `np.full()` / `np.empty()`

| Task | Syntax |
| --- | --- |
| Fill with specific value | `full_arr = np.full((2, 3), 7)` |
| Empty array (uninitialized) | `empty_arr = np.empty((2, 2))` |
| Like existing array shape | `like_arr = np.zeros_like(arr)` |

## Array Properties & Structure

### Basic Properties: `shape` / `size` / `ndim`

| Task | Syntax |
| --- | --- |
| Array dimensions (tuple) | `arr.shape` |
| Total number of elements | `arr.size` |
| Number of dimensions | `arr.ndim` |
| Data type of elements | `arr.dtype` |
| Size of each element in bytes | `arr.itemsize` |

### Array Info: Memory Usage

| Task | Syntax |
| --- | --- |
| Memory usage in bytes | `arr.nbytes` |
| Array info (for debugging) | `arr.flags` |
| Check if array owns its data | `arr.owndata` |
| Base object (if array is a view) | `arr.base` |

### Data Types: `astype()`

| Task | Syntax |
| --- | --- |
| Convert between different data types efficiently. | `arr.astype(np.float64)` |

```python
# Convert to different type
arr.astype(float)
arr.astype(int)
arr.astype(str)
# More specific types
arr.astype(np.float32)
arr.astype(np.int16)
```

## Array Indexing & Slicing

### Basic Indexing: `arr[index]`

| Task | Syntax |
| --- | --- |
| Access individual elements and slices. | `arr[1:4]` |

```python
# Single element
arr[0]  # First element
arr[-1]  # Last element
# 2D array indexing
arr2d[0, 1]  # Row 0, Column 1
arr2d[1]  # Entire row 1
# Slicing
arr[1:4]  # Elements 1 to 3
arr[::2]  # Every second element
arr[::-1]  # Reverse array
```

### Boolean Indexing: `arr[condition]`

<!-- quick: a[a > 0] -->

| Task | Syntax |
| --- | --- |
| Filter arrays based on conditions. | `a[a > 0]` |

```python
# Simple condition
arr[arr > 5]
# Multiple conditions
arr[(arr > 2) & (arr < 8)]
arr[(arr < 2) | (arr > 8)]
# Boolean array
mask = arr > 3
filtered = arr[mask]
```

:::quiz numpy-boolean-1
What does boolean indexing `arr[arr > 5]` return?

- [ ] A boolean array
- [ ] The original array
- [x] An array with only elements greater than 5
- [ ] An error

Boolean indexing filters the array, returning only elements where the condition is true. `arr[arr > 5]` returns a new array containing only values greater than 5.
:::

### Advanced Indexing: Fancy Indexing

| Task | Syntax |
| --- | --- |
| 2D fancy indexing | `arr2d[[0, 1], [1, 2]]  # Elements (0,1) and (1,2)` |
| Combined with slicing | `arr2d[1:, [0, 2]]` |

```python
# Index with array of indices
indices = [0, 2, 4]
arr[indices]
# 2D fancy indexing
arr2d[[0, 1], [1, 2]]  # Elements (0,1) and (1,2)
# Combined with slicing
arr2d[1:, [0, 2]]
```

### Where Function: `np.where()`

| Task | Syntax |
| --- | --- |
| Find indices where condition is true | `indices = np.where(arr > 5)` |
| Conditional replacement | `result = np.where(arr > 5, arr, 0)  # Replace values >5 with 0` |
| Multiple conditions | `result = np.where(arr > 5, 'high', 'low')` |

## Array Manipulation & Reshaping

### Reshaping: `reshape()` / `resize()` / `flatten()`

<!-- quick: np.arange(6).reshape(2, 3) -->

| Task | Syntax |
| --- | --- |
| Change array dimensions while preserving data. | `np.arange(6).reshape(2, 3)` |

```python
# Reshape (creates view if possible)
arr.reshape(2, 3)
arr.reshape(-1, 1)  # -1 means infer dimension
# Resize (modifies original array)
arr.resize((2, 3))
# Flatten to 1D
arr.flatten()  # Returns copy
arr.ravel()  # Returns view if possible
```

:::quiz numpy-reshape-1
What does `-1` mean in `arr.reshape(-1, 1)`?

- [ ] It creates an error
- [x] It infers the dimension automatically based on array size
- [ ] It creates a 1D array
- [ ] It reverses the array

Using `-1` in reshape tells NumPy to automatically calculate that dimension based on the array's total size and the other specified dimensions. This is useful when you know one dimension but want NumPy to figure out the other.
:::

:::quiz numpy-reshape-1
What does `-1` mean in `arr.reshape(-1, 1)`?

- [ ] It creates an error
- [x] NumPy infers the dimension automatically
- [ ] It removes that dimension
- [ ] It sets the dimension to 1

Using `-1` in reshape tells NumPy to automatically calculate that dimension based on the array's total size and the other specified dimensions. This is useful when you know one dimension but want NumPy to figure out the other.
:::

### Transposing: `T` / `transpose()`

| Task | Syntax |
| --- | --- |
| Simple transpose | `arr2d.T` |
| For higher dimensions | `arr3d.transpose(2, 0, 1)` |

```python
# Simple transpose
arr2d.T
# Transpose with axes specification
arr.transpose()
np.transpose(arr)
# For higher dimensions
arr3d.transpose(2, 0, 1)
```

### Adding/Removing Elements

| Task | Syntax |
| --- | --- |
| Append elements | `np.append(arr, [4, 5])` |
| Insert at specific position | `np.insert(arr, 1, 99)` |
| Delete elements | `np.delete(arr, [1, 3])` |

```python
# Append elements
np.append(arr, [4, 5])
# Insert at specific position
np.insert(arr, 1, 99)
# Delete elements
np.delete(arr, [1, 3])
# Repeat elements
np.repeat(arr, 3)
np.tile(arr, 2)
```

### Combining Arrays: `concatenate()` / `stack()`

| Task | Syntax |
| --- | --- |
| Join multiple arrays together. | `np.concatenate([a, b], axis=0)` |

```python
# Concatenate along existing axis
np.concatenate([arr1, arr2])
np.concatenate([arr1, arr2], axis=1)
# Stack arrays (creates new axis)
np.vstack([arr1, arr2])  # Vertically
np.hstack([arr1, arr2])  # Horizontally
np.dstack([arr1, arr2])  # Depth-wise
```

## Mathematical Operations

### Basic Arithmetic: `+`, `-`, `*`, `/`

| Task | Syntax |
| --- | --- |
| Element-wise arithmetic operations on arrays. | `np.add(a, b)` |

```python
# Element-wise operations
arr1 + arr2
arr1 - arr2
arr1 * arr2  # Element-wise multiplication
arr1 / arr2
arr1 ** 2  # Squaring
arr1 % 3  # Modulo operation
```

### Universal Functions (ufuncs)

| Task | Syntax |
| --- | --- |
| Apply mathematical functions element-wise. | `np.sqrt(arr)` |

```python
# Trigonometric functions
np.sin(arr)
np.cos(arr)
np.tan(arr)
# Exponential and logarithmic
np.exp(arr)
np.log(arr)
np.log10(arr)
# Square root and power
np.sqrt(arr)
np.power(arr, 3)
```

### Aggregation Functions

<!-- quick: np.mean(a, axis=0) -->

| Task | Syntax |
| --- | --- |
| Compute summary statistics across array dimensions. | `np.mean(a, axis=0)` |

```python
# Basic statistics
np.sum(arr)
np.mean(arr)
np.std(arr)  # Standard deviation
np.var(arr)  # Variance
np.min(arr)
np.max(arr)
# Along specific axis
np.sum(arr2d, axis=0)  # Sum along rows
np.mean(arr2d, axis=1)  # Mean along columns
```

### Comparison Operations

| Task | Syntax |
| --- | --- |
| Element-wise comparisons returning boolean arrays. | `np.equal(a, b)` |

```python
# Comparison operators
arr > 5
arr == 3
arr != 0
# Array comparisons
np.array_equal(arr1, arr2)
np.allclose(arr1, arr2)  # Within tolerance
# Any/all operations
np.any(arr > 5)
np.all(arr > 0)
```

## Linear Algebra

### Matrix Operations: `np.dot()` / `@`

| Task | Syntax |
| --- | --- |
| Element-wise multiplication | `A * B` |
| Matrix power | `np.linalg.matrix_power(A, 3)` |

```python
# Matrix multiplication
np.dot(A, B)
A @ B  # Python 3.5+ operator
# Element-wise multiplication
A * B
# Matrix power
np.linalg.matrix_power(A, 3)
```

### Decompositions: `np.linalg`

| Task | Syntax |
| --- | --- |
| Eigenvalues and eigenvectors | `eigenvals, eigenvecs = np.linalg.eig(A)` |
| Singular Value Decomposition | `U, s, Vt = np.linalg.svd(A)` |
| QR decomposition | `Q, R = np.linalg.qr(A)` |

### Matrix Properties

| Task | Syntax |
| --- | --- |
| Determinant | `np.linalg.det(A)` |
| Matrix inverse | `np.linalg.inv(A)` |
| Pseudo-inverse | `np.linalg.pinv(A)` |
| Matrix rank | `np.linalg.matrix_rank(A)` |
| Trace (sum of diagonal) | `np.trace(A)` |

### Solving Linear Systems: `np.linalg.solve()`

| Task | Syntax |
| --- | --- |
| Solve Ax = b | `x = np.linalg.solve(A, b)` |
| Least squares solution | `x = np.linalg.lstsq(A, b, rcond=None)[0]` |

## Array Input/Output

### NumPy Binary: `np.save()` / `np.load()`

| Task | Syntax |
| --- | --- |
| Save single array | `np.save('array.npy', arr)` |
| Load array | `loaded_arr = np.load('array.npy')` |
| Save multiple arrays | `np.savez('arrays.npz', a=arr1, b=arr2)` |

```python
# Save single array
np.save('array.npy', arr)
# Load array
loaded_arr = np.load('array.npy')
# Save multiple arrays
np.savez('arrays.npz', a=arr1, b=arr2)
# Load multiple arrays
data = np.load('arrays.npz')
arr1_loaded = data['a']
```

### Text Files: `np.loadtxt()` / `np.savetxt()`

| Task | Syntax |
| --- | --- |
| Load from CSV/text file | `arr = np.loadtxt('data.csv', delimiter=',')` |
| Skip header row | `arr = np.loadtxt('data.csv', delimiter=',', skiprows=1)` |
| Save to text file | `np.savetxt('output.csv', arr, delimiter=',', fmt='%.2f')` |

### CSV with Structured Data: `np.genfromtxt()`

| Task | Syntax |
| --- | --- |
| Handle missing values | `arr = np.genfromtxt('data.csv', delimiter=',', missing_values='N/A', filling_values=0)` |
| Named columns | `data = np.genfromtxt('data.csv', delimiter=',', names=True, dtype=None)` |

### Memory Mapping: `np.memmap()`

| Task | Syntax |
| --- | --- |
| Create memory-mapped array | `mmap_arr = np.memmap('large_array.dat', dtype='float32', mode='w+', shape=(1000000,))` |
| Access like regular array but stored on disk | `mmap_arr[0:10] = np.random.random(10)` |

## Performance & Broadcasting

### Broadcasting Rules

| Task | Syntax |
| --- | --- |
| Understand how NumPy handles operations on different shaped arrays. | `arr + np.array([1, 2, 3])` |

```python
# Broadcasting examples
arr1 = np.array([[1, 2, 3]])  # Shape (1, 3)
arr2 = np.array([[1], [2]])   # Shape (2, 1)
result = arr1 + arr2          # Shape (2, 3)
# Scalar broadcasting
arr + 5  # Adds 5 to all elements
arr * 2  # Multiplies all elements by 2
```

### Vectorized Operations

| Task | Syntax |
| --- | --- |
| Use NumPy's built-in functions instead of Python loops. | `arr * 2` |

```python
# Instead of loops, use vectorized operations
# Bad: for loop
result = []
for x in arr:
    result.append(x ** 2)
# Good: vectorized
result = arr ** 2
# Custom vectorized function
def custom_func(x):
    return x ** 2 + 2 * x + 1
vec_func = np.vectorize(custom_func)
result = vec_func(arr)
```

### Memory Optimization

| Task | Syntax |
| --- | --- |
| Techniques for efficient memory usage with large arrays. | `arr.astype(np.float32)` |

```python
# Use appropriate data types
arr_int8 = arr.astype(np.int8)  # 1 byte per element
arr_float32 = arr.astype(np.float32)  # 4 bytes vs 8 for float64
# Views vs copies
view = arr[::2]  # Creates view (shares memory)
copy = arr[::2].copy()  # Creates copy (new memory)
# Check if array is view or copy
view.base is arr  # True for view
```

### Performance Tips

| Task | Syntax |
| --- | --- |
| Best practices for fast NumPy code. | `np.sum(arr, axis=0)` |

```python
# Use in-place operations when possible
arr += 5  # Instead of arr = arr + 5
np.add(arr, 5, out=arr)  # Explicit in-place
# Minimize array creation
# Bad: creates intermediate arrays
result = ((arr + 1) * 2) ** 2
# Better: use compound operations where possible
```

## Random Number Generation

### Basic Random: `np.random`

| Task | Syntax |
| --- | --- |
| Random floats [0, 1) | `np.random.random(5)` |
| Random integers | `np.random.randint(0, 10, size=5)` |
| Normal distribution | `np.random.normal(mu=0, sigma=1, size=5)` |
| Uniform distribution | `np.random.uniform(-1, 1, size=5)` |

### Sampling: `choice()` / `shuffle()`

| Task | Syntax |
| --- | --- |
| Random choice from array | `np.random.choice(arr, size=3)` |
| Without replacement | `np.random.choice(arr, size=3, replace=False)` |
| Shuffle array in-place | `np.random.shuffle(arr)` |
| Random permutation | `np.random.permutation(arr)` |

### Seeds & Generators

| Task | Syntax |
| --- | --- |
| Control randomness for reproducible results. | `rng = np.random.default_rng(42)` |

```python
# Set seed for reproducibility
np.random.seed(42)
# Modern approach: Generator
rng = np.random.default_rng(42)
rng.random(5)
rng.integers(0, 10, size=5)
rng.normal(0, 1, size=5)
```

## Statistical Functions

### Descriptive Statistics

| Task | Syntax |
| --- | --- |
| Basic statistical measures of central tendency and spread. | `np.mean(arr)` |

```python
# Central tendency
np.mean(arr)
np.median(arr)
# Spread measures
np.std(arr)  # Standard deviation
np.var(arr)  # Variance
np.ptp(arr)  # Peak to peak (max - min)
# Percentiles
np.percentile(arr, [25, 50, 75])
np.quantile(arr, [0.25, 0.5, 0.75])
```

### Correlation & Covariance

| Task | Syntax |
| --- | --- |
| Correlation coefficient | `np.corrcoef(x, y)` |
| Covariance | `np.cov(x, y)` |
| Cross-correlation | `np.correlate(x, y, mode='full')` |

### Histogram & Binning

| Task | Syntax |
| --- | --- |
| Histogram | `counts, bins = np.histogram(arr, bins=10)` |
| 2D histogram | `H, xedges, yedges = np.histogram2d(x, y, bins=10)` |
| Digitize (assign bin indices) | `bin_indices = np.digitize(arr, bins)` |

### Special Statistical Functions

| Task | Syntax |
| --- | --- |
| Weighted statistics | `np.average(arr, weights=weights)` |
| Unique values and counts | `unique_vals, counts = np.unique(arr, return_counts=True)` |
| Bincount (for integer arrays) | `np.bincount(int_arr)` |

## NumPy Installation & Setup

### Pip: `pip install numpy`

| Task | Syntax |
| --- | --- |
| Install NumPy | `pip install numpy` |
| Upgrade to latest version | `pip install numpy --upgrade` |
| Install specific version | `pip install numpy==1.21.0` |
| Show package information | `pip show numpy` |

### Conda: `conda install numpy`

| Task | Syntax |
| --- | --- |
| Install NumPy in current environment | `conda install numpy` |
| Update NumPy | `conda update numpy` |
| Install from conda-forge | `conda install -c conda-forge numpy` |
| Create environment with NumPy | `conda create -n myenv numpy` |

### Check Installation & Import

| Task | Syntax |
| --- | --- |
| Standard import | `import numpy as np` |
| Check version | `print(np.__version__)` |
| Check build information | `np.show_config()` |
| Set print options | `np.set_printoptions(precision=2, suppress=True)` |

## Advanced Features

### Structured Arrays

| Task | Syntax |
| --- | --- |
| Define structured data type | `dt = np.dtype([('name', 'U10'), ('age', 'i4'), ('weight', 'f4')])` |
| Create structured array | `people = np.array([('Alice', 25, 55.0), ('Bob', 30, 70.5)], dtype=dt)` |

```python
# Define structured data type
dt = np.dtype([('name', 'U10'), ('age', 'i4'), ('weight', 'f4')])
# Create structured array
people = np.array([('Alice', 25, 55.0), ('Bob', 30, 70.5)], dtype=dt)
# Access fields
people['name']
people['age']
```

### Masked Arrays: `np.ma`

| Task | Syntax |
| --- | --- |
| Create masked array | `masked_arr = np.ma.array([1, 2, 3, 4, 5], mask=[0, 0, 1, 0, 0])` |
| Operations ignore masked values | `np.ma.mean(masked_arr)` |
| Fill masked values | `filled = masked_arr.filled(0)` |

### Polynomials: `np.poly1d`

| Task | Syntax |
| --- | --- |
| Create polynomial (coefficients in descending order) | `p = np.poly1d([1, -2, 1])  # x² - 2x + 1` |
| Evaluate polynomial | `p(5)  # Evaluate at x=5` |
| Find roots | `np.roots([1, -2, 1])` |
| Polynomial fitting | `coeff = np.polyfit(x, y, degree=2)` |

### Fast Fourier Transform: `np.fft`

| Task | Syntax |
| --- | --- |
| 1D FFT | `fft_result = np.fft.fft(signal)` |
| Frequencies | `freqs = np.fft.fftfreq(len(signal))` |
| Inverse FFT | `reconstructed = np.fft.ifft(fft_result)` |
| 2D FFT for images | `fft2d = np.fft.fft2(image)` |

## Relevant Links

- [Python Cheat Sheet](./python.md)
- [Pandas Cheat Sheet](./pandas.md)
- [Matplotlib Cheat Sheet](./matplotlib.md)
- [scikit-learn Cheat Sheet](./sklearn.md)
- [Data Science Cheat Sheet](./datascience.md)
