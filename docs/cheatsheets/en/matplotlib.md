---
reference: syntax
title: 'Matplotlib Cheat Sheet | LabEx'
description: 'Plot lines, points, bars or a histogram, then add labels and arrange subplots. The examples use matplotlib.pyplot as plt.'
pdfUrl: '/cheatsheets/pdf/matplotlib-cheatsheet.pdf'
---

# Matplotlib Cheat Sheet

> [Learn Matplotlib with Hands-On Labs](https://labex.io/learn/matplotlib)
>
> Learn Matplotlib data visualization through hands-on labs and real-world scenarios. LabEx provides comprehensive Matplotlib courses covering essential plotting functions, customization techniques, subplot layouts, and advanced visualization types. Master creating effective data visualizations for Python data science workflows.

## Basic Plotting & Chart Types

### Line Plot: `plt.plot()`

<!-- quick: plt.plot(x, y) -->

| Task | Syntax |
| --- | --- |
| Create line charts for continuous data visualization. | `plt.plot(x, y)` |

```python
import matplotlib.pyplot as plt
import numpy as np

# Basic line plot
x = [1, 2, 3, 4, 5]
y = [2, 4, 6, 8, 10]
plt.plot(x, y)
plt.show()

# Multiple lines
plt.plot(x, y, label='Line 1')
plt.plot(x, [1, 3, 5, 7, 9], label='Line 2')
plt.legend()

# Line styles and colors
plt.plot(x, y, 'r--', linewidth=2, marker='o')
```

:::quiz matplotlib-plot-1
What does `plt.show()` do in Matplotlib?

- [ ] Saves the plot to a file
- [ ] Closes the plot window
- [x] Displays the plot in a window
- [ ] Clears the plot

`plt.show()` displays the plot in an interactive window. It's necessary to call this function to see the visualization. Without it, the plot won't be displayed.
:::

### Scatter Plot: `plt.scatter()`

<!-- quick: plt.scatter(x, y) -->

| Task | Syntax |
| --- | --- |
| Display relationships between two variables. | `plt.scatter(x, y)` |

```python
# Basic scatter plot
plt.scatter(x, y)

# With different colors and sizes
colors = [1, 2, 3, 4, 5]
sizes = [20, 50, 100, 200, 500]
plt.scatter(x, y, c=colors, s=sizes, alpha=0.6)
plt.colorbar()  # Add color bar
```

:::quiz matplotlib-scatter-1
What does the `alpha` parameter control in matplotlib plots?

- [ ] The color of the plot
- [ ] The size of the plot
- [ ] The position of the plot
- [x] The transparency/opacity of the plot elements

The `alpha` parameter controls transparency, with values from 0 (completely transparent) to 1 (completely opaque). It's useful for creating overlapping visualizations where you want to see through elements.
:::

### Bar Chart: `plt.bar()` / `plt.barh()`

<!-- quick: plt.bar(labels, values) -->

| Task | Syntax |
| --- | --- |
| Create vertical or horizontal bar charts. | `plt.bar(labels, values)` |

```python
# Vertical bars
categories = ['A', 'B', 'C', 'D']
values = [20, 35, 30, 25]
plt.bar(categories, values)

# Horizontal bars
plt.barh(categories, values)

# Grouped bars
x = np.arange(len(categories))
plt.bar(x - 0.2, values, 0.4, label='Group 1')
plt.bar(x + 0.2, [15, 25, 35, 20], 0.4, label='Group 2')
```

### Histogram: `plt.hist()`

<!-- quick: plt.hist(values, bins=20) -->

| Task | Syntax |
| --- | --- |
| Customized histogram | `plt.hist(data, bins=50, alpha=0.7, color='skyblue', edgecolor='black')` |
| Multiple histograms | `plt.hist([data1, data2], bins=30, alpha=0.7, label=['Data 1', 'Data 2'])` |

```python
# Basic histogram
data = np.random.randn(1000)
plt.hist(data, bins=30)

# Customized histogram
plt.hist(data, bins=50, alpha=0.7, color='skyblue', edgecolor='black')

# Multiple histograms
plt.hist([data1, data2], bins=30, alpha=0.7, label=['Data 1', 'Data 2'])
```

### Pie Chart: `plt.pie()`

| Task | Syntax |
| --- | --- |
| Display proportional data as a circular chart. | `plt.pie(values, labels=labels, autopct="%1.1f%%")` |

```python
# Basic pie chart
sizes = [25, 35, 20, 20]
labels = ['A', 'B', 'C', 'D']
plt.pie(sizes, labels=labels)

# Exploded pie with percentages
explode = (0, 0.1, 0, 0)  # explode 2nd slice
plt.pie(sizes, labels=labels, autopct='%1.1f%%',
        explode=explode, shadow=True, startangle=90)
```

### Box Plot: `plt.boxplot()`

| Task | Syntax |
| --- | --- |
| Visualize data distribution and outliers. | `plt.boxplot(data)` |

```python
# Single box plot
data = [np.random.randn(100) for _ in range(4)]
plt.boxplot(data)

# Customized box plot
plt.boxplot(data, labels=['Group 1', 'Group 2', 'Group 3', 'Group 4'],
           patch_artist=True, notch=True)
```

## Plot Customization & Styling

### Labels & Titles: `plt.xlabel()` / `plt.title()`

<!-- quick: plt.title('Results') -->

| Task | Syntax |
| --- | --- |
| Add descriptive text to your plots for clarity and context. | `plt.title('Results')` |

```python
# Basic labels and title
plt.plot(x, y)
plt.xlabel('X-axis Label')
plt.ylabel('Y-axis Label')
plt.title('Plot Title')

# Formatted titles with font properties
plt.title('My Plot', fontsize=16, fontweight='bold')
plt.xlabel('X Values', fontsize=12)

# Grid for better readability
plt.grid(True, alpha=0.3)
```

### Colors & Styles: `color` / `linestyle` / `marker`

| Task | Syntax |
| --- | --- |
| Customize the visual appearance of plot elements. | `plt.plot(x, y, color="teal", linestyle="--")` |

```python
# Color options
plt.plot(x, y, color='red')  # Named colors
plt.plot(x, y, color='#FF5733')  # Hex colors
plt.plot(x, y, color=(0.1, 0.2, 0.5))  # RGB tuple

# Line styles
plt.plot(x, y, linestyle='--')  # Dashed
plt.plot(x, y, linestyle=':')   # Dotted
plt.plot(x, y, linestyle='-.')  # Dash-dot

# Markers
plt.plot(x, y, marker='o', markersize=8, markerfacecolor='red')
```

### Legends & Annotations: `plt.legend()` / `plt.annotate()`

| Task | Syntax |
| --- | --- |
| Add legends and annotations to explain plot elements. | `plt.legend(loc="best")` |

```python
# Basic legend
plt.plot(x, y1, label='Dataset 1')
plt.plot(x, y2, label='Dataset 2')
plt.legend()

# Customize legend position
plt.legend(loc='upper right', fontsize=10, frameon=False)

# Annotations
plt.annotate('Important Point', xy=(2, 4), xytext=(3, 6),
            arrowprops=dict(arrowstyle='->', color='red'))
```

:::quiz matplotlib-legend-1
What is required for `plt.legend()` to display labels?

- [ ] Nothing, it works automatically
- [x] Each plot must have a `label` parameter set
- [ ] The legend must be created before plotting
- [ ] Labels must be set manually in the legend

To display a legend, you need to set the `label` parameter when creating each plot (e.g., `plt.plot(x, y, label='Dataset 1')`). Then calling `plt.legend()` will display all the labels.
:::

## Axes & Layout Control

### Axis Limits: `plt.xlim()` / `plt.ylim()`

| Task | Syntax |
| --- | --- |
| Auto-adjust limits with margin | `plt.margins(x=0.1, y=0.1)` |
| Invert axis | `plt.gca().invert_yaxis()  # Invert y-axis` |

```python
# Set axis limits
plt.xlim(0, 10)
plt.ylim(-5, 15)

# Auto-adjust limits with margin
plt.margins(x=0.1, y=0.1)

# Invert axis
plt.gca().invert_yaxis()  # Invert y-axis
```

### Ticks & Labels: `plt.xticks()` / `plt.yticks()`

| Task | Syntax |
| --- | --- |
| Custom tick labels | `plt.xticks([0, 1, 2, 3], ['Jan', 'Feb', 'Mar', 'Apr'])` |
| Rotate tick labels | `plt.xticks(rotation=45)` |

```python
# Custom tick positions
plt.xticks([0, 2, 4, 6, 8, 10])
plt.yticks(np.arange(0, 101, 10))

# Custom tick labels
plt.xticks([0, 1, 2, 3], ['Jan', 'Feb', 'Mar', 'Apr'])

# Rotate tick labels
plt.xticks(rotation=45)

# Remove ticks
plt.xticks([])
plt.yticks([])
```

### Aspect Ratio: `plt.axis()`

| Task | Syntax |
| --- | --- |
| Equal aspect ratio | `plt.axis('equal')` |
| Square plot | `plt.axis('square')` |
| Turn off axis | `plt.axis('off')` |
| Custom aspect ratio | `plt.gca().set_aspect('equal', adjustable='box')` |

### Figure Size: `plt.figure()`

| Task | Syntax |
| --- | --- |
| Set figure size (width, height in inches) | `plt.figure(figsize=(10, 6))` |
| High DPI for better quality | `plt.figure(figsize=(8, 6), dpi=300)` |

```python
# Set figure size (width, height in inches)
plt.figure(figsize=(10, 6))

# High DPI for better quality
plt.figure(figsize=(8, 6), dpi=300)

# Multiple figures
fig1 = plt.figure(1)
plt.plot(x, y1)
fig2 = plt.figure(2)
plt.plot(x, y2)
```

### Tight Layout: `plt.tight_layout()`

| Task | Syntax |
| --- | --- |
| Prevent overlapping elements | `plt.tight_layout()` |
| Manual spacing adjustment | `plt.subplots_adjust(left=0.1, right=0.9, top=0.9, bottom=0.1)` |
| Padding around subplots | `plt.tight_layout(pad=3.0)` |

### Style Sheets: `plt.style.use()`

| Task | Syntax |
| --- | --- |
| Available styles | `print(plt.style.available)` |
| Reset to default | `plt.style.use('default')` |

```python
# Available styles
print(plt.style.available)

# Use built-in styles
plt.style.use('seaborn-v0_8')
plt.style.use('ggplot')
plt.style.use('bmh')

# Reset to default
plt.style.use('default')
```

## Subplots & Multiple Plots

### Basic Subplots: `plt.subplot()` / `plt.subplots()`

<!-- quick: fig, ax = plt.subplots() -->

| Task | Syntax |
| --- | --- |
| Create multiple plots in a single figure. | `fig, ax = plt.subplots()` |

```python
# Create 2x2 subplot grid
fig, axes = plt.subplots(2, 2, figsize=(10, 8))

# Plot in each subplot
axes[0, 0].plot(x, y)
axes[0, 1].scatter(x, y)
axes[1, 0].bar(x, y)
axes[1, 1].hist(y, bins=10)

# Alternative syntax
plt.subplot(2, 2, 1)  # 2 rows, 2 cols, 1st subplot
plt.plot(x, y)
plt.subplot(2, 2, 2)  # 2nd subplot
plt.scatter(x, y)
```

### Shared Axes: `sharex` / `sharey`

| Task | Syntax |
| --- | --- |
| Link axes across subplots for consistent scaling. | `fig, axes = plt.subplots(2, 1, sharex=True)` |

```python
# Share x-axis across subplots
fig, axes = plt.subplots(2, 1, sharex=True)
axes[0].plot(x, y1)
axes[1].plot(x, y2)

# Share both axes
fig, axes = plt.subplots(2, 2, sharex=True, sharey=True)
```

### GridSpec: Advanced Layouts

| Task | Syntax |
| --- | --- |
| Create complex subplot arrangements with varying sizes. | `gs = gridspec.GridSpec(3, 3)` |

```python
import matplotlib.gridspec as gridspec

# Create custom grid
gs = gridspec.GridSpec(3, 3)
fig = plt.figure(figsize=(10, 8))

# Different sized subplots
ax1 = fig.add_subplot(gs[0, :])  # Top row, all columns
ax2 = fig.add_subplot(gs[1, :-1])  # Middle row, first 2 columns
ax3 = fig.add_subplot(gs[1:, -1])  # Last column, bottom 2 rows
ax4 = fig.add_subplot(gs[-1, 0])   # Bottom left
ax5 = fig.add_subplot(gs[-1, 1])   # Bottom middle
```

### Subplot Spacing: `hspace` / `wspace`

| Task | Syntax |
| --- | --- |
| Control spacing between subplots. | `fig.subplots_adjust(wspace=0.3, hspace=0.3)` |

```python
# Adjust spacing when creating subplots
fig, axes = plt.subplots(2, 2, figsize=(10, 8))
plt.subplots_adjust(hspace=0.4, wspace=0.3)

# Or use tight_layout for automatic adjustment
plt.tight_layout()
```

## Advanced Visualization Types

### Heatmaps: `plt.imshow()` / `plt.pcolormesh()`

| Task | Syntax |
| --- | --- |
| Visualize 2D data as color-coded matrices. | `plt.imshow(data, cmap="viridis")` |

```python
# Basic heatmap
data = np.random.randn(10, 10)
plt.imshow(data, cmap='viridis')
plt.colorbar()

# Pcolormesh for irregular grids
x = np.linspace(0, 10, 11)
y = np.linspace(0, 5, 6)
X, Y = np.meshgrid(x, y)
Z = np.sin(X) * np.cos(Y)
plt.pcolormesh(X, Y, Z, shading='auto')
plt.colorbar()
```

### Contour Plots: `plt.contour()` / `plt.contourf()`

| Task | Syntax |
| --- | --- |
| Show level curves and filled contour regions. | `plt.contourf(X, Y, Z, levels=10)` |

```python
# Contour lines
x = np.linspace(-3, 3, 100)
y = np.linspace(-3, 3, 100)
X, Y = np.meshgrid(x, y)
Z = X**2 + Y**2
plt.contour(X, Y, Z, levels=10)
plt.clabel(plt.contour(X, Y, Z), inline=True, fontsize=8)

# Filled contours
plt.contourf(X, Y, Z, levels=20, cmap='RdBu')
plt.colorbar()
```

### 3D Plots: `mplot3d`

| Task | Syntax |
| --- | --- |
| 3D scatter | `ax.scatter(x, y, z)` |
| 3D surface plot | `ax.plot_surface(X, Y, Z, cmap='viridis')` |
| 3D line plot | `ax.plot(x, y, z)` |

```python
from mpl_toolkits.mplot3d import Axes3D

fig = plt.figure()
ax = fig.add_subplot(111, projection='3d')

# 3D scatter
ax.scatter(x, y, z)

# 3D surface plot
ax.plot_surface(X, Y, Z, cmap='viridis')

# 3D line plot
ax.plot(x, y, z)
```

### Error Bars: `plt.errorbar()`

| Task | Syntax |
| --- | --- |
| Display data with uncertainty measurements. | `plt.errorbar(x, y, yerr=errors, fmt="o")` |

```python
# Basic error bars
x = [1, 2, 3, 4, 5]
y = [2, 4, 6, 8, 10]
yerr = [0.5, 0.8, 0.3, 0.7, 0.4]
plt.errorbar(x, y, yerr=yerr, fmt='o-', capsize=5)

# Asymmetric error bars
yerr_lower = [0.4, 0.6, 0.2, 0.5, 0.3]
yerr_upper = [0.6, 1.0, 0.4, 0.9, 0.5]
plt.errorbar(x, y, yerr=[yerr_lower, yerr_upper], fmt='s-')
```

### Fill Between: `plt.fill_between()`

| Task | Syntax |
| --- | --- |
| Shade areas between curves or around lines. | `plt.fill_between(x, lower, upper, alpha=0.3)` |

```python
# Fill between two curves
y1 = [2, 4, 6, 8, 10]
y2 = [1, 3, 5, 7, 9]
plt.fill_between(x, y1, y2, alpha=0.3, color='blue')

# Fill around a line with error
plt.plot(x, y, 'k-', linewidth=2)
plt.fill_between(x, y-yerr, y+yerr, alpha=0.2, color='gray')
```

### Violin Plots: Alternative to Box Plots

| Task | Syntax |
| --- | --- |
| Show distribution shape along with quartiles. | `plt.violinplot(data)` |

```python
# Using pyplot
parts = plt.violinplot([data1, data2, data3])

# Customize colors
for pc in parts['bodies']:
    pc.set_facecolor('lightblue')
    pc.set_alpha(0.7)
```

## Interactive & Animation Features

### Interactive Backend: `%matplotlib widget`

| Task | Syntax |
| --- | --- |
| Enable interactive plots in Jupyter notebooks. | `%matplotlib widget` |

```python
# In Jupyter notebook
%matplotlib widget

# Or for basic interactivity
%matplotlib notebook
```

### Event Handling: Mouse & Keyboard

| Task | Syntax |
| --- | --- |
| Respond to user interactions with plots. | `fig.canvas.mpl_connect("button_press_event", on_click)` |

```python
# Interactive zoom, pan, and hover
def onclick(event):
    if event.inaxes:
        print(f'Clicked at x={event.xdata}, y={event.ydata}')

fig, ax = plt.subplots()
ax.plot(x, y)
fig.canvas.mpl_connect('button_press_event', onclick)
plt.show()
```

### Animations: `matplotlib.animation`

| Task | Syntax |
| --- | --- |
| Create animated plots for time-series or changing data. | `ani = FuncAnimation(fig, update, frames=100)` |

```python
from matplotlib.animation import FuncAnimation

fig, ax = plt.subplots()
line, = ax.plot([], [], 'r-')
ax.set_xlim(0, 10)
ax.set_ylim(-2, 2)

def animate(frame):
    x = np.linspace(0, 10, 100)
    y = np.sin(x + frame * 0.1)
    line.set_data(x, y)
    return line,

ani = FuncAnimation(fig, animate, frames=200, blit=True, interval=50)
plt.show()

# Save animation
# ani.save('animation.gif', writer='pillow')
```

## Saving & Exporting Plots

### Save Figure: `plt.savefig()`

| Task | Syntax |
| --- | --- |
| Basic save | `plt.savefig('my_plot.png')` |
| High-quality save | `plt.savefig('plot.png', dpi=300, bbox_inches='tight')` |
| Transparent background | `plt.savefig('plot.png', transparent=True)` |

```python
# Basic save
plt.savefig('my_plot.png')

# High-quality save
plt.savefig('plot.png', dpi=300, bbox_inches='tight')

# Different formats
plt.savefig('plot.pdf')  # PDF
plt.savefig('plot.svg')  # SVG (vector)
plt.savefig('plot.eps')  # EPS

# Transparent background
plt.savefig('plot.png', transparent=True)
```

### Figure Quality: DPI & Size

| Task | Syntax |
| --- | --- |
| High DPI for publications | `plt.savefig('plot.png', dpi=600)` |
| Crop whitespace | `plt.savefig('plot.png', bbox_inches='tight', pad_inches=0.1)` |

```python
# High DPI for publications
plt.savefig('plot.png', dpi=600)

# Custom size (width, height in inches)
plt.figure(figsize=(12, 8))
plt.savefig('plot.png', figsize=(12, 8))

# Crop whitespace
plt.savefig('plot.png', bbox_inches='tight', pad_inches=0.1)
```

### Batch Export & Memory Management

| Task | Syntax |
| --- | --- |
| Handle multiple plots and memory efficiently. | `plt.close(fig)` |

```python
# Close figures to free memory
plt.close()  # Close current figure
plt.close('all')  # Close all figures

# Context manager for automatic cleanup
with plt.figure() as fig:
    plt.plot(x, y)
    plt.savefig('plot.png')

# Batch save multiple plots
for i, data in enumerate(datasets):
    plt.figure()
    plt.plot(data)
    plt.savefig(f'plot_{i}.png')
    plt.close()
```

## Configuration & Best Practices

### RC Parameters: `plt.rcParams`

| Task | Syntax |
| --- | --- |
| Set default styling and behavior for all plots. | `plt.rcParams["font.size"] = 12` |

```python
# Common rc parameters
plt.rcParams['figure.figsize'] = (10, 6)
plt.rcParams['font.size'] = 12
plt.rcParams['lines.linewidth'] = 2
plt.rcParams['axes.grid'] = True

# Save and restore settings
original_params = plt.rcParams.copy()
# ... make changes ...
plt.rcParams.update(original_params)  # Restore
```

### Color Management: Colormaps & Palettes

| Task | Syntax |
| --- | --- |
| Work effectively with colors and colormaps. | `plt.get_cmap("viridis")` |

```python
# List available colormaps
print(plt.colormaps())

# Use colormap for multiple lines
colors = plt.cm.viridis(np.linspace(0, 1, len(datasets)))
for i, (data, color) in enumerate(zip(datasets, colors)):
    plt.plot(data, color=color, label=f'Dataset {i+1}')

# Custom colormap
from matplotlib.colors import LinearSegmentedColormap
custom_cmap = LinearSegmentedColormap.from_list('custom', ['red', 'yellow', 'blue'])
```

### Performance Optimization

| Task | Syntax |
| --- | --- |
| Use blitting for animations | `ani = FuncAnimation(fig, animate, blit=True)` |
| Rasterize complex plots | `plt.plot(x, y, rasterized=True)` |

```python
# Use blitting for animations
ani = FuncAnimation(fig, animate, blit=True)

# Rasterize complex plots
plt.plot(x, y, rasterized=True)

# Reduce data points for large datasets
# Downsample data before plotting
indices = np.arange(0, len(large_data), step=10)
plt.plot(large_data[indices])
```

### Memory Usage: Efficient Plotting

| Task | Syntax |
| --- | --- |
| Manage memory when creating many plots or large visualizations. | `plt.close("all")` |

```python
# Clear axes instead of creating new figures
fig, ax = plt.subplots()
for data in datasets:
    ax.clear()  # Clear previous plot
    ax.plot(data)
    plt.savefig(f'plot_{i}.png')

# Use generators for large datasets
def data_generator():
    for i in range(1000):
        yield np.random.randn(100)

for i, data in enumerate(data_generator()):
    if i > 10:  # Limit number of plots
        break
```

## Integration with Data Libraries

### Pandas Integration: Direct Plotting

| Task | Syntax |
| --- | --- |
| Use Matplotlib through Pandas DataFrame methods. | `df.plot(x="date", y="sales")` |

```python
import pandas as pd

# DataFrame plotting (uses matplotlib backend)
df.plot(kind='line', x='date', y='value')
df.plot.scatter(x='x_col', y='y_col')
df.plot.hist(bins=30)
df.plot.box()

# Access underlying matplotlib objects
ax = df.plot(kind='line')
ax.set_title('Custom Title')
plt.show()
```

### NumPy Integration: Array Visualization

| Task | Syntax |
| --- | --- |
| Efficiently plot NumPy arrays and mathematical functions. | `plt.plot(x, np.sin(x))` |

```python
# 2D array visualization
arr = np.random.rand(10, 10)
plt.imshow(arr, cmap='hot', interpolation='nearest')

# Mathematical functions
x = np.linspace(0, 4*np.pi, 1000)
y = np.sin(x) * np.exp(-x/10)
plt.plot(x, y)

# Statistical distributions
data = np.random.normal(0, 1, 10000)
plt.hist(data, bins=50, density=True, alpha=0.7)
```

### Seaborn Integration: Enhanced Styling

| Task | Syntax |
| --- | --- |
| Combine Matplotlib with Seaborn for better default aesthetics. | `sns.set_theme()` |

```python
import seaborn as sns

# Use seaborn styling with matplotlib
sns.set_style('whitegrid')
plt.plot(x, y)
plt.show()

# Mix seaborn and matplotlib
fig, axes = plt.subplots(2, 2, figsize=(10, 8))
sns.scatterplot(data=df, x='x', y='y', ax=axes[0,0])
plt.plot(x, y, ax=axes[0,1])  # Pure matplotlib
```

### Jupyter Integration: Inline Plotting

| Task | Syntax |
| --- | --- |
| Optimize Matplotlib for Jupyter notebook environments. | `%matplotlib inline` |

```python
# Magic commands for Jupyter
%matplotlib inline  # Static plots
%matplotlib widget  # Interactive plots

# High-DPI displays
%config InlineBackend.figure_format = 'retina'

# Automatic figure sizing
%matplotlib inline
plt.rcParams['figure.dpi'] = 100
```

## Installation & Environment Setup

### Pip: `pip install matplotlib`

| Task | Syntax |
| --- | --- |
| Install Matplotlib | `pip install matplotlib` |
| Upgrade to latest version | `pip install matplotlib --upgrade` |
| Install with additional backends | `pip install matplotlib[qt5]` |
| Show package information | `pip show matplotlib` |

### Conda: `conda install matplotlib`

| Task | Syntax |
| --- | --- |
| Install in current environment | `conda install matplotlib` |
| Update matplotlib | `conda update matplotlib` |
| Create environment with matplotlib | `conda create -n dataviz matplotlib numpy pandas` |
| List matplotlib info | `conda list matplotlib` |

### Backend Configuration

| Task | Syntax |
| --- | --- |
| For headless servers | `matplotlib.use('Agg')` |
| Import after setting backend | `import matplotlib.pyplot as plt` |

```python
# Check available backends
import matplotlib
print(matplotlib.get_backend())

# Set backend programmatically
matplotlib.use('TkAgg')  # For Tkinter
matplotlib.use('Qt5Agg')  # For PyQt5

# For headless servers
matplotlib.use('Agg')

# Import after setting backend
import matplotlib.pyplot as plt
```

## Relevant Links

- [Python Cheat Sheet](https://labex.io/pythoncheatsheet/)
- [NumPy Cheat Sheet](./numpy.md)
- [Pandas Cheat Sheet](./pandas.md)
- [scikit-learn Cheat Sheet](./sklearn.md)
- [Data Science Cheat Sheet](./datascience.md)
