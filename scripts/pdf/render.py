# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "reportlab==4.4.9",
#   "fonttools[woff]==4.69.1",
#   "markdown-it-py==4.0.0",
#   "pyyaml==6.0.5",
# ]
# ///
"""Rebuild the English downloads with uv run scripts/pdf/render.py [topic ...]."""

import argparse
import re
import textwrap
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from xml.etree import ElementTree

import yaml
from fontTools.ttLib import TTFont as VariableFont
from fontTools.varLib.instancer import instantiateVariableFont
from markdown_it import MarkdownIt
from reportlab.graphics import renderPDF
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.svgpath import SvgPath
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import simpleSplit
from reportlab.lib.textsplit import wordSplit
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PUBLIC = ROOT / 'public'
WIDTH, HEIGHT = A4
LEFT, RIGHT = 32, WIDTH - 32
CODE_X = 197
TOP, BOTTOM = 62, HEIGHT - 52
BAND = 28
INK, BODY, GREEN, MUTED = '#17261F', '#3F4D46', '#285C40', '#486755'
LINE, TINT = '#CFDAD1', '#E9F1E8'
CODE_SIZE, LEADING = 8.8, 10.05


def resources():
    pdfmetrics.registerFont(TTFont('Mono', str(HERE / 'IBMPlexMono-400.ttf')))
    pdfmetrics.registerFont(TTFont('Serif', str(HERE / 'Newsreader-600.ttf')))
    for name, weight in [('Sans', 420), ('Bold', 680)]:
        font = VariableFont(PUBLIC / 'fonts/dm-sans-latin-wght-normal.woff2', recalcTimestamp=False)
        instantiateVariableFont(font, {'wght': weight}, inplace=True)
        font.flavor = None
        font['name'].setName('DMSans-' + name, 6, 3, 1, 1033)
        buffer = BytesIO()
        font.save(buffer)
        buffer.seek(0)
        pdfmetrics.registerFont(TTFont(name, buffer))

    logo = Drawing(98, 30)
    logo.translate(0, 30)
    logo.scale(1, -1)
    for path in ElementTree.parse(PUBLIC / 'brand/labex-dark.svg').getroot():
        logo.add(SvgPath(path.attrib['d'], fillColor=HexColor(INK), strokeColor=None))
    return logo


@dataclass
class Topic:
    section: str
    name: str = ''
    description: str = ''
    examples: list[str] = field(default_factory=list)
    reference: list[tuple[str, str]] = field(default_factory=list)
    url: str = ''
    language: str = ''


def read_topics(source, reference=None):
    # Exclude the web-only quiz widgets and related links, keeping code literal.
    body = re.sub(r'^:::quiz .*?^:::[ \t]*$', '', source, flags=re.M | re.S)
    body = re.sub(r'^<!-- anchors: .+ -->$', '', body, flags=re.M)
    tokens = MarkdownIt().enable('table').parse(body)
    topics = []
    current = None
    for i, token in enumerate(tokens):
        if token.type == 'heading_open':
            name = tokens[i + 1].content
            if token.tag == 'h2':
                if name == 'Relevant Links':
                    break
                current = Topic(name.replace('`', ''))
                topics.append(current)
            elif token.tag == 'h3':
                if current.name or current.examples:
                    current = Topic(current.section)
                    topics.append(current)
                current.name = name
                parts = tokens[i + 1].children
                if len(parts) == 3 and parts[0].type == 'link_open':
                    current.name = parts[1].content
                    current.url = parts[0].attrGet('href')
        elif current and token.type == 'table_open':
            rows = []
        elif current and token.type == 'tr_open':
            rows.append([])
        elif current and token.type in ('th_open', 'td_open'):
            rows[-1].append(''.join(t.content for t in tokens[i + 1].children))
        elif current and token.type == 'table_close':
            if reference and len(rows[0]) == 2:
                for left, right in rows[1:]:
                    current.reference.append((left, right) if reference == 'syntax' else (right, left))
                continue
            widths = [max(map(len, column)) for column in zip(*rows)]
            current.examples.append('\n'.join(
                '  '.join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip()
                for row in rows
            ))
        elif current and token.type == 'paragraph_open':
            text = ''.join(t.content for t in tokens[i + 1].children)
            current.description = (current.description + ' ' + text).strip()
        elif current and token.type == 'fence':
            current.language = token.info
            current.examples.append(token.content.rstrip('\n').expandtabs(4))
    if not topics or not any(t.examples or t.reference for t in topics):
        raise ValueError('Expected sections with examples')
    return topics


@dataclass
class Row:
    section: str
    height: float
    lines: list[tuple] = field(default_factory=list)
    url: str = ''


def wrap(value, face, size, width):
    for line in simpleSplit(value, face, size, width):
        if stringWidth(line, face, size) > width and re.search(r'[\u3000-\u9fff\uac00-\ud7af]', line):
            yield from (part for _, part in wordSplit(line, width, face, size))
        else:
            yield line


def measure(topic, sans, bold):
    row = Row(topic.section, 0, url=topic.url)
    left_height = right_height = 0
    name, _, alias = topic.name.partition(': `')
    if topic.reference:
        alias = ''
    for text, face, size, step, color in [
        (name.replace('`', ''), bold, 10.4, 12.6, INK),
        (alias.replace('`', ''), 'Mono', 8.5, 10.5, GREEN),
        (topic.description, sans, 9.2, 11.8, BODY),
    ]:
        if not text:
            continue
        if left_height:
            left_height += 3
        x = CODE_X if text == topic.description and not topic.examples else LEFT
        width = RIGHT - CODE_X if x == CODE_X else CODE_X - LEFT - 15
        for line in wrap(text, face, size, width):
            fitted = min(size, width / stringWidth(line, face, 1))
            if fitted < 7.75:
                raise ValueError(f'Unbroken text in {topic.name}')
            if x == CODE_X:
                row.lines.append((x, right_height + size, line, face, fitted, color))
                right_height += step
            else:
                row.lines.append((x, left_height + size, line, face, fitted, color))
                left_height += step

    # Keep each task aligned with its snippet even when the label wraps.
    for task, snippet in topic.reference:
        y = max(left_height, right_height) + 3
        left_height = right_height = y
        for line in wrap(task, sans, 9.2, CODE_X - LEFT - 15):
            row.lines.append((LEFT, left_height + 9.2, line, sans, 9.2, BODY))
            left_height += 11
        for line in simpleSplit(snippet, 'Mono', CODE_SIZE, RIGHT - CODE_X):
            row.lines.append((CODE_X, right_height + 9.2, line, 'Mono', CODE_SIZE, GREEN))
            right_height += 11

    columns = int((RIGHT - CODE_X) / stringWidth('M', 'Mono', CODE_SIZE))
    if topic.reference:
        right_height = max(left_height, right_height)
    for example in topic.examples:
        if right_height:
            right_height += LEADING * .6
        for line in example.splitlines():
            comment = line.lstrip().startswith(('# ', '//', '-- ', '/*', '<!--'))
            if not line.strip():
                right_height += LEADING * .55
                continue
            # Keep short overflows on one selectable line. Indent longer continuations.
            size = min(CODE_SIZE, (RIGHT - CODE_X) / stringWidth(line, 'Mono', 1))
            parts = [line]
            if size < 8:
                size = CODE_SIZE
                parts = textwrap.wrap(line, width=columns, break_on_hyphens=False, subsequent_indent='    ')
            for part in parts:
                row.lines.append((CODE_X, right_height + 9.5, part, 'Mono', size, MUTED if comment else INK))
                right_height += LEADING
    row.height = max(left_height, right_height) + 15
    return row


def paginate(rows, first_top):
    """Choose complete rows per page. Prefer section breaks and even page bottoms."""
    n = len(rows)
    best = {n: (0, n)}
    for start in reversed(range(n)):
        space = BOTTOM - (first_top if start == 0 else TOP)
        choices = []
        for i in range(start, n):
            if i == start or rows[i].section != rows[i - 1].section:
                space -= BAND
            space -= rows[i].height
            if space < 0:
                break
            split = i + 1 < n and rows[i].section == rows[i + 1].section
            cost = best[i + 1][0] + 110000 + space ** 2 + (8000 if split else 0)
            choices.append((cost, i + 1))
        if not choices:
            raise ValueError(f'Example too tall in {rows[start].section}')
        best[start] = min(choices)
    pages = []
    i = 0
    while i < n:
        end = best[i][1]
        pages.append(rows[i:end])
        i = end
    return pages


def render(logo, slug, title, topics, output, practice, *, lang='en', url=None, labels=None):
    action, contents, continued_label = labels or ('Practice on LabEx', 'Contents', 'continued')
    sans, bold, serif = 'Sans', 'Bold', 'Serif'
    if lang != 'en':
        sans = slug + '-' + lang
        bold = serif = sans + 'Bold'
    rows = [measure(t, sans, bold) for t in topics]
    sections = list(dict.fromkeys(r.section for r in rows))
    half = (len(sections) + 1) // 2
    first_top = 115 + half * 14
    pages = paginate(rows, first_top)
    starts = {}
    for number, page in enumerate(pages, 1):
        for row in page:
            starts.setdefault(row.section, number)

    url = url or 'https://labex.io/cheatsheets/' + slug
    buffer = BytesIO()
    c = Canvas(buffer, pagesize=A4, pageCompression=1, invariant=1, lang=lang)
    c.setTitle(title if slug == 'linux' else title + ' | LabEx')
    c.setAuthor('LabEx')
    c.setSubject(url)
    c.setCreator('LabEx Cheat Sheets')

    def text(x, y, value, face, size, color, align_right=False):
        glyphs = pdfmetrics.getFont(face).face.charWidths
        if any(ord(char) not in glyphs for char in value):
            raise ValueError(f'Unsupported character in {value!r} ({face}) on page {number}')
        width = stringWidth(value, face, size)
        if align_right:
            x -= width
        if x < LEFT - .1 or x + width > RIGHT + .1:
            raise ValueError(f'Text outside page margins on page {number}')
        c.setFillColor(HexColor(color))
        c.setFont(face, size)
        c.drawString(x, HEIGHT - y, value)

    def arrow(x, y, size):
        bottom = HEIGHT - y
        right, top = x + size, bottom + size
        c.setStrokeColor(HexColor(GREEN))
        c.setLineWidth(.9)
        c.lines([(x, bottom, right, top), (x + 1, top, right, top), (right, bottom + 1, right, top)])

    def rule(y):
        c.setStrokeColor(HexColor(LINE))
        c.setLineWidth(.5)
        c.line(LEFT, HEIGHT - y, RIGHT, HEIGHT - y)

    def link(x, y, w, h):
        return (x, HEIGHT - y - h, x + w, HEIGHT - y)

    for number, page in enumerate(pages, 1):
        c.saveState()
        c.translate(LEFT, HEIGHT - 39)
        c.scale(.62, .62)
        renderPDF.draw(logo, c, 0, 0)
        c.restoreState()
        c.linkURL('https://labex.io/learn', link(LEFT, 19, 62, 21))
        if number == 1:
            text(RIGHT - 13, 34, action, bold, 9.5, GREEN, True)
            arrow(RIGHT - 7, 34, 7)
            width = 16 + stringWidth(action, bold, 9.5) if labels else 93
            c.linkURL(practice, link(RIGHT - width, 20, width, 20))
        else:
            text(RIGHT, 34, title, bold, 9, GREEN, True)
        rule(49)
        if number == 1:
            c.bookmarkPage('index')
            base = title if slug == 'linux' else title.removesuffix(' Cheat Sheet')
            size = min(32, (RIGHT - LEFT) / stringWidth(title, serif, 1))
            text(LEFT, 86, base, serif, size, INK)
            if base != title:
                text(LEFT + stringWidth(base + ' ', serif, size), 86, 'Cheat Sheet', serif, size, GREEN)
            for i, section in enumerate(sections):
                x = LEFT + (i // half) * 276
                y = 107 + (i % half) * 14
                font_size = min(9.3, 225 / stringWidth(section, sans, 1))
                text(x, y, section, sans, font_size, BODY)
                text(x + 254, y, str(starts[section]), 'Mono', 8.5, GREEN, True)
                c.linkRect('', str(i), link(x, y - 10, 255, 14), thickness=0)
        y = first_top if number == 1 else TOP
        # Share spare space across line gaps without changing the font size.
        bands = len({row.section for row in page})
        fill = min(1.24, (BOTTOM - y - BAND * bands) / sum(row.height for row in page))
        for i, row in enumerate(page):
            if i == 0 or row.section != page[i - 1].section:
                idx = sections.index(row.section)
                continued = starts[row.section] < number
                if not continued:
                    c.bookmarkHorizontalAbsolute(str(idx), HEIGHT - y + 8)
                    c.addOutlineEntry(row.section, str(idx))
                c.setFillColor(HexColor(TINT))
                c.rect(LEFT, HEIGHT - y - 25, RIGHT - LEFT, 25, fill=1, stroke=0)
                text(LEFT + 9, y + 16, f'{idx + 1:02}', 'Mono', 9, GREEN)
                text(LEFT + 32, y + 17, row.section, serif, 15, GREEN)
                if continued:
                    text(RIGHT - 10, y + 16, continued_label, sans, 8.5, MUTED, True)
                y += BAND
            else:
                rule(y)
            if slug == 'linux' and row.url:
                x, dy, name, face, size, _ = row.lines[0]
                width = stringWidth(name, face, size)
                arrow(x + width + 5, y + (6 + dy) * fill - 1, 6)
                c.linkURL(row.url, link(x, y, width + 16, 22))
            for x, dy, value, face, size, color in row.lines:
                text(x, y + (6 + dy) * fill, value, face, size, color)
            y += row.height * fill

        rule(HEIGHT - 42)
        text(LEFT, HEIGHT - 24, url[8:], sans, 9, GREEN)
        c.linkURL(url, link(LEFT, HEIGHT - 36, 220, 16), relative=0)
        if number > 1:
            width = stringWidth(contents, bold, 8.5) if labels else 36
            text((WIDTH - width) / 2, HEIGHT - 24, contents, bold, 8.5, GREEN)
            c.linkRect('', 'index', link((WIDTH - width) / 2 - 5, HEIGHT - 36, width + 11, 16), thickness=0)
        elif slug == 'kubernetes':
            text(WIDTH / 2 - 34, HEIGHT - 24, 'kubectl reference', bold, 8.5, GREEN)
            c.linkURL('https://kubernetes.io/docs/reference/kubectl/', link(WIDTH / 2 - 36, HEIGHT - 36, 78, 16))
        text(RIGHT, HEIGHT - 24, f'{number} / {len(pages)}', 'Mono', 9, INK, True)
        c.showPage()
    c.save()
    data = buffer.getvalue()
    if not output.exists() or output.read_bytes() != data:
        output.write_bytes(data)
    print(f'{lang}/{output.name}: {len(pages)} pages, {len(topics)} entries')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('topics', nargs='*')
    parser.add_argument('--output', type=Path, default=PUBLIC / 'pdf')
    parser.add_argument('--one-page', type=Path, help='Also write the single-page Python reference to this PDF')
    parser.add_argument('--linux-source', type=Path, help='Linux Commands repository for the two multilingual guides')
    parser.add_argument('--fonts', type=Path, help='Directory with Noto Sans variable TTF files')
    args = parser.parse_args()
    if args.linux_source or args.fonts:
        if not (args.linux_source and args.fonts) or set(args.topics) - {'linux', 'ubuntu'} or args.one_page:
            parser.error('Use --linux-source and --fonts together with linux, ubuntu or both')
        from commands import render_guides
        render_guides(args.linux_source, args.fonts, args.output, args.topics or ['linux', 'ubuntu'])
        return
    if args.one_page and args.topics and 'python' not in args.topics:
        parser.error('--one-page requires the Python topic')
    logo = resources()
    args.output.mkdir(parents=True, exist_ok=True)
    sources = ROOT / 'docs/cheatsheets/en'
    documents = {}
    for source in [*sorted(sources.glob('*.md')), HERE / 'python.md']:
        if args.topics and source.stem not in args.topics:
            continue
        _, header, body = source.read_text(encoding='utf-8').split('---', 2)
        meta = yaml.safe_load(header)
        pdf = meta.get('pdfUrl')
        if not pdf:
            continue
        if Path(pdf).name == 'linux-cheatsheet.pdf':
            parser.error('linux-cheatsheet.pdf is reserved for the Linux Commands site')
        title = re.search(r'^# (.+)$', body, re.M)[1]
        resource = re.search(r'^> \[.+?\]\((https://labex\.io/[^)]+)\)$', body, re.M)
        path = 'linux' if source.stem == 'ubuntu' else source.stem
        practice = resource[1] if resource else 'https://labex.io/learn/' + path
        documents[source.stem] = (title, read_topics(body, meta.get('reference')), args.output / Path(pdf).name, practice)
    missing = set(args.topics) - documents.keys()
    if missing:
        parser.error('No PDF source for ' + ', '.join(sorted(missing)))
    for slug, (title, topics, output, practice) in documents.items():
        if slug == 'python':
            from python_reference import render_python
            render_python(logo, title, topics, output, args.one_page)
        else:
            render(logo, slug, title, topics, output, practice)


if __name__ == '__main__':
    main()
