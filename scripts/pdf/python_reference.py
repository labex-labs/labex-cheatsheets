"""A printable desk reference that also serves as the guide's first page."""

from itertools import groupby

from reportlab.graphics import renderPDF
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import simpleSplit
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.pdfgen.canvas import Canvas

HOME = 'https://labex.io/pythoncheatsheet/'
GUIDE = 'https://labex.io/cheatsheets/pdf/python-cheatsheet.pdf'
TABS = ('Index', 'Basics', 'Text', 'Collections', 'Flow', 'Functions', 'Classes', 'Files', 'Tools')
INK, GREEN, LINE = '#192720', '#285e46', '#ced8cf'
PALETTE = [('#e6efdf', GREEN), ('#eeeaf8', '#534483'), ('#fbefd5', '#815315')]
W, H = A4
LEFT, RIGHT = 28, W - 28


def render_python(logo, title, topics, output, one_page):
    pages = [(name, list(items)) for name, items in groupby(topics, key=lambda t: t.section)]
    if len(pages) != len(TABS) or [len(items) for _, items in pages] != [12] + [6] * 8:
        raise ValueError('Expected a 12-topic index and eight sections with six examples each')
    if one_page and output.resolve() == one_page.resolve():
        raise ValueError('The two editions require different output files')

    def text(x, y, value, face, size, color=INK, right=False):
        if right:
            x -= stringWidth(value, face, size)
        c.setFillColor(HexColor(color))
        c.setFont(face, size)
        c.drawString(x, H - y, value)

    def panel(x, y, width, height, color, radius=6):
        c.setFillColor(HexColor(color))
        c.roundRect(x, H - y - height, width, height, radius, fill=1, stroke=0)

    def link(x, y, width, height, target):
        box = (x, H - y - height, x + width, H - y)
        if target.startswith('https://'):
            c.linkURL(target, box, thickness=0)
        else:
            c.linkRect('', target, box, thickness=0)

    def rule(x, y, width):
        c.setStrokeColor(HexColor(LINE))
        c.setLineWidth(.55)
        c.line(x, H - y, x + width, H - y)

    def entry(topic, i, quick):
        columns, rows = (3, 4) if quick else (2, 3)
        width = (RIGHT - LEFT + 10) / columns - 10
        height = 680 / rows - 10
        x = LEFT + (i % columns) * (width + 10)
        y = 120 + (i // columns) * (height + 10)
        tint, accent = PALETTE[i % 3]
        panel(x, y, width, height, '#f7f9f6')
        panel(x + 10, y + 9, 21, 18, tint, 4)
        text(x + 15, y + 21.2, f'{i + 1:02}', 'Mono', 9, accent)
        if not topic.url.startswith(HOME) or stringWidth(topic.name, 'Bold', 11) > width - 62:
            raise ValueError(f'Invalid chapter link or long title: {topic.name}')
        text(x + 38, y + 22, topic.name, 'Bold', 11)
        a, b = x + width - 18, H - y - 22
        c.setStrokeColor(HexColor(GREEN))
        c.setLineWidth(.9)
        c.lines([(a, b, a+6, b+6), (a+1, b+6, a+6, b+6), (a+6, b+1, a+6, b+6)])
        link(x, y, width, 34, topic.url)
        rule(x + 10, y + 35, width - 20)

        code, = topic.examples
        lines = code.splitlines()
        size, leading = (8.6, 13.8) if quick else (9.4, 12.5)
        if len(lines) > (8 if quick else 10):
            raise ValueError(f'Too many lines: {topic.name}')
        if topic.language == 'python':
            compile(code, topic.name, 'exec')
        for j, line in enumerate(lines):
            if stringWidth(line, 'Mono', size) > width - 20:
                raise ValueError(f'Code outside column: {line}')
            # Results use the same character grid as the expression.
            pos = line.find('#') if line.lstrip().startswith('#') else line.find('  #')
            if pos < 0:
                pos = len(line)
            run = c.beginText(x + 10, H - y - 52 - j * leading)
            run.setFont('Mono', size)
            run.setFillColor(HexColor(INK))
            run.textOut(line[:pos])
            if pos < len(line):
                run.setFillColor(HexColor(GREEN))
                run.textOut(line[pos:])
            c.drawText(run)
        if not quick:
            notes = simpleSplit(topic.description, 'Sans', 9.4, width - 20)
            if not 1 <= len(notes) <= 2:
                raise ValueError(f'Expected a two-line hint or shorter: {topic.name}')
            rule(x + 10, y + 178, width - 20)
            for j, line in enumerate(notes):
                text(x + 10, y + 193 + j * 12, line, 'Sans', 9.4, '#3e5046')

    for path, single in [(output, False), (one_page, True)]:
        if path is None:
            continue
        c = Canvas(str(path), pagesize=A4, pageCompression=1, invariant=1, lang='en')
        c.setTitle(title + (' | Quick reference' if single else ' | Worked examples'))
        c.setAuthor('LabEx')
        c.setSubject(HOME)
        c.setCreator('LabEx Cheat Sheets')
        for n, (name, items) in enumerate(pages[:1] if single else pages):
            c.bookmarkPage(TABS[n])
            c.addOutlineEntry(name, TABS[n])
            c.saveState()
            c.translate(LEFT, H - 36)
            c.scale(.58, .58)
            renderPDF.draw(logo, c, 0, 0)
            c.restoreState()
            link(LEFT, 16, 60, 23, HOME)
            text(LEFT + 69, 32, 'Python 3.10+' if not n else title, 'Bold', 9.5, GREEN)
            text(RIGHT, 32, 'Practice Python on LabEx', 'Bold', 9.5, GREEN, True)
            link(RIGHT - 120, 17, 120, 22, 'https://labex.io/learn/python')
            rule(LEFT, 46, RIGHT - LEFT)
            text(LEFT, 81, name if n else title, 'Serif', 32)
            label = 'Quick reference' if not n else f'Chapter {n}'
            text(RIGHT, 79, label, 'Bold', 10, GREEN, True)
            if single:
                text(LEFT, 104, 'Select a heading for the full chapter. Comments show results or explain a step.', 'Sans', 10, GREEN)
            else:
                step = (RIGHT - LEFT) / len(TABS)
                for k, tab in enumerate(TABS):
                    x = LEFT + k * step
                    if k == n:
                        panel(x, 90, step, 20, INK, 5)
                    tx = x + (step - stringWidth(tab, 'Bold', 9)) / 2
                    text(tx, 103, tab, 'Bold', 9, '#ffffff' if k == n else GREEN)
                    link(x, 90, step, 20, tab)
            for i, topic in enumerate(items):
                entry(topic, i, not n)
            rule(LEFT, 802, RIGHT - LEFT)
            text(LEFT, 821, HOME[8:], 'Bold', 9, GREEN)
            link(LEFT, 805, 160, 23, HOME)
            if single:
                text(RIGHT, 821, 'Open the nine-page guide', 'Bold', 9, GREEN, True)
                link(RIGHT - 130, 805, 130, 23, GUIDE)
            else:
                text(W / 2 - 22, 821, 'Contents', 'Bold', 9, GREEN)
                link(W / 2 - 28, 805, 56, 23, TABS[0])
                text(RIGHT, 821, f'{n + 1} / {len(pages)}', 'Mono', 9, right=True)
            c.showPage()
        c.save()
        print(f'{path.name}:', '1 page' if single else f'{len(pages)} pages')
