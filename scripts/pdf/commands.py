"""Build matching Linux and Ubuntu editions from the two sites' existing content."""

import json
import re
from io import BytesIO

from fontTools import subset
from fontTools.ttLib import TTFont as VariableFont
from fontTools.varLib.instancer import instantiateVariableFont
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

from render import ROOT, Topic, read_topics, render, resources

# Keep everyday commands in site order, including all examples for each one.
SELECTION = set("""
ls cd pwd mkdir touch cp mv rm ln cat less tree du df stat find file readlink tee mktemp which
grep sed awk cut sort uniq head tail wc diff tr paste split column
top ps free uptime uname lsof journalctl date lsblk watch vmstat dmesg
id whoami groups chmod umask chown who
ip ss curl ssh scp ping wget dig hostname
mount blkid swapon fdisk sync
tar gzip zip unzip gunzip zgrep
pgrep jobs atq tmux fg bg nice nohup
systemctl timedatectl crontab alias export env ulimit locale
apt dpkg dnf rpm pacman
bash git gcc python make
restore sum
man printf xargs history seq echo bc sleep
""".split())
CONTENTS = {
    'zh': ('目录', '续'), 'ja': ('目次', '続き'), 'ko': ('목차', '계속'),
    'es': ('Índice', 'continuación'), 'de': ('Inhalt', 'Fortsetzung'),
    'pt': ('Índice', 'continuação'), 'fr': ('Sommaire', 'suite'), 'ru': ('Содержание', 'продолжение'),
}


def register_fonts(directory, lang, slug, chars):
    family = slug + '-' + lang
    # Subset before instancing to keep the large East Asian font builds small.
    suffix = {'zh': 'SC', 'ja': 'JP', 'ko': 'KR'}.get(lang, '')
    for face, weight in [('Sans', 420), ('Bold', 680)]:
        font = VariableFont(directory / f'NotoSans{suffix}.ttf', recalcTimestamp=False)
        subsetter = subset.Subsetter()
        subsetter.populate(text=chars)
        subsetter.subset(font)
        axes = {a.axisTag: a.defaultValue for a in font['fvar'].axes}
        instantiateVariableFont(font, {**axes, 'wght': weight}, inplace=True)
        font['name'].setName('NotoSans-' + family + face, 6, 3, 1, 1033)
        buf = BytesIO()
        font.save(buf)
        pdfmetrics.registerFont(TTFont(family if face == 'Sans' else family + 'Bold', BytesIO(buf.getvalue())))


def linux_topics(categories, labels, quick, examples, url):
    topics = []
    for group, title in zip(categories, labels, strict=True):
        for item in group['commands']:
            name = item['name']
            if name not in SELECTION:
                continue
            rows = []
            for code, label in examples[name].items():
                task = quick['actions'].get(label, label).replace('→', '->').replace('√2', 'sqrt(2)')
                rows.append((task, code))
            topics.append(Topic(title, name, quick['summary'][name], reference=rows, url=url + '#cmd-' + name))
    if {t.name for t in topics} != SELECTION or len(topics) != len(SELECTION):
        raise ValueError('The command selection no longer matches the Linux directory')
    return topics


def render_guides(repo, fonts, output, editions):
    logo = resources()

    def read(path):
        return json.loads(path.read_text(encoding='utf-8'))

    commands = read(repo / 'public/linux-commands-data.json')
    examples = read(repo / 'src/lib/examples.json')
    quick = read(repo / 'src/lib/quick.json')
    ui = read(repo / 'src/lib/ui.json')
    for lang in commands['meta']['languages']:
        prefix = '' if lang == 'en' else lang + '/'
        dest = output / prefix
        dest.mkdir(parents=True, exist_ok=True)
        practice = 'https://labex.io/' + prefix + 'learn/linux'
        guides = {}
        if 'linux' in editions:
            url = commands['meta']['base_url'] + '/' + ('' if lang == 'en' else lang)
            topics = linux_topics(commands['commands'][lang], ui[lang]['labels'], quick[lang], examples, url)
            guides['linux'] = (commands['translations'][lang]['h1'], topics, url)
        if 'ubuntu' in editions:
            source = ROOT / 'docs/cheatsheets' / lang / 'ubuntu.md'
            body = source.read_text(encoding='utf-8').split('---', 2)[2]
            title = re.search(r'^# (.+)$', body, re.M)[1]
            # The final section contains web links only.
            tasks = read_topics(body.rsplit('\n## ', 1)[0], 'commands')
            guides['ubuntu'] = (title, tasks, 'https://labex.io/cheatsheets/' + prefix + 'ubuntu')
        labels = None
        if lang != 'en':
            labels = (read(ROOT / 'src/locales' / (lang + '.json'))['common']['practice'], *CONTENTS[lang])
        for slug, (title, topics, url) in guides.items():
            if labels:
                # Keep each font subset identical in single and combined builds.
                chars = ''.join(map(chr, range(32, 127))) + repr((labels, title, topics))
                register_fonts(fonts, lang, slug, chars)
            render(logo, slug, title, topics, dest / f'{slug}-cheatsheet.pdf', practice,
                   lang=lang, url=url, labels=labels)
