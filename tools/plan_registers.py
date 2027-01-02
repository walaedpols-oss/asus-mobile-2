#!/usr/bin/env python3
"""يستخرج سجل القرارات وسجل الاختبارات وسجل المتطلبات من ملف الخطة نفسه، فلا تختلف الأرقام عن مصدرها.
الاستخدام: python3 tools/plan_registers.py   (يكتب server/resources/decisions.json وdocs/registers/*.json)"""
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLAN = (ROOT / 'docs/PROJECT-PLAN.md').read_text(encoding='utf-8').split('\n')
# قرارات يقف عليها سلوك قابل للتشغيل والإيقاف. تبدأ كلها متوقفة حتى يعتمدها المالك
FLAGS = {34, 47, 48, 49, 61, 63, 66, 68, 69, 71, 73, 75, 76, 77, 80, 82, 83}


def clean(s):
    s = re.sub(r'<[^>]+>', '', s)
    s = re.sub(r'\[([^\]]+)\]\([^)]*\)', r'\1', s)
    return s.replace('**', '').replace('`', '').strip()


def rows(prefix):
    for line in PLAN:
        m = re.match(r'^\|?\s*' + prefix + r'(\d+)\s*\|(.*?)\|?\s*$', clean(line))
        if m:
            yield int(m.group(1)), [c.strip() for c in m.group(2).split('|')]


decisions, seen = [], set()
for n, cells in rows('ق'):
    if n in seen or len(cells) < 4:
        continue
    seen.add(n)
    final = cells[-1]
    status = 'superseded' if n == 54 else 'approved' if 'ينتظر' not in final and 'معتمد' in final else 'proposed' if 'مقترح' in final else 'pending'
    waits = 'none' if status in ('approved', 'superseded') else 'lawyer' if 'محامي' in ' '.join(cells[1:]) else 'owner'
    decisions.append({'code': f'Q{n}', 'title': cells[0], 'status': status, 'waits_for': waits, 'is_flag': n in FLAGS})
decisions.sort(key=lambda d: int(d['code'][1:]))
(ROOT / 'server/resources/decisions.json').write_text(json.dumps(decisions, ensure_ascii=False, indent=1) + '\n', encoding='utf-8')

reg = ROOT / 'docs/registers'
reg.mkdir(exist_ok=True)
tests, seen = [], set()
for line in PLAN:
    m = re.match(r'^[-*]\s*(?:\*\*)?ت(\d+)(?:\*\*)?[\s.:،–—-]+(.*)$', clean(line)) or re.match(r'^\|?\s*ت(\d+)\s*\|(.*?)\|?\s*$', clean(line))
    if m and int(m.group(1)) not in seen:
        seen.add(int(m.group(1)))
        tests.append({'n': int(m.group(1)), 'text': m.group(2).strip()})
tests.sort(key=lambda d: d['n'])
(reg / 'tests.json').write_text(json.dumps(tests, ensure_ascii=False, indent=1) + '\n', encoding='utf-8')

reqs, seen = [], set()
for n, cells in rows('م'):
    if n not in seen:
        seen.add(n)
        reqs.append({'n': n, 'cells': cells})
reqs.sort(key=lambda d: d['n'])
(reg / 'requirements.json').write_text(json.dumps(reqs, ensure_ascii=False, indent=1) + '\n', encoding='utf-8')
print('decisions', len(decisions), 'tests', len(tests), 'requirements', len(reqs))
