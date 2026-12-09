#!/usr/bin/env python3
"""Check the Android string resources: every key in every language, nothing left in English,
format specifiers matching, plural forms present. Usage: check_strings.py <app/src/main/res> [key-prefix ...]"""
import re, sys, glob, os
import xml.etree.ElementTree as ET
res = sys.argv[1]; prefixes = sys.argv[2:]
LANGS = ['de','es','fr','it','pt-rBR','ru','b+zh+Hans','uk','fa','ar']
NEED = {'de':{'one','other'},'es':{'one','many','other'},'fr':{'one','many','other'},'it':{'one','many','other'},'pt-rBR':{'one','many','other'},'ru':{'one','few','many','other'},'b+zh+Hans':{'other'},'uk':{'one','few','many','other'},'fa':{'one','other'},'ar':{'zero','one','two','few','many','other'}}
def load(d):
    out = {}
    for f in sorted(glob.glob(os.path.join(res, d, 'strings*.xml'))):
        for e in ET.parse(f).getroot():
            if e.get('translatable') == 'false': continue
            if e.tag == 'string': out[e.get('name')] = ''.join(e.itertext())
            elif e.tag == 'plurals': out[e.get('name')] = {i.get('quantity'): ''.join(i.itertext()) for i in e}
    return out
spec = lambda s: sorted(re.findall(r'%(?:\d+\$)?[sd]', s))
en = load('values'); bad = 0
for l in LANGS:
    t = load('values-' + l)
    for k, v in en.items():
        if prefixes and not any(k.startswith(p) for p in prefixes): continue
        if k not in t: print(f'{l}: MISSING {k}'); bad += 1; continue
        if isinstance(v, dict):
            miss = NEED[l] - set(t[k]);
            if miss: print(f'{l}: {k} lacks plural forms {sorted(miss)}'); bad += 1
            for q, s in t[k].items():
                if spec(s) != spec(v['other']): print(f'{l}: {k}[{q}] specifiers differ'); bad += 1
                if s in v.values(): print(f'{l}: {k}[{q}] same as English'); bad += 1
                if '—' in s or '–' in s: print(f'{l}: {k}[{q}] has a dash'); bad += 1
        else:
            if spec(t[k]) != spec(v): print(f'{l}: {k} specifiers differ'); bad += 1
            if prefixes and t[k] == v: print(f'{l}: {k} same as English'); bad += 1
            if prefixes and ('—' in t[k] or '–' in t[k]): print(f'{l}: {k} has a dash'); bad += 1
    for k in t:
        if k not in en: print(f'{l}: EXTRA {k}'); bad += 1
print('problems:', bad)
sys.exit(1 if bad else 0)
