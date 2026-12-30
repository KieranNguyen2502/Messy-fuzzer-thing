import json, itertools, collections, csv, os

BASE = os.path.expanduser('~/trigcombo/rememberr/classification/generic')
OUT  = os.path.expanduser('~/trigcombo/mining/out')
os.makedirs(OUT, exist_ok=True)

# 1. Load each erratum's final trigger labels
errata = []                                   # (vendor, title_key, [triggers])
for vendor in ('intel', 'amd'):
    with open(f'{BASE}/postagreement_{vendor}.json') as f:
        labels = json.load(f)
    for key, cats in labels.items():
        trg = sorted(c for c, v in cats.items()
                     if c.startswith('trg_') and v.get('chosen'))
        errata.append((vendor, key, trg))

# 2. How conjunctive are triggers?
n = len(errata)
per = collections.Counter(len(t) for _, _, t in errata)
multi = sum(c for k, c in per.items() if k >= 2)
print(f'{n} errata labelled')
print('triggers per erratum:', dict(sorted(per.items())))
print(f'{multi} ({multi/n:.0%}) need 2+ triggers')

# 3. Count single triggers, pairs and triples
singles = collections.Counter(t for _, _, ts in errata for t in ts)
pairs   = collections.Counter(c for _, _, ts in errata for c in itertools.combinations(ts, 2))
triples = collections.Counter(c for _, _, ts in errata for c in itertools.combinations(ts, 3))

def show(title, counter, k):
    print(f'\n== {title}')
    for combo, c in counter.most_common(k):
        print(f'{c:4d}  {combo if isinstance(combo, str) else " + ".join(combo)}')

show('Top single triggers', singles, 15)
show('Top trigger pairs', pairs, 15)
show('Top trigger triples', triples, 10)

# 4. Save full tables for later steps
for name, counter in (('pairs', pairs), ('triples', triples)):
    with open(f'{OUT}/{name}.csv', 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['count', 'triggers'])
        for combo, c in counter.most_common():
            w.writerow([c, ' + '.join(combo)])
print(f'\nSaved {OUT}/pairs.csv and triples.csv')