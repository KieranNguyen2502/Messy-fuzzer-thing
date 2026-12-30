import csv, os, collections
from mapping import MAPPING

OUT = os.path.expanduser('~/trigcombo/mining/out')
PROFILES = {'base': {'base'}, 'H': {'base', 'H'}}   # what each core can do
MIN = 5                                              # ignore combos backed by < 5 errata

def load(name):
    with open(f'{OUT}/{name}.csv') as f:
        return [(int(r['count']), r['triggers'].split(' + ')) for r in csv.DictReader(f)]

# Triggers we haven't classified yet, weighted by how often they occur
unmapped = collections.Counter(t for c, ts in load('pairs') for t in ts
                               if t not in MAPPING for _ in range(c))

for name in ('pairs', 'triples'):
    rows = load(name)
    for profile, allowed in PROFILES.items():
        ok = [(c, ts) for c, ts in rows
              if all(MAPPING.get(t, ('?',))[0] in allowed for t in ts)]
        strong = [(c, ts) for c, ts in ok if c >= MIN]
        print(f'\n== {name}, {profile} core: {len(strong)} combos with >= {MIN} errata'
              f' ({len(ok)} expressible in total)')
        for c, ts in strong[:10]:
            print(f'{c:4d}  {" + ".join(ts)}')

print('\nUnmapped triggers (weight):', unmapped.most_common(10))