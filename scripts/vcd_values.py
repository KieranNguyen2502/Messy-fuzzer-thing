#!/usr/bin/env python3
"""Print every value change of chosen signals in a VCD file.

  vcd_values.py wave.vcd <scope-substring> <signal-name> [<signal-name> ...]

A signal matches when its scope path contains <scope-substring> and its name
is exactly one of the given names. Values are shown in hex.
"""
import sys

def main():
    path, scope_sub, names = sys.argv[1], sys.argv[2], set(sys.argv[3:])
    ids, scope = {}, []
    t = 0
    with open(path) as f:
        for line in f:
            if line.startswith('$scope'):
                scope.append(line.split()[2])
            elif line.startswith('$upscope'):
                scope.pop()
            elif line.startswith('$var'):
                p = line.split()
                code, name = p[3], p[4]
                full = '.'.join(scope)
                if name in names and scope_sub in full:
                    ids.setdefault(code, []).append(f'{full.split(".")[-1]}.{name}')
            elif line.startswith('$enddefinitions'):
                break
        for line in f:
            if line[0] == '#':
                t = int(line[1:])
            elif line[0] == 'b':
                val, code = line[1:].split()
                if code in ids:
                    v = int(val.replace('x', '0').replace('z', '0'), 2)
                    for n in ids[code]:
                        print(f'{t:>10}  {n:40s} {v:#x}')
            elif line[0] in '01xz' and line[1:].strip() in ids:
                for n in ids[line[1:].strip()]:
                    print(f'{t:>10}  {n:40s} {line[0]}')

main()
