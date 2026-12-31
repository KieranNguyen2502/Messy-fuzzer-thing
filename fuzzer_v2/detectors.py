"""Detectors for the 33 risky pairs the generator can set up (mining/pair_definitions.md).

detect(log, env, trace) reads one Spike log and returns (hits, problems).
  hits      {pair number: [distance, ...]}, one entry per occurrence. The distance is how many
            guest instructions after the first half the second half came.
  trace     if a list is given, it receives (instruction number, kinds of event) for the control pairs
  problems  places where the model below disagrees with what Spike really did. Must stay empty.

"B depends on A" is decided by asking what B would have done had A not happened: outcome()
predicts an instruction's result (trap or not, which memory, who handles the trap) from the
register state, and a hit needs a different answer for the old and the new value of A. The same
prediction is checked against the log for every guest instruction it covers.

Only what is visible to software counts. Whether an instruction is "still executing" cannot be
seen here, so that part of a definition is taken as "directly before".
"""
import re

UNKNOWN = object()
V, R, W, X, U, AD = 1, 2, 4, 8, 16, 0xc0
SUM, MXR, FS, SPP = 1 << 18, 1 << 19, 3 << 13, 1 << 8
VTVM, VTSR, SPV, SPVP = 1 << 20, 1 << 22, 1 << 7, 1 << 8
MPV, MPP = 1 << 39, 3 << 11
CAUSES = {'illegal_instruction': 2, 'breakpoint': 3, 'user_ecall': 8, 'supervisor_ecall': 9, 'virtual_supervisor_ecall': 10,
          'load_page_fault': 13, 'store_page_fault': 15, 'load_guest_page_fault': 21, 'virtual_instruction': 22,
          'store_guest_page_fault': 23}
GPF = (21, 23)
BITMANIP = set('andn orn xnor max min rol ror sh1add sh2add clmul bset bext'.split())
STATUS = {'vsstatus', 'vsepc', 'vscause', 'vstval'}         # sstatus, sepc, scause, stval as the guest sees them
NAMES = {1: 'Paging settings + Two-stage translation', 2: 'Control register + Extension', 3: 'Control register + Device',
         4: 'VM settings + VM entry/exit', 5: 'Paging settings + VM entry/exit', 6: 'Debug + VM entry/exit',
         7: 'Extension + VM entry/exit', 8: 'Paging settings + Extension', 9: 'Extension + Debug',
         10: 'Two-stage translation + VM entry/exit', 12: 'Control register + VM entry/exit', 13: 'Control register + Debug',
         14: 'Paging settings + Control register', 15: 'Paging settings + VM settings', 16: 'VM settings + Two-stage translation',
         17: 'Control register + Atomics', 18: 'Extension + Two-stage translation', 19: 'Extension + Atomics',
         20: 'Debug + Return', 21: 'Paging settings + Device', 22: 'VM settings + Extension', 26: 'Extension + Floating point',
         27: 'Device + Two-stage translation', 28: 'Return + VM entry/exit', 30: 'Extension + Device',
         31: 'Device + VM entry/exit', 32: 'Extension + Return', 33: 'Control register + Two-stage translation',
         36: 'VM settings + Debug', 37: 'Control register + Return', 38: 'VM settings + Return',
         39: 'VM settings + Control register', 40: 'Paging settings + Atomics'}

INSN = re.compile(r'^core\s+0: (0x[0-9a-f]{16}) \(0x([0-9a-f]+)\) (\S+)')
DONE = re.compile(r'^core\s+0: (\d) 0x([0-9a-f]{16}) \(0x([0-9a-f]+)\)(.*)')
EXC = re.compile(r'exception trap_(\w+), epc 0x([0-9a-f]+)')
TVAL = re.compile(r'^core\s+0:\s+tval 0x([0-9a-f]+)')
CSRW = re.compile(r'\bc\d+_(\w+) 0x([0-9a-f]+)')
XREG = re.compile(r'\bx(\d+)\s+0x([0-9a-f]+)')
MEM = re.compile(r'\bmem 0x([0-9a-f]+)')


class Event:
    """One executed instruction, or one that trapped."""
    __slots__ = ('pc', 'enc', 'name', 'priv', 'writes', 'x', 'mem', 'cause', 'tval', 'freg')


def parse(log):
    out, last = [], None
    for line in open(log, errors='replace'):
        m = DONE.match(line)
        if m:
            e = Event()
            e.priv, e.pc, e.enc = int(m.group(1)), int(m.group(2), 16), int(m.group(3), 16)
            rest = m.group(4)
            e.name = last[2] if last and last[0] == e.pc else '?'
            e.writes = [(k, int(v, 16)) for k, v in CSRW.findall(rest)] if ' c' in rest else []
            x = XREG.search(rest)
            e.x = int(x.group(2), 16) if x else None
            a = MEM.search(rest)
            e.mem = int(a.group(1), 16) if a else None
            e.freg = bool(re.search(r'\bf\d+\s+0x', rest))
            e.cause = e.tval = None
            out.append(e)
            continue
        m = INSN.match(line)
        if m:
            last = (int(m.group(1), 16), int(m.group(2), 16), m.group(3))
            continue
        m = EXC.search(line)
        if m:
            e = Event()
            e.pc, e.priv, e.writes, e.x, e.mem, e.freg, e.tval = int(m.group(2), 16), None, [], None, None, False, None
            e.enc, e.name = last[1:] if last and last[0] == e.pc else (0, '?')
            e.cause = CAUSES.get(m.group(1), m.group(1))
            out.append(e)
            continue
        m = TVAL.match(line)
        if m and out and out[-1].cause is not None:
            out[-1].tval = int(m.group(1), 16)
    return out


# ------------------------------------------------------------ what kind of instruction
def is_csr(enc):
    return enc & 0x7f == 0x73 and enc >> 12 & 3 != 0


def rd(enc): return enc >> 7 & 31
def rs1(enc): return enc >> 15 & 31
def rs2(enc): return enc >> 20 & 31
def is_fp(enc): return enc & 0x7f in (0x07, 0x27, 0x43, 0x47, 0x4b, 0x4f, 0x53)
def is_fp_mem(enc): return enc & 0x7f in (0x07, 0x27)
def is_slow(enc): return enc & 0x7f == 0x53 and enc >> 27 in (0x03, 0x0b)      # fdiv, fsqrt
def is_atomic(enc): return enc & 0x7f == 0x2f
def is_lr(enc): return is_atomic(enc) and enc >> 27 == 2
def is_amo(enc): return is_atomic(enc) and enc >> 27 not in (2, 3)
def is_amo_sc(enc): return is_atomic(enc) and enc >> 27 != 2
SRET, EBREAK = 0x10200073, 0x00100073
def is_sfence(enc): return enc & 0xfe007fff == 0x12000073


def access(enc):
    """'r' or 'w' for an ordinary load or store, atomic or FP access, else None."""
    op = enc & 0x7f
    return 'r' if op in (0x03, 0x07) or is_lr(enc) else 'w' if op in (0x23, 0x27, 0x2f) else None


def x_result(e):
    """Integer register this extension instruction (FP or bit manipulation) writes, or 0."""
    if e.name.split('.')[0].removesuffix('w') in BITMANIP and e.enc & 0x7f in (0x33, 0x3b):
        return rd(e.enc)
    return rd(e.enc) if e.enc & 0x7f == 0x53 and e.enc >> 27 in (0x14, 0x18, 0x1c) else 0


def is_bitmanip(e):
    return e.enc & 0x7f in (0x33, 0x3b) and e.name in BITMANIP


def x_sources(e):
    """Integer registers this extension instruction reads."""
    if is_bitmanip(e):
        return {rs1(e.enc), rs2(e.enc)} - {0}
    if is_fp_mem(e.enc) or e.enc & 0x7f == 0x53 and e.enc >> 27 in (0x1a, 0x1e):
        return {rs1(e.enc)} - {0}
    return set()


def writes_x(e):
    """Integer register written by any instruction, or 0."""
    if e.cause is not None or e.x is None:
        return 0
    return rd(e.enc)


# ------------------------------------------------------------ the model of address translation
def guest_flags(pages):
    """Permissions in the guest's first table, from the text Riescue gets."""
    out = {}
    for n, text in pages.items():
        a = dict(re.findall(r'(\w+)=(\d)\b', text))
        bit = lambda k, default: int(a.get(k, default))
        out[n] = (V * bit('v', 1) | R * bit('r', 1) | W * bit('w', 1) | X * bit('x', 0) | U * bit('u', 0)
                  | 0x40 * bit('a', 1) | 0x80 * bit('d', 1), bit('v_leaf_gleaf', 1), bit('w_leaf_gleaf', 1), bit('r_leaf_gleaf', 1))
    return out


class Model:
    """Predicts what a guest instruction does, for a given register state."""

    def __init__(self, env):
        import fuzz
        p = env['pages']
        self.first = guest_flags(fuzz.PAGES)
        self.second = fuzz.PAGES_B
        self.host2 = {n: (own, f) for n, own, f in fuzz.PAGES_G}
        self.page = {p[n] >> 12: n for n in fuzz.PAGES}
        low = (1 << 44) - 1
        self.vmap = {p['map_os_vsatp'] & low: 1, p['map_b_vsatp'] & low: 2}
        self.hmap = {p['map_os_hgatp'] & low: 1, p['map_g2_hgatp'] & low: 2}
        assert len(self.vmap) == len(self.hmap) == 2

    def access(self, s, user, va, kind, atomic):
        """(cause, None) or (None, name of the memory reached)."""
        n = self.page.get(va >> 12)
        if n is None:
            return UNKNOWN
        pf, gpf = (13, 21) if kind == 'r' else (15, 23)
        vm, hm = self.vmap.get(s['vsatp'] & (1 << 44) - 1), self.hmap.get(s['hgatp'] & (1 << 44) - 1)
        if not vm or not hm:
            return UNKNOWN
        flags = self.first[n][0] if vm == 1 else self.second[n]
        mxr = (s['vsstatus'] | s['mstatus']) & MXR
        readable = flags & R or mxr and flags & X
        if not flags & V or not readable and (kind == 'r' or atomic) or kind == 'w' and not flags & W or not flags & 0x40 \
                or kind == 'w' and not flags & 0x80 or bool(flags & U) != user and not (flags & U and s['vsstatus'] & SUM):
            return pf, None
        real = n if vm == 1 or n == 'pg_big' else n + '_b'
        if hm == 2 and real in self.host2:
            own, g = self.host2[real]
            where = real + '_g' if own else real
        else:
            g, where = V | R | W | X, real
            if real == n and n != 'pg_big' or vm == 1:
                g = g if self.first[n][1] else g & ~V
                g = g if self.first[n][2] else g & ~W
                g = g if self.first[n][3] else g & ~R
        greadable = g & R or s['mstatus'] & MXR and g & X
        if not g & V or not greadable and (kind == 'r' or atomic) or kind == 'w' and not g & W:
            return gpf, None
        return None, where

    def outcome(self, s, e, user, va):
        """(cause, memory, who handles the trap), or None if this kind of instruction is not modelled."""
        enc, cause, where = e.enc, None, None
        csr = enc >> 20 if is_csr(enc) else None
        if (is_fp(enc) or csr in (1, 2, 3)) and not (s['vsstatus'] & FS and s['mstatus'] & FS):
            cause = 2
        elif access(enc):
            if va is None:
                return None
            r = self.access(s, user, va, access(enc), is_atomic(enc) and not is_lr(enc))
            if r is UNKNOWN:
                return None
            cause, where = r
        elif csr == 0x180 or is_sfence(enc):
            cause = 22 if user or s['hstatus'] & VTVM else None
        elif enc == SRET:
            cause = 22 if user or s['hstatus'] & VTSR else None
        elif csr in (0xc00, 0xc02):
            bit = 1 << (csr & 31)
            if not s['mcounteren'] & bit:
                cause = 2
            elif not s['hcounteren'] & bit or user and not s['scounteren'] & bit:
                cause = 22
        elif enc == EBREAK:
            cause = 3
        elif not is_fp(enc) and csr not in (1, 2, 3):
            cause = e.cause             # not predicted; only who handles it is
            if cause is None:
                return None
        return cause, where, self.handler(s, cause)

    @staticmethod
    def handler(s, cause):
        if cause is None:
            return None
        return 'M' if not s['medeleg'] >> cause & 1 else 'guest' if s['hedeleg'] >> cause & 1 else 'HS'


FIELDS = {'SUM': ('vsstatus', SUM), 'MXR': ('vsstatus', MXR), 'vsatp': ('vsatp', -1), 'hgatp': ('hgatp', -1),
          'hedeleg': ('hedeleg', -1), 'VTVM': ('hstatus', VTVM), 'VTSR': ('hstatus', VTSR), 'hcounteren': ('hcounteren', -1),
          'vFS': ('vsstatus', FS), 'sFS': ('mstatus', FS)}
PAGING, BY_HYP = ('SUM', 'MXR', 'vsatp'), ('hgatp', 'hedeleg', 'VTVM', 'VTSR', 'hcounteren', 'vFS', 'sFS')


def get(s, field):
    c, mask = FIELDS[field]
    v = s[c]
    if field in ('vFS', 'sFS'):
        return bool(v & mask)           # only Off or not matters
    return v & mask if mask != -1 else v


def with_old(s, **old):
    s = dict(s)
    for field, v in old.items():
        c, mask = FIELDS[field]
        if field in ('vFS', 'sFS'):
            v = mask if v else 0
        s[c] = v if mask == -1 else s[c] & ~mask | v
    return s


def kinds_of(e, exited, since_entry, facts, changed, new_hyp):
    """What kinds of event this guest instruction is, for the control pairs (reward.KINDS)."""
    enc, op, name, out = e.enc, e.enc & 0x7f, e.name.split('.')[0], set()
    if e.cause is None:
        size = ('byte', 'half', 'word', 'double')[enc >> 12 & 3]
        if op in (0x03, 0x23) and not facts['device']:
            out.add(('load ' if op == 0x03 else 'store ') + size)
        elif op == 0x63:
            out.add('branch taken' if facts['taken'] else 'branch not taken')
        elif op in (0x37, 0x17):
            out.add('constant')
        elif is_bitmanip(e):
            out.add('bit manipulation')
        elif op in (0x33, 0x3b) and enc >> 25 == 1:
            out.add('div' if enc >> 14 & 1 else 'mul')
        elif op in (0x13, 0x1b, 0x33, 0x3b):
            out.add(('add', 'shift', 'compare', 'compare', 'logic', 'shift', 'logic', 'logic')[enc >> 12 & 7])
        elif is_fp(enc):
            out.add('fp memory' if is_fp_mem(enc) else 'fp slow' if is_slow(enc) else
                    'fp move' if op == 0x53 and enc >> 27 in (0x14, 0x18, 0x1a, 0x1c, 0x1e) else 'fp arithmetic')
        elif is_atomic(enc) and not is_lr(enc):
            out.add('amo' if is_amo(enc) else 'sc')
        elif enc == SRET:
            out.add('sret')
        elif op == 0x0f:
            out.add('fence.i' if enc >> 12 & 7 else 'fence')
        elif is_sfence(enc):
            out.add('sfence')
        elif facts['written']:
            out |= {k for k, on in (('permission change', changed & {'SUM', 'MXR'}), ('page table switch', 'vsatp' in changed),
                                    ('status write', facts['status']), ('scratch write', enc >> 20 == 0x140),
                                    ('fp rounding write', enc >> 20 in (2, 3))) if on}
        if facts['device']:
            out.add('device')
    elif enc == EBREAK:
        out.add('ebreak')
    else:
        out |= {'page fault'} if e.cause in (13, 15) else {'guest page fault'} if e.cause in GPF else {'illegal'} if e.cause in (2, 22) else set()
    if exited:
        out.add('exit')
    if since_entry == 1:
        out.add('entry')
        if new_hyp:
            out.add('vm settings')
    return out


def detect(log, env, trace=None):
    evs = parse(log)
    model = Model(env)
    lo, hi = env['lo'], env['hi']
    vs_handler = env.get('vs_handler')
    s = dict.fromkeys(('mstatus', 'vsstatus', 'hstatus', 'vsatp', 'hgatp', 'hedeleg', 'medeleg', 'hcounteren', 'scounteren',
                       'mcounteren'), 0)
    hits, problems = {}, []
    virt, priv = False, 3
    n = 0                               # guest instructions so far
    guest = []                          # the last three: (event, exited, facts)
    since_entry, was_guest = 0, False
    paging = {}                         # guest's own paging changes waiting for an access that depends on them
    hyp = {}                            # hypervisor's changes waiting for a guest instruction that depends on them
    at_exit = None                      # state when the guest was left
    new_hyp = set()                     # changed in the latest exit
    exit_page = None                    # page of the latest exit if that was a guest page fault
    at_access = None                    # state at the last guest access; no hfence.gvma since then?
    gvma = False
    hgatp_open = False                  # hgatp changed, no guest access yet
    readback = {}                       # status registers written right before an exit
    left_dirty = None
    in_body = False
    csr_since_lr = None                 # has a control register been written since the last lr?

    def hit(pair, first):
        hits.setdefault(pair, []).append(n - first)

    def depends(e, user, va, field, old):
        a = model.outcome(s, e, user, va)
        return a is not None and a != model.outcome(with_old(s, **{field: old}), e, user, va)

    for i, e in enumerate(evs):
        if e.cause is None and e.priv != priv:
            problems.append(f'privilege {priv} expected at {e.pc:#x}, log has {e.priv}')
            priv = e.priv
        in_guest, user = virt and priv < 3, priv == 0
        body = any(lo <= e.pc - d < hi for d in (0, env['delta'], env['hdelta']))
        nxt = evs[i + 1] if i + 1 < len(evs) else None
        by = None                       # who handles this trap
        if e.cause is not None:
            if nxt is None or nxt.priv is None:
                break
            by = 'M' if nxt.priv == 3 else 'guest' if nxt.pc == vs_handler else 'HS'
        written = {k for k, _ in e.writes} if is_csr(e.enc) else set()

        if body and not in_body:        # forget what the fixed start of every test did
            in_body, guest, at_access, exit_page, hgatp_open = True, [], None, None, False
            for x in (paging, hyp, readback, hits):
                x.clear()

        if in_guest:
            n += 1
            exited = e.cause is not None and by != 'guest'
            if not was_guest:           # first instruction after entering the guest
                since_entry, new_hyp = 0, set()
                if at_exit is not None:
                    for f in BY_HYP:
                        if get(s, f) != get(at_exit, f):
                            hyp[f] = (get(at_exit, f), n)
                            new_hyp.add(f)
                    for f in PAGING:
                        if get(s, f) != get(at_exit, f):
                            paging.pop(f, None)
                    for c in list(readback):
                        if c in left_dirty:
                            del readback[c]
                    hgatp_open = hgatp_open or 'hgatp' in new_hyp
            since_entry += 1
            kind = access(e.enc)
            va = None
            if kind:
                va = e.mem if e.cause is None else e.tval if e.cause in (13, 15, 21, 23) else None
                if va is None and e.cause == 2 and is_fp_mem(e.enc):
                    va = 0              # trapped before the address mattered
                if va is None and is_atomic(e.enc) and e.enc >> 27 == 3 and e.cause is None and guest:
                    va = guest[-1][2]['va']        # a failed sc shows no address; it follows its lr
            o = model.outcome(s, e, user, va)
            if o is not None and (o[0], o[2]) != (e.cause, by):
                problems.append(f'{e.name} at {e.pc:#x} va {va and hex(va)}: predicted {o}, log has {(e.cause, by)}')
            device = o is not None and o[1] == 'pg_dev'
            prev, prev_exited, prev_facts = guest[-1] if guest else (None, False, {})
            fp = is_fp(e.enc)

            if body:
                # ---- directly after the previous guest instruction
                if prev is not None:
                    if prev_facts['fp_setting'] and fp:
                        old = prev_facts['fp_setting']
                        uses_rm = e.enc & 0x7f in (0x43, 0x47, 0x4b, 0x4f, 0x53) and e.enc >> 12 & 7 == 7
                        if any(depends(e, user, va, f, v) if f == 'vFS' else uses_rm and o and o[0] is None for f, v in old.items()):
                            hit(2, n - 1)
                    if exited and prev.cause is None:
                        if is_fp(prev.enc) and (prev.freg or prev.writes or is_slow(prev.enc)):
                            hit(7, n - 1)
                        if prev_facts['device'] and access(prev.enc) == 'w':
                            hit(31, n - 1)
                        if prev.enc == SRET:
                            hit(28, n - 1)
                    if e.enc == EBREAK:
                        if prev.cause is None and is_slow(prev.enc):
                            hit(9, n - 1)
                        if prev_facts['status']:
                            hit(13, n - 1)
                        if prev.cause is None and prev.enc == SRET:
                            hit(20, n - 1)
                    if is_amo(e.enc) and prev_facts['written']:
                        hit(17, n - 1)
                    if is_amo_sc(e.enc) and not is_amo(e.enc) and csr_since_lr:
                        hit(17, csr_since_lr)
                    if e.cause in GPF and prev_facts['status']:
                        hit(33, n - 1)
                    if e.enc == SRET and e.cause is None and prev_facts['SPP changed']:
                        hit(37, n - 1)
                    if e.cause is None and prev.cause is None and is_fp(e.enc) != is_fp(prev.enc) \
                            and (is_fp(e.enc) and is_bitmanip(prev) or is_bitmanip(e) and is_fp(prev.enc)) \
                            and x_result(prev) in x_sources(e):
                        hit(26, n - 1)
                    if fp and user and prev.enc == SRET and prev.cause is None:
                        hit(32, n - 1)
                if e.enc == SRET and e.cause is None and not s['vsstatus'] & SPP and prev is not None \
                        and prev.cause is None and is_slow(prev.enc):
                    hit(32, n - 1)
                # ---- within the previous two
                if written and e.cause is None:
                    for k, (p, _, f) in enumerate(reversed(guest[-2:]), 1):
                        if f['device']:
                            hit(3, n - k)
                            break
                if len(guest) >= 1:
                    self_atomic = is_amo_sc(e.enc)
                    for k, (p, _, f) in enumerate(reversed(guest[-2:]), 1):
                        made = writes_x(p)
                        if not made:
                            continue
                        if self_atomic and made == rs2(e.enc) or not self_atomic and made in x_sources(e):
                            if (x_result(p) == made if self_atomic else is_amo_sc(p.enc)):
                                hit(19, n - k)
                                break
                        if k == 1 and (self_atomic and made == rs2(e.enc) or not self_atomic and x_sources(e) == {made}):
                            break       # overwritten in between
                # ---- on its own
                if fp and e.cause in GPF:
                    hit(18, n)
                if fp and device:
                    hit(30, n)
                if e.cause in GPF and model.page.get(e.tval >> 12) == 'pg_dev' and model.vmap.get(s['vsatp'] & (1 << 44) - 1) == 1:
                    hit(27, n)
                # ---- first instructions after VM entry
                if since_entry == 1:
                    if e.enc == EBREAK and n > 1:
                        hit(6, n)
                    if any(depends(e, user, va, f, hyp[f][0]) for f in new_hyp & {'hgatp', 'hedeleg', 'VTVM', 'VTSR'}):
                        hit(4, n)
                if since_entry <= 2 and e.cause in GPF and exit_page not in (None, e.tval >> 12):
                    hit(10, n - since_entry + 1)
                # ---- first instruction that depends on something the hypervisor changed
                csr = e.enc >> 20 if is_csr(e.enc) else None
                for pair, fields, relevant in ((22, ('vFS', 'sFS'), fp), (36, ('hedeleg',), e.enc == EBREAK),
                                               (38, ('VTSR',), e.enc == SRET), (39, ('VTVM',), csr == 0x180),
                                               (39, ('hcounteren',), csr in (0xc00, 0xc02))):
                    if relevant:
                        dep = [f for f in fields if f in hyp and depends(e, user, va, f, hyp[f][0])]
                        if dep:
                            hit(pair, hyp[dep[0]][1])
                        for f in fields if pair == 22 else dep:
                            hyp.pop(f, None)
                # ---- memory accesses
                if kind and o is not None and o[0] != 2:
                    if hgatp_open and 'hgatp' in hyp:
                        if depends(e, user, va, 'hgatp', hyp['hgatp'][0]):
                            hit(16, hyp['hgatp'][1])
                    if at_access is not None and not gvma and get(s, 'hgatp') != get(at_access, 'hgatp'):
                        old = {f: get(at_access, f) for f in PAGING}
                        if any(get(s, f) != v for f, v in old.items()) and o != model.outcome(with_old(s, **old), e, user, va) \
                                and depends(e, user, va, 'hgatp', get(at_access, 'hgatp')):
                            hit(15, n)
                    for f, c in list(paging.items()):
                        if c['exited'] and c['reentered']:
                            if depends(e, user, va, f, c['old']):
                                hit(5, c['n'])
                            c['exited'] = False         # only the first access after re-entry
                    dep = [f for f in paging if depends(e, user, va, f, paging[f]['old'])]
                    seen = set()
                    for f in dep:
                        c = paging.pop(f)
                        found = set()
                        if e.cause in GPF:
                            found.add(1)
                        if fp and f != 'vsatp':
                            found.add(8)
                        if model.page.get(va >> 12) == 'pg_dev':
                            found.add(21)
                        if is_amo_sc(e.enc) and (f == 'SUM' or f == 'vsatp' and c['fenced']):
                            found.add(40)
                        if f != 'vsatp' and c['n'] == n - 2 and prev_facts['written']:
                            found.add(14)
                        for pair in found - seen:
                            hit(pair, c['n'])
                        seen |= found
            if kind and o is not None and o[0] != 2:
                at_access, gvma, hgatp_open = dict(s), False, False

            # a status register written right before an exit is read back
            if is_csr(e.enc) and e.cause is None and rd(e.enc):
                c = {0x100: 'vsstatus', 0x141: 'vsepc', 0x142: 'vscause', 0x143: 'vstval'}.get(e.enc >> 20)
                if c in readback:
                    hit(12, readback.pop(c))
            for c in written:
                readback.pop(c, None)
            if e.cause is not None and by == 'guest':
                for c in ('vsepc', 'vscause', 'vstval'):
                    readback.pop(c, None)

            if is_atomic(e.enc):
                csr_since_lr = 0 if is_lr(e.enc) and e.cause is None else None
            elif written and csr_since_lr is not None:
                csr_since_lr = n

            # what this instruction means for the next ones
            facts = {'va': va, 'device': device and e.cause is None, 'written': bool(written) and e.cause is None,
                     'status': bool(written & STATUS), 'fp_setting': {}, 'SPP changed': False}
            new = dict(e.writes) if is_csr(e.enc) else {}
            if 'vsstatus' in new:
                if bool(new['vsstatus'] & FS) != bool(s['vsstatus'] & FS):
                    facts['fp_setting']['vFS'] = bool(s['vsstatus'] & FS)
                facts['SPP changed'] = bool((new['vsstatus'] ^ s['vsstatus']) & SPP)
            if 'frm' in new and new['frm'] != s.get('frm', 0):
                facts['fp_setting']['frm'] = s.get('frm', 0)
            if exited:
                for c in paging.values():
                    c['exited'] = c['exited'] or c['n'] == n - 1
                if prev is not None and prev_facts['status']:
                    readback.update({k: n - 1 for k, _ in prev.writes if k in STATUS})
                exit_page = e.tval >> 12 if e.cause in GPF else None
            if e.cause is None and is_sfence(e.enc):
                for c in paging.values():
                    c['fenced'] = True
            after = {**s, **{k: v for k, v in new.items() if k in s}}
            for f in PAGING:
                if get(after, f) != get(s, f):
                    paging[f] = {'old': get(s, f), 'n': n, 'fenced': False, 'exited': False, 'reentered': False}
            if trace is not None and body:
                facts['taken'] = nxt is not None and nxt.pc != e.pc + 4
                trace.append((n, kinds_of(e, exited, since_entry, facts, {f for f in PAGING if get(after, f) != get(s, f)}, new_hyp)))
            guest = (guest + [(e, exited, facts)])[-3:]
            if exited:
                left_dirty = set()
        else:
            if was_guest:
                at_exit = dict(s)
                for c in paging.values():
                    c['reentered'] = True           # true by the time the guest runs again
            if left_dirty is not None and body:
                left_dirty |= written               # the hypervisor wrote a guest register itself
            if e.cause is None and e.enc & 0xfe007fff == 0x62000073:
                gvma = True

        # ---- follow the registers and the privilege level
        was_guest = in_guest
        if e.cause is None:
            if is_csr(e.enc) and rd(e.enc) and e.x is not None:         # a read: compare with the model
                c = {0x300: 'mstatus', 0x600: 'hstatus', 0x200: 'vsstatus', 0x100: 'vsstatus' if virt else None}.get(e.enc >> 20)
                care = {'mstatus': MPP | MPV | FS | MXR, 'hstatus': SPV | VTVM | VTSR, 'vsstatus': SPP | SUM | MXR | FS}
                if c and n and (e.x ^ s[c]) & care[c]:
                    problems.append(f'{c} read at {e.pc:#x} gives {e.x:#x}, model has {s[c]:#x}')
                if c:
                    s[c] = e.x
            before = dict(s) if e.enc in (SRET, 0x30200073) else s
            for k, v in e.writes:
                if k in s or k == 'frm':
                    s[k] = v
            if e.enc == 0x30200073:
                priv = (before['mstatus'] & MPP) >> 11
                virt = bool(before['mstatus'] & MPV) and priv < 3
            elif e.enc == SRET:
                if virt:
                    priv = 1 if before['vsstatus'] & SPP else 0
                else:
                    priv, virt = 1 if before['mstatus'] & SPP else 0, bool(before['hstatus'] & SPV)
        else:
            if by == 'M':
                s['mstatus'] = s['mstatus'] & ~(MPP | MPV) | priv << 11 | (MPV if virt else 0)
                priv, virt = 3, False
            elif by == 'guest':
                s['vsstatus'] = s['vsstatus'] & ~SPP | (SPP if priv else 0)
                priv = 1
            else:
                s['mstatus'] = s['mstatus'] & ~SPP | (SPP if priv else 0)
                s['hstatus'] = s['hstatus'] & ~SPV | (SPV if virt else 0)
                priv, virt = 1, False
    return hits, problems
