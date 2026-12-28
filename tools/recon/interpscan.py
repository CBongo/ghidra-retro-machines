#!/usr/bin/env python3
"""Survey 6502 (NES) ROMs for embedded bytecode interpreters and their native-call opcodes.

Usage:
  python -I tools/recon/interpscan.py [--jobs N] [--all] [--tsv OUT] <rom.nes | dir>...
  python -I tools/recon/interpscan.py [-v] --row <row-id>...
  With no path: every .nes in GRM_ROM_DIR (`;`-separated), one per PRG hash.

Written for grm-ljnv (Romance of the Three Kingdoms II, row rtk2: interpreter E517, opcode E9).

Step 1, the dispatch: from every LDA (p),Y / LDA (p,X) the byte read is followed through
registers, memory, the stack and calls until it selects the target of a jump: JMP (q), the RTS
trick, a JMP in RAM, or a table inline after a JSR. A fetch routine is followed into its callers.
Step 2, the handlers: each table entry is run the same way, noting what it does to p:
  native  jumps to an address it read from the stream
  goto    loads p from the stream          save     copies p elsewhere (call, repeat start)
  load    loads p from somewhere else      adv      advances p
  resume  jumps through p: the 6502 code after an inline stream goes on
A dispatch is an INTERPRETER when p advances and a handler does goto, native, resume, or save plus load.
Everything else (object state machines, single lookups) is counted, and listed with --all.

Heuristic: byte level, no emulator. Bank mapping is guessed from the mapper, so a table in a bank
switched in from fixed code is reported with no handlers. Not seen: compare chains (CMP / BEQ),
streams read with LDA abs,X, a fetched byte that is kept across more than MAXSTEP instructions.
A hit is a lead to read with dis6502.py; so is a "native" opcode.
"""
import argparse
import collections
import glob
import hashlib
import itertools
import multiprocessing
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rom6502  # noqa: E402

MAXSTEP = 60       # instructions followed after a fetch
MAXSTATES = 300    # instructions executed in all per fetch, over all paths
HSTEP, HSTATES = 160, 700    # the same per handler
BRANCH = {'BPL', 'BMI', 'BVC', 'BVS', 'BCC', 'BCS', 'BNE', 'BEQ'}
SIZE32 = {0, 7, 11, 34, 66, 13, 99}
SIZE16 = {1, 2, 71, 232, 180, 94}


class Rom:
    """PRG bytes with a guessed CPU view per code bank."""

    def __init__(self, path):
        d = open(path, 'rb').read()
        if d[:4] != b'NES\x1a':
            raise ValueError('not iNES')
        off = 16 + (512 if d[6] & 4 else 0)
        self.prg = d[off:off + d[4] * 0x4000]
        # old dumps carry junk in bytes 7-15
        self.mapper = d[6] >> 4 | (d[7] & 0xF0 if not any(d[12:16]) else 0)
        self.size = (0x8000 if self.mapper in SIZE32 else
                     0x4000 if self.mapper in SIZE16 else 0x2000)
        self.cache = {}
        self.callers = None

    def cpu(self, off):
        """The CPU address code at PRG offset `off` most likely runs at."""
        n = len(self.prg)
        if n <= 0x4000:
            return 0xC000 + off
        if self.size == 0x8000:
            return 0x8000 + off % 0x8000
        if off >= n - 0x4000:
            return 0xC000 + off - (n - 0x4000)
        return 0x8000 + off % 0x4000

    def off(self, addr, home):
        """PRG offset of CPU address `addr` seen from code at offset `home`, or None."""
        n = len(self.prg)
        if addr < 0x8000 or addr > 0xFFFF:
            return None
        if n <= 0x4000:
            return addr % 0x4000 % n
        if self.size == 0x8000:
            return home // 0x8000 * 0x8000 + addr - 0x8000
        if addr >= 0xC000:
            return n - 0x4000 + addr - 0xC000
        if home >= n - 0x4000:
            return addr - 0x8000 if n == 0x8000 else None
        return home // 0x4000 * 0x4000 + addr - 0x8000

    def ins(self, off):
        if off not in self.cache:
            self.cache[off] = rom6502.decode(self.prg, off)
        return self.cache[off]

    def callers_of(self, off):
        """PRG offsets of the JSRs that reach `off`, by raw byte match."""
        if self.callers is None:
            self.callers = collections.defaultdict(list)
            p = self.prg
            i = p.find(b'\x20')
            while 0 <= i < len(p) - 2:
                t = self.off(p[i + 1] | p[i + 2] << 8, i)
                if t is not None:
                    self.callers[t].append(i)
                i = p.find(b'\x20', i + 1)
        return self.callers.get(off, ())


# Values: None unknown; ('F', k) the fetched byte, k added since; ('T', addr) a byte of the table
# at addr chosen by the fetched byte; ('R', off) a return address byte (inline table base);
# ('RF', off) that plus the fetched byte; ('S',) a further stream byte; ('P',) a byte of p.
def is_(v, kind):
    return v is not None and v[0] == kind


class Run:
    """Follows one fetch (handler=False) or one handler (handler=True) over all paths."""

    def __init__(self, rom, ptr, handler, fetch):
        self.rom, self.ptr, self.handler, self.fetch = rom, ptr, handler, fetch
        self.hits, self.events, self.seen, self.native = [], set(), set(), set()

    def go(self, start, a=None, x=None, y=None):
        maxstep, budget = (HSTEP, HSTATES) if self.handler else (MAXSTEP, MAXSTATES)
        work = [(start, a, x, y, {}, (), (), 0, frozenset())]
        while work and budget > 0:
            budget -= 1
            st = work.pop()
            if st[7] < maxstep:
                self.step(st, work)

    def dispatch(self, how, at, lo, hi, adv):
        self.hits.append((how, at, lo[1], hi[1], len(lo) > 2, 'adv' in adv))

    def step(self, st, work):
        off, a, x, y, mem, stack, calls, n, fl = st
        rom, p = self.rom, self.ptr
        ins = rom.ins(off)
        if ins is None:
            return
        key = (off, a, x, y, stack[-2:], calls, tuple(sorted(mem.items())))
        if key in self.seen:
            return
        self.seen.add(key)
        mn, mode, ln, _ = ins
        v = rom6502.operand(ins)
        nxt = off + ln
        if self.handler and off == self.fetch and n and not calls:
            self.events.add('loop')
            return
        if mn in BRANCH:
            t = nxt + (v - 256 if v > 127 else v)
            work.append((t, a, x, y, mem, stack, calls, n + 1, fl))
            work.append((nxt, a, x, y, mem, stack, calls, n + 1, fl))
            return
        if mn == 'BRK' or mn == 'RTI':
            return
        if mn == 'JMP':
            if mode == 'ind':
                lo, hi = mem.get(v), mem.get(v + 1)
                if self.handler and v == p:
                    self.events.add('resume')
                else:
                    self.jump('jmp()', off, lo, hi, fl)
                return
            if v < 0x800:
                self.jump('ramjmp', off, mem.get(v + 1), mem.get(v + 2), fl)
                return
            t = rom.off(v, off)
            if t is not None:
                work.append((t, a, x, y, mem, stack, calls, n + 1, fl))
            return
        if mn == 'JSR':
            if v < 0x800:
                self.jump('ramjsr', off, mem.get(v + 1), mem.get(v + 2), fl)
                t = None
            else:
                t = rom.off(v, off)
            if t is not None and len(calls) < 4:
                r = ('R', nxt)
                work.append((t, a, x, y, mem, stack + (r, r), calls + (nxt,), n + 1, fl))
            else:
                work.append((nxt, None, None, None, mem, stack, calls, n + 1, fl))
            return
        if mn == 'RTS':
            if len(stack) >= 2 and not (is_(stack[-1], 'R') and is_(stack[-2], 'R')):
                self.jump('rts', off, stack[-1], stack[-2], fl)
                return
            if calls:
                work.append((calls[-1], a, x, y, mem, stack[:-2], calls[:-1], n + 1, fl))
            elif not self.handler and (is_(a, 'F') or is_(x, 'F') or is_(y, 'F')):
                self.events.add(('fetchret', 'adv' in fl, a, x, y))
            return
        # plain instructions
        zp = mode in ('zp', 'zpx', 'zpy')
        cell = v if mode in ('zp', 'abs', 'zpx', 'zpy') else None
        val = None
        if mode in ('zp', 'abs'):
            val = mem.get(v)
            if val is None and self.handler and v in (p, p + 1):
                val = ('P',)
        elif mode in ('abx', 'aby', 'zpx', 'zpy'):
            idx = x if mode in ('abx', 'zpx') else y
            if is_(idx, 'F') and mode in ('abx', 'aby'):
                val = ('T', v + idx[1])
        elif mode in ('izx', 'izy'):
            base = mem.get(v)
            if v == p:
                val = ('S', off) if self.handler else None
            elif mode == 'izy' and is_(base, 'R') and is_(y, 'F'):
                val = ('T', base[1] + y[1] - 1, 'inline')
            elif mode == 'izy' and is_(base, 'RF'):
                val = ('T', base[1], 'inline')
        if mn == 'LDA':
            a = val
        elif mn == 'LDX':
            x = val
        elif mn == 'LDY':
            y = val
        elif mn in ('TAX', 'TAY', 'TXA', 'TYA', 'TSX', 'TXS'):
            if mn == 'TAX':
                x = a
            elif mn == 'TAY':
                y = a
            elif mn == 'TXA':
                a = x
            elif mn == 'TYA':
                a = y
            elif mn == 'TSX':
                x = None
            elif len(stack):
                return   # the stack is replaced
        elif mn == 'PHA':
            stack = stack + (a,)
            if is_(a, 'P'):
                self.events.add('save')
        elif mn == 'PHP':
            stack = stack + (None,)
        elif mn == 'PLA':
            if not stack and not self.handler:
                a = None
            else:
                a = stack[-1] if stack else None
                stack = stack[:-1]
                if is_(a, 'R') and calls and len(stack) % 2 == 1:
                    calls = calls[:-1]
        elif mn == 'PLP':
            stack = stack[:-1]
        elif mn in ('ADC', 'SBC', 'AND', 'ORA', 'EOR'):
            if mn == 'ADC' and {(a or ' ')[0], (val or ' ')[0]} == {'F', 'R'}:
                a = ('RF', (a if a[0] == 'R' else val)[1])
            elif is_(val, 'P') or is_(a, 'P'):
                a = ('P',)
            elif a is None and is_(val, 'F'):
                a = val
        elif mn in ('INX', 'INY', 'DEX', 'DEY'):
            d = 1 if mn[0] == 'I' else -1
            r = x if mn[2] == 'X' else y
            if is_(r, 'F'):
                r = ('F', r[1] + d)
            elif mn == 'INY':
                fl = fl | {'adv'}
            if mn[2] == 'X':
                x = r
            else:
                y = r
        elif mn in ('INC', 'DEC') and zp and cell == p:
            fl = fl | {'adv'}
            self.events.add('adv')
        elif mn in ('STA', 'STX', 'STY') and cell is not None:
            sv = a if mn == 'STA' else x if mn == 'STX' else y
            if zp and cell in (p, p + 1):
                fl = fl | {'adv'}
                self.events.add('goto' if is_(sv, 'S') else 'adv' if is_(sv, 'P') else 'load')
            elif is_(sv, 'P'):
                self.events.add('save')
            if mode in ('zp', 'abs') or sv is not None:
                mem = dict(mem)
                if sv is None:
                    mem.pop(cell, None)
                else:
                    mem[cell] = sv
        if not self.handler and not (a or x or y or mem or any(
                s is not None and s[0] != 'R' for s in stack)):
            return   # nothing left to follow
        work.append((nxt, a, x, y, mem, stack, calls, n + 1, fl))

    def jump(self, how, at, lo, hi, fl):
        if is_(lo, 'T') and is_(hi, 'T'):
            self.dispatch(how, at, lo, hi, fl)
        elif self.handler and is_(lo, 'S') and is_(hi, 'S'):
            self.events.add('native')
            self.native.add((at, lo[1], hi[1]))


def reads_as_code(rom, off):
    """Whether the first three instructions at `off` decode, none of them a BRK."""
    for _ in range(3):
        ins = rom.ins(off)
        if ins is None or ins[0] == 'BRK':
            return False
        if ins[0] in rom6502.TERM:
            return True
        off += ins[2]
    return True


def entries(rom, hit, limit=256):
    """Handler offsets of a dispatch, in slot order, while they look like code."""
    how, at, lo, hi, inline, _ = hit
    if inline:
        at = lo   # the table is beside its JSR, in the caller's bank
        lo_o, hi_o = lo, hi
    else:
        lo_o, hi_o = rom.off(lo, at), rom.off(hi, at)
    if lo_o is None or hi_o is None or lo_o == hi_o:
        return []
    step = 2 if abs(hi - lo) == 1 else 1
    if step == 1:
        limit = min(limit, abs(hi - lo))
    out, bad = [], 0
    first = 1 << 32
    for i in range(limit):
        a, b = lo_o + i * step, hi_o + i * step
        if max(a, b) >= len(rom.prg) or min(a, b) < 0 or (step == 2 and a >= first > lo_o):
            break
        t = rom.off(rom.prg[a] | rom.prg[b] << 8, at)
        if t is not None and how == 'rts':
            t += 1
        ok = t is not None and reads_as_code(rom, t)
        if not ok:
            bad += 1
            if step == 2 and i > 1 or bad > 3 and step == 1 and i < 8:
                break
            out.append(None)
            continue
        if t >= lo_o:
            first = min(first, t)
        out.append(t)
    while out and out[-1] is None:
        out.pop()
    return out


def scan(path, keep_all=False):
    rom = Rom(path)
    prg = rom.prg
    found = {}
    todo = [(i, prg[i + 1]) for i in range(len(prg) - 2) if prg[i] in (0xB1, 0xA1)]
    for off, ptr in todo:
        run = Run(rom, ptr, False, off)
        run.go(off + 2, ('F', 0))
        hits = list(run.hits)
        ret = [e for e in run.events if isinstance(e, tuple)]
        if ret:   # a fetch routine: go on in its callers
            for entry in range(off, max(off - 24, -1), -1):
                cs = rom.callers_of(entry)
                for c, (_, adv, a, x, y) in itertools.product(cs[:60], ret[:4]):
                    sub = Run(rom, ptr, False, off)
                    sub.go(c + 3, a, x, y)
                    hits += [h[:5] + (h[5] or adv,) for h in sub.hits]
        for h in hits:
            k = (h[1], h[2])
            if k not in found or h[5] and not found[k][0][5]:
                found[k] = (h, off, ptr)
    out = []
    for h, off, ptr in found.values():
        ent = entries(rom, h)
        ops = collections.defaultdict(list)
        jumps = set()
        for i, t in enumerate(ent):
            if t is None:
                continue
            run = Run(rom, ptr, True, off)
            run.go(t)
            jumps |= run.native
            for e in run.events:
                ops[e].append(i)
        adv = h[5] or len(ops['adv']) * 2 > len(ent) > 0
        strong = bool(ops['goto'] or ops['native'] or ops['resume'] or (ops['save'] and ops['load']))
        kind = 'INTERPRETER' if adv and strong and len(ent) > 2 else 'other'
        if kind == 'other' and not keep_all:
            continue
        out.append(dict(kind=kind, how=h[0] + ('/inline' if h[4] else ''), fetch=off, at=h[1],
                        ptr=ptr, lo=h[2], n=len(ent), ops={k: v for k, v in ops.items() if v},
                        cpu=(rom.cpu(off), rom.cpu(h[1])), ent=ent, jumps=sorted(jumps)))
    return dict(path=path, mapper=rom.mapper, dispatches=len(found), hits=out)


def work(job):
    path, keep = job
    try:
        return scan(path, keep)
    except Exception as e:  # one bad file must not stop a sweep; it is reported
        return dict(path=path, error=f'{type(e).__name__}: {e}', hits=[], dispatches=0)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('paths', nargs='*')
    ap.add_argument('--row', nargs='+', default=[])
    ap.add_argument('--jobs', type=int, default=8)
    ap.add_argument('--all', action='store_true', help='also list dispatches that do not qualify')
    ap.add_argument('--tsv', help='write one line per listed dispatch')
    ap.add_argument('-v', action='store_true', help='print the opcode numbers per class')
    o = ap.parse_args()
    paths = [rom6502.find_rom(r) for r in o.row]
    for p in o.paths or ([] if o.row else os.environ.get('GRM_ROM_DIR', '').split(';')):
        p = p.strip()
        paths += sorted(glob.glob(os.path.join(glob.escape(p), '*.nes'))) if os.path.isdir(p) \
            else [p] if p else []
    if not paths:
        sys.exit('no ROMs: give paths, --row, or set GRM_ROM_DIR')
    uniq, bad = {}, 0
    for p in paths:
        d = open(p, 'rb').read()
        if d[:4] != b'NES\x1a':
            bad += 1
            continue
        uniq.setdefault(hashlib.sha256(d[16:]).hexdigest(), p)
    jobs = [(p, o.all) for p in uniq.values()]
    if len(jobs) == 1:
        res = [work(jobs[0])]
    else:
        with multiprocessing.Pool(o.jobs) as pool:
            res = pool.map(work, jobs, chunksize=4)
    tsv = open(o.tsv, 'w', encoding='utf-8') if o.tsv else None
    titles, natives, resumes = set(), set(), set()
    for r in res:
        name = os.path.basename(r['path'])[:-4]
        if r.get('error'):
            print(f'ERROR {name}: {r["error"]}')
        good = [h for h in r['hits'] if h['kind'] == 'INTERPRETER']
        title = name.split(' (')[0].split(' [')[0]
        if good:
            titles.add(title)
        if any('native' in h['ops'] for h in good):
            natives.add(title)
        if any('resume' in h['ops'] for h in good):
            resumes.add(title)
        for h in r['hits']:
            c = ' '.join(f'{k}={len(v)}' for k, v in sorted(h['ops'].items()))
            line = (f'{name}\t{h["kind"]}\tmapper {r["mapper"]}\tfetch {h["fetch"]:05x}/'
                    f'{h["cpu"][0]:04x}\tjump {h["at"]:05x}/{h["cpu"][1]:04x}\t{h["how"]}\t'
                    f'ptr {h["ptr"]:02x}\tn={h["n"]}\t{c}')
            print(line)
            if tsv:
                tsv.write(line + '\n')
            if o.v:
                if h['jumps']:
                    print('    native jumps (PRG offset; low, high byte read at): ' +
                          ' '.join(f'{j:05x}({a:05x},{b:05x})' for j, a, b in h['jumps']))
                for k, v in sorted(h['ops'].items()):
                    print(f'    {k}: ' + ' '.join(f'{i:02x}' for i in v))
    if tsv:
        tsv.close()
    every = {os.path.basename(r['path'])[:-4].split(' (')[0].split(' [')[0] for r in res}
    print(f'{len(res)} ROMs ({bad} not iNES), {len(every)} titles, '
          f'{sum(r["dispatches"] for r in res)} dispatches on a fetched byte; titles with an '
          f'interpreter {len(titles)}, with a native call {len(natives)}, with resume '
          f'{len(resumes)}')
    print('native: ' + '; '.join(sorted(natives)))


if __name__ == '__main__':
    main()
