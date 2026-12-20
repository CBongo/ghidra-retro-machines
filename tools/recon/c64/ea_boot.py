"""Recover the boot image of an early EA C64 disk from any build of its EA2 loader.  Bead grm-xmd8.

Usage:
  python -I tools/recon/c64/ea_boot.py <image.d64> [<out.prg>]
      print the loader build's parameters, the checksum verdict and the image's entry; with
      <out.prg>, write the decrypted image (load address first)

The reference model for EaBootImage.  Every value is read from the loader (EA2.PRG at $C000), so
there is no per-game table:
  - the bytecode interpreter's constants and op order (ea_vm.params: Seven Cities of Gold's build
    permutes ops 2/3/6 and uses address XOR $CE41, immediate XOR $8B, where ACS has $292D/$6B);
  - the native key step (INC v1; LDA v1; CMP v2; BEQ; RTS; LDA #wrap; STA v1; INC v2; ...) and the
    rotating sum (LDY #0; TYA; ASL; ADC ($2C),Y; ...), found by shape; their variables are
    $C6BF/$C6C0 in ACS, $C639/$C63A in Seven Cities;
  - the loader's self-patches of the key step (DEC opcode, wrap value), found as bytecode stores;
  - the key-setup block (the first `LD# ; ST $2C` run that calls the sum), interpreted to get the
    two keys and the stream start ($0800 in ACS, $2000 in Seven Cities);
  - the entry: `LD $C004; JSR x; LD $C005; JSR x; JMPML j` decrements j's JMP operand by both, so
    entry = word(j+1) - ($C004) - ($C005).
A crack that replaced the sums with loads of a literal key (Racing Destruction Set) runs through
the same interpreter.  Image sectors are read from track 1 sector 0, 20 per track.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d64  # noqa: E402
import ea_vm  # noqa: E402

KEY_STEP = re.compile(rb"[\xEE\xCE](..)\xAD\1\xCD(..)\xF0\x01\x60\xA9(.)\x8D\1\xEE\2\xAD\2\x60", re.S)
ROT_SUM = re.compile(rb"\xA0\x00\x98\x0A\x71\x2C\xC4\x2E\xD0\x08\xC6\x2F\x10\x04\xAD(..)\x60\x8D\1", re.S)
ORG = 0xC000


def w(b, at=0):
    return b[at] | b[at + 1] << 8


class Loader:
    def __init__(self, prg):
        if w(prg) != ORG:
            raise ValueError("not a PRG at $C000")
        self.mem = bytearray(0x10000)
        self.mem[ORG:ORG + len(prg) - 2] = prg[2:]
        self.size = len(prg) - 2
        self.ops, self.axor, self.ixor = ea_vm.params(prg)
        self.code = {v[0]: k for k, v in self.ops.items()}
        body = bytes(prg[2:])
        k = KEY_STEP.search(body)
        r = ROT_SUM.search(body)
        if not k or not r:
            raise ValueError("no key step / rotating sum of the known shape")
        self.key_step = ORG + k.start()
        self.v1, self.v2 = w(k.group(1)), w(k.group(2))
        self.rot_sum = ORG + r.start()

    def enc_addr(self, a):
        return bytes([(a ^ self.axor) & 0xFF, (a ^ self.axor) >> 8])

    def find(self, *parts, start=ORG):
        """Address of the first bytecode run matching parts: (op, operand-or-None) pairs."""
        pat = b""
        for op, val in parts:
            pat += re.escape(bytes([self.code[op]]))
            n = self.ops[self.code[op]][1]
            if val is None:
                pat += b"." * n
            elif n == 1:
                pat += re.escape(bytes([val ^ self.ixor]))
            else:
                pat += re.escape(self.enc_addr(val))
        m = re.compile(pat, re.S).search(bytes(self.mem[start:ORG + self.size]))
        return None if m is None else start + m.start()

    def imm(self, at):
        return self.mem[at + 1] ^ self.ixor

    def patches(self):
        """Apply the loader's own stores into its key step: the DEC opcode and the wrap value."""
        done = []
        for target in (self.key_step, self.key_step + 0x0D):
            at = self.find(("LD#", None), ("ST", target))
            if at is not None:
                self.mem[target] = self.imm(at)
                done.append((target, self.mem[target]))
        return done

    def run_key_setup(self):
        start = None
        at = ORG
        while True:
            at = self.find(("LD#", None), ("ST", 0x2C), start=at)
            if at is None:
                break
            if self.find(("JSRML", self.rot_sum), start=at) not in (None,) and \
                    self.find(("JSRML", self.rot_sum), start=at) - at < 0x20:
                start = at
                break
            at += 1
        if start is None:
            # A crack with no sums: the setup is the run that ends in the key step's call.
            start = self.find(("LD#", None), ("ST", 0x2C), ("LD#", None), ("ST", 0x2D),
                              ("JSRML", self.key_step))
        if start is None:
            raise ValueError("no key-setup block found")
        a = 0
        pc = start
        for _ in range(64):
            op = self.mem[pc]
            name, n = self.ops.get(op, ("??", 0))
            arg = self.mem[pc + 1] ^ self.ixor if n == 1 else (w(self.mem, pc + 1) ^ self.axor)
            pc += 1 + n
            if name == "LD#":
                a = arg
            elif name == "LD":
                a = self.mem[arg]
            elif name == "ST":
                self.mem[arg] = a
            elif name == "AND#":
                a &= arg
            elif name == "ADC":
                a = (a + self.mem[arg]) & 0xFF
            elif name == "JSRML" and arg == self.rot_sum:
                a = rot_sum(self.mem, w(self.mem, 0x2C), self.mem[0x2F] << 8 | self.mem[0x2E])
                self.mem[self.v2] = a
            elif name == "JSRML" and arg == self.key_step:
                return self.mem[self.v1], self.mem[self.v2], w(self.mem, 0x2C), start
            elif name == "JSRML":
                pass
            else:
                raise ValueError("op %s at $%04X not modelled" % (name, pc - 1 - n))
        raise ValueError("key setup did not reach the key step")

    def entry(self):
        at = self.find(("LD", ORG + 4), ("JSR", None), ("LD", ORG + 5), ("JSR", None), ("JMPML", None))
        if at is None:
            return None
        j = w(self.mem, at + 13) ^ self.axor
        return (w(self.mem, j + 1) - self.mem[ORG + 4] - self.mem[ORG + 5]) & 0xFFFF


def rot_sum(mem, start, count):
    a = 0
    for i in range(count):
        c = a >> 7
        a = ((a << 1) & 0xFF) + mem[start + i] + c
        a &= 0xFF
    return a


def decrypt(raw, load, stream, v1, v2, wrap):
    out = bytearray(raw)
    a = stream
    end = load + len(out)
    while a < end:
        v1 = (v1 - 1) & 0xFF
        if v1 == v2:
            v1 = wrap
            v2 = (v2 + 1) & 0xFF
            key = v2
        else:
            key = v1
        for _ in range(4):
            for _ in range(2):
                if load <= a < end:
                    out[a - load] ^= key
                a += 1
            key = ((a >> 8) & 0xFF) ^ 0x7F
        if key == 0:
            break
    return out


def recover(img):
    prg = None
    for e in d64.directory(img):
        data = d64.file_bytes(img, e)
        if len(data) in (2562, 2564) and w(data) == ORG:
            prg = data
    if prg is None:
        raise ValueError("no EA2 loader (2562/2564-byte PRG at $C000) in the directory")
    ld = Loader(prg)
    patched = ld.patches()
    if ld.mem[ld.key_step] != 0xCE:
        raise ValueError("key step is not DEC after the loader's patches")
    v1, v2, stream, setup = ld.run_key_setup()
    sp, ep, ck = ld.mem[ORG + 3], ld.mem[ORG + 4], ld.mem[ORG + 5]
    raw = b""
    t, s = 1, 0
    for _ in range(ep - sp):
        raw += d64.sector(img, t, s)
        s += 1
        if s == 20:
            s, t = 0, t + 1
    out = decrypt(raw, sp << 8, stream, v1, v2, ld.mem[ld.key_step + 0x0D])
    info = {
        "ops": " ".join("%02X=%s" % (k, v[0]) for k, v in sorted(ld.ops.items())
                        if ea_vm.OPS.get(k) != v) or "as ACS",
        "xor": "address $%04X, immediate $%02X" % (ld.axor, ld.ixor),
        "key step": "$%04X (v1 $%04X, v2 $%04X), sum $%04X" % (ld.key_step, ld.v1, ld.v2, ld.rot_sum),
        "patches": " ".join("$%04X<-$%02X" % p for p in patched) or "none",
        "key setup": "$%04X: keys $%02X/$%02X, stream from $%04X" % (setup, v1, v2, stream),
        "pages": "$%02X-$%02X" % (sp, ep),
        "checksum": "$%02X, header $%02X %s" % (sum(out) & 0xFF, ck, "OK" if sum(out) & 0xFF == ck else "MISMATCH"),
    }
    e = ld.entry()
    info["entry"] = "unknown" if e is None else "$%04X" % e
    return bytes([0, sp]) + bytes(out), info


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    prg, info = recover(open(sys.argv[1], "rb").read())
    for k, v in info.items():
        print("%-10s %s" % (k, v))
    if len(sys.argv) == 3:
        open(sys.argv[2], "wb").write(prg)


if __name__ == "__main__":
    main()
