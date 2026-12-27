#!/usr/bin/env python3
"""Read the Apple IIgs type and call definitions of mrkite/regs (bead grm-1.10.52).

A library for gen_apple2_symbols.py, which writes machines/generated/apple2gs-calls.yaml and
apple2gs-toolbox-types.yaml from it. Source: https://github.com/mrkite/regs, iigs/*.txt,
BSD-2-Clause (Copyright (c) 2018, Sean Kasun).

The source declares enums, structs, unions, aliases (`WindowPtr = GrafPortPtr;`) and functions with
typed arguments and their call numbers. It is matched against 6502bench's list, whose sizes were
checked against real callers (grm-1.10.16): where the two differ in size, 6502bench's size stands and
the argument has no type.
"""
import re
from pathlib import Path

TOKEN = re.compile(r"\$[0-9a-fA-F]+|-?\d+|\w+|[{}()\[\]<>:;,=^]")
BASE = {"int8": ("byte", 1), "uint8": ("byte", 1), "int16": ("word", 2), "uint16": ("word", 2),
        "int32": ("dword", 4), "uint32": ("dword", 4)}

# Names whose definition says less than the name: strings, and code or data of no known type.
NAMED = {"Ptr": "undefined *", "Handle": "undefined **", "ProcPtr": "ToolProc *",
         "CStringPtr": "char *", "CStringHndl": "char **", "StringPtr": "PascalString255 *",
         "String255Ptr": "PascalString255 *", "String32Ptr": "PascalString255 *",
         "StringHandle": "PascalString255 **", "String255Hndl": "PascalString255 **",
         "String32Handle": "PascalString255 **"}
STRINGS = {"String", "String255", "Str255", "String32", "Str32"}

# A resource type and a resource's attributes are words: every call that takes one says so in
# 6502bench's list, and the source has them as longs.
NARROW = {"ResType": 2, "ResAttr": 2}

# One union in the source, two records in use: what the Event Manager fills in, and the longer one
# that TaskMaster does.
VARIANTS = {"EventRecord": ("EventRecord", 0), "WmTaskRec": ("EventRecord", 1)}

# Corrections to the source. A displacement in GetDirEntryGS is a word, and DInfoGS writes the
# device name to a result buffer, whose first word is its size (GS/OS Reference).
FIELDS = {("DirEntryRecGS", "displacement"): (None, ("name", "int16")),
          ("DInfoRecGS", "devName"): (None, ("name", "ResultBuf255Ptr")),
          ("NameRecGS", "pathanem"): ("pathname", None),
          ("ChangePathRecGS", "newPathanem"): ("newPathname", None)}

# The source has every pointer of a ProDOS 16 call as Ptr. These have a length byte first.
PRODOS_STRINGS = {"pathname", "new_pathname", "prefix", "dev_name", "vol_name"}

# Where another description of the Toolbox disagrees and neither is known to be right: a record stops
# before the field, and an argument keeps its size only.
DISPUTED_FIELDS = {"MenuRec": "firstItem", "PenState": "psPnSize", "TEColorTable": "pageBoundaryColor",
                   "TERecord": "ctlValue", "TEParamBlock": "maxHeight"}
DISPUTED_ARGUMENTS = {("SFPGetFile", "replyPtr"), ("GetFrameColor", "colorPtr"),
                      ("SetFontID", "fontID"), ("PPToPort", "srcLocPtr"), ("MenuKey", "barHandle"),
                      ("MenuSelect", "barHandle"), ("SFMultiGet2", "replyPtr"),
                      ("SFPMultiGet2", "replyPtr")}


class Unsized(Exception):
    """The size of a type is not known: an open array, or a name the source does not define."""


class Regs:
    """The definitions of a checkout, and the types the calls asked for (`emit`)."""

    def __init__(self, root):
        self.types = {}
        self.calls = {}
        self.wanted = {}
        self.used = set()
        for path in sorted((Path(root) / "iigs").glob("*.txt")):
            text = re.sub(r"(#|//).*", "", path.read_text(encoding="utf-8"))
            self.tokens = TOKEN.findall(text)
            self.pos = 0
            while self.pos < len(self.tokens):
                self.definition()

    # ---- parsing ----

    def take(self, expect=None):
        token = self.tokens[self.pos]
        if expect is not None and token != expect:
            raise SyntaxError(f"expected {expect}, found {self.tokens[self.pos - 5:self.pos + 5]}")
        self.pos += 1
        return token

    def peek(self):
        return self.tokens[self.pos]

    def definition(self):
        name = self.take()
        what = self.take()
        if what == "=":
            self.types[name] = ("alias", self.type())
            self.take(";")
        elif what == "enum":
            self.types[name] = self.enum()
        elif what in ("struct", "union"):
            self.types[name] = (what, self.fields())
        elif what == "(":
            args = []
            while self.peek() != ")":
                arg = self.take()
                self.take(":")
                args.append((arg, self.type()))
                if self.peek() == ",":
                    self.take()
            self.take(")")
            result = None
            if self.peek() == ":":
                self.take()
                result = self.type()
            numbers = []
            if self.take() == "{":
                while self.peek() != "}":
                    token = self.take()
                    if token != ",":
                        numbers.append(self.number(token))
                self.take("}")
            self.call(name, args, result, numbers)
        elif name.startswith("$") or re.fullmatch(r"-?\d+", name):
            self.pos -= 1   # a table of addresses, which has no types
            while self.pos < len(self.tokens) and self.peek() != ";":
                self.pos += 1
        else:
            raise SyntaxError(f"unknown definition {name} {what}")

    def call(self, name, args, result, numbers):
        if len(numbers) == 2:       # tool set, function
            self.calls[numbers[1] << 8 | numbers[0]] = (name, args, result)
        elif len(numbers) == 3 and numbers[0] == -1:    # then its parameters' size, and its number
            self.calls["gsos", numbers[2]] = (name, args, result)
        elif not numbers:
            self.calls[name] = (name, args, result)

    @staticmethod
    def number(token):
        return int(token[1:], 16) if token.startswith("$") else int(token)

    def type(self):
        """('ptr', T), ('array', T, n or None), ('name', x), or an anonymous struct or union."""
        token = self.take()
        if token == "^":
            return ("ptr", self.type())
        if token in ("struct", "union"):
            return (token, self.fields())
        out = ("name", token)
        while self.pos < len(self.tokens) and self.peek() == "[":
            self.take()
            n = None if self.peek() == "]" else self.number(self.take())
            self.take("]")
            out = ("array", out, n)
        return out

    def enum(self):
        self.take("<")
        base = self.take()
        self.take(">")
        self.take("{")
        values = []
        while self.peek() != "}":
            name = self.take()
            if self.peek() == "=":      # a few have no value
                self.take()
                values.append((name, self.number(self.take())))
            if self.peek() == ",":
                self.take()
        self.take("}")
        return ("enum", base, values)

    def fields(self):
        """[(name or None, type)] of a struct or union body."""
        self.take("{")
        out = []
        while self.peek() != "}":
            if self.peek() in ("struct", "union"):
                out.append((None, self.type()))
            else:
                name = self.take()
                self.take(":")
                out.append((name, self.type()))
            if self.peek() == ";":      # left out after some nested records
                self.take()
        self.take("}")
        return out

    # ---- types as the descriptor names them ----

    def ref(self, t):
        """(`Name`, `Name *`, `Name[4]`, ...; bytes) of a type; what it needs is emitted."""
        if t[0] == "ptr":
            text = self.pointee(t[1])
            return (text + "*" if text.endswith("*") else text + " *"), 4
        if t[0] == "array":
            if t[2] is None or t[1][1] in STRINGS:
                raise Unsized(t)    # a string's length byte is not in the source's count
            text, size = self.ref(t[1])
            if "*" in text or "[" in text:
                raise Unsized(t)
            return f"{text}[{t[2]}]", size * t[2]
        if t[0] != "name":
            raise Unsized(t)
        name = t[1]
        if name in NAMED:
            return NAMED[name], 4
        if name in BASE:
            return BASE[name]
        if name in STRINGS or name not in self.types:
            raise Unsized(t)
        return self.named(name)

    def named(self, name):
        kind = self.types[name]
        if name in NARROW and kind[0] == "alias":
            return "word", NARROW[name]
        if name not in VARIANTS and kind[0] == "alias":
            return self.ref(kind[1])
        if name in self.wanted:
            if self.wanted[name] is None:
                raise Unsized(name)     # inside itself, by value
            return name, self.wanted[name]["size"]
        self.wanted[name] = None
        try:
            entry = self.build(name)
        except Unsized:
            del self.wanted[name]
            raise
        self.wanted[name] = entry
        return name, entry["size"]

    def pointee(self, t):
        """The name of what a pointer points to; `undefined` if the source cannot say."""
        if t[0] == "name":
            name = t[1]
            if name in STRINGS:
                return "PascalString255"
            if self.wanted.get(name, 0) is None:
                return name     # being built: records that point at each other
        try:
            text = self.ref(t)[0]
        except Unsized:
            return "undefined"
        return "undefined" if "[" in text else text

    def build(self, name):
        source, variant = VARIANTS.get(name, (name, 0))
        kind = self.types[source]
        if kind[0] == "enum":
            seen_names, seen_values, values = set(), set(), []
            size = NARROW.get(name) or BASE[kind[1]][1]
            for n, v in kind[2]:
                if n not in seen_names and v not in seen_values and 0 <= v < 1 << 8 * size:
                    values.append((v, n))
                    seen_names.add(n)
                    seen_values.add(v)
            return {"kind": "enum", "size": size, "values": values}
        fields = kind[1]
        if kind[0] == "union":
            if all(n is None and t[0] == "struct" for n, t in fields):
                fields = fields[variant][1][1]     # views of one record: the first names every field
            else:
                members = [(n, *self.ref(t)) for n, t in fields if n]
                if len({m[2] for m in members}) == 1:
                    return {"kind": "union", "size": members[0][2], "fields": members}
                raise Unsized(name)
        out, offset, whole = [], 0, True
        for n, t in fields:
            n_fixed, t_fixed = FIELDS.get((name, n), (None, None))
            n, t = n_fixed or n, t_fixed or t
            try:
                if n is None or DISPUTED_FIELDS.get(name) == n:
                    raise Unsized(t)
                text, size = self.ref(t)
            except Unsized:
                whole = False   # nothing after this field has a known offset
                break
            out.append((n, text, offset))
            offset += size
        if not out:
            raise Unsized(name)
        return {"kind": "struct", "size": offset, "fields": out, "whole": whole}

    def try_ref(self, t):
        """`ref`, or (None, None)."""
        try:
            return self.ref(t)
        except Unsized:
            return None, None

    # ---- the calls ----

    def arguments(self, value, name, theirs):
        """`theirs`, 6502bench's [(name, size or kind)], with the names and types of this source."""
        call = self.calls.get(value) or self.calls.get(name)
        if not call or len(call[1]) != len(theirs):
            return theirs
        out = []
        for (arg, t), (_, size) in zip(call[1], theirs, strict=True):
            text, n = self.try_ref(t)
            value_union = text in self.wanted and self.wanted[text]["kind"] == "union"
            bytes_ = 4 if size in ("pointer", "handle") else size
            if n != bytes_ or value_union or text in ("byte", "word", "dword") or \
                    (name, arg) in DISPUTED_ARGUMENTS:
                out.append((arg, size))
            elif text == "undefined *":
                out.append((arg, "pointer"))
            elif text == "undefined **":
                out.append((arg, "handle"))
            else:
                self.used.add(text)
                out.append((arg, text if text.endswith("*") else f"{text}/{n}"))
        return out if len({a for a, _ in out}) == len(out) else theirs

    def result(self, value, name, size):
        """The type of a result of `size` bytes, or None. One over 4 bytes is the record itself,
        which the source writes as a pointer to it."""
        call = self.calls.get(value) or self.calls.get(name)
        if not call or not call[2] or not size:
            return None
        t = call[2]
        if size > 4 and t[0] == "ptr":
            t = t[1]
        text, n = self.try_ref(t)
        if n != size or text in ("byte", "word", "dword") or \
                text in self.wanted and not self.wanted[text].get("whole", True):
            return None
        self.used.add(text)
        return text

    def gsos_block(self, value):
        """The type of the parameter block of a GS/OS call, or `pointer`. The source gives a class 1
        call a record, and a ProDOS 16 one its block's fields as if they were arguments."""
        call = self.calls.get(("gsos", value))
        if not call or not call[1]:
            return "pointer"
        name, args, _ = call
        if value < 0x2000:
            self.types[name + "_Block"] = ("struct", [
                (n, ("name", "StringPtr") if n in PRODOS_STRINGS else t) for n, t in args])
            text, _ = self.try_ref(("ptr", ("name", name + "_Block")))
        else:
            text, _ = self.try_ref(args[0][1])
        if text in (None, "undefined *"):
            return "pointer"
        self.used.add(text)
        return text

    def reached(self):
        """The types the calls use, and what those are made of, by name."""
        builtin = {"undefined", "byte", "char", "word", "dword", "ToolProc", "PascalString255"}
        out = {}
        todo = [re.match(r"\w+", text)[0] for text in self.used]
        while todo:
            name = todo.pop()
            if name not in builtin and name not in out:
                out[name] = self.wanted[name]
                todo += [re.match(r"\w+", f[1])[0] for f in out[name].get("fields", [])]
        return dict(sorted(out.items()))
