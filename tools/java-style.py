#!/usr/bin/env python3
"""Advisory Ghidra style check on CHANGED Java lines only (bead grm-5tof).

Covers the checkable rules of docs/ghidra-conformance.md Part 2, which this extension
recommends for new and edited code, never as a retrofit:

  LineLength    over 100 columns, a tab counting as 4 (import/package lines and lines whose
                one URL cannot fit on a line of its own are excepted)
  Var           a `var` declaration
  MissingJavadoc  an added non-private, non-@Override class, interface, enum, record or
                method under src/main/ (package-private counts; constructors are not listed
                by Part 2 and are not checked)
  EmptyCatch    a catch block holding neither code nor a comment
  Braces        if / else / for / while / do without a braced body

Usage:
  python -I tools/java-style.py [--base REF] [--strict] [PATH...]
  python -I tools/java-style.py --all [--strict] [PATH...]
  python -I tools/java-style.py --self-test

The working tree is compared with --base (default: the merge base of HEAD and origin/main,
else HEAD); untracked .java files count as wholly new. PATHs limit the files looked at.
--all reports every line of every file instead. The checkout examined is the one holding
this script. Exit 0 even with findings unless --strict (then 1); 2 on usage or git errors.
"""

import argparse
import collections
import os
import re
import subprocess
import sys

MAX_COLUMNS = 100
TOKEN_RE = re.compile(r"[\w$]+|->|::|[=!<>+\-*/&|^%]=|\+\+|--|&&|\|\||\S")
# A literal or comment opener; whatever it starts is consumed whole.
LEXEME_RE = re.compile(
    r'(?P<line>//[^\n]*)'
    r'|(?P<block>/\*.*?(?:\*/|\Z))'
    r'|(?P<text>"""(?:\\.|[^\\])*?(?:"""|\Z))'
    r'|(?P<str>"(?:\\.|[^"\\\n])*")'
    r"|(?P<chr>'(?:\\.|[^'\\\n])*')",
    re.DOTALL)
URL_RE = re.compile(r"https?://[^\s\"'<>]+")
MODIFIERS = frozenset(
    "public protected private abstract static final transient volatile default synchronized "
    "native strictfp sealed".split())
TYPE_KEYWORDS = frozenset(("class", "interface", "enum", "record"))
OPENERS = {"(": ")", "[": "]", "{": "}"}

Token = collections.namedtuple("Token", "text pos line")
Finding = collections.namedtuple("Finding", "line name msg span")
Decl = collections.namedtuple("Decl", "key kind name line documented exempt")


class GitError(Exception):
    pass


def blank(src):
    """Returns src with comments and literal contents spaced out (offsets and line numbers
    unchanged), and the comments as (start, end, is_javadoc)."""
    comments = []

    def replace(match):
        text = match.group()
        spaces = re.sub(r"[^\n]", " ", text)
        if match.lastgroup in ("line", "block"):
            javadoc = text.startswith("/**") and len(text) > 4
            comments.append((match.start(), match.end(), javadoc))
            return spaces
        return text[0] + spaces[1:-1] + text[-1]

    return LEXEME_RE.sub(replace, src), comments


def tokenize(code):
    tokens = []
    line = 1
    last = 0
    for match in TOKEN_RE.finditer(code):
        line += code.count("\n", last, match.start())
        last = match.start()
        tokens.append(Token(match.group(), match.start(), line))
    return tokens


class Source:
    def __init__(self, src):
        self.text = src.replace("\r\n", "\n").lstrip("\ufeff")
        code, self.comments = blank(self.text)
        self.tokens = tokenize(code)
        self.match = {}
        stack = []
        for index, token in enumerate(self.tokens):
            if token.text in OPENERS:
                stack.append(index)
            elif stack and token.text == OPENERS[self.tokens[stack[-1]].text]:
                self.match[stack.pop()] = index

    def at(self, index):
        return self.tokens[index].text if 0 <= index < len(self.tokens) else ""

    def close(self, index):
        """The index of the bracket closing the one at index (end of file if unbalanced)."""
        return self.match.get(index, len(self.tokens))

    def line_of(self, index):
        return self.tokens[min(index, len(self.tokens) - 1)].line


def line_length_findings(source):
    for number, line in enumerate(source.text.split("\n"), 1):
        width = len(line) + 3 * line.count("\t")
        if width <= MAX_COLUMNS or line.lstrip().startswith(("import ", "package ")):
            continue
        urls = URL_RE.findall(line)
        if len(urls) == 1:
            indent = len(line) - len(line.lstrip())
            indent += 3 * line[:indent].count("\t")
            rest = line.replace(urls[0], "")
            # " * " before the URL is the least a comment line needs.
            if indent + 3 + len(urls[0]) > MAX_COLUMNS or not rest.strip(' \t/*"\';,.()+'):
                continue
        yield Finding(number, "LineLength", f"{width} columns", (number, number))


def statement_findings(source):
    """Var, EmptyCatch and Braces."""
    do_tails = set()
    open_dos = 0
    for index, token in enumerate(source.tokens):
        word, line = token.text, token.line
        if word == "var" and source.at(index - 1) != "." \
                and re.match(r"[^\W\d]|\$", source.at(index + 1)) \
                and source.at(index + 2) in ("=", ":", ",", ")"):
            yield Finding(line, "Var", f"`var {source.at(index + 1)}`: name the type",
                          (line, line))
        elif word == "catch" and source.at(index + 1) == "(":
            opening = source.close(index + 1) + 1
            if source.at(opening) == "{" and source.at(opening + 1) == "}":
                start = source.tokens[opening].pos
                end = source.tokens[opening + 1].pos
                if not any(start < c[0] < end for c in source.comments):
                    yield Finding(line, "EmptyCatch", "empty catch block",
                                  (line, source.line_of(opening + 1)))
        elif word == "do":
            if source.at(index + 1) == "{":
                do_tails.add(source.close(index + 1) + 1)
            else:
                open_dos += 1
                yield Finding(line, "Braces", "`do` without braces", (line, line))
        elif word == "else":
            if source.at(index + 1) not in ("{", "if"):
                yield Finding(line, "Braces", "`else` without braces",
                              (line, source.line_of(index + 1)))
        elif word in ("if", "for", "while") and source.at(index + 1) == "(":
            body = source.close(index + 1) + 1
            if index in do_tails or source.at(body) == "{":
                continue
            if word == "while" and open_dos and source.at(body) == ";":
                open_dos -= 1
                continue
            # `case X x when ...` never follows `if`, so no other shape reaches here.
            yield Finding(line, "Braces", f"`{word}` without braces",
                          (line, source.line_of(body)))


def declarations(source):
    """Types and methods that are members of a named type (or top level). Method bodies are
    skipped, so local and anonymous classes are never looked into."""
    found = []
    _members(source, 0, len(source.tokens), (), False, found)
    return found


def _skip_annotation(source, index):
    index += 2
    while source.at(index) == ".":
        index += 2
    if source.at(index) == "(":
        index = source.close(index) + 1
    return index


def _skip_enum_constants(source, index, end):
    while index < end and source.at(index) != ";":
        if source.at(index) == "@":
            index = _skip_annotation(source, index)
        elif source.at(index) in OPENERS:
            index = source.close(index) + 1
        else:
            index += 1
    return index + 1


def _members(source, index, end, path, is_enum, found):
    if is_enum:
        index = _skip_enum_constants(source, index, end)
    while index < end:
        index = _member(source, index, end, path, found)


def _member(source, index, end, path, found):
    """Reads the declaration starting at index; returns the index after it."""
    before = source.tokens[index - 1] if index else None
    modifiers = set()
    while index < end:
        word = source.at(index)
        if word == "@" and source.at(index + 1) != "interface":
            modifiers.add("@" + source.at(index + 1))
            index = _skip_annotation(source, index)
        elif word in MODIFIERS:
            modifiers.add(word)
            index += 1
        elif word == "non" and source.at(index + 1) == "-":
            index += 3
        else:
            break
    head = index
    paren = None
    while index < end:
        word = source.at(index)
        if word in TYPE_KEYWORDS and paren is None and source.at(index - 1) != "." \
                and re.match(r"[^\W\d]|\$", source.at(index + 1)):
            return _type(source, index, end, path, modifiers, before, found)
        if word == "(":
            if paren is None:
                paren = index
            index = source.close(index) + 1
        elif word == "{":
            close = source.close(index)
            if paren is not None:
                _method(source, head, paren, path, modifiers, before, found)
            return close + 1
        elif word == ";":
            if paren is not None:
                _method(source, head, paren, path, modifiers, before, found)
            return index + 1
        elif word == "=" and paren is None:
            while index < end and source.at(index) != ";":
                index = source.close(index) + 1 if source.at(index) in OPENERS else index + 1
            return index + 1
        elif word == "default" and paren is not None:
            # An annotation element's default value, which may be a brace list.
            while index < end and source.at(index) != ";":
                index = source.close(index) + 1 if source.at(index) in OPENERS else index + 1
        else:
            index += 1
    return end


def _documented(source, before, name_index):
    low = before.pos if before else -1
    high = source.tokens[name_index].pos
    return any(doc and low < start and stop <= high for start, stop, doc in source.comments)


def _type(source, index, end, path, modifiers, before, found):
    kind = source.at(index)
    name = source.at(index + 1)
    found.append(Decl((path, kind, name, ()), kind, name, source.line_of(index + 1),
                      _documented(source, before, index + 1), "private" in modifiers))
    while index < end and source.at(index) != "{":
        index = source.close(index) + 1 if source.at(index) == "(" else index + 1
    close = source.close(index)
    _members(source, index + 1, min(close, end), path + (name,), kind == "enum", found)
    return close + 1


def _method(source, head, paren, path, modifiers, before, found):
    # With nothing but type parameters before the name, this is a constructor.
    index = head
    if source.at(index) == "<":
        depth = 0
        while index < paren:
            depth += {"<": 1, ">": -1}.get(source.at(index), 0)
            index += 1
            if depth == 0:
                break
    name_index = paren - 1
    if index >= name_index:
        return
    params = []
    words = []
    angle = 0
    for i in range(paren + 1, source.close(paren)):
        word = source.at(i)
        angle += {"<": 1, ">": -1}.get(word, 0)
        if word == "," and angle == 0:
            params.append(" ".join(words[:-1]))
            words = []
        else:
            words.append(word)
    if words:
        params.append(" ".join(words[:-1]))
    name = source.at(name_index)
    found.append(Decl((path, "method", name, tuple(params)), "method", name,
                      source.line_of(name_index), _documented(source, before, name_index),
                      bool(modifiers & {"private", "@Override"})))


def check(path, text, changed=None, base_text=None):
    """Findings for one file. changed is the set of added line numbers (None: all lines);
    base_text is the file's earlier content (None: it is new)."""
    source = Source(text)
    findings = list(line_length_findings(source))
    findings += statement_findings(source)
    if changed is not None:
        findings = [f for f in findings
                    if any(n in changed for n in range(f.span[0], f.span[1] + 1))]
    if "src/main/" in path.replace("\\", "/"):
        old = collections.Counter()
        if base_text is not None:
            old.update(d.key for d in declarations(Source(base_text)))
        for decl in declarations(source):
            if old[decl.key]:
                old[decl.key] -= 1
            elif not (decl.documented or decl.exempt) \
                    and (changed is None or decl.line in changed):
                findings.append(Finding(decl.line, "MissingJavadoc",
                                        f"{decl.kind} {decl.name} has no Javadoc",
                                        (decl.line, decl.line)))
    return sorted(findings, key=lambda f: (f.line, f.name))


def git(root, *args):
    result = subprocess.run(["git", "-C", root, "-c", "core.quotepath=off", *args],
                            capture_output=True)
    if result.returncode:
        raise GitError(result.stderr.decode("utf-8", "replace").strip())
    return result.stdout.decode("utf-8", "replace")


def nul_list(text):
    return [item for item in text.split("\0") if item]


def default_base(root):
    try:
        return git(root, "merge-base", "HEAD", "origin/main").strip()
    except GitError:
        return "HEAD"


def added_lines(root, base, old, new):
    paths = [new] if old == new else [old, new]
    diff = git(root, "diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv",
               "-M", base, "--", *[":(literal)" + p for p in paths])
    lines = set()
    for match in re.finditer(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", diff, re.MULTILINE):
        start = int(match.group(1))
        count = 1 if match.group(2) is None else int(match.group(2))
        lines.update(range(start, start + count))
    return lines


def changed_files(root, base):
    """(old path or None for a new file, path) for each .java file that differs from base."""
    fields = nul_list(git(root, "diff", "--name-status", "-M", "-z", base))
    index = 0
    while index < len(fields):
        status = fields[index][0]
        if status in "RC":
            old, new = fields[index + 1], fields[index + 2]
            index += 3
        else:
            old = new = fields[index + 1]
            index += 2
        if new.endswith(".java") and status != "D":
            yield (None if status == "A" else old), new
    for new in untracked(root):
        yield None, new


def untracked(root):
    return [p for p in nul_list(git(root, "ls-files", "-z", "--others", "--exclude-standard"))
            if p.endswith(".java")]


def limits(root, paths):
    result = []
    for path in paths:
        full = os.path.abspath(path)
        if not os.path.exists(full):
            full = os.path.abspath(os.path.join(root, path))
        try:
            relative = os.path.relpath(full, root).replace("\\", "/")
        except ValueError:
            relative = ".."
        if relative == ".." or relative.startswith("../"):
            raise GitError(f"path is outside the checkout: {path}")
        # A deleted file is a legal limit; a path git never heard of is a typo.
        if not os.path.exists(full) and not git(root, "ls-files", "--", relative):
            raise GitError(f"no such path: {path}")
        result.append(relative)
    return result


def selected(path, only):
    return not only or any(o == "." or path == o or path.startswith(o + "/") for o in only)


def read(root, path):
    with open(os.path.join(root, path), "rb") as handle:
        return handle.read().decode("utf-8", "replace")


def run(args):
    script_dir = os.path.dirname(os.path.realpath(__file__))
    root = os.path.realpath(git(script_dir, "rev-parse", "--show-toplevel").strip())
    only = limits(root, args.paths)
    results = []
    if args.all:
        tracked = [p for p in nul_list(git(root, "ls-files", "-z")) if p.endswith(".java")]
        for path in sorted(tracked + untracked(root)):
            if selected(path, only) and os.path.isfile(os.path.join(root, path)):
                results.append((path, check(path, read(root, path))))
    else:
        base = args.base or default_base(root)
        base = git(root, "rev-parse", "--verify", "--end-of-options",
                   base + "^{commit}").strip()
        for old, path in sorted(changed_files(root, base), key=lambda pair: pair[1]):
            if not selected(path, only):
                continue
            text = read(root, path)
            if old is None:
                results.append((path, check(path, text)))
            else:
                before = git(root, "show", f"{base}:{old}")
                results.append((path, check(path, text, added_lines(root, base, old, path),
                                            before)))
    count = 0
    for path, findings in results:
        for f in findings:
            print(f"style: [{f.name}] {path}:{f.line} {f.msg}")
            count += 1
    print(f"style: {count} finding(s) in {len(results)} file(s) checked")
    return 1 if count and args.strict else 0


def self_test():
    main = "src/main/java/A.java"
    failures = []

    def expect(label, text, *wanted, path=main, changed=None, base=None):
        got = [(f.name, f.line) for f in check(path, text, changed, base)]
        if got != list(wanted):
            failures.append(f"{label}: wanted {list(wanted)}, got {got}")

    def body(statements):
        return "/** A. */\nclass A {\n/** M. */\nvoid m() {\n" + statements + "\n}\n}\n"

    # LineLength
    expect("100 columns", body("x" * 99 + ";"))
    expect("101 columns", body("x" * 100 + ";"), ("LineLength", 5))
    expect("tab is 4", body("\t" + "x" * 96 + ";"), ("LineLength", 5))
    expect("import", "import " + "a." * 60 + "B;\n")
    expect("long url", body("// see https://example.com/" + "a" * 100))
    expect("short url in long prose",
           body("// " + "word " * 20 + "https://example.com/x"), ("LineLength", 5))
    expect("CRLF", body("x" * 99 + ";").replace("\n", "\r\n"))
    # Var
    expect("var", body("var a = 1;\nfor (var b : c) {\n}\ntry (var d = e()) {\n}"),
           ("Var", 5), ("Var", 6), ("Var", 8))
    expect("var as name", body("int var = 1;\nint myvar = var;\nvar = o.var;\nvarx y = 1;"))
    expect("var in text", body('// var a = 1;\nString s = "var b = 2;";'))
    # EmptyCatch
    expect("empty catch", body("try {\n}\ncatch (A | B e) {\n}"), ("EmptyCatch", 7))
    expect("commented catch", body("try {\n}\ncatch (E e) {\n// ignored: why\n}"))
    expect("full catch", body("try {\n}\ncatch (E e) {\nthrow e;\n}"))
    # Braces
    expect("braceless", body("if (a) b();\nelse c();\nfor (;;) d();\nwhile (f(g())) h();"),
           ("Braces", 5), ("Braces", 6), ("Braces", 7), ("Braces", 8))
    expect("empty while", body("while (poll());"), ("Braces", 5))
    expect("do braceless", body("do a++; while (a < 3);"), ("Braces", 5))
    expect("braced", body("if (a &&\n\t\tb(c))\n{\n}\nelse if (d) {\n}\nelse {\n}\n"
                          "do {\n} while (x);\ndo {\n\tdo {\n\t} while (y);\n}\nwhile (z);"))
    expect("keywords in text",
           body('String s = "if (x) y();";\n/* while (a) b(); */\nchar c = \'"\';\n'
                'String t = """\n\tfor (;;) x(); \\""" else y\n\t""";'))
    # MissingJavadoc
    expect("undocumented", "class A {\n\tvoid m() {\n\t}\n}\n",
           ("MissingJavadoc", 1), ("MissingJavadoc", 2))
    expect("tests exempt", "class A {\n\tvoid m() {\n\t}\n}\n", path="src/test/java/A.java")
    expect("private, override, constructor",
           "/** A. */\nclass A {\n\tprivate void m() {}\n\t@Override\n\tpublic int hashCode() "
           "{ return 0; }\n\tpublic A() {}\n\t<T> A(T t) {}\n\tprivate class B {}\n}\n")
    expect("annotations and generics",
           "/** A. */\n@Deprecated\n@SuppressWarnings(value = { \"x\" })\nclass A {\n"
           "\t/** M. */\n\t@Deprecated\n\t<T extends List<String>> Map<T, T> m(T t) {}\n"
           "\t@Deprecated\n\t/** N. */\n\t// note\n\tvoid n() {}\n"
           "\tstatic <T> T o(T t) { return t; }\n}\n", ("MissingJavadoc", 12))
    expect("plain block comment", "/* A. */\nclass A {}\n", ("MissingJavadoc", 2))
    expect("interface and record",
           "/** I. */\ninterface I {\n\tvoid m();\n\t/** R. */\n\trecord R(int a, int b) {\n"
           "\t\tR {\n\t\t}\n\t\tint sum() { return a + b; }\n\t}\n}\n",
           ("MissingJavadoc", 3), ("MissingJavadoc", 8))
    expect("enum constants",
           "/** E. */\nenum E {\n\tA(1) {\n\t\tvoid m() {}\n\t}, B(2);\n\tvoid n() {}\n}\n",
           ("MissingJavadoc", 6))
    expect("anonymous, lambda, local, initializers",
           body("Runnable r = new Runnable() {\npublic void run() {}\n};\n"
                "f(() -> {});\nclass Local {\nvoid x() {}\n}"))
    expect("fields",
           "/** A. */\nclass A {\n\tObject o = new Object() {\n\t\tvoid x() {}\n\t};\n"
           "\tint[] v = { 1 };\n\tstatic {\n\t}\n\tClass<?> c = A.class;\n}\n")
    # Changed-line limits
    old = "/** A. */\nclass A {\n\tvoid m(int a) {\n\t\tif (a > 0) x();\n\t}\n}\n"
    new = old.replace("int a)", "int b)").replace("\t}\n}", "\t}\n\tvoid n() {}\n}")
    expect("only added", new, ("MissingJavadoc", 6), changed={3, 6}, base=old)
    expect("untouched", old, changed=set(), base=old)
    expect("body line of a braceless if", old.replace("x();", "\n\t\t\ty();"),
           ("Braces", 4), changed={5}, base=old)
    for failure in failures:
        print("FAIL " + failure)
    print(f"self-test: {len(failures)} failure(s)")
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--base", metavar="REF", help="compare with this commit")
    parser.add_argument("--all", action="store_true", help="report every line, not the diff")
    parser.add_argument("--strict", action="store_true", help="exit 1 if there are findings")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("paths", nargs="*", metavar="PATH")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if args.all and args.base:
        parser.error("--all and --base exclude each other")
    try:
        return run(args)
    except (GitError, OSError) as error:
        print(f"java-style: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
