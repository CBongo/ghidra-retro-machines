#!/usr/bin/env python3
"""Check music-driver/v1 files against docs/music-driver-v1.schema.json (bead grm-m36q.33).

Usage: python -I tools/recon/check-driver-profile.py FILE.json...

Needs no package: it knows the parts of JSON Schema that this schema uses, and stops at any other.
Prints the first problems of each file with their place, and exits 1 when there are any.
"""
import json
import pathlib
import re
import sys

SCHEMA = pathlib.Path(__file__).resolve().parents[2] / "docs" / "music-driver-v1.schema.json"
TYPES = {"object": dict, "array": list, "string": str, "boolean": bool}
NOTES = {"$schema", "$id", "$defs", "title", "description"}
SHOWN = 10


def is_type(value, name):
    if name in ("integer", "number"):
        kinds = int if name == "integer" else (int, float)
        return isinstance(value, kinds) and not isinstance(value, bool)
    return isinstance(value, TYPES[name])


def problems(value, schema, root, where="$"):
    """Yield what is wrong with value, as text."""
    for key, rule in schema.items():
        if key in NOTES:
            continue
        if key == "$ref":
            yield from problems(value, root["$defs"][rule.rsplit("/", 1)[1]], root, where)
        elif key == "type":
            if not is_type(value, rule):
                yield f"{where}: {value!r:.60} is not of type {rule}"
                return
        elif key == "const":
            if value != rule:
                yield f"{where}: not {rule!r}"
        elif key == "enum":
            if value not in rule:
                yield f"{where}: {value!r:.60} is not one of {rule}"
        elif key == "pattern":
            if not re.search(rule, value):
                yield f"{where}: {value!r:.60} does not match {rule}"
        elif key in ("minimum", "minItems", "minLength"):
            if (value if key == "minimum" else len(value)) < rule:
                yield f"{where}: less than {key} {rule}"
        elif key == "maxItems":
            if len(value) > rule:
                yield f"{where}: more than {rule} items"
        elif key == "required":
            for name in rule:
                if name not in value:
                    yield f"{where}: has no {name}"
        elif key == "properties":
            for name, inner in rule.items():
                if name in value:
                    yield from problems(value[name], inner, root, f"{where}.{name}")
        elif key == "additionalProperties":
            for name in value.keys() - schema.get("properties", {}).keys():
                if rule is False:
                    yield f"{where}: {name} is not in the schema"
                else:
                    yield from problems(value[name], rule, root, f"{where}.{name}")
        elif key == "items":
            for n, item in enumerate(value):
                yield from problems(item, rule, root, f"{where}[{n}]")
        elif key == "oneOf":
            fits = sum(not any(problems(value, r, root, where)) for r in rule)
            if fits != 1:
                yield f"{where}: fits {fits} of the forms, not 1: {value!r:.100}"
        else:
            raise SystemExit(f"{SCHEMA.name} uses {key}, which this script does not know")


def main(files):
    if not files:
        raise SystemExit(__doc__)
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    bad = False
    for name in files:
        found = list(problems(json.loads(pathlib.Path(name).read_text(encoding="utf-8")),
                              schema, schema))
        print(f"{name}: {len(found)} problems" if found else f"{name}: OK")
        for line in found[:SHOWN]:
            print("  " + line)
        bad = bad or bool(found)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
