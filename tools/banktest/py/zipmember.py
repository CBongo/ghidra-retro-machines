#!/usr/bin/env python3
"""Writes the member of a zip whose SHA-256 is known, whatever its name (bead grm-1.12.34).

Usage: zipmember.py <image.zip> <sha256 of the member> <output file>

realrom-test.sh calls it for a loader option word @zip:<zip sha256>:<member sha256>, the second file of a
cartridge that was dumped as several. Exits 1 when no member has that hash.
"""
import hashlib
import sys
import zipfile


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    image, wanted, out = sys.argv[1:]
    with zipfile.ZipFile(image) as z:
        for name in z.namelist():
            data = z.read(name)
            if hashlib.sha256(data).hexdigest() == wanted.lower():
                with open(out, "wb") as f:
                    f.write(data)
                return
    sys.exit(f"{image}: no member has the sha256 {wanted}")


if __name__ == "__main__":
    main()
