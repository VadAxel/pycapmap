"""Tidy database/badip.txt: drop duplicates and lines that are not addresses.

    python database/clean_ip.py            # clean the bundled list in place
    python database/clean_ip.py other.txt  # clean another list

The order of the list is kept; comments (#) and CIDR ranges are preserved.
"""

import ipaddress
import os
import shutil
import sys


def clean(lines):
    """Return ``(kept_lines, duplicates, invalid)``."""
    seen = set()
    kept = []
    duplicates = invalid = 0
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#"):
            kept.append(text)
            continue
        token = text.split("#", 1)[0].split()[0]
        try:
            key = str(ipaddress.ip_network(token, strict=False)) if "/" in token else str(ipaddress.ip_address(token))
        except ValueError:
            invalid += 1
            continue
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        kept.append(text)
    return kept, duplicates, invalid


def main(argv):
    path = argv[1] if len(argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "badip.txt")
    path = os.path.realpath(path)              # a symlinked list is cleaned where it really lives
    # surrogateescape: bytes that are not UTF-8 (a Latin-1 comment, say) are written back unchanged
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as fh:
        kept, duplicates, invalid = clean(fh)
    if not duplicates and not invalid:
        print("%s is already clean (%d lines)." % (path, len(kept)))
        return 0
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", errors="surrogateescape") as fh:
        fh.write("\n".join(kept) + "\n")
    shutil.copymode(path, tmp)
    os.replace(tmp, path)                      # never leaves a half-written list behind
    print("%s: removed %d duplicates and %d invalid lines, kept %d." % (path, duplicates, invalid, len(kept)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
