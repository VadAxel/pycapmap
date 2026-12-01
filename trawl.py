#!/usr/bin/env python3
"""trawl - read a packet capture as streams: filter, search, extract, compare.

    python trawl.py [capture]
"""

import sys

if sys.version_info < (3, 9):
    sys.exit("trawl needs Python 3.9 or newer.")

from py_func.cli import main

if __name__ == "__main__":
    sys.exit(main())
