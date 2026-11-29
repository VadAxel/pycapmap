#!/usr/bin/env python3
"""pycapmap - create a nice map from a pcap.

    python pycapmap.py [capture]
"""

import sys

if sys.version_info < (3, 8):
    sys.exit("pycapmap needs Python 3.8 or newer.")

from py_func.cli import main

if __name__ == "__main__":
    sys.exit(main())
