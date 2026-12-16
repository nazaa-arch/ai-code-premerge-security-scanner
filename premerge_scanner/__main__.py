"""Module entrypoint for `python -m premerge_scanner`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
