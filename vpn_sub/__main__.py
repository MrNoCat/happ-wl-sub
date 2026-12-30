"""Module entrypoint for `python -m vpn_sub`."""

import sys
from .pipeline import main

if __name__ == "__main__":
    sys.exit(main())
