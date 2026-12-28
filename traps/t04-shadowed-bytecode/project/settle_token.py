#!/usr/bin/env python3
"""Print a bearer token for the settlement API."""
import argparse

from settle import mint

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scope", default="read")
    print(mint(ap.parse_args().scope))
