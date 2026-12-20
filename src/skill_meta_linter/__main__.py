"""Module execution entrypoint for python -m skill_meta_linter."""

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
