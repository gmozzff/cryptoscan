"""Allow execution via `python -m cryptoscan`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
