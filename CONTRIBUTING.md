# Contributing to cryptoscan

Contributions are welcome! Keep runtime dependencies at zero (Python standard library only).

## Local Development

```bash
python3 -m pip install --no-build-isolation -e .
PYTHONPATH=src python3 -m unittest discover -s tests -v
ruff check src tests
mypy src/cryptoscan
```
