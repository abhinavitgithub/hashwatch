# Hashwatch Python Bindings (`hashwatch-py`)

Thin PyO3 bindings exposing `scan`, `save_baseline`, `load_baseline`, and `diff` from `hashwatch-core`.

## Build & Test with `maturin` and `pytest`

```bash
cd bindings/python
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

pip install maturin pytest
maturin develop --release
pytest -v
```

## Example Usage

```python
import hashwatch

records = hashwatch.scan(["./watched"], exclude=["*.log"], threads=2)
hashwatch.save_baseline("hashwatch.db", records, ["./watched"])

baseline = hashwatch.load_baseline("hashwatch.db")
current = hashwatch.scan(["./watched"], exclude=["*.log"])
report = hashwatch.diff(baseline, current)
print(report)
```
