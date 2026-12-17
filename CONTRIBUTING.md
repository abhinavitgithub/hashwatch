# Contributing to Hashwatch

Thank you for your interest in contributing to Hashwatch!

## Development Setup

1. Install a recent stable Rust toolchain via [rustup](https://rustup.rs/).
2. Run the workspace formatter, linter, and test suite:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Optional Language Bindings & Examples

- **Python (`bindings/python`)**:

```bash
cd bindings/python
pip install maturin pytest
maturin develop --release
pytest -v
```

- **C FFI (`examples/c`)**:

```bash
cargo build --release -p hashwatch-core --features cbindgen
cd examples/c && make && ./main ../../crates/hashwatch-core/src
```

## Pull Request Checklist

- Keep `hashwatch-core` platform-clean across Linux and Windows (`#[cfg(unix)]` / `#[cfg(not(unix))]`).
- Add unit or integration tests for new features and bug fixes.
- Ensure `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` pass with zero warnings.
- Follow the [Code of Conduct](CODE_OF_CONDUCT.md).
