# Hashwatch C FFI Example

This example demonstrates calling `hashwatch_core` from C using the generated [hashwatch.h](hashwatch.h) header.

## Regenerate the C Header

```bash
cargo build -p hashwatch-core --features cbindgen
```

## Build & Run on Linux / macOS

```bash
cd examples/c
make
./main ../../crates/hashwatch-core/src
```

## Build & Run on Windows (MSVC `cl.exe`)

From a **Developer Command Prompt for VS** (or after running `vcvars64.bat`):

```powershell
cargo build --release -p hashwatch-core --features ffi
copy target\release\hashwatch_core.dll examples\c\
cl /W4 /Iexamples\c examples\c\main.c /Fe:examples\c\main.exe /link target\release\hashwatch_core.dll.lib
.\examples\c\main.exe .\crates\hashwatch-core\src
```
