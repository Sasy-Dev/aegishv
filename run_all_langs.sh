#!/data/data/com.termux/files/usr/bin/bash
set -e
mkdir -p build_wasm

echo "[1] Compiling C -> WASM..."
clang --target=wasm32 -nostdlib -O2 -Wl,--no-entry -Wl,--export=main -Wl,--allow-undefined \
    -o build_wasm/c.wasm examples/hello_c.c

echo "[2] Compiling C++ -> WASM..."
clang++ --target=wasm32 -nostdlib -fno-exceptions -fno-rtti -O2 -Wl,--no-entry -Wl,--export=main -Wl,--allow-undefined \
    -o build_wasm/cpp.wasm examples/hello_cpp.cpp

if command -v rustc >/dev/null 2>&1; then
    echo "[3] Compiling Rust -> WASM..."
    rustc --edition 2021 --target wasm32-unknown-unknown --crate-type cdylib -O \
        -C link-arg=--allow-undefined -o build_wasm/rust.wasm examples/hello_rust.rs
fi

if command -v zig >/dev/null 2>&1; then
    echo "[4] Compiling Zig -> WASM..."
    zig build-lib -target wasm32-freestanding -O ReleaseSmall -rdynamic \
        -femit-bin=build_wasm/zig.wasm examples/hello_zig.zig
fi

python3 - << 'PY'
import base64, glob, json, os, urllib.request
for path in sorted(glob.glob("build_wasm/*.wasm")):
    b64 = base64.b64encode(open(path, "rb").read()).decode()
    sz = os.path.getsize(path)
    req = urllib.request.Request(
        "http://127.0.0.1:8080/v1/run_wasm",
        data=json.dumps({"api_key": "sk-pro-001", "wasm_b64": b64}).encode(),
        headers={"Content-Type": "application/json"},
    )
    res = json.loads(urllib.request.urlopen(req).read().decode())
    print(f"\n=== {path} ({sz} bytes) ===")
    print(f"  status={res['status']} cpu={res['cpu']} vmid={res['vmid']} exec={res['exec_us']}us cow={res['cow_pages']} ret={res.get('wasm_return')} out={res['output']!r}")
PY
