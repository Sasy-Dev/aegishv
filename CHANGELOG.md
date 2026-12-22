Changelog
[v1.0.0] - 2026-12-22
Added
Custom ARM64 PE32+ UEFI bootloader (BOOTAA64.EFI) with ExitBootServices() handoff and D-cache clean (dc civac).
ACPI 2.0+ (RSDP/XSDT/MADT/MCFG/SPCR) and FDT hardware discovery.
Unified PCIe ECAM scanner with bare-metal NVMe 1.4 sector R/W driver and Virtio-MMIO / Virtio-PCIe NIC driver.
GICv2 & GICv3 auto-detection with CNTHP_EL2 hard preemption watchdog.
4-core PSCI SMP load balancer with LDAXR/STLXR spinlocks and EL2 Stage-1 MMU.
WebAssembly 1.0 + WASI (wasi_snapshot_preview1) runtime with i64, hardware f32/f64, call_indirect, 0xFC ops, and 1 MB lazy CoW linear memory.
Constant-time SHA-256 / HMAC-SHA256 verification inside EL2, zero-trust egress firewall, HTTPS proxy tool-calling, PMU metering, Flight Recorder, and live TLS web dashboard.

## [v1.1.0] - 2026-12-22
### Added
- Multi-language WebAssembly examples (`examples/hello_c.c`, `hello_cpp.cpp`, `hello_rust.rs`, `hello_zig.zig`) and `run_all_langs.sh`.
- Expanded WASM binary upload buffer to **256 KB** (`64` pages) and WASM linear memory to **2 MB** (`512` lazy CoW pages).
- Expanded PMM physical allocator pool to **64 MB** (`16,384` x 4 KB pages).
- Relocated API/TCP/HMAC scratch buffers out of `.bss` to `0x45000000` for zero overlap with `.sandbox_rx`.

## [v1.1.0] - 2026-12-22
### Added
- Multi-language WebAssembly examples (`examples/hello_c.c`, `hello_cpp.cpp`, `hello_rust.rs`, `hello_zig.zig`) and `run_all_langs.sh`.
- Expanded WASM binary upload buffer to **256 KB** (`64` pages) and WASM linear memory to **2 MB** (`512` lazy CoW pages).
- Expanded PMM physical allocator pool to **64 MB** (`16,384` x 4 KB pages).
- Relocated API/TCP/HMAC scratch buffers out of `.bss` to `0x45000000` for zero overlap with `.sandbox_rx`.
