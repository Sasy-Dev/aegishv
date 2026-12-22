# AegisHV v1.0.0 — Bare-Metal ARM64 AI Agent & WebAssembly Micro-Hypervisor

[![CI Build](https://github.com/Sasy-OS-Dev/aegishv/actions/workflows/build.yml/badge.svg)](https://github.com/Sasy-OS-Dev/aegishv/actions/workflows/build.yml)
[![Release](https://img.shields.io/badge/release-v1.0.0-0284c7.svg)](../../releases)
[![Arch](https://img.shields.io/badge/arch-ARM64%20EL2-4ade80.svg)](#architecture)
[![License](https://img.shields.io/badge/license-AGPLv3%20%2F%20Commercial-orange.svg)](LICENSE)

**AegisHV** is a zero-Linux, Type-1 bare-metal hypervisor written in C and ARMv8-A assembly (`EL2`) designed for hardware-isolated **WebAssembly (WASM/WASI)** and **AI agent** execution.

It boots natively via **Tianocore EDK2 UEFI (`BOOTAA64.EFI`) + ACPI 2.0+**, initializes **GICv2/GICv3**, **PCIe ECAM**, **NVMe 1.4**, and **Virtio-MMIO / Virtio-PCIe**, and exposes a signed (**HMAC-SHA256**) Control Plane with a live web dashboard.

See [Architecture Diagram](docs/ARCHITECTURE.md), [Changelog](CHANGELOG.md), and [Contributing](CONTRIBUTING.md).

## Highlights
- **Real UEFI + ACPI Boot Chain:** Custom PE32+ `BOOTAA64.EFI` bootloader loads the `EL2` kernel from a FAT32 EFI partition, collects ACPI (`RSDP/XSDT/MADT/MCFG/SPCR`) & FDT tables, calls `ExitBootServices()`, cleans D-cache (`dc civac`), and enters `EL2`.
- **Hardware Isolation (`EL2` + Stage-2 MMU):** Strict `W^X` permissions, unmapped hypervisor RAM, FP/SIMD register wiping on tenant switch, and lazy 4 KB **Copy-on-Write (CoW)** 1 MB WASM linear memory.
- **WebAssembly 1.0 + WASI Runtime:** Runs Clang/LLVM-compiled `.wasm` modules with `i64`, hardware `f32/f64`, `call_indirect`, `globals`, `br_table`, saturating conversions (`0xFC`), and `wasi_snapshot_preview1`.
- **Hard Preemption Watchdog:** Auto-detects **GICv2 & GICv3** (`CNTHP_EL2` timer PPI #26) to preempt infinite loops deterministically.
- **Bare-Metal PCIe NVMe 1.4 Driver:** Unified ECAM BAR allocator + `Admin/IO SQ/CQ` sector read/write (`LBA`).
- **SMP Multi-Core Load Balancer:** Boots all physical cores via PSCI `CPU_ON` with `LDAXR/STLXR` spinlocks and EL2 Stage-1 MMU.
- **Zero-Trust Networking & HTTPS Tool-Calling:** Auto-detects `Virtio-MMIO` & `Virtio-PCIe`, serves a TCP `:9001` JSON Control Plane, blocks SSRF (`169.254.169.254`, private LANs), and routes allowlisted HTTPS requests through an outbound proxy.
- **Crypto Auth, PMU Metering & Dashboard:** Constant-time **SHA-256 / HMAC-SHA256** verification inside `EL2` with anti-replay timestamps, `PMCCNTR_EL0` cycle accounting, tamper-proof Flight Recorder, and a live HTML5 + TLS gateway.

## Measured Benchmarks (QEMU TCG on ARM64 Android/Termux, 4 vCPUs)
| Workload | Execution Time | CoW Pages | Result |
| --- | --- | --- | --- |
| Warm WASI + `f64` + `clock_time_get` `.wasm` | **~598 µs** | 4 (16 KB) | `CLEAN_EXIT` (`1090`) |
| 4-Core SMP parallel batch (`MemFS` + compute) | **2.96 ms wall** | 1 / core | 4/4 `CLEAN_EXIT` |
| Infinite loop Watchdog preemption (`PRO` 35ms/30ms tier) | **~30.7 ms** | 1 (4 KB) | `WATCHDOG_KILLED` |
| Outbound HTTPS fetch from `.wasm` (`example.com`) | **~211 ms** | 4 (16 KB) | `577 bytes` HTML |
| NVMe PCIe LBA=1 write + read (`EL2` bare-metal) | Verified | — | `AEGIS_NVME_PERSIST_OK_2026` |

## Build & Run (Termux / Linux ARM64)
Requirements: `clang`, `lld` (including `lld-link`), `make`, `qemu-system-aarch64`, `ovmf`, `qemu-utils`, `python3`, `openssl`.

```bash
make
./run_uefi_termux.sh     # Real EDK2 UEFI -> BOOTAA64.EFI -> AegisHV v1.0.0
# or ./run_uefi_nvme.sh  # Same + VNC console on 127.0.0.1:5901
In a second terminal:
python3 aegis_gateway.py
# Open http://127.0.0.1:8080 (Live Dashboard) or https://127.0.0.1:8443 (TLS API)
Free under GNU AGPLv3 for research, tinkerers, and open-source projects.
See LICENSE and SECURITY.md.
