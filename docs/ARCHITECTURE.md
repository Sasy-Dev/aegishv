# AegisHV Architecture

```text
+-------------------------------------------------------------------+
|  Client / AI Orchestrator / Browser Dashboard                     |
|  HTTP :8080  |  HTTPS TLS :8443  |  POST /v1/run, /v1/run_wasm    |
+---------------------------------+---------------------------------+
                                  |  HMAC-SHA256 Signed Commands
                                  v
+-------------------------------------------------------------------+
|  Host Control Gateway (aegis_gateway.py) + Outbound TLS Proxy     |
+------------------+----------------------------------+-------------+
                   | TCP :9001 (Virtio-PCIe)          | UDP :9002
                   v                                  v
+-------------------------------------------------------------------+
|  AegisHV EL2 Bare-Metal Hypervisor (UEFI BOOTAA64.EFI -> ACPI)    |
|  - EL2 Stage-1 MMU + 4-Core PSCI SMP + Hardware Spinlocks         |
|  - GICv2 / GICv3 Auto-Detect + CNTHP_EL2 Preemption Watchdog      |
|  - Unified PCIe ECAM Bus: Virtio-PCIe NIC + NVMe 1.4 SSD Driver   |
|  - Constant-Time SHA-256 / HMAC-SHA256 + Anti-Replay Verifier     |
|  - PMU Cycle Metering + Flight Recorder + Zero-Trust Firewall     |
+---------------------------------+---------------------------------+
                                  | Stage-2 MMU (W^X + Lazy CoW 4KB)
                                  v
+-------------------------------------------------------------------+
|  Isolated Guest Sandbox (EL1, VMID 1..4)                          |
|  - WebAssembly 1.0 + WASI + Hardware f32/f64 + 1 MB CoW Mem       |
|  - Dynamic ELF64 Payloads / AegisVM Bytecode                      |
|  - Ephemeral Per-VMID MemFS + Zero-Copy Shared Ring (0x40800000)  |
+-------------------------------------------------------------------+
