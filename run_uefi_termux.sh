#!/data/data/com.termux/files/usr/bin/bash
[ -f nvme.img ] || qemu-img create -f raw nvme.img 16M
EFI_FW="$PREFIX/share/qemu/edk2-aarch64-code.fd"
qemu-system-aarch64 \
    -M virt,virtualization=on,gic-version=3 \
    -cpu cortex-a57 -smp 4 -m 256M \
    -bios "$EFI_FW" -display none \
    -serial mon:stdio -serial tcp:127.0.0.1:9000,server,nowait \
    -drive file=fat:rw:esp,format=raw,if=virtio \
    -drive file=nvme.img,format=raw,if=none,id=nvm \
    -device nvme,serial=AEGIS-NVME-01,drive=nvm \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:9001-:9001 \
    -device virtio-net-pci,netdev=net0
