.RECIPEPREFIX = >
CC         = clang
LD         = ld.lld
CFLAGS_EL2 = --target=aarch64-none-elf -ffreestanding -fno-stack-protector \
             -mgeneral-regs-only -mstrict-align -O2 -Wall -Wextra
CFLAGS_EL1 = --target=aarch64-none-elf -ffreestanding -fno-stack-protector \
             -mstrict-align -O2 -Wall -Wextra
ASFLAGS    = --target=aarch64-none-elf

OBJS = boot.o common.o uart.o pmm.o pmu_audit.o gic_watchdog.o \
       stage2.o fdt.o acpi.o pci.o nvme.o crypto_auth.o memfs.o billing.o elf_loader.o virtio_net.o net_fw.o \
       wasm_rt.o sandbox_agents.o hv_main.o

all: aegis_hv.elf esp/EFI/BOOT/BOOTAA64.EFI

boot.o: boot.S
>$(CC) $(ASFLAGS) -c boot.S -o boot.o

wasm_rt.o: wasm_rt.c
>$(CC) $(CFLAGS_EL1) -c wasm_rt.c -o wasm_rt.o

sandbox_agents.o: sandbox_agents.c
>$(CC) $(CFLAGS_EL1) -c sandbox_agents.c -o sandbox_agents.o

%.o: %.c
>$(CC) $(CFLAGS_EL2) -c $< -o $@

aegis_hv.elf: $(OBJS) linker.ld
>$(LD) -m aarch64elf -T linker.ld -o aegis_hv.elf $(OBJS)
>mkdir -p esp && cp -f aegis_hv.elf esp/aegis_hv.elf

clean:
>rm -f *.o aegis_hv.elf

esp/EFI/BOOT/BOOTAA64.EFI: boot_uefi.c uefi.h
>mkdir -p esp/EFI/BOOT
>$(CC) --target=aarch64-windows -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 -c boot_uefi.c -o boot_uefi.obj
>lld-link /subsystem:efi_application /entry:efi_main /out:esp/EFI/BOOT/BOOTAA64.EFI boot_uefi.obj

