#include "uefi.h"

#define AEGIS_BOOT_MAGIC 0x414547424F4F5431ULL

typedef struct {
    uint64_t magic, rsdp_addr, fdt_addr, ram_base, ram_size;
} aegis_boot_info_t;

typedef struct {
    uint8_t  e_ident[16];
    uint16_t e_type, e_machine;
    uint32_t e_version;
    uint64_t e_entry, e_phoff, e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    uint32_t p_type, p_flags;
    uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
} Elf64_Phdr;

static aegis_boot_info_t g_boot_info;

static void u_zero(void *p, uint64_t n) {
    volatile uint8_t *b = (volatile uint8_t *)p;
    for (uint64_t i = 0; i < n; i++) b[i] = 0;
}
static void u_copy(void *d, const void *s, uint64_t n) {
    volatile uint8_t *dst = (volatile uint8_t *)d;
    const volatile uint8_t *src = (const volatile uint8_t *)s;
    for (uint64_t i = 0; i < n; i++) dst[i] = src[i];
}
static int guid_eq(const EFI_GUID *a, const EFI_GUID *b) {
    if (a->Data1 != b->Data1 || a->Data2 != b->Data2 || a->Data3 != b->Data3) return 0;
    for (int i = 0; i < 8; i++) if (a->Data4[i] != b->Data4[i]) return 0;
    return 1;
}
static void clean_cache_poc(uint64_t addr, uint64_t sz) {
    uint64_t end = (addr + sz + 63ULL) & ~63ULL;
    for (uint64_t p = addr & ~63ULL; p < end; p += 64ULL) {
        __asm__ volatile("dc civac, %0" : : "r"(p) : "memory");
    }
    __asm__ volatile("dsb sy\nisb\n" ::: "memory");
}
EFI_STATUS EFIAPI efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    EFI_BOOT_SERVICES *BS = SystemTable->BootServices;
    BS->SetWatchdogTimer(0, 0, 0, 0);

    uint16_t msg1[] = u"[AEGIS UEFI] Loading aegis_hv.elf from EFI Partition...\r\n";
    SystemTable->ConOut->OutputString(SystemTable->ConOut, msg1);

    EFI_GUID li_guid  = {0x5B1B31A1, 0x9562, 0x11d2, {0x8E,0x3F,0x00,0xA0,0xC9,0x69,0x72,0x3B}};
    EFI_GUID fs_guid  = {0x0964e5b22, 0x6459, 0x11d2, {0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
    EFI_GUID acpi_g   = {0x8868e871, 0xe4f1, 0x11d3, {0xbc,0x22,0x00,0x80,0xc7,0x3c,0x88,0x81}};
    EFI_GUID fdt_g    = {0xb1b621d5, 0xf19c, 0x41a5, {0x83,0x0b,0xd9,0x15,0x2c,0x69,0xaa,0xe0}};

    g_boot_info.magic = AEGIS_BOOT_MAGIC;
    g_boot_info.rsdp_addr = 0; g_boot_info.fdt_addr = 0;
    for (uint64_t i = 0; i < SystemTable->NumberOfTableEntries; i++) {
        if (guid_eq(&SystemTable->ConfigurationTable[i].VendorGuid, &acpi_g))
            g_boot_info.rsdp_addr = (uint64_t)SystemTable->ConfigurationTable[i].VendorTable;
        if (guid_eq(&SystemTable->ConfigurationTable[i].VendorGuid, &fdt_g))
            g_boot_info.fdt_addr = (uint64_t)SystemTable->ConfigurationTable[i].VendorTable;
    }

    EFI_LOADED_IMAGE_PROTOCOL *li = 0;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs = 0;
    EFI_FILE_PROTOCOL *root = 0, *file = 0;
    if (BS->HandleProtocol(ImageHandle, &li_guid, (void **)&li) != 0) return 1;
    if (BS->HandleProtocol(li->DeviceHandle, &fs_guid, (void **)&fs) != 0) return 2;
    if (fs->OpenVolume(fs, &root) != 0) return 3;
    uint16_t fname[] = u"\\aegis_hv.elf";
    if (root->Open(root, &file, fname, 1ULL, 0) != 0) return 4;

    uint64_t elf_buf = 0, elf_sz = 512 * 1024;
    if (BS->AllocatePages(0, 2, 128, &elf_buf) != 0) return 5;
    if (file->Read(file, &elf_sz, (void *)elf_buf) != 0) return 6;
    file->Close(file); root->Close(root);

    uint16_t msg2[] = u"[AEGIS UEFI] Calling ExitBootServices & entering EL2 Hypervisor!\r\n";
    SystemTable->ConOut->OutputString(SystemTable->ConOut, msg2);

    uint64_t map_sz = 16384, map_key = 0, desc_sz = 0; uint32_t desc_ver = 0;
    void *mmap = 0;
    BS->AllocatePool(2, map_sz, &mmap);
    for (int retry = 0; retry < 4; retry++) {
        uint64_t cur_sz = map_sz;
        if (BS->GetMemoryMap(&cur_sz, (EFI_MEMORY_DESCRIPTOR *)mmap, &map_key, &desc_sz, &desc_ver) == 0) {
            if (BS->ExitBootServices(ImageHandle, map_key) == 0) break;
        }
    }

    __asm__ volatile("msr daifset, #0xF" ::: "memory");

    Elf64_Ehdr *eh = (Elf64_Ehdr *)elf_buf;
    Elf64_Phdr *ph = (Elf64_Phdr *)(elf_buf + eh->e_phoff);
    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != 1) continue;
        u_copy((void *)ph[i].p_paddr, (const void *)(elf_buf + ph[i].p_offset), ph[i].p_filesz);
        if (ph[i].p_memsz > ph[i].p_filesz) {
            u_zero((void *)(ph[i].p_paddr + ph[i].p_filesz), ph[i].p_memsz - ph[i].p_filesz);
        }
        clean_cache_poc(ph[i].p_paddr, ph[i].p_memsz);
    }
    clean_cache_poc((uint64_t)&g_boot_info, sizeof(g_boot_info));

    /* Disable UEFI EL2 Stage-1 MMU cleanly before handing control to _start */
    uint64_t sctlr;
    __asm__ volatile("mrs %0, sctlr_el2" : "=r"(sctlr));
    sctlr &= ~((1ULL << 0) | (1ULL << 2) | (1ULL << 12));
    __asm__ volatile(
        "msr sctlr_el2, %0\n"
        "tlbi alle2\n"
        "ic iallu\n"
        "dsb sy\n"
        "isb\n"
        "mov x0, %1\n"
        "br %2\n"
        : : "r"(sctlr), "r"((uint64_t)&g_boot_info), "r"(eh->e_entry) : "x0", "memory"
    );
    return 0;
}
