ENTRY(_start)

SECTIONS {
    . = 0x40100000;

    .text.boot : {
        *(.text.boot)
    }

    .text : {
        *(EXCLUDE_FILE(*sandbox_agents.o *wasm_rt.o) .text*)
    }

    .rodata : ALIGN(16) {
        *(EXCLUDE_FILE(*sandbox_agents.o *wasm_rt.o) .rodata*)
    }

    .data : ALIGN(16) {
        *(EXCLUDE_FILE(*sandbox_agents.o *wasm_rt.o) .data*)
    }

    .bss : ALIGN(16) {
        __bss_start = .;
        *(.bss*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }

    . = ALIGN(4096);
    __stack_el2_bottom = .;
    . += 0x20000;
    __stack_el2_top = .;

    . = 0x40400000;
    __sandbox_rx_start = .;
    .sandbox_rx : ALIGN(4096) {
        sandbox_agents.o(.text* .rodata* .data*)
        wasm_rt.o(.text* .rodata* .data*)
    }
    . = ALIGN(4096);
    __sandbox_rx_end = .;

    /DISCARD/ : {
        *(.comment*)
        *(.note*)
        *(.eh_frame*)
    }
}
