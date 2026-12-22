#ifndef ACPI_H
#define ACPI_H
#include <stdint.h>

int acpi_init(uint64_t rsdp_addr);
int acpi_is_active(void);
#endif
