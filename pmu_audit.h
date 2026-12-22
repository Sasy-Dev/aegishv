#ifndef PMU_AUDIT_H
#define PMU_AUDIT_H
#include <stdint.h>
typedef enum {
    EVT_VM_BOOT = 1, EVT_HVC_CALL, EVT_COW_FAULT, EVT_NET_ALLOW, EVT_NET_DENY,
    EVT_TRAP_KILL, EVT_WATCHDOG_KILL, EVT_ELF_LOAD, EVT_ELF_REJECT, EVT_BILLING_CHARGE, EVT_AUTH_FAIL
} audit_type_t;
void pmu_init(void);
uint64_t pmu_read_cycles(void);
void audit_log(uint16_t vmid, audit_type_t type, uint64_t arg1, uint64_t arg2);
void audit_dump(void);
void audit_dump_json_uart1(void);
#endif
