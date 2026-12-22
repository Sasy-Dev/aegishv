#ifndef WASM_RT_H
#define WASM_RT_H

#include <stdint.h>

int wasm_exec_module(const uint8_t *mod, uint32_t len, int32_t *out_ret);

#endif
