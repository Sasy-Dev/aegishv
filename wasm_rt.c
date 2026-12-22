#include "wasm_rt.h"
#include "common.h"

#define MAX_TYPES   48
#define MAX_FUNCS   128
#define MAX_GLOBALS 32
#define MAX_TABLE   128
#define MAX_LOCALS  384
#define MAX_STACK   384
#define MAX_CTRL    48
#define MAX_CALLS   32

typedef union {
    int32_t i32; int64_t i64; float f32; double f64; uint32_t u32; uint64_t u64;
} wasm_val_t;

typedef enum {
    IMP_NONE = 0, IMP_LOG, IMP_SET_OUTPUT, IMP_NET_DNS, IMP_FS_WRITE,
    IMP_WASI_FD_WRITE, IMP_WASI_FD_READ, IMP_WASI_CLOCK_TIME,
    IMP_WASI_RANDOM_GET, IMP_WASI_PROC_EXIT, IMP_WASI_STUB_ZERO, IMP_HTTP_CALL
} host_imp_t;

typedef struct { uint8_t nparams, nrets; } wasm_type_t;
typedef struct {
    uint8_t is_import, type_idx;
    host_imp_t imp_id;
    uint32_t code_off, code_end;
} wasm_func_t;
typedef struct { uint8_t kind, arity; uint32_t start_pc, end_pc, sp_base; } wasm_ctrl_t;
typedef struct { uint32_t ret_pc, code_end, locals_base, ctrl_base; } wasm_frame_t;

static void w_zero(void *p, uint32_t n) {
    volatile uint8_t *b = (volatile uint8_t *)p;
    for (uint32_t i = 0; i < n; i++) b[i] = 0;
}
static void w_copy(void *d, const void *s, uint32_t n) {
    volatile uint8_t *dst = (volatile uint8_t *)d;
    const volatile uint8_t *src = (const volatile uint8_t *)s;
    for (uint32_t i = 0; i < n; i++) dst[i] = src[i];
}
static int w_streq(const char *a, uint32_t alen, const char *b) {
    uint32_t i = 0;
    while (i < alen && b[i]) { if (a[i] != b[i]) return 0; i++; }
    return (i == alen && b[i] == '\0');
}

static uint16_t m_rd16(const uint8_t *m, uint32_t a) { return (uint16_t)m[a] | ((uint16_t)m[a+1] << 8); }
static uint32_t m_rd32(const uint8_t *m, uint32_t a) {
    return (uint32_t)m[a] | ((uint32_t)m[a+1] << 8) | ((uint32_t)m[a+2] << 16) | ((uint32_t)m[a+3] << 24);
}
static uint64_t m_rd64(const uint8_t *m, uint32_t a) { return (uint64_t)m_rd32(m, a) | ((uint64_t)m_rd32(m, a + 4) << 32); }
static void m_wr16(uint8_t *m, uint32_t a, uint16_t v) { m[a] = (uint8_t)v; m[a+1] = (uint8_t)(v >> 8); }
static void m_wr32(uint8_t *m, uint32_t a, uint32_t v) {
    m[a] = (uint8_t)v; m[a+1] = (uint8_t)(v >> 8); m[a+2] = (uint8_t)(v >> 16); m[a+3] = (uint8_t)(v >> 24);
}
static void m_wr64(uint8_t *m, uint32_t a, uint64_t v) { m_wr32(m, a, (uint32_t)v); m_wr32(m, a + 4, (uint32_t)(v >> 32)); }

static inline uint64_t w_hvc1(uint64_t imm, uint64_t a0) {
    register uint64_t x0 __asm__("x0") = a0;
    if (imm == 1)      __asm__ volatile("hvc #1" : "+r"(x0) : : "memory");
    else if (imm == 4) __asm__ volatile("hvc #4" : "+r"(x0) : : "memory");
    else               __asm__ volatile("hvc #0" : "+r"(x0) : : "memory");
    return x0;
}
static inline uint64_t w_hvc_net(uint32_t ip, uint16_t port) {
    register uint64_t x0 __asm__("x0") = ip, x1 __asm__("x1") = port;
    __asm__ volatile("hvc #3" : "+r"(x0) : "r"(x1) : "memory");
    return x0;
}
static inline uint64_t w_hvc_fswrite(const char *nm, const char *dt, uint32_t len) {
    register uint64_t x0 __asm__("x0") = (uint64_t)nm, x1 __asm__("x1") = (uint64_t)dt, x2 __asm__("x2") = len;
    __asm__ volatile("hvc #6" : "+r"(x0) : "r"(x1), "r"(x2) : "memory");
    return x0;
}

static inline int32_t w_hvc_http(const char *url, uint32_t len) {
    register uint64_t x0 __asm__("x0") = (uint64_t)url, x1 __asm__("x1") = len;
    __asm__ volatile("hvc #9" : "+r"(x0) : "r"(x1) : "memory");
    return (int32_t)x0;
}
static uint32_t read_u32_leb(const uint8_t *b, uint32_t *pos, uint32_t end) {
    uint32_t res = 0, shift = 0;
    while (*pos < end) {
        uint8_t byte = b[(*pos)++];
        res |= (uint32_t)(byte & 0x7FU) << shift;
        if (!(byte & 0x80U)) break;
        shift += 7;
    }
    return res;
}
static int32_t read_i32_leb(const uint8_t *b, uint32_t *pos, uint32_t end) {
    uint32_t res = 0, shift = 0; uint8_t byte = 0;
    while (*pos < end) {
        byte = b[(*pos)++]; res |= (uint32_t)(byte & 0x7FU) << shift; shift += 7;
        if (!(byte & 0x80U)) break;
    }
    if ((shift < 32) && (byte & 0x40U)) res |= (~0U << shift);
    return (int32_t)res;
}
static int64_t read_i64_leb(const uint8_t *b, uint32_t *pos, uint32_t end) {
    uint64_t res = 0; uint32_t shift = 0; uint8_t byte = 0;
    while (*pos < end) {
        byte = b[(*pos)++]; res |= (uint64_t)(byte & 0x7FU) << shift; shift += 7;
        if (!(byte & 0x80U)) break;
    }
    if ((shift < 64) && (byte & 0x40U)) res |= (~0ULL << shift);
    return (int64_t)res;
}

static uint32_t skip_imm(const uint8_t *m, uint32_t p, uint32_t end) {
    uint8_t op = m[p++];
    if (op == 0x02 || op == 0x03 || op == 0x04) p++;
    else if (op == 0x0C || op == 0x0D || op == 0x10 || (op >= 0x20 && op <= 0x24) || op == 0x3F || op == 0x40)
        (void)read_u32_leb(m, &p, end);
    else if (op == 0x41) (void)read_i32_leb(m, &p, end);
    else if (op == 0x42) (void)read_i64_leb(m, &p, end);
    else if (op == 0x43) p += 4;
    else if (op == 0x44) p += 8;
    else if (op >= 0x28 && op <= 0x3E) { (void)read_u32_leb(m, &p, end); (void)read_u32_leb(m, &p, end); }
    else if (op == 0x0E) { uint32_t n = read_u32_leb(m, &p, end); for (uint32_t i = 0; i <= n; i++) (void)read_u32_leb(m, &p, end); }
    else if (op == 0x11) { (void)read_u32_leb(m, &p, end); p++; }
    else if (op == 0xFC) { uint32_t sub = read_u32_leb(m, &p, end); if (sub == 10) p += 2; else if (sub == 11) p += 1; }
    return p;
}

static uint32_t find_match_end(const uint8_t *m, uint32_t p, uint32_t end, uint32_t *out_else) {
    int depth = 1;
    if (out_else) *out_else = 0;
    while (p < end) {
        uint8_t op = m[p];
        if (op == 0x02 || op == 0x03 || op == 0x04) depth++;
        else if (op == 0x05 && depth == 1 && out_else) *out_else = p + 1;
        else if (op == 0x0B) { depth--; if (depth == 0) return p; }
        p = skip_imm(m, p, end);
    }
    return end;
}

static inline float  f32_sqrt(float x)   { float r;  __asm__("fsqrt %s0, %s1" : "=w"(r) : "w"(x)); return r; }
static inline float  f32_ceil(float x)   { float r;  __asm__("frintp %s0, %s1" : "=w"(r) : "w"(x)); return r; }
static inline float  f32_floor(float x)  { float r;  __asm__("frintm %s0, %s1" : "=w"(r) : "w"(x)); return r; }
static inline float  f32_trunc(float x)  { float r;  __asm__("frintz %s0, %s1" : "=w"(r) : "w"(x)); return r; }
static inline float  f32_near(float x)   { float r;  __asm__("frintn %s0, %s1" : "=w"(r) : "w"(x)); return r; }
static inline float  f32_abs(float x)    { float r;  __asm__("fabs %s0, %s1" : "=w"(r) : "w"(x)); return r; }
static inline double f64_sqrt(double x)  { double r; __asm__("fsqrt %d0, %d1" : "=w"(r) : "w"(x)); return r; }
static inline double f64_ceil(double x)  { double r; __asm__("frintp %d0, %d1" : "=w"(r) : "w"(x)); return r; }
static inline double f64_floor(double x) { double r; __asm__("frintm %d0, %d1" : "=w"(r) : "w"(x)); return r; }
static inline double f64_trunc(double x) { double r; __asm__("frintz %d0, %d1" : "=w"(r) : "w"(x)); return r; }
static inline double f64_near(double x)  { double r; __asm__("frintn %d0, %d1" : "=w"(r) : "w"(x)); return r; }
static inline double f64_abs(double x)   { double r; __asm__("fabs %d0, %d1" : "=w"(r) : "w"(x)); return r; }
int wasm_exec_module(const uint8_t *mod, uint32_t len, int32_t *out_ret) {
    if (len < 8 || mod[0] != 0x00 || mod[1] != 0x61 || mod[2] != 0x73 || mod[3] != 0x6D) return -1;

    uint8_t *mem = (uint8_t *)WASM_MEM_IPA;
    uint32_t cur_mem_pages = 2, mem_bytes = WASM_MEM_MAX;

    wasm_type_t types[MAX_TYPES];
    wasm_func_t funcs[MAX_FUNCS];
    wasm_val_t  globals[MAX_GLOBALS];
    uint32_t    table[MAX_TABLE];
    wasm_val_t  stack[MAX_STACK];
    wasm_val_t  locals[MAX_LOCALS];
    wasm_ctrl_t ctrl[MAX_CTRL];
    wasm_frame_t frames[MAX_CALLS];

    w_zero(types, sizeof(types)); w_zero(funcs, sizeof(funcs));
    w_zero(globals, sizeof(globals)); w_zero(table, sizeof(table)); w_zero(locals, sizeof(locals));

    uint32_t ntypes = 0, nfuncs = 0, nimports = 0, nglobals = 0;
    int32_t entry_func = -1;

    uint32_t pos = 8;
    while (pos < len) {
        uint8_t sec_id = mod[pos++];
        uint32_t sec_len = read_u32_leb(mod, &pos, len);
        uint32_t sec_end = pos + sec_len;
        if (sec_end > len) return -2;

        if (sec_id == 1) {
            uint32_t cnt = read_u32_leb(mod, &pos, sec_end);
            for (uint32_t i = 0; i < cnt && ntypes < MAX_TYPES; i++) {
                pos++;
                uint32_t np = read_u32_leb(mod, &pos, sec_end); pos += np;
                uint32_t nr = read_u32_leb(mod, &pos, sec_end); pos += nr;
                types[ntypes].nparams = (uint8_t)np; types[ntypes].nrets = (uint8_t)nr;
                ntypes++;
            }
        } else if (sec_id == 2) {
            uint32_t cnt = read_u32_leb(mod, &pos, sec_end);
            for (uint32_t i = 0; i < cnt && nfuncs < MAX_FUNCS; i++) {
                uint32_t mlen = read_u32_leb(mod, &pos, sec_end);
                const char *mname = (const char *)(mod + pos); pos += mlen;
                uint32_t nlen = read_u32_leb(mod, &pos, sec_end);
                const char *nm = (const char *)(mod + pos); pos += nlen;
                uint8_t kind = mod[pos++];
                if (kind == 0) {
                    uint32_t tidx = read_u32_leb(mod, &pos, sec_end);
                    funcs[nfuncs].is_import = 1; funcs[nfuncs].type_idx = (uint8_t)tidx;
                    if (w_streq(mname, mlen, "wasi_snapshot_preview1")) {
                        if (w_streq(nm, nlen, "fd_write"))            funcs[nfuncs].imp_id = IMP_WASI_FD_WRITE;
                        else if (w_streq(nm, nlen, "fd_read"))        funcs[nfuncs].imp_id = IMP_WASI_FD_READ;
                        else if (w_streq(nm, nlen, "clock_time_get")) funcs[nfuncs].imp_id = IMP_WASI_CLOCK_TIME;
                        else if (w_streq(nm, nlen, "random_get"))     funcs[nfuncs].imp_id = IMP_WASI_RANDOM_GET;
                        else if (w_streq(nm, nlen, "proc_exit"))      funcs[nfuncs].imp_id = IMP_WASI_PROC_EXIT;
                        else                                          funcs[nfuncs].imp_id = IMP_WASI_STUB_ZERO;
                    } else {
                        if (w_streq(nm, nlen, "aegis_log"))             funcs[nfuncs].imp_id = IMP_LOG;
                        else if (w_streq(nm, nlen, "aegis_set_output")) funcs[nfuncs].imp_id = IMP_SET_OUTPUT;
                        else if (w_streq(nm, nlen, "aegis_net_dns"))    funcs[nfuncs].imp_id = IMP_NET_DNS;
                        else if (w_streq(nm, nlen, "aegis_fs_write"))   funcs[nfuncs].imp_id = IMP_FS_WRITE;
                        else if (w_streq(nm, nlen, "aegis_http_call"))  funcs[nfuncs].imp_id = IMP_HTTP_CALL;
                    }
                    nfuncs++; nimports++;
                } else if (kind == 1) { pos++; (void)read_u32_leb(mod, &pos, sec_end); pos++; }
                else if (kind == 2)   { uint8_t f = mod[pos++]; (void)read_u32_leb(mod, &pos, sec_end); if (f) (void)read_u32_leb(mod, &pos, sec_end); }
                else if (kind == 3)   { pos += 2; }
            }
        } else if (sec_id == 3) {
            uint32_t cnt = read_u32_leb(mod, &pos, sec_end);
            for (uint32_t i = 0; i < cnt && nfuncs < MAX_FUNCS; i++) {
                funcs[nfuncs].is_import = 0; funcs[nfuncs].type_idx = (uint8_t)read_u32_leb(mod, &pos, sec_end); nfuncs++;
            }
        } else if (sec_id == 5) {
            if (read_u32_leb(mod, &pos, sec_end) > 0) {
                uint8_t fl = mod[pos++]; cur_mem_pages = read_u32_leb(mod, &pos, sec_end);
                if (cur_mem_pages == 0) cur_mem_pages = 1;
                if (cur_mem_pages > 32) cur_mem_pages = 16;
                if (fl) (void)read_u32_leb(mod, &pos, sec_end);
            }
        } else if (sec_id == 6) {
            uint32_t cnt = read_u32_leb(mod, &pos, sec_end);
            for (uint32_t i = 0; i < cnt && nglobals < MAX_GLOBALS; i++) {
                pos += 2; uint8_t iop = mod[pos++];
                if (iop == 0x41) {
                    int32_t v = read_i32_leb(mod, &pos, sec_end);
                    if (v > (int32_t)WASM_MEM_MAX) v = (int32_t)WASM_MEM_MAX;
                    globals[nglobals].i32 = v;
                } else if (iop == 0x42) globals[nglobals].i64 = read_i64_leb(mod, &pos, sec_end);
                else if (iop == 0x43) { globals[nglobals].u32 = m_rd32(mod, pos); pos += 4; }
                else if (iop == 0x44) { globals[nglobals].u64 = m_rd64(mod, pos); pos += 8; }
                pos++; nglobals++;
            }
        } else if (sec_id == 7) {
            uint32_t cnt = read_u32_leb(mod, &pos, sec_end);
            for (uint32_t i = 0; i < cnt; i++) {
                uint32_t nlen = read_u32_leb(mod, &pos, sec_end);
                const char *nm = (const char *)(mod + pos); pos += nlen;
                uint8_t kind = mod[pos++]; uint32_t idx = read_u32_leb(mod, &pos, sec_end);
                if (kind == 0 && (w_streq(nm, nlen, "main") || w_streq(nm, nlen, "_start") || w_streq(nm, nlen, "run")))
                    entry_func = (int32_t)idx;
            }
        } else if (sec_id == 9) {
            uint32_t cnt = read_u32_leb(mod, &pos, sec_end);
            for (uint32_t i = 0; i < cnt; i++) {
                if (read_u32_leb(mod, &pos, sec_end) == 0) {
                    int32_t off = (mod[pos++] == 0x41) ? read_i32_leb(mod, &pos, sec_end) : 0;
                    pos++; uint32_t fcnt = read_u32_leb(mod, &pos, sec_end);
                    for (uint32_t k = 0; k < fcnt; k++) {
                        uint32_t fidx = read_u32_leb(mod, &pos, sec_end);
                        if (off >= 0 && (uint32_t)off + k < MAX_TABLE) table[(uint32_t)off + k] = fidx;
                    }
                }
            }
        } else if (sec_id == 10) {
            uint32_t cnt = read_u32_leb(mod, &pos, sec_end);
            for (uint32_t i = 0; i < cnt && (nimports + i) < MAX_FUNCS; i++) {
                uint32_t bsz = read_u32_leb(mod, &pos, sec_end);
                funcs[nimports + i].code_off = pos; funcs[nimports + i].code_end = pos + bsz; pos += bsz;
            }
        } else if (sec_id == 11) {
            uint32_t cnt = read_u32_leb(mod, &pos, sec_end);
            for (uint32_t i = 0; i < cnt; i++) {
                if (read_u32_leb(mod, &pos, sec_end) == 0) {
                    int32_t off = (mod[pos++] == 0x41) ? read_i32_leb(mod, &pos, sec_end) : 0;
                    pos++; uint32_t dlen = read_u32_leb(mod, &pos, sec_end);
                    if (off >= 0 && (uint32_t)off + dlen <= mem_bytes) w_copy(mem + off, mod + pos, dlen);
                    pos += dlen;
                }
            }
        }
        pos = sec_end;
    }
    if (entry_func < 0 || (uint32_t)entry_func >= nfuncs) return -3;

    uint32_t sp = 0, csp = 0, fsp = 0, lbase = 0;
    uint32_t pc = funcs[entry_func].code_off, fend = funcs[entry_func].code_end;
    uint32_t nloc_grp = read_u32_leb(mod, &pc, fend), tot_loc = types[funcs[entry_func].type_idx].nparams;
    for (uint32_t g = 0; g < nloc_grp; g++) { tot_loc += read_u32_leb(mod, &pc, fend); pc++; }
    w_zero(locals, tot_loc * (uint32_t)sizeof(wasm_val_t));

    volatile aegis_ring_t *ring = (volatile aegis_ring_t *)SHARED_RING_IPA;
    uint64_t prng_state = 0x9E3779B97F4A7C15ULL;

    while (pc < fend) {
        uint8_t op = mod[pc++];

        if (op == 0x00) return -4;
        else if (op == 0x01) continue;
        else if (op == 0x02 || op == 0x03) {
            uint8_t bt = mod[pc++]; uint32_t end_p = find_match_end(mod, pc, fend, 0);
            if (csp >= MAX_CTRL) return -5;
            ctrl[csp].kind = (op == 0x03) ? 1 : 0; ctrl[csp].arity = (bt == 0x40) ? 0 : 1;
            ctrl[csp].start_pc = pc; ctrl[csp].end_pc = end_p; ctrl[csp].sp_base = sp; csp++;
        } else if (op == 0x04) {
            uint8_t bt = mod[pc++], ar = (bt == 0x40) ? 0 : 1;
            int32_t cond = stack[--sp].i32; uint32_t else_p = 0;
            uint32_t end_p = find_match_end(mod, pc, fend, &else_p);
            if (cond) {
                if (csp >= MAX_CTRL) return -5;
                ctrl[csp].kind = 2; ctrl[csp].arity = ar; ctrl[csp].start_pc = pc;
                ctrl[csp].end_pc = end_p; ctrl[csp].sp_base = sp; csp++;
            } else if (else_p) {
                if (csp >= MAX_CTRL) return -5;
                ctrl[csp].kind = 2; ctrl[csp].arity = ar; ctrl[csp].start_pc = else_p;
                ctrl[csp].end_pc = end_p; ctrl[csp].sp_base = sp; csp++; pc = else_p;
            } else pc = end_p + 1;
        } else if (op == 0x05) { pc = ctrl[csp - 1].end_pc + 1; csp--; }
        else if (op == 0x0B) {
            if (csp > 0) csp--;
            else if (fsp > 0) {
                fsp--; pc = frames[fsp].ret_pc; fend = frames[fsp].code_end;
                lbase = frames[fsp].locals_base; csp = frames[fsp].ctrl_base;
            } else break;
        } else if (op == 0x0C || op == 0x0D || op == 0x0E) {
            uint32_t depth = 0; int32_t take = 1;
            if (op == 0x0E) {
                uint32_t cnt = read_u32_leb(mod, &pc, fend), idx = (uint32_t)stack[--sp].i32, ch = 0;
                for (uint32_t k = 0; k <= cnt; k++) {
                    uint32_t lbl = read_u32_leb(mod, &pc, fend);
                    if (k == idx || (k == cnt && idx >= cnt)) ch = lbl;
                }
                depth = ch;
            } else {
                depth = read_u32_leb(mod, &pc, fend);
                if (op == 0x0D) take = stack[--sp].i32;
            }
            if (take) {
                if (depth >= csp) {
                    if (fsp > 0) {
                        fsp--; pc = frames[fsp].ret_pc; fend = frames[fsp].code_end;
                        lbase = frames[fsp].locals_base; csp = frames[fsp].ctrl_base; continue;
                    }
                    break;
                }
                uint32_t tgt = csp - 1 - depth;
                if (ctrl[tgt].kind == 1) { sp = ctrl[tgt].sp_base; csp = tgt + 1; pc = ctrl[tgt].start_pc; }
                else {
                    if (ctrl[tgt].arity && sp > ctrl[tgt].sp_base) stack[ctrl[tgt].sp_base] = stack[sp - 1];
                    sp = ctrl[tgt].sp_base + ctrl[tgt].arity; pc = ctrl[tgt].end_pc + 1; csp = tgt;
                }
            }
        } else if (op == 0x0F) {
            if (fsp > 0) {
                fsp--; pc = frames[fsp].ret_pc; fend = frames[fsp].code_end;
                lbase = frames[fsp].locals_base; csp = frames[fsp].ctrl_base;
            } else break;
        } else if (op == 0x10 || op == 0x11) {
            uint32_t fidx = 0;
            if (op == 0x11) {
                (void)read_u32_leb(mod, &pc, fend); pc++;
                uint32_t elem = (uint32_t)stack[--sp].i32;
                if (elem >= MAX_TABLE) return -6;
                fidx = table[elem];
            } else fidx = read_u32_leb(mod, &pc, fend);
            if (fidx >= nfuncs) return -6;
            wasm_func_t *fn = &funcs[fidx];
            if (fn->is_import) {
                if (fn->imp_id == IMP_LOG) {
                    uint32_t slen = stack[--sp].u32, sptr = stack[--sp].u32;
                    if (sptr + slen <= mem_bytes) {
                        char tmp[96]; uint32_t n = slen < 95 ? slen : 95;
                        w_copy(tmp, mem + sptr, n); tmp[n] = '\0'; w_hvc1(1, (uint64_t)tmp);
                    }
                } else if (fn->imp_id == IMP_SET_OUTPUT) {
                    uint32_t slen = stack[--sp].u32, sptr = stack[--sp].u32;
                    if (sptr + slen <= mem_bytes) {
                        uint32_t n = slen < 250 ? slen : 250;
                        w_copy((void *)ring->resp_buf, mem + sptr, n);
                        ring->resp_buf[n] = '\0'; ring->resp_len = n; w_hvc1(4, 0);
                    }
                } else if (fn->imp_id == IMP_NET_DNS) {
                    uint16_t port = (uint16_t)stack[--sp].u32; uint32_t ip = stack[--sp].u32;
                    w_hvc_net(ip, port);
                } else if (fn->imp_id == IMP_FS_WRITE) {
                    uint32_t dlen = stack[--sp].u32, dptr = stack[--sp].u32, nptr = stack[--sp].u32;
                    if (nptr < mem_bytes && dptr + dlen <= mem_bytes) {
                        char nm[24]; int ni = 0;
                        while (ni < 23 && (nptr + (uint32_t)ni) < mem_bytes && mem[nptr + ni]) { nm[ni] = (char)mem[nptr + ni]; ni++; }
                        nm[ni] = '\0'; char dt[128]; uint32_t dn = dlen < 127 ? dlen : 127;
                        w_copy(dt, mem + dptr, dn); w_hvc_fswrite(nm, dt, dn);
                    }
                } else if (fn->imp_id == IMP_HTTP_CALL) {
                    uint32_t omax = stack[--sp].u32, optr = stack[--sp].u32;
                    uint32_t ulen = stack[--sp].u32, uptr = stack[--sp].u32;
                    uint32_t un = ulen < 250 ? ulen : 250;
                    if (uptr + un <= mem_bytes) {
                        w_copy((void *)ring->resp_buf, mem + uptr, un); ring->resp_buf[un] = 0;
                        int32_t rbytes = w_hvc_http((const char *)(SHARED_RING_IPA + 0x600UL), un);
                        if (rbytes > 0 && optr + (uint32_t)rbytes <= mem_bytes) {
                            uint32_t cp = (uint32_t)rbytes < omax ? (uint32_t)rbytes : omax;
                            w_copy(mem + optr, (const void *)ring->resp_buf, cp);
                        }
                        stack[sp++].i32 = rbytes;
                    } else stack[sp++].i32 = -1;
                } else if (fn->imp_id == IMP_WASI_FD_WRITE) {
                    uint32_t nwr_p = stack[--sp].u32, iovs_cnt = stack[--sp].u32;
                    uint32_t iovs_p = stack[--sp].u32, fd = stack[--sp].u32, total = 0;
                    if (fd == 1 || fd == 2) {
                        for (uint32_t iv = 0; iv < iovs_cnt && iovs_p + iv*8 + 8 <= mem_bytes; iv++) {
                            uint32_t bp = m_rd32(mem, iovs_p + iv*8), bl = m_rd32(mem, iovs_p + iv*8 + 4);
                            if (bp + bl <= mem_bytes) {
                                uint32_t cur = ring->resp_len;
                                for (uint32_t k = 0; k < bl && (cur + k) < 1500; k++) {
                                    char c = (char)mem[bp + k];
                                    ring->resp_buf[cur + k] = (c != '\n' && c != '\r') ? c : ' ';
                                }
                                ring->resp_len = cur + ((cur + bl < 1500) ? bl : (1500 - cur));
                                ring->resp_buf[ring->resp_len] = '\0'; total += bl;
                            }
                        }
                    }
                    if (nwr_p + 4 <= mem_bytes) m_wr32(mem, nwr_p, total);
                    stack[sp++].i32 = 0;
                } else if (fn->imp_id == IMP_WASI_FD_READ) {
                    uint32_t nr_p = stack[--sp].u32; sp -= 3;
                    if (nr_p + 4 <= mem_bytes) m_wr32(mem, nr_p, 0);
                    stack[sp++].i32 = 0;
                } else if (fn->imp_id == IMP_WASI_CLOCK_TIME) {
                    uint32_t tp = stack[--sp].u32; sp -= 2;
                    uint64_t ticks; __asm__ volatile("mrs %0, cntpct_el0" : "=r"(ticks));
                    if (tp + 8 <= mem_bytes) m_wr64(mem, tp, ticks * 16ULL);
                    stack[sp++].i32 = 0;
                } else if (fn->imp_id == IMP_WASI_RANDOM_GET) {
                    uint32_t blen = stack[--sp].u32, bp = stack[--sp].u32;
                    for (uint32_t k = 0; k < blen && (bp + k) < mem_bytes; k++) {
                        prng_state ^= prng_state << 13; prng_state ^= prng_state >> 7; prng_state ^= prng_state << 17;
                        mem[bp + k] = (uint8_t)prng_state;
                    }
                    stack[sp++].i32 = 0;
                } else if (fn->imp_id == IMP_WASI_PROC_EXIT) {
                    *out_ret = stack[--sp].i32; return 0;
                } else if (fn->imp_id == IMP_WASI_STUB_ZERO) {
                    sp -= types[fn->type_idx].nparams;
                    if (types[fn->type_idx].nrets > 0) stack[sp++].i32 = 0;
                }
            } else {
                if (fsp >= MAX_CALLS) return -7;
                uint8_t np = types[fn->type_idx].nparams;
                uint32_t new_lbase = lbase + 16;
                if (new_lbase + 16 > MAX_LOCALS) return -7;
                for (int32_t p = (int32_t)np - 1; p >= 0; p--) locals[new_lbase + (uint32_t)p] = stack[--sp];
                frames[fsp].ret_pc = pc; frames[fsp].code_end = fend;
                frames[fsp].locals_base = lbase; frames[fsp].ctrl_base = csp;
                fsp++; lbase = new_lbase; pc = fn->code_off; fend = fn->code_end;
                uint32_t ng = read_u32_leb(mod, &pc, fend), extra = 0;
                for (uint32_t g = 0; g < ng; g++) { extra += read_u32_leb(mod, &pc, fend); pc++; }
                w_zero(&locals[lbase + np], extra * (uint32_t)sizeof(wasm_val_t));
            }
        }
        else if (op == 0x1A) { sp--; }
        else if (op == 0x1B) { int32_t c = stack[--sp].i32; wasm_val_t b = stack[--sp], a = stack[--sp]; stack[sp++] = c ? a : b; }
        else if (op == 0x20) { stack[sp++] = locals[lbase + read_u32_leb(mod, &pc, fend)]; }
        else if (op == 0x21) { locals[lbase + read_u32_leb(mod, &pc, fend)] = stack[--sp]; }
        else if (op == 0x22) { locals[lbase + read_u32_leb(mod, &pc, fend)] = stack[sp - 1]; }
        else if (op == 0x23) { stack[sp++] = globals[read_u32_leb(mod, &pc, fend)]; }
        else if (op == 0x24) { globals[read_u32_leb(mod, &pc, fend)] = stack[--sp]; }
        else if (op >= 0x28 && op <= 0x35) {
            (void)read_u32_leb(mod, &pc, fend); uint32_t off = read_u32_leb(mod, &pc, fend);
            uint32_t a = stack[--sp].u32 + off; if (a + 8 > mem_bytes) return -8;
            if (op == 0x28 || op == 0x2A) stack[sp++].u32 = m_rd32(mem, a);
            else if (op == 0x29 || op == 0x2B) stack[sp++].u64 = m_rd64(mem, a);
            else if (op == 0x2C) stack[sp++].i32 = (int8_t)mem[a];
            else if (op == 0x2D) stack[sp++].i32 = (int32_t)mem[a];
            else if (op == 0x2E) stack[sp++].i32 = (int16_t)m_rd16(mem, a);
            else if (op == 0x2F) stack[sp++].i32 = (int32_t)m_rd16(mem, a);
            else if (op == 0x30) stack[sp++].i64 = (int8_t)mem[a];
            else if (op == 0x31) stack[sp++].i64 = (int64_t)mem[a];
            else if (op == 0x32) stack[sp++].i64 = (int16_t)m_rd16(mem, a);
            else if (op == 0x33) stack[sp++].i64 = (int64_t)m_rd16(mem, a);
            else if (op == 0x34) stack[sp++].i64 = (int32_t)m_rd32(mem, a);
            else stack[sp++].i64 = (int64_t)m_rd32(mem, a);
        } else if (op >= 0x36 && op <= 0x3E) {
            (void)read_u32_leb(mod, &pc, fend); uint32_t off = read_u32_leb(mod, &pc, fend);
            wasm_val_t v = stack[--sp]; uint32_t a = stack[--sp].u32 + off; if (a + 8 > mem_bytes) return -8;
            if (op == 0x36 || op == 0x38) m_wr32(mem, a, v.u32);
            else if (op == 0x37 || op == 0x39) m_wr64(mem, a, v.u64);
            else if (op == 0x3A || op == 0x3C) mem[a] = (uint8_t)v.u32;
            else if (op == 0x3B || op == 0x3D) m_wr16(mem, a, (uint16_t)v.u32);
            else m_wr32(mem, a, (uint32_t)v.u64);
        } else if (op == 0x3F) { pc++; stack[sp++].i32 = (int32_t)cur_mem_pages; }
        else if (op == 0x40) {
            pc++; uint32_t d = stack[--sp].u32;
            if (cur_mem_pages + d <= 32) { stack[sp++].i32 = (int32_t)cur_mem_pages; cur_mem_pages += d; }
            else stack[sp++].i32 = -1;
        } else if (op == 0x41) { stack[sp++].i32 = read_i32_leb(mod, &pc, fend); }
        else if (op == 0x42)   { stack[sp++].i64 = read_i64_leb(mod, &pc, fend); }
        else if (op == 0x43)   { stack[sp++].u32 = m_rd32(mod, pc); pc += 4; }
        else if (op == 0x44)   { stack[sp++].u64 = m_rd64(mod, pc); pc += 8; }
        else if (op == 0x45)   { stack[sp - 1].i32 = (stack[sp - 1].i32 == 0); }
        else if (op >= 0x46 && op <= 0x4F) {
            int32_t b = stack[--sp].i32, a = stack[--sp].i32;
            if (op == 0x46) stack[sp++].i32 = (a == b); else if (op == 0x47) stack[sp++].i32 = (a != b);
            else if (op == 0x48) stack[sp++].i32 = (a < b); else if (op == 0x49) stack[sp++].i32 = ((uint32_t)a < (uint32_t)b);
            else if (op == 0x4A) stack[sp++].i32 = (a > b); else if (op == 0x4B) stack[sp++].i32 = ((uint32_t)a > (uint32_t)b);
            else if (op == 0x4C) stack[sp++].i32 = (a <= b); else if (op == 0x4D) stack[sp++].i32 = ((uint32_t)a <= (uint32_t)b);
            else if (op == 0x4E) stack[sp++].i32 = (a >= b); else stack[sp++].i32 = ((uint32_t)a >= (uint32_t)b);
        } else if (op == 0x50) { stack[sp - 1].i32 = (stack[sp - 1].i64 == 0); }
        else if (op >= 0x51 && op <= 0x5A) {
            int64_t b = stack[--sp].i64, a = stack[--sp].i64;
            if (op == 0x51) stack[sp++].i32 = (a == b); else if (op == 0x52) stack[sp++].i32 = (a != b);
            else if (op == 0x53) stack[sp++].i32 = (a < b); else if (op == 0x54) stack[sp++].i32 = ((uint64_t)a < (uint64_t)b);
            else if (op == 0x55) stack[sp++].i32 = (a > b); else if (op == 0x56) stack[sp++].i32 = ((uint64_t)a > (uint64_t)b);
            else if (op == 0x57) stack[sp++].i32 = (a <= b); else if (op == 0x58) stack[sp++].i32 = ((uint64_t)a <= (uint64_t)b);
            else if (op == 0x59) stack[sp++].i32 = (a >= b); else stack[sp++].i32 = ((uint64_t)a >= (uint64_t)b);
        } else if (op >= 0x5B && op <= 0x60) {
            float b = stack[--sp].f32, a = stack[--sp].f32;
            if (op == 0x5B) stack[sp++].i32 = (a == b); else if (op == 0x5C) stack[sp++].i32 = (a != b);
            else if (op == 0x5D) stack[sp++].i32 = (a < b); else if (op == 0x5E) stack[sp++].i32 = (a > b);
            else if (op == 0x5F) stack[sp++].i32 = (a <= b); else stack[sp++].i32 = (a >= b);
        } else if (op >= 0x61 && op <= 0x66) {
            double b = stack[--sp].f64, a = stack[--sp].f64;
            if (op == 0x61) stack[sp++].i32 = (a == b); else if (op == 0x62) stack[sp++].i32 = (a != b);
            else if (op == 0x63) stack[sp++].i32 = (a < b); else if (op == 0x64) stack[sp++].i32 = (a > b);
            else if (op == 0x65) stack[sp++].i32 = (a <= b); else stack[sp++].i32 = (a >= b);
        } else if (op >= 0x67 && op <= 0x69) {
            uint32_t x = stack[sp - 1].u32;
            if (op == 0x67) stack[sp - 1].i32 = x ? __builtin_clz(x) : 32;
            else if (op == 0x68) stack[sp - 1].i32 = x ? __builtin_ctz(x) : 32;
            else stack[sp - 1].i32 = __builtin_popcount(x);
        } else if (op >= 0x6A && op <= 0x78) {
            int32_t b = stack[--sp].i32, a = stack[--sp].i32;
            if (op == 0x6A) stack[sp++].i32 = a + b; else if (op == 0x6B) stack[sp++].i32 = a - b;
            else if (op == 0x6C) stack[sp++].i32 = a * b;
            else if (op == 0x6D) stack[sp++].i32 = b ? (a / b) : 0; else if (op == 0x6E) stack[sp++].u32 = b ? ((uint32_t)a / (uint32_t)b) : 0;
            else if (op == 0x6F) stack[sp++].i32 = b ? (a % b) : 0; else if (op == 0x70) stack[sp++].u32 = b ? ((uint32_t)a % (uint32_t)b) : 0;
            else if (op == 0x71) stack[sp++].i32 = a & b; else if (op == 0x72) stack[sp++].i32 = a | b;
            else if (op == 0x73) stack[sp++].i32 = a ^ b; else if (op == 0x74) stack[sp++].u32 = (uint32_t)a << (b & 31);
            else if (op == 0x75) stack[sp++].i32 = a >> (b & 31); else if (op == 0x76) stack[sp++].u32 = (uint32_t)a >> (b & 31);
            else if (op == 0x77) { uint32_t s = b & 31; stack[sp++].u32 = s ? (((uint32_t)a << s) | ((uint32_t)a >> (32 - s))) : (uint32_t)a; }
            else { uint32_t s = b & 31; stack[sp++].u32 = s ? (((uint32_t)a >> s) | ((uint32_t)a << (32 - s))) : (uint32_t)a; }
        } else if (op >= 0x79 && op <= 0x7B) {
            uint64_t x = stack[sp - 1].u64;
            if (op == 0x79) stack[sp - 1].i64 = x ? __builtin_clzll(x) : 64;
            else if (op == 0x7A) stack[sp - 1].i64 = x ? __builtin_ctzll(x) : 64;
            else stack[sp - 1].i64 = __builtin_popcountll(x);
        } else if (op >= 0x7C && op <= 0x8A) {
            int64_t b = stack[--sp].i64, a = stack[--sp].i64;
            if (op == 0x7C) stack[sp++].i64 = a + b; else if (op == 0x7D) stack[sp++].i64 = a - b;
            else if (op == 0x7E) stack[sp++].i64 = a * b;
            else if (op == 0x7F) stack[sp++].i64 = b ? (a / b) : 0; else if (op == 0x80) stack[sp++].u64 = b ? ((uint64_t)a / (uint64_t)b) : 0;
            else if (op == 0x81) stack[sp++].i64 = b ? (a % b) : 0; else if (op == 0x82) stack[sp++].u64 = b ? ((uint64_t)a % (uint64_t)b) : 0;
            else if (op == 0x83) stack[sp++].i64 = a & b; else if (op == 0x84) stack[sp++].i64 = a | b;
            else if (op == 0x85) stack[sp++].i64 = a ^ b; else if (op == 0x86) stack[sp++].u64 = (uint64_t)a << (b & 63);
            else if (op == 0x87) stack[sp++].i64 = a >> (b & 63); else if (op == 0x88) stack[sp++].u64 = (uint64_t)a >> (b & 63);
            else if (op == 0x89) { uint32_t s = b & 63; stack[sp++].u64 = s ? (((uint64_t)a << s) | ((uint64_t)a >> (64 - s))) : (uint64_t)a; }
            else { uint32_t s = b & 63; stack[sp++].u64 = s ? (((uint64_t)a >> s) | ((uint64_t)a << (64 - s))) : (uint64_t)a; }
        } else if (op >= 0x8B && op <= 0x91) {
            float x = stack[sp - 1].f32;
            if (op == 0x8B) stack[sp - 1].f32 = f32_abs(x); else if (op == 0x8C) stack[sp - 1].f32 = -x;
            else if (op == 0x8D) stack[sp - 1].f32 = f32_ceil(x); else if (op == 0x8E) stack[sp - 1].f32 = f32_floor(x);
            else if (op == 0x8F) stack[sp - 1].f32 = f32_trunc(x); else if (op == 0x90) stack[sp - 1].f32 = f32_near(x);
            else stack[sp - 1].f32 = f32_sqrt(x);
        } else if (op >= 0x92 && op <= 0x98) {
            float b = stack[--sp].f32, a = stack[--sp].f32;
            if (op == 0x92) stack[sp++].f32 = a + b; else if (op == 0x93) stack[sp++].f32 = a - b;
            else if (op == 0x94) stack[sp++].f32 = a * b; else if (op == 0x95) stack[sp++].f32 = a / b;
            else if (op == 0x96) stack[sp++].f32 = (a < b) ? a : b; else if (op == 0x97) stack[sp++].f32 = (a > b) ? a : b;
            else { uint32_t ua = *(uint32_t*)&a, ub = *(uint32_t*)&b; stack[sp++].u32 = (ua & 0x7FFFFFFFU) | (ub & 0x80000000U); }
        } else if (op >= 0x99 && op <= 0x9F) {
            double x = stack[sp - 1].f64;
            if (op == 0x99) stack[sp - 1].f64 = f64_abs(x); else if (op == 0x9A) stack[sp - 1].f64 = -x;
            else if (op == 0x9B) stack[sp - 1].f64 = f64_ceil(x); else if (op == 0x9C) stack[sp - 1].f64 = f64_floor(x);
            else if (op == 0x9D) stack[sp - 1].f64 = f64_trunc(x); else if (op == 0x9E) stack[sp - 1].f64 = f64_near(x);
            else stack[sp - 1].f64 = f64_sqrt(x);
        } else if (op >= 0xA0 && op <= 0xA6) {
            double b = stack[--sp].f64, a = stack[--sp].f64;
            if (op == 0xA0) stack[sp++].f64 = a + b; else if (op == 0xA1) stack[sp++].f64 = a - b;
            else if (op == 0xA2) stack[sp++].f64 = a * b; else if (op == 0xA3) stack[sp++].f64 = a / b;
            else if (op == 0xA4) stack[sp++].f64 = (a < b) ? a : b; else if (op == 0xA5) stack[sp++].f64 = (a > b) ? a : b;
            else { uint64_t ua = *(uint64_t*)&a, ub = *(uint64_t*)&b; stack[sp++].u64 = (ua & ~(1ULL<<63)) | (ub & (1ULL<<63)); }
        } else if (op >= 0xA7 && op <= 0xBF) {
            wasm_val_t v = stack[sp - 1];
            if (op == 0xA7) stack[sp - 1].i32 = (int32_t)v.i64; else if (op == 0xA8) stack[sp - 1].i32 = (int32_t)v.f32;
            else if (op == 0xA9) stack[sp - 1].u32 = (uint32_t)v.f32; else if (op == 0xAA) stack[sp - 1].i32 = (int32_t)v.f64;
            else if (op == 0xAB) stack[sp - 1].u32 = (uint32_t)v.f64; else if (op == 0xAC) stack[sp - 1].i64 = (int64_t)v.i32;
            else if (op == 0xAD) stack[sp - 1].u64 = (uint64_t)v.u32; else if (op == 0xAE) stack[sp - 1].i64 = (int64_t)v.f32;
            else if (op == 0xAF) stack[sp - 1].u64 = (uint64_t)v.f32; else if (op == 0xB0) stack[sp - 1].i64 = (int64_t)v.f64;
            else if (op == 0xB1) stack[sp - 1].u64 = (uint64_t)v.f64; else if (op == 0xB2) stack[sp - 1].f32 = (float)v.i32;
            else if (op == 0xB3) stack[sp - 1].f32 = (float)v.u32; else if (op == 0xB4) stack[sp - 1].f32 = (float)v.i64;
            else if (op == 0xB5) stack[sp - 1].f32 = (float)v.u64; else if (op == 0xB6) stack[sp - 1].f32 = (float)v.f64;
            else if (op == 0xB7) stack[sp - 1].f64 = (double)v.i32; else if (op == 0xB8) stack[sp - 1].f64 = (double)v.u32;
            else if (op == 0xB9) stack[sp - 1].f64 = (double)v.i64; else if (op == 0xBA) stack[sp - 1].f64 = (double)v.u64;
            else if (op == 0xBB) stack[sp - 1].f64 = (double)v.f32;
        } else if (op >= 0xC0 && op <= 0xC4) {
            if (op == 0xC0) stack[sp - 1].i32 = (int8_t)stack[sp - 1].i32;
            else if (op == 0xC1) stack[sp - 1].i32 = (int16_t)stack[sp - 1].i32;
            else if (op == 0xC2) stack[sp - 1].i64 = (int8_t)stack[sp - 1].i64;
            else if (op == 0xC3) stack[sp - 1].i64 = (int16_t)stack[sp - 1].i64;
            else stack[sp - 1].i64 = (int32_t)stack[sp - 1].i64;
        } else if (op == 0xFC) {
            uint32_t sub = read_u32_leb(mod, &pc, fend);
            if (sub <= 7) {
                wasm_val_t v = stack[sp - 1];
                if (sub == 0) stack[sp - 1].i32 = (int32_t)v.f32;
                else if (sub == 1) stack[sp - 1].u32 = (uint32_t)v.f32;
                else if (sub == 2) stack[sp - 1].i32 = (int32_t)v.f64;
                else if (sub == 3) stack[sp - 1].u32 = (uint32_t)v.f64;
                else if (sub == 4) stack[sp - 1].i64 = (int64_t)v.f32;
                else if (sub == 5) stack[sp - 1].u64 = (uint64_t)v.f32;
                else if (sub == 6) stack[sp - 1].i64 = (int64_t)v.f64;
                else stack[sp - 1].u64 = (uint64_t)v.f64;
            } else if (sub == 10) {
                pc += 2;
                uint32_t n = stack[--sp].u32, s = stack[--sp].u32, d = stack[--sp].u32;
                if (s + n <= mem_bytes && d + n <= mem_bytes) w_copy(mem + d, mem + s, n);
            } else if (sub == 11) {
                pc += 1;
                uint32_t n = stack[--sp].u32; uint8_t val = (uint8_t)stack[--sp].u32; uint32_t d = stack[--sp].u32;
                for (uint32_t k = 0; k < n && d + k < mem_bytes; k++) mem[d + k] = val;
            } else return -9;
        } else return -9;
    }
    *out_ret = (sp > 0) ? stack[sp - 1].i32 : 0;
    return 0;
}
