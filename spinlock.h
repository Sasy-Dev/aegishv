#ifndef SPINLOCK_H
#define SPINLOCK_H

#include <stdint.h>

typedef struct {
    volatile uint32_t lock;
} spinlock_t;

static inline void spin_lock(spinlock_t *s) {
    uint32_t tmp, one = 1;
    __asm__ volatile(
        "1: ldaxr %w0, [%2]\n"
        "   cbnz  %w0, 1b\n"
        "   stlxr %w0, %w1, [%2]\n"
        "   cbnz  %w0, 1b\n"
        : "=&r"(tmp)
        : "r"(one), "r"(&s->lock)
        : "memory"
    );
}

static inline void spin_unlock(spinlock_t *s) {
    __asm__ volatile("stlr wzr, [%0]\n" : : "r"(&s->lock) : "memory");
}

#endif
