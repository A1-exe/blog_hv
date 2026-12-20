/*
 * bloghv_coverage.h: tells the fuzzer which code an input reached.
 *
 * The tools build each target with -fsanitize-coverage=trace-pc,trace-cmp and define
 * BLOGHV_COVERAGE. The compiler then calls a function below in every basic block and before
 * every comparison. These functions fill a map in the target's own memory, and the fuzzer
 * reads the map after each run. No run has to clear it, because the snapshot reset does.
 *
 * First half of the map: how often each block ran. The slot is the block's address modulo
 * 64 KiB, so neighbouring code shares a page and a small parser touches few pages.
 * Second half: for each comparison, the most bits on which both sides agreed, plus one.
 * The fuzzer keeps an input that comes closer, so it finds a magic value bit by bit.
 * Last page: both sides of the latest comparisons. The fuzzer looks for one side in the
 * input and puts the other there, which passes most checks of magic values at once.
 *
 * Compile a library with the same flags as well. Code without them still runs, but the
 * fuzzer learns nothing about it. Microsoft's compiler lacks these flags, so a target that
 * it builds has no map.
 */
#ifndef BLOGHV_COVERAGE_H
#define BLOGHV_COVERAGE_H

#define BLOGHV_COVERAGE_HALF 65536
#define BLOGHV_COMPARE_SLOTS 256
/* hypervisor/src/svm/corpus.rs describes the same layout. */
#define BLOGHV_COVERAGE_SIZE (2 * BLOGHV_COVERAGE_HALF + BLOGHV_COMPARE_SLOTS * 16)

#if defined(BLOGHV_COVERAGE) && !defined(_MSC_VER)

#ifdef __clang__
#define BLOGHV_NO_COVERAGE __attribute__((no_sanitize("coverage")))
#else
#define BLOGHV_NO_COVERAGE __attribute__((no_sanitize_coverage))
#endif
/* The compiler calls these functions inside code that a sanitizer already checks. */
#define BLOGHV_HOOK \
    BLOGHV_NO_COVERAGE __attribute__((no_sanitize_address, no_sanitize_undefined))

static unsigned char g_coverage[BLOGHV_COVERAGE_SIZE] __attribute__((aligned(4096)));

#define BLOGHV_CALLER ((unsigned long long)__builtin_return_address(0))

BLOGHV_HOOK void __sanitizer_cov_trace_pc(void);
BLOGHV_HOOK void __sanitizer_cov_trace_pc(void)
{
    unsigned char *count = &g_coverage[BLOGHV_CALLER % BLOGHV_COVERAGE_HALF];

    if (*count != 255) {
        ++*count;
    }
}

BLOGHV_HOOK static inline __attribute__((always_inline)) void bloghv_compare(
    unsigned long long place, unsigned long long a, unsigned long long b, int bits)
{
    unsigned char *best = &g_coverage[BLOGHV_COVERAGE_HALF + place % BLOGHV_COVERAGE_HALF];
    unsigned long long d = a ^ b;
    int agree;

    /* Count the bits that differ. A kernel has no library function for this. */
    d -= (d >> 1) & 0x5555555555555555ULL;
    d = (d & 0x3333333333333333ULL) + ((d >> 2) & 0x3333333333333333ULL);
    d = (d + (d >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
    agree = bits - (int)((d * 0x0101010101010101ULL) >> 56) + 1;
    if (*best < agree) {
        *best = (unsigned char)agree;
    }
    if (a != b) {
        unsigned long long *sides = (unsigned long long *)
            (g_coverage + 2 * BLOGHV_COVERAGE_HALF) + place % BLOGHV_COMPARE_SLOTS * 2;
        sides[0] = a;
        sides[1] = b;
    }
}

#define BLOGHV_COMPARE(name, type, bits)                                                  \
    BLOGHV_HOOK void name(type a, type b);                                                \
    BLOGHV_HOOK void name(type a, type b) { bloghv_compare(BLOGHV_CALLER, a, b, bits); }

BLOGHV_COMPARE(__sanitizer_cov_trace_cmp1, unsigned char, 8)
BLOGHV_COMPARE(__sanitizer_cov_trace_cmp2, unsigned short, 16)
BLOGHV_COMPARE(__sanitizer_cov_trace_cmp4, unsigned int, 32)
BLOGHV_COMPARE(__sanitizer_cov_trace_cmp8, __UINT64_TYPE__, 64)
BLOGHV_COMPARE(__sanitizer_cov_trace_const_cmp1, unsigned char, 8)
BLOGHV_COMPARE(__sanitizer_cov_trace_const_cmp2, unsigned short, 16)
BLOGHV_COMPARE(__sanitizer_cov_trace_const_cmp4, unsigned int, 32)
BLOGHV_COMPARE(__sanitizer_cov_trace_const_cmp8, __UINT64_TYPE__, 64)

/* `cases` holds the number of cases, the size of the value in bits, and the cases. */
BLOGHV_HOOK void __sanitizer_cov_trace_switch(__UINT64_TYPE__ value, void *cases);
BLOGHV_HOOK void __sanitizer_cov_trace_switch(__UINT64_TYPE__ value, void *cases)
{
    const unsigned long long *c = (const unsigned long long *)cases;
    unsigned long long i;

    for (i = 0; i < c[0]; i++) {
        bloghv_compare(BLOGHV_CALLER + i, value, c[2 + i], (int)c[1]);
    }
}

#ifndef BLOGHV_NO_FLOAT
BLOGHV_HOOK void __sanitizer_cov_trace_cmpf(float a, float b);
BLOGHV_HOOK void __sanitizer_cov_trace_cmpf(float a, float b) { (void)a; (void)b; }
BLOGHV_HOOK void __sanitizer_cov_trace_cmpd(double a, double b);
BLOGHV_HOOK void __sanitizer_cov_trace_cmpd(double a, double b) { (void)a; (void)b; }
#endif

#define BLOGHV_COVERAGE_MAP ((unsigned long long)g_coverage)

#else /* no coverage */

#define BLOGHV_NO_COVERAGE
#define BLOGHV_COVERAGE_MAP 0ULL

#endif

/* Forget what ran so far. Call this right before the target waits for input, from a
 * function that has BLOGHV_NO_COVERAGE. It also brings the whole map into RAM. */
BLOGHV_NO_COVERAGE static void bloghv_coverage_reset(void)
{
#if defined(BLOGHV_COVERAGE) && !defined(_MSC_VER)
    unsigned i;

    for (i = 0; i < sizeof(g_coverage); i++) {
        ((volatile unsigned char *)g_coverage)[i] = 0;
    }
#endif
}

#endif /* BLOGHV_COVERAGE_H */
