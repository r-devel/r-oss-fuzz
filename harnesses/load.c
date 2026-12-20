/*
 * libFuzzer harness for load() -- R's .RData reader.
 *
 * load() opens the file with gzfile(), reads a five-byte magic and, for
 * RD[ABX][2-9], has loadFromConn2 read the rest through the connection
 * with the serialization code that unserialize() already fuzzes.
 * RestoreToEnv() then checks that the result is a named list or a
 * pairlist and binds its elements; that last step is what only this
 * target reaches.  Any other magic stops in load()'s R code: R trunk
 * r91114 made the formats before version 2 defunct and removed their
 * readers (src/main/saveload.c) along with .Internal(load()).
 *
 * Each input loads into a fresh environment so nothing accumulates
 * across iterations.  The entry point only takes a path, so the input is
 * staged in a per-process scratch file (see common.h).
 */

#include <stdint.h>
#include <string.h>

/* RDX2/RDX3 files reach the same reader as the unserialize target, and
 * it allocates each vector at its declared length before reading an
 * element, so a few bytes of input can declare a list of millions.
 * Nested copies stay live while each inner one is allocated, and every
 * allocation collects all of them, so the cost grows faster than the
 * cap: one 17KB input (oss-fuzz 5422240515293184) took 1.7s per
 * execution at the shared 1Gb default and 0.8s at 512Mb.  Use
 * unserialize.c's cap; its comment covers the coverage trade. */
#define FUZZ_R_MAX_VSIZE "512Mb"

#include "common.h"

#define FUZZ_MAX_INPUT (1024 * 64)
#define N_CALLS 1

static char *scratch_path;
static SEXP calls[N_CALLS];

int fuzz_target_init(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_init_r();

    scratch_path = fuzz_scratch_file("load");
    if (scratch_path == NULL)
        abort();

    static const char source[] = "function(path) load(path, envir = new.env())";
    SEXP path, wrapper;
    Rf_protect(path = Rf_mkString(scratch_path));
    Rf_protect(wrapper = fuzz_make_wrapper(source));
    Rf_protect(calls[0] = Rf_lang2(wrapper, path));
    fuzz_label_calls(calls, N_CALLS);
    return 0;
}

int fuzz_target_run(const uint8_t *data, size_t size)
{
    if (size < 2 || size > FUZZ_MAX_INPUT)
        return 0;

    /* The first byte chose between load() and .Internal(load()) until
     * r91114 removed the latter.  It is still skipped, so the stored
     * corpus and seeds/load keep the file at the same offset. */
    if (!fuzz_write_scratch(scratch_path, data + 1, size - 1))
        return 0;

    fuzz_eval_silent(calls[0], R_GlobalEnv);
    return 0;
}
