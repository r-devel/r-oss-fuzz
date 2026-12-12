/*
 * libFuzzer harness for R's regex engines.
 *
 * Uses fuzzed input as a regex pattern against a fixed character vector,
 * exercising the PCRE2 (perl = TRUE) backend through every entry point
 * in grep.c: grep/grepl, sub/gsub (including backreference and
 * case-conversion replacements), regexpr/gregexpr and regexec, plus
 * grepRaw with a fixed pattern.  The first input byte selects the call;
 * the rest is the pattern.
 *
 * R's default engine, TRE, is deliberately not driven: its upstream is
 * dormant and it has known compile-time blowups, exponential
 * backtracking and internal assertions that longjmp out of
 * tre_compile(), none of which this project pursues (see README.md).
 * grepRaw() has no perl argument, so its slot uses fixed = TRUE.
 *
 * Adapted from r-afl's grep harness.
 */

#include <stdint.h>
#include <string.h>

#include "common.h"

#define FUZZ_MAX_INPUT (1024 * 64)
#define N_CALLS 16

/* Closures over (pattern, subjects).  The first three are the original
 * harness's calls. */
static const char *const sources[N_CALLS] = {
    "function(p, x) grepl(p, x, perl = TRUE)",
    "function(p, x) grep(p, x, perl = TRUE)",
    "function(p, x) sub(p, \"X\", x, perl = TRUE)",
    "function(p, x) regexpr(p, x, perl = TRUE, useBytes = TRUE)",
    "function(p, x) gregexpr(p, x, perl = TRUE, ignore.case = TRUE)",
    "function(p, x) regexec(p, x, perl = TRUE, ignore.case = TRUE)",
    "function(p, x) gregexpr(p, x, perl = TRUE)",
    "function(p, x) regexpr(p, x, fixed = TRUE)",
    "function(p, x) gsub(p, \"X\", x, perl = TRUE)",
    "function(p, x) grepRaw(p, charToRaw(x[3L]), all = TRUE, fixed = TRUE)",
    "function(p, x) grepl(p, x, perl = TRUE, useBytes = TRUE)",
    "function(p, x) regexec(p, x, perl = TRUE)",
    "function(p, x) regexpr(p, x, perl = TRUE)",
    "function(p, x) gsub(p, \"\\\\1\", x, perl = TRUE)",
    "function(p, x) sub(p, \"X\", x, fixed = TRUE)",
    "function(p, x) gsub(p, \"\\\\U\\\\1\", x, perl = TRUE)",
};

/* The slots that match with PCRE2.  Keep in step with sources[]. */
static const int perl[N_CALLS] = {
    1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 1, 1, 1, 0, 1,
};

static SEXP x_pat;
static SEXP calls[N_CALLS];

/* Positions a match is tried from across the subjects; see
 * fuzz_pcre_limit. */
static size_t subject_starts;

int fuzz_target_init(int *argc, char ***argv)
{
    fuzz_init_r();

    /* Fixed strings to match the fuzzed pattern against. */
    SEXP x;
    Rf_protect(x = Rf_allocVector(STRSXP, 5));
    SET_STRING_ELT(x, 0, Rf_mkChar("hello world"));
    SET_STRING_ELT(x, 1, Rf_mkChar("foo bar baz 123"));
    SET_STRING_ELT(x, 2, Rf_mkChar("the quick brown fox jumps over the lazy dog"));
    SET_STRING_ELT(x, 3, Rf_mkChar("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab"));
    SET_STRING_ELT(x, 4, Rf_mkChar(""));
    for (int i = 0; i < 5; i++)
        subject_starts += strlen(CHAR(STRING_ELT(x, i))) + 1;

    /* Reusable pattern container -- each iteration swaps the CHARSXP. */
    Rf_protect(x_pat = Rf_allocVector(STRSXP, 1));

    for (int i = 0; i < N_CALLS; i++) {
        SEXP wrapper;
        Rf_protect(wrapper = fuzz_make_wrapper(sources[i]));
        Rf_protect(calls[i] = Rf_lang3(wrapper, x_pat, x));
    }

    fuzz_label_calls(calls, N_CALLS);

    /* Warmup: prime regex engine state before fuzzing. */
    SET_STRING_ELT(x_pat, 0, Rf_mkChar("(o)"));
    for (int i = 0; i < N_CALLS; i++)
        fuzz_eval_silent(calls[i], R_GlobalEnv);

    return 0;
}

int fuzz_target_run(const uint8_t *data, size_t size)
{
    if (size < 2 || size > FUZZ_MAX_INPUT || memchr(data + 1, '\0', size - 1))
        return 0;

    char buf[FUZZ_MAX_INPUT];
    memcpy(buf, data + 1, size - 1);
    buf[size - 1] = '\0';

    /* The repeat guard was written for TRE's bounded-repeat blowup;
     * PCRE2 rejects nested quantifiers anyway, so keeping it costs
     * little repeat coverage.  See common.h. */
    if (fuzz_repeat_product_excessive(buf))
        return 0;

    int slot = data[0] % N_CALLS;
    char limited[FUZZ_PCRE_PREFIX_MAX + FUZZ_MAX_INPUT];
    const char *pattern = buf;
    if (perl[slot]) {
        if (!fuzz_pcre_limit(limited, sizeof(limited), buf, subject_starts))
            return 0;
        pattern = limited;
    }

    if (!fuzz_set_string(x_pat, pattern))
        return 0;

    fuzz_eval_silent(calls[slot], R_GlobalEnv);
    return 0;
}
