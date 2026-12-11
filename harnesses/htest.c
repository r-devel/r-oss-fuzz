/*
 * libFuzzer harness for the exact tests in stats: the C code that
 * enumerates a null distribution instead of approximating it.
 *
 *   fisher.test() on r x c tables    the network algorithm, fexact.c
 *   mantelhaen.test(exact = TRUE)    d2x2xk.c
 *   loglin()                         iterative proportional fitting, loglin.c
 *   psmirnov() / qsmirnov() / ks.test(exact = TRUE)       ks.c
 *   ansari.test(exact = TRUE)        ansari.c
 *   cor.test(method = "kendall" / "spearman", exact = TRUE)
 *                                    kendall.c, prho.c
 *   r2dtable() and the simulated p-values of chisq.test() and
 *   fisher.test()                    rcont.c, chisqsim.c
 *
 * All of it sizes work arrays from the data: FEXACT's hash tables from
 * workspace and mult, the Ansari and Kendall count tables from the
 * sample sizes, rcont2's from the table total, loglin's from the
 * margins it is asked to fit.  None of it was reached by any target.
 *
 * Input layout: byte 0 selects the slot, byte 1 holds flags (the
 * alternative in its low bits, per-slot options above), byte 2 the
 * shape (table dimensions or sample sizes), and the rest is bytes: four
 * parameters, then the counts or observations, recycled to the size the
 * shape asks for.
 *
 * Exact tests are exponential in the size of the problem by design, so
 * every slot bounds it.  fisher.test() on a 5 x 5 table of counts up to
 * 5 takes seconds and with counts up to 8 runs out of workspace after
 * as long (R 4.6.1); its counts stay under 6, and under 4 for more than
 * 16 cells, where the worst case measured was 20 ms.  The other slots'
 * sample sizes and strata are bounded by what fits in the shape byte.
 */

#include <stdint.h>
#include <string.h>

#include "common.h"

#define FUZZ_HEADER 3
#define FUZZ_MAX_INPUT (FUZZ_HEADER + 256)

static const char htest_source[] = R"R(
function(k, flags, shape, raw) {
    b <- as.integer(raw)
    if (length(b) < 8L)
        return(NULL)
    par <- b[1:4]
    b <- b[-(1:4)]
    alternative <- c("two.sided", "less", "greater")[flags %% 3L + 1L]
    option <- flags %/% 4L
    level <- (par[2L] %% 99L + 0.5) / 100

    switch(k %% 8L + 1L,
        {
            nr <- shape %% 4L + 2L
            nc <- shape %/% 4L %% 4L + 2L
            cap <- if (nr * nc > 16L) 4L else 6L
            x <- matrix(rep_len(b, nr * nc) %% cap, nr)
            fisher.test(x,
                        workspace = 200L * (par[1L] + 1L) * (option %% 8L + 1L)^2,
                        hybrid = option >= 32L,
                        hybridPars = c(expect = par[2L] / 10,
                                       percent = par[3L] %% 101L,
                                       Emin = par[4L] / 50),
                        control = list(mult = option %% 16L + 2L))
        },
        {
            x <- matrix(rep_len(b, 4L) * (shape %% 16L + 1L), 2L)
            fisher.test(x, or = (par[1L] + 1) / 32, alternative = alternative,
                        conf.int = option %% 2L == 0L, conf.level = level)
        },
        {
            strata <- shape %% 5L + 2L
            x <- array(rep_len(b, 4L * strata) %% 40L, c(2L, 2L, strata))
            mantelhaen.test(x, alternative = alternative,
                            exact = option %% 2L == 0L,
                            correct = option %% 4L >= 2L, conf.level = level)
        },
        {
            nd <- shape %% 3L + 2L
            dims <- shape %/% c(4L, 8L, 16L, 32L)[seq_len(nd)] %% 2L + 2L
            x <- array(rep_len(b, prod(dims)), dims)

            # Each margin is the set of variables whose bit is set in one
            # byte; the top option bit lets it name variables past the
            # table's last, which loglin() has to reject.
            masks <- c(par, option)[seq_len(par[1L] %% 4L + 1L)]
            bits <- if (option >= 32L) 0:7 else seq_len(nd) - 1L
            margin <- vector("list", length(masks))
            for (i in seq_along(masks))
                margin[[i]] <- which(bitwAnd(masks[i], bitwShiftL(1L, bits)) != 0L)

            start <- if (option %% 2L == 1L) array(rev(x) + 1, dims)
                     else array(1, dims)
            loglin(x, margin, start = start, fit = TRUE,
                   param = option %% 4L >= 2L, eps = (par[4L] + 1) / 100,
                   iter = option %% 8L + 1L, print = FALSE)
        },
        {
            m <- shape %% 16L + 1L
            n <- shape %/% 16L + 1L
            pooled <- sort(rep_len(b, m + n) %% (option %% 8L + 2L))
            ties <- if (option >= 32L) pooled
            list(psmirnov(par[1L] / 64, sizes = c(m, n), z = ties,
                          alternative = alternative, exact = TRUE,
                          lower.tail = option %% 2L == 0L),
                 qsmirnov((par[3L] + 0.5) / 256, sizes = c(m, n), z = ties,
                          alternative = alternative, exact = TRUE),
                 ks.test(rep_len(b, m), rev(b)[seq_len(n)],
                         alternative = alternative, exact = TRUE),
                 ks.test(rep_len(b, m) / 64 + seq_len(m) / 1024, "pnorm",
                         par[3L] / 64, par[4L] / 64 + 0.1,
                         alternative = alternative, exact = TRUE))
        },
        {
            m <- shape %% 16L + 1L
            n <- shape %/% 16L + 1L
            # A fuzzed arrangement of distinct values, which is what the
            # exact distribution needs, or the bytes themselves, with ties.
            v <- rep_len(b, m + n)
            if (option < 32L)
                v <- order(v)
            ansari.test(v[seq_len(m)], v[m + seq_len(n)],
                        alternative = alternative, exact = TRUE,
                        conf.int = option %% 2L == 1L, conf.level = level)
        },
        {
            n <- shape %% 40L + 2L
            x <- rep_len(b, n)
            y <- rep_len(rev(b), n)
            if (option < 32L) {
                x <- order(x)
                y <- order(y)
            }
            list(cor.test(x, y, method = "kendall", alternative = alternative,
                          exact = TRUE),
                 cor.test(x, y, method = "spearman", alternative = alternative,
                          exact = TRUE),
                 cor.test(x, y, alternative = alternative, conf.level = level))
        },
        {
            set.seed(1L)
            nr <- shape %% 4L + 1L
            nc <- shape %/% 4L %% 4L + 1L
            x <- matrix(rep_len(b, nr * nc), nr)
            draws <- option %% 16L + 1L
            list(r2dtable(draws, rowSums(x), colSums(x)),
                 chisq.test(x, simulate.p.value = TRUE, B = draws),
                 fisher.test(x, simulate.p.value = TRUE, B = draws),
                 # margins that need not add up to the same total
                 r2dtable(1L, par[1:2], par[3:4]))
        })
}
)R";

static SEXP call;

int fuzz_target_init(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_init_r();

    SEXP wrapper, slot, flags, shape;
    Rf_protect(wrapper = fuzz_make_wrapper(htest_source));
    Rf_protect(slot = Rf_ScalarInteger(0));
    Rf_protect(flags = Rf_ScalarInteger(0));
    Rf_protect(shape = Rf_ScalarInteger(0));
    Rf_protect(call = Rf_lang5(wrapper, slot, flags, shape, R_NilValue));
    fuzz_label_calls(&call, 1);

    /* Warmup: every slot once, which loads stats and its test code. */
    static const uint8_t warmup[] = {
        200, 50, 80, 50, 3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3
    };
    INTEGER(shape)[0] = 5;
    for (int i = 0; i < 8; i++) {
        INTEGER(slot)[0] = i;
        if (fuzz_set_raw_arg(CDDDR(call), warmup, sizeof warmup))
            fuzz_eval_silent(call, R_GlobalEnv);
    }

    return 0;
}

int fuzz_target_run(const uint8_t *data, size_t size)
{
    if (size < FUZZ_HEADER + 8 || size > FUZZ_MAX_INPUT)
        return 0;

    INTEGER(CADR(call))[0] = data[0];
    INTEGER(CADDR(call))[0] = data[1];
    INTEGER(CADDDR(call))[0] = data[2];

    /* fuzz_set_raw_arg sets the argument after the cell it is given, so
     * passing the shape's cell stages the bytes as the fourth. */
    if (!fuzz_set_raw_arg(CDDDR(call), data + FUZZ_HEADER, size - FUZZ_HEADER))
        return 0;

    fuzz_eval_silent(call, R_GlobalEnv);
    return 0;
}
