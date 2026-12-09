/*
 * libFuzzer harness for R's optimizers, root finders and quadrature:
 * optim() (Nelder-Mead, BFGS, CG, L-BFGS-B, SANN, Brent), optimHess(),
 * nlm(), nlminb(), optimize(), uniroot() and integrate() -- src/appl's
 * lbfgsb.c, uncmin.c, optim.c and integrate.c, and stats' optim.c,
 * optimize.c and port.c.
 *
 * These are 5k lines of translated Fortran that nothing reached.  Their
 * work arrays are sized from arguments (L-BFGS-B's from lmm and the
 * number of parameters, QUADPACK's from subdivisions, PORT's from the
 * problem size), their tolerances and scalings are doubles the caller
 * supplies, and they all call back into R: an objective that returns
 * NaN, an infinity, a vector of the wrong length or values unrelated to
 * its argument takes the line searches and convergence tests where a
 * well-behaved one never does.
 *
 * Input layout: byte 0 selects the slot, byte 1 holds flags (the
 * objective, how its gradient is supplied, a per-slot option), byte 2
 * the number of parameters and the iteration limit, and the rest is
 * little-endian doubles: the start values, the objective's
 * coefficients, four tolerances, and a tail the "replay" objective
 * returns one at a time, whatever it is asked.
 *
 * Every iteration limit is at most 32 and the objectives stop with an
 * error after 20000 evaluations, so an input cannot buy a long run.
 * Nothing prints: trace and print.level stay 0.
 */

#include <stdint.h>
#include <string.h>

#include "common.h"

#define FUZZ_HEADER 3
#define FUZZ_MAX_DOUBLES 64
#define FUZZ_MAX_INPUT (FUZZ_HEADER + 8 * FUZZ_MAX_DOUBLES)

static const char optim_source[] = R"R(
function(k, flags, shape, raw) {
    d <- readBin(raw, "double", n = length(raw) %/% 8L, size = 8L,
                 endian = "little")
    n <- shape %% 6L + 1L
    maxit <- shape %/% 8L + 1L
    if (length(d) < 2L * n + 4L)
        return(NULL)
    start <- d[seq_len(n)]
    centre <- d[n + seq_len(n)]
    tol <- d[2L * n + 1:4]
    tail <- d[-seq_len(2L * n + 4L)]

    kind <- flags %% 6L
    gradient <- flags %/% 8L %% 4L
    option <- flags %/% 32L
    evaluations <- 0L

    # The objective, of a parameter vector for the optimizers and
    # vectorized over a scalar argument for the one-dimensional slots.
    fn <- function(p) {
        evaluations <<- evaluations + 1L
        if (evaluations > 20000L)
            stop("evaluation budget exhausted")
        switch(kind + 1L,
               sum((p - centre)^2),
               sum(100 * (p[-1L] - p[-length(p)]^2)^2) + sum((1 - p)^2),
               sum(abs(p - centre)),
               sum(centre * log(p)),
               1 / sum(p - centre),
               if (length(tail)) tail[evaluations %% length(tail) + 1L] else 0)
    }
    f1 <- function(x) {
        evaluations <<- evaluations + 1L
        if (evaluations > 20000L)
            stop("evaluation budget exhausted")
        switch(kind + 1L,
               (x - centre[1L])^2,
               sin(x * centre[1L]) + tol[1L],
               abs(x - centre[1L])^tol[2L],
               log(x) - centre[1L],
               1 / (x - centre[1L]),
               if (length(tail)) rep_len(tail, length(x)) else 0 * x)
    }
    # NULL (finite differences), the quadratic's gradient whatever the
    # objective is, replayed values, or a vector of the wrong length.
    gr <- switch(gradient + 1L,
                 NULL,
                 function(p) 2 * (p - centre),
                 function(p) rep_len(c(tail, 1), length(p)),
                 function(p) c(p, 0))

    if (option %% 2L == 1L && length(tail) >= 2L) {
        lower <- rep_len(tail, n)
        upper <- rep_len(rev(tail), n)
    } else {
        lower <- centre - abs(tol[3L])
        upper <- centre + abs(tol[4L])
    }

    switch(k %% 12L + 1L,
        optim(start, fn, gr, method = "Nelder-Mead",
              control = list(maxit = maxit, reltol = tol[1L], abstol = tol[2L],
                             alpha = tol[3L], beta = tol[4L],
                             gamma = 2 + option)),
        optim(start, fn, gr, method = "BFGS", hessian = option >= 4L,
              control = list(maxit = maxit, reltol = tol[1L], abstol = tol[2L],
                             ndeps = rep(tol[3L], n), fnscale = tol[4L])),
        optim(start, fn, gr, method = "CG",
              control = list(maxit = maxit, type = option %% 4L,
                             reltol = tol[1L], parscale = rep(tol[2L], n))),
        optim(start, fn, gr, method = "L-BFGS-B", lower = lower, upper = upper,
              control = list(maxit = maxit, lmm = flags %/% 4L - 1L,
                             factr = tol[1L], pgtol = tol[2L])),
        {
            set.seed(1L)
            optim(start, fn, if (gradient == 1L) function(p) p + centre,
                  method = "SANN",
                  control = list(maxit = maxit, temp = tol[1L],
                                 tmax = option + 1L))
        },
        optim(start[1L], fn, method = "Brent", lower = lower[1L],
              upper = upper[1L], control = list(maxit = maxit,
                                                reltol = tol[1L])),
        optimHess(start, fn, gr,
                  control = list(ndeps = rep(tol[3L], n),
                                 parscale = rep(tol[4L], n))),
        {
            # nlm() takes derivatives as attributes of the value.
            objective <- if (gradient == 0L) fn else function(p) {
                value <- fn(p)
                attr(value, "gradient") <- gr(p)
                if (option >= 4L)
                    attr(value, "hessian") <- diag(tol[3L], length(p))
                value
            }
            nlm(objective, start, hessian = option %% 2L == 1L,
                typsize = rep(tol[1L], n), fscale = tol[2L],
                ndigit = shape %% 20L, gradtol = tol[3L], stepmax = tol[4L],
                iterlim = maxit, check.analyticals = option %% 4L >= 2L)
        },
        nlminb(start, fn, gr,
               hessian = if (option >= 4L && gradient != 0L)
                   function(p) diag(tol[3L], length(p)),
               scale = tol[4L], lower = lower, upper = upper,
               control = list(eval.max = 2L * maxit, iter.max = maxit,
                              abs.tol = tol[1L], rel.tol = tol[2L],
                              x.tol = tol[3L], step.min = tol[4L])),
        optimize(f1, lower = start[1L], upper = centre[1L],
                 maximum = option %% 2L == 1L, tol = tol[1L]),
        uniroot(f1, lower = start[1L], upper = centre[1L], tol = tol[1L],
                maxiter = maxit, check.conv = FALSE,
                extendInt = c("no", "yes", "downX", "upX")[option %% 4L + 1L]),
        integrate(f1, lower = start[1L], upper = centre[1L],
                  subdivisions = 4L * maxit, rel.tol = tol[1L],
                  abs.tol = tol[2L], stop.on.error = option %% 2L == 1L))
}
)R";

static SEXP call;

int fuzz_target_init(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_init_r();

    SEXP wrapper, slot, flags, shape;
    Rf_protect(wrapper = fuzz_make_wrapper(optim_source));
    Rf_protect(slot = Rf_ScalarInteger(0));
    Rf_protect(flags = Rf_ScalarInteger(0));
    Rf_protect(shape = Rf_ScalarInteger(0));
    Rf_protect(call = Rf_lang5(wrapper, slot, flags, shape, R_NilValue));
    fuzz_label_calls(&call, 1);

    /* Warmup: every slot once on a two-parameter quadratic, which loads
     * stats and its optimizers. */
    static const double warmup[] = { 1, 2, 0.5, -0.5, 1e-8, 1e-8, 1e-3, 1 };
    INTEGER(shape)[0] = 1 + 8 * 7;
    for (int i = 0; i < 12; i++) {
        INTEGER(slot)[0] = i;
        if (fuzz_set_raw_arg(CDDDR(call), (const uint8_t *)warmup, sizeof warmup))
            fuzz_eval_silent(call, R_GlobalEnv);
    }

    return 0;
}

int fuzz_target_run(const uint8_t *data, size_t size)
{
    if (size < FUZZ_HEADER + 8 * 6 || size > FUZZ_MAX_INPUT)
        return 0;

    INTEGER(CADR(call))[0] = data[0];
    INTEGER(CADDR(call))[0] = data[1];
    INTEGER(CADDDR(call))[0] = data[2];

    /* fuzz_set_raw_arg sets the argument after the cell it is given, so
     * passing the shape's cell stages the doubles as the fourth. */
    if (!fuzz_set_raw_arg(CDDDR(call), data + FUZZ_HEADER, size - FUZZ_HEADER))
        return 0;

    fuzz_eval_silent(call, R_GlobalEnv);
    return 0;
}
