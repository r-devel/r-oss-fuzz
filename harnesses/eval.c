/*
 * Evaluate R source in a fresh environment with selected primitives only.
 *
 * The parse target stops at R_ParseVector; this one runs what it parsed,
 * which is where the interpreter core lives (eval.c, envir.c, subset.c,
 * subassign.c, coerce.c, arithmetic.c).  Each input is evaluated in a new
 * environment whose locked parent holds a small allowlist of primitives,
 * so the input can define closures, build and index vectors, loop and
 * branch, set attributes and dispatch S3 methods of its own, but cannot
 * reach I/O, native calls, namespaces, reflection or process-global state.
 *
 * The allowlist is not a security sandbox -- it cannot contain a bug in
 * the interpreter -- and does not need to be: the fuzzing host is
 * disposable.  It exists so that fuzzing cycles go to the evaluator rather
 * than the filesystem, and so that every finding is a crash reachable from
 * ordinary R code.  That second property is what makes a report from this
 * target unambiguous: nothing here needs .Internal, body<- or any other
 * "you asked for it" entry point.
 *
 * Each top-level expression is byte-compiled before it runs, so what is
 * fuzzed is the byte-code interpreter with the AST interpreter behind it,
 * the same mix a session runs; see eval_compile.
 */

/* 8 MiB, not common.h's 1 GiB: the budget below is counted in evaluations,
 * and one evaluation can do a whole vector's worth of work, so the vector
 * heap is what caps the work of any one evaluation.  Base R itself needs
 * about 1 MiB of it.  R ignores a maximum below its initial heap (64 MiB),
 * so fuzz_target_init lowers R_VSIZE to match. */
#define FUZZ_R_MAX_VSIZE "8Mb"
#include "common.h"

#include <time.h>
#include <R_ext/eventloop.h>   /* R_PolledEvents */
#include <R_ext/Rdynload.h>    /* DL_FUNC */

#define FUZZ_MAX_INPUT 8192
#define FUZZ_MAX_DEPTH 64
#define FUZZ_MAX_NODES 1024

/* Interrupt checks one input may make before it is cut off.  eval() checks
 * for interrupts once per 10 evaluations (instrumentation/0001; stock R:
 * once per 1000) and C loops that call R_CheckUserInterrupt add
 * their own, so this is roughly 200k evaluations: well under a second even
 * with sanitizers, and deterministic, which a wall-clock limit is not.
 * See eval_poll_budget. */
#define FUZZ_EVAL_BUDGET 20000

/* CPU seconds an input may use before the next budget check cuts it off,
 * whatever the budget says.  A backstop for vector-heavy loops, where the
 * budget's unit of work is too coarse; see eval_poll_budget. */
#define FUZZ_EVAL_CPU_LIMIT 1.0

/* Cons cells and small vectors R may hold, base R's own included (under
 * 100000 with the compiler loaded).  The vector heap does not count
 * them, and one evaluation can ask for any number: `[[<-` past the end of
 * a call or pairlist allocates a cell per skipped position, so
 * `x <- quote(f(y)); x[[1e9]] <- 1` took 2 GB before libFuzzer's RSS limit
 * ended the process (oss-fuzz 5006192374775808), where the same
 * assignment into a list is refused by the vector heap.  At 56 bytes a
 * node this is 28 MB. */
#define FUZZ_EVAL_MAX_NODES 500000

/* The allowlist frame, the wrappers frame below it, compiler::compile, and
 * the closure that puts the allowlist frame's attributes back, with the
 * attributes it puts back. */
static SEXP eval_builtins, eval_wrappers, eval_compile_fn;
static SEXP eval_reset_builtins_fn, eval_builtins_attributes;

/* Remaining interrupt checks for the current input; 0 means no limit. */
static long eval_budget;
static clock_t eval_cpu_start;

/* Only primitives: importing a base closure would also import its enclosing
 * namespace and the capabilities reachable through its implementation.
 * No reflection or metaprogramming APIs are exposed; language objects from
 * quote() and substitute() are inert without eval().  Closures created by
 * the input inherit only the restricted environment.  `:`, seq_len,
 * seq.int, `attr<-` and `attributes<-` are provided separately, through
 * wrappers (below); class<- and oldClass<- not at all.
 *
 * The fuzzer calls only what dictionaries/eval.dict and seeds/eval spell
 * out, so a name added here goes there too; tests/eval.c fails otherwise.
 */
static const char *const eval_primitives[] = {
    "{", "(", "if", "for", "while", "repeat", "break", "next",
    "function", "return", "<-", "=",
    "+", "-", "*", "/", "^", "%%", "%/%",
    "==", "!=", "<", "<=", ">", ">=", "!", "&", "|", "&&", "||",
    "c", "list", "[", "[[", "$", "[<-", "[[<-", "$<-",
    "length", "is.null", "is.logical", "is.integer", "is.double",
    "is.complex", "is.character", "is.list", "is.na", "is.nan", "is.finite",
    "is.infinite", "as.integer", "as.double", "as.logical", "as.character",
    "as.complex", "as.raw", "abs", "sqrt", "floor", "ceiling", "trunc",
    "sum", "prod", "min", "max", "any", "all", "invisible",
    /* Language objects, argument introspection and switch.  Not on.exit:
     * its code runs during the unwind that running out of budget starts,
     * and on.exit(return(1)) redirects that unwind back into the function,
     * so `h <- function() { on.exit(return(1)); repeat {} }; repeat h()`
     * would cancel every such unwind and never end.  Letting it in needs a
     * way to end an input that R code cannot redirect, which is an
     * instrumentation/ change to R_run_onexits, not an allowlist entry. */
    "quote", "substitute", "missing", "nargs", "switch",
    /* Attributes other than class; see the wrappers for `attr<-`. */
    "attr", "attributes", "names", "names<-", "dim", "dim<-", "dimnames",
    "dimnames<-", "levels<-", "unclass", "class", "oldClass",
    /* S3 dispatch on the implicit class to methods the input defines;
     * .GenericDefEnv is the allowlist frame itself, see eval_reset_builtins.
     * NextMethod is a closure and is not imported. */
    "UseMethod",
    /* rep allocates its result, so the vector heap bounds it; the compact
     * sequence builders are wrapped below. */
    "rep", "seq_along",
    /* Tier 2 (docs/eval.md): the remaining computational primitives.
     * Every result is allocated, so the vector heap bounds each call and
     * the budget bounds the number of calls.  The primitives base has and
     * this list leaves out are each a capability or a way past a limit:
     * .Internal, .Primitive, the foreign-function interfaces (.C, .Call,
     * .External, .Fortran and their graphics forms), environments
     * (as.environment, baseenv, emptyenv, globalenv, pos.to.env,
     * environment<-; and ~, which captures the caller's), <<- (assigns in
     * the global environment when the name is not found), evaluation
     * (Exec, Tailcall, forceAndCall, standardGeneric), on.exit,
     * class<- and oldClass<- and @<- (slots are attributes, class
     * included; see the wrappers), process state (.isMethodsDispatchOn,
     * .cache_class, interactive, proc.time, gc.time, tracing, browser,
     * lazyLoadDBfetch) and the namespace operators :: and :::. */
    "log", "exp", "expm1", "log1p", "log2", "log10",
    "sin", "cos", "tan", "sinpi", "cospi", "tanpi",
    "asin", "acos", "atan", "sinh", "cosh", "tanh", "asinh", "acosh", "atanh",
    "gamma", "lgamma", "digamma", "trigamma",
    "round", "signif", "sign",
    "Re", "Im", "Mod", "Arg", "Conj",
    "cumsum", "cumprod", "cummax", "cummin", "range",
    "%*%", "crossprod", "tcrossprod",
    "anyNA", "xtfrm", "nzchar", "enc2native", "enc2utf8",
    "as.numeric", "as.call", "call", "expression", "length<-",
    "storage.mode<-", "is.array", "is.atomic", "is.call", "is.expression",
    "is.function", "is.language", "is.matrix", "is.name", "is.numeric",
    "is.object", "is.pairlist", "is.raw", "is.recursive", "is.single",
    "is.symbol", "isS4", "@", ".class2", ".subset", ".subset2",
    "...elt", "...length", "...names", "declare", "unCfillPOSIXlt"
};

/*
 * Wrappers: closures standing in for primitives whose plain form would
 * get past a limit.  Each is bound in eval_wrappers, a frame of its own
 * below the allowlist, because the compiler inlines and constant-folds
 * calls to names it finds in the base-like frame (the COLON and SEQLEN
 * instructions; `:`, seq_len, seq.int and rep are in its foldFuns), and
 * an inlined call would bypass the wrapper (see eval_compile).  The
 * wrappers share one private enclosure holding only the primitives their
 * bodies name (`function` included: it is a primitive looked up like any
 * other), the wrapped primitives under dotted names, and .Internal, bound
 * there to raise the errors and nowhere the input can see.  So they add
 * no capability.
 *
 * `:`, seq_len and seq.int build compact ALTREP sequences, which cost
 * nothing to create whatever their length; the reductions without an
 * ALTREP shortcut (prod, or min/max/sum with two arguments) then walk 1e9
 * elements in C without an interrupt check: 8-18 s under ASAN, which the
 * budget cannot see and ClusterFuzz would file as a timeout.  Nothing
 * else in the allowlist builds a long vector without allocating it, and
 * allocation is bounded by the vector heap.  `:` is capped on what it
 * uses: the first element of each argument, as a double, so a longer
 * vector or a character argument (`c(1e12, 1):5`, `"1":"1e9"`) is bounded
 * like a scalar.  seq_len and seq.int have more argument forms, so they
 * are capped on the result instead: building it is free, and its length
 * is known before anything walks it.
 *
 * `attr<-` and `attributes<-` refuse two things.  The class attribute: an
 * object with one dispatches every internal generic in the allowlist
 * (`[`, `+`, `length`, `c`, ...) to the S3 methods base registers for its
 * classes -- `[.data.frame`, `Ops.Date`, `$.DLLInfo` -- which are closures
 * over the base namespace running on input-shaped data, and a crash in
 * one of them on `class(x) <- "DLLInfo"` is the "you asked for it" report
 * this target is meant not to produce.  UseMethod dispatches on the
 * implicit class (matrix, integer, function, ...) to methods the input
 * defines, which is the dispatch code this allowlist is for.  And
 * environments: UseMethod hands the method .GenericDefEnv, which is the
 * allowlist frame itself, whose bindings are locked but whose attributes
 * are not (see eval_reset_builtins).  The other setters in the allowlist
 * either reject environments (names<-, dim<-, dimnames<-) or set only
 * their own attribute (levels<-).
 */
static const char *const eval_wrapper_primitives[] = {
    "function", "{", "if", "&&", "||", ">=", ">", "==", "-", "<-", "length",
    "[[", "as.double", "is.finite", "abs", "is.character", "is.na", "!",
    "any", "names", "is.environment", ".Internal"
};

static const char eval_colon_source[] = R"(
function(from, to) {
    if (length(from) >= 1L && length(to) >= 1L) {
        f <- as.double(from[[1L]])
        t <- as.double(to[[1L]])
        if (is.finite(f) && is.finite(t) && abs(t - f) >= 1e6)
            .Internal(stop(TRUE, "sequence too long for the eval target"))
    }
    .colon(from, to)
}
)";

static const char eval_seq_len_source[] = R"(
function(length.out) {
    x <- .seq_len(length.out)
    if (length(x) > 1e6)
        .Internal(stop(TRUE, "sequence too long for the eval target"))
    x
}
)";

static const char eval_seq_int_source[] = R"(
function(...) {
    x <- .seq_int(...)
    if (length(x) > 1e6)
        .Internal(stop(TRUE, "sequence too long for the eval target"))
    x
}
)";

static const char eval_attr_set_source[] = R"(
function(x, which, value) {
    if (is.environment(x))
        .Internal(stop(TRUE, "attributes of environments cannot be set in the eval target"))
    if (is.character(which) && length(which) == 1L && !is.na(which) &&
        which == "class")
        .Internal(stop(TRUE, "the class attribute is not available in the eval target"))
    .attr_set(x, which, value = value)
}
)";

static const char eval_attributes_set_source[] = R"(
function(x, value) {
    if (is.environment(x))
        .Internal(stop(TRUE, "attributes of environments cannot be set in the eval target"))
    if (any(names(value) == "class"))
        .Internal(stop(TRUE, "the class attribute is not available in the eval target"))
    .attributes_set(x, value)
}
)";

typedef struct {
    const char *name;       /* bound in eval_wrappers */
    const char *primitive;  /* the primitive, bound in the private enclosure */
    const char *source;
} eval_wrapper_t;

static const eval_wrapper_t eval_wrapper_table[] = {
    { ":", ".colon", eval_colon_source },
    { "seq_len", ".seq_len", eval_seq_len_source },
    { "seq.int", ".seq_int", eval_seq_int_source },
    { "attr<-", ".attr_set", eval_attr_set_source },
    { "attributes<-", ".attributes_set", eval_attributes_set_source },
};

typedef struct {
    const uint8_t *data;
    size_t size;
} eval_input_t;

/*
 * Execution budget, counted in interrupt checks.
 *
 * R_CheckUserInterrupt() -> R_ProcessEvents() -> R_PolledEvents() is the
 * hook R offers for event loops, and it is reached from the same places
 * that honour setTimeLimit(): every 10th eval() of the AST interpreter
 * (every 1000th in stock R; instrumentation/0001 lowers it),
 * the byte-code loop back-edges, and the long-running C loops that poll
 * for interrupts.  Counting those calls instead of CPU time gives every
 * input the same budget on every machine, so an input that is cut off
 * under ASAN on a slow bot is cut off the same way in a local reproduction,
 * and libFuzzer's coverage feedback stops depending on timing.
 *
 * Exactness is to within one check interval: eval()'s counter is static
 * and carries over between inputs.
 *
 * The unit is an evaluation, and an evaluation can be `!x` over the whole
 * heap: with a 64 MiB heap and a check every 1000 evaluations,
 * `x <- !1:4e4; repeat !x` ran 15 s under ASAN before the budget was
 * spent, and would have been filed as a timeout.  Three things bound that.
 * The heap is small (8 MiB), which caps the work of any one evaluation.
 * The check interval is short (instrumentation/0001), which caps the number of
 * evaluations between two checks.  And a CPU backstop ends the input at
 * the first check after FUZZ_EVAL_CPU_LIMIT seconds, whatever the budget
 * says.  The backstop is the one timing-dependent limit left, and it only
 * decides whether a vector-heavy input completes or errors, never whether
 * it crashes; it sits far below ClusterFuzz's timeout threshold so that
 * difference stays out of the tracker.
 *
 * Running out jumps to the top level, which R_tryEvalSilent stops as it
 * stops an error.  It must not be an error, because errors can be caught:
 * the compiler folds calls on literals by evaluating them under a handler
 * for errors and warnings (R_tryCatch in bccompile.c, tryCatch in cmp.R),
 * so a budget error raised inside a fold was swallowed with the check
 * already off, and the rest of the compilation ran unbounded (oss-fuzz
 * 6657353897017344: 339 bytes, 8900 folds, 25 s on the bots).  A jump
 * signals no condition, so no handler sees it.  Only on.exit code runs
 * on the way out, and an input can register none; that is a condition of
 * this design (see eval_primitives).  R_CheckTimeLimits and interrupts
 * longjmp from this point too, so the interpreter and the compiler, which
 * polls as well, are prepared for it.  The budget is zero before the
 * jump, which switches the check off, so nothing on the way out can
 * re-enter it.
 */
static void eval_poll_budget(void)
{
    if (eval_budget <= 0)
        return;

    if (--eval_budget == 0 ||
        (double)(clock() - eval_cpu_start) / CLOCKS_PER_SEC > FUZZ_EVAL_CPU_LIMIT) {
        eval_budget = 0;
        Rf_jump_to_toplevel();
    }
}

/* UseMethod() binds .GenericDefEnv in the method's frame to the top
 * environment of the generic's enclosure, which here is the allowlist frame
 * itself.  Its bindings are locked, but attributes are not bindings.  Two
 * things keep that harmless.  The wrappers for attr<- and attributes<-
 * refuse environments, so the input cannot take away the frame's name,
 * which topenv() would otherwise stop recognising -- it then falls back to
 * R_GlobalEnv, and UseMethod's method lookup from there reaches base's own
 * S3 methods (with.default evaluates its argument with the whole of base
 * in scope).  And the frame carries a locked .packageName binding, which
 * topenv() accepts on its own, so recognition never rests on an attribute
 * at all.  What is left is levels<-, which can hang a heap-sized attribute
 * on the frame that would outlive the input; so the attributes are put
 * back after every input.  (.GenericCallEnv is the caller's frame, the
 * input's own.)  Through R, since the attribute list is not reachable from
 * the public API; in two steps with a preserved value, so that nothing is
 * allocated while an attribute the input left may be filling the heap. */
static const char eval_reset_builtins_source[] = R"(
function(env, value) {
    attributes(env) <- NULL
    attributes(env) <- value
}
)";

static void eval_reset_builtins(void)
{
    SEXP call;
    Rf_protect(call = Rf_lang3(eval_reset_builtins_fn, eval_builtins,
                               eval_builtins_attributes));
    Rf_eval(call, R_BaseEnv);
    Rf_unprotect(1);
}

static void eval_reset_builtins_exec(void *unused)
{
    (void)unused;
    eval_reset_builtins();
}

/* The allowlist is only ever primitives (see eval_primitives): a name that
 * stops being one would silently import a closure and its namespace. */
static SEXP eval_primitive(const char *name)
{
    SEXP value = Rf_findFun(Rf_install(name), R_BaseEnv);
    if (TYPEOF(value) != BUILTINSXP && TYPEOF(value) != SPECIALSXP) {
        fprintf(stderr, "eval: %s is no longer a primitive\n", name);
        abort();
    }
    return value;
}

static void eval_import_primitives(SEXP env, const char *const *names, size_t n)
{
    for (size_t i = 0; i < n; i++)
        Rf_defineVar(Rf_install(names[i]), eval_primitive(names[i]), env);
}

/* Parse and evaluate one expression of set-up code.  A failure here is a
 * harness bug, so it stops the process rather than becoming an R error. */
static SEXP eval_run_init(const char *source, SEXP env)
{
    ParseStatus status;
    SEXP text, parsed, value;
    int error = 0;

    Rf_protect(text = Rf_mkString(source));
    Rf_protect(parsed = R_ParseVector(text, -1, &status, R_NilValue));
    if (status != PARSE_OK || XLENGTH(parsed) != 1)
        abort();

    value = R_tryEvalSilent(VECTOR_ELT(parsed, 0), env, &error);
    if (error) {
        fprintf(stderr, "eval: set-up failed: %s", R_curErrorBuf());
        abort();
    }

    Rf_unprotect(2);
    return value;
}

/*
 * Tier 3 (docs/eval.md): base closures.
 *
 * Most of base R's vector code is not behind a primitive but behind a
 * closure that checks its arguments and calls .Internal: sort.int, order,
 * unique, match, paste, format, formatC, substr, matrix, cbind, unlist.
 * The string-driven targets reach that C code with one argument shape
 * each; here the input chooses the types, lengths and attributes of every
 * argument.
 *
 * The input gets none of these closures itself.  Each name is bound to a
 * shim, `function(...) .call(.leave, .external2(.enter, 0L), NAME(...))`,
 * whose enclosure holds the base closures under their names, .Call,
 * .External2 and the entry points under names the input cannot spell
 * into it, and
 * nothing else, with the empty environment above it.  Like the wrappers
 * above, a shim's body is names only, so one that got taken apart would
 * give away nothing that can be called.  The base closure runs as it does
 * in a session, in its own namespace, and what it calls from there is
 * base R's own code; the shim is why that stays true of every path into
 * it:
 *
 *   - A base closure that asks for its caller (parent.frame(), or a
 *     function looked up by name from there) gets the shim's frame, which
 *     leads to these closures and then to nothing, not to the input's
 *     environment and not to a namespace.
 *   - Entering charges the budget and checks the CPU backstop, so a loop
 *     of calls that each sort a heap-sized vector ends one call after the
 *     backstop, not when the interpreter next polls.
 *   - Leaving refuses a result that is not data: as.vector(x, "function")
 *     makes a closure of x whose enclosure is the global environment, and
 *     calling that would run anything.  A function the input passes in
 *     can come back inside a list, where it is still the input's own.
 *   - Leaving removes a class attribute from the result (row() can return
 *     a factor), so that internal dispatch stays out of reach as it does
 *     for the rest of the allowlist, and refuses a long compact sequence,
 *     which the `:` wrapper exists to keep out; none of these closures is
 *     known to return one.
 *
 * What is not here, and why:
 *
 *   - Generics.  A closure that calls UseMethod() would hand the method
 *     the base namespace as .GenericDefEnv, and the input can define the
 *     method.  The default method is bound under the generic's name
 *     instead (rev is rev.default); eval_closure_check refuses a closure
 *     that dispatches.
 *   - Anything that takes a function or the name of one (lapply, outer,
 *     Reduce, do.call, tryCatch, and zapsmall for its mFUN), evaluates or
 *     parses, reads options or the environment for more than formatting,
 *     or touches files, connections, the clock or the random number
 *     generator (rank and max.col break ties at random).
 *   - Regular expressions, which the grep target covers and where a
 *     pattern of the input's choosing is a timeout, not a finding.
 *   - Work that is not bounded by the size of the arguments and does not
 *     poll: the Bessel functions and psigamma (linear in the order, for
 *     every element), pmatch and charmatch (every string against every
 *     other), chartr (a range specification expands to millions of
 *     entries).  The nmath and character targets cover these.
 *
 * What is here still has ways to run for longer than the size of its
 * arguments suggests, none of which polls, so the shim refuses them.
 * eval_closure_enter is an .External2 routine, which gets the shim's
 * frame, and looks at the arguments in its `...`: an empty one stays
 * empty for the closure to default (matrix(x, , 3)), and every other one
 * is forced before the closure runs.  Base would leave one it does not
 * use unevaluated (the branch ifelse() does not take), so a call can
 * fail here that succeeds in R.
 *
 *   - Shared parts.  x <- list(x, x), forty times, is forty small lists
 *     and 2^40 paths, and what walks a list (unlist(), identical(), a
 *     coercion) walks the paths; a character vector can hold one 4 MB
 *     string a hundred thousand times; an attribute can hold either.  So
 *     the arguments are measured written out in full: every element,
 *     string byte, pairlist cell with its tag and attribute, the name of
 *     a symbol and the formals and body of a closure, a shared part once
 *     for each path to it.  Every object costs one before anything in it
 *     is looked at, so no path is walked for free, and the measuring
 *     stops with an error at FUZZ_EVAL_MAX_STRING_WORK, which without
 *     sharing only a raw vector longer than that reaches.  A number
 *     counts one where deparsing it writes up to twenty bytes: the limit
 *     is for the order of magnitude, not the byte.
 *   - Recycling.  A string function is linear in its longest string for
 *     each element it is recycled over, and one 4 MB string and a
 *     500000-element vector both fit in the heap: nchar() of the one
 *     recycled over the other is 10^12 bytes.  For each element of the
 *     longest argument a function reads at most one string from each
 *     argument, and paste() writes its separator between each two, into
 *     results that are not bounded by the heap when they are all the
 *     same string, which R keeps once.  So the longest argument times
 *     the number of arguments times the widest string must be within
 *     the same limit, where an element of a list is as wide as all of
 *     it written out, since coercing the list deparses that element
 *     into one string.
 *   - Widths.  strrep() and the width of format(), formatC() and
 *     encodeString() make strings that no argument holds, in buffers the
 *     heap limit does not count: strrep("a", 2e9) is 2 GB and 17 s.  For
 *     these the shim also calls a guard, a function with the closure's
 *     own formals so that the argument is found however it was passed,
 *     which returns the bytes the call can write for each string; times
 *     the strings the arguments can become (their elements, a list's
 *     flattened), the same limit applies.
 *   - Patterns.  prettyNum(), and format() and formatC() through it,
 *     paste big.interval and small.interval into a regular expression.
 *     Their guards return Inf unless both are numbers from 1 to 100, and
 *     prettyNum()'s if it is given arguments to pass on, which go to
 *     format() behind the shim's back.
 *   - Lists in the hash-based functions (EVAL_CLOSURE_HASHED).  R hashes
 *     a list element that is not a vector by its type and length alone,
 *     so a list of distinct closures, calls or nested lists is one long
 *     collision chain, and unique() of 50000 closures is 10^9 comparisons.
 *     A list longer than FUZZ_EVAL_MAX_HASHED_LIST, or with an element
 *     that is not an atomic vector or NULL, is refused.
 */
#define EVAL_CLOSURE_HASHED 1
#define FUZZ_EVAL_MAX_HASHED_LIST 1000
#define FUZZ_EVAL_MAX_STRING_WORK 4000000

static const char eval_guard_strrep[] = R"(
as.double(max(1L, nchar(x, "bytes", allowNA = TRUE), na.rm = TRUE)) *
    max(0, as.double(times), na.rm = TRUE)
)";

static const char eval_guard_encode[] = R"(
max(0, abs(as.double(width)), na.rm = TRUE)
)";

static const char eval_guard_format[] = R"(
.intervals(big.interval, small.interval) +
    max(0, abs(as.double(width)), na.rm = TRUE)
)";

static const char eval_guard_formatC[] = R"(
.intervals(big.interval, small.interval) +
    max(0, abs(as.double(width)), as.double(digits), na.rm = TRUE)
)";

static const char eval_guard_prettyNum[] = R"(
.intervals(big.interval, small.interval) + (if (...length()) Inf else 0)
)";

typedef struct {
    const char *name;   /* bound in eval_wrappers */
    const char *base;   /* the closure in base, when its name differs */
    int flags;
    const char *guard;  /* body of the guard, if the closure has one */
} eval_closure_t;

static const eval_closure_t eval_closures[] = {
    /* Sorting, searching and sets. */
    { "sort.int", NULL, 0, NULL }, { "order", NULL, 0, NULL }, { "sort.list", NULL, 0, NULL },
    { "rev", "rev.default", 0, NULL }, { "is.unsorted", NULL, 0, NULL },
    { "which", NULL, 0, NULL }, { "which.min", NULL, 0, NULL }, { "which.max", NULL, 0, NULL },
    { "tabulate", NULL, 0, NULL }, { "findInterval", NULL, 0, NULL },
    { "diff", "diff.default", 0, NULL }, { "append", NULL, 0, NULL }, { "replace", NULL, 0, NULL },
    /* range() and xtfrm() are primitives that hand over to these. */
    { "range.default", NULL, 0, NULL }, { "xtfrm.default", NULL, 0, NULL },
    { "make.unique", NULL, 0, NULL }, { "make.names", NULL, 0, NULL },
    { "match", NULL, EVAL_CLOSURE_HASHED, NULL },
    { "%in%", NULL, EVAL_CLOSURE_HASHED, NULL },
    { "duplicated", "duplicated.default", EVAL_CLOSURE_HASHED, NULL },
    { "unique", "unique.default", EVAL_CLOSURE_HASHED, NULL },
    { "anyDuplicated", "anyDuplicated.default", EVAL_CLOSURE_HASHED, NULL },
    { "setdiff", NULL, EVAL_CLOSURE_HASHED, NULL },
    { "union", NULL, EVAL_CLOSURE_HASHED, NULL },
    { "intersect", NULL, EVAL_CLOSURE_HASHED, NULL },
    { "is.element", NULL, EVAL_CLOSURE_HASHED, NULL },
    /* Strings, encodings, bits and number formatting. */
    { "nchar", NULL, 0, NULL }, { "substr", NULL, 0, NULL }, { "substr<-", NULL, 0, NULL },
    { "substring", NULL, 0, NULL }, { "substring<-", NULL, 0, NULL }, { "strtoi", NULL, 0, NULL },
    { "strtrim", NULL, 0, NULL }, { "strrep", NULL, 0, eval_guard_strrep },
    { "casefold", NULL, 0, NULL },
    { "toupper", NULL, 0, NULL }, { "tolower", NULL, 0, NULL },
    { "startsWith", NULL, 0, NULL }, { "endsWith", NULL, 0, NULL },
    { "intToUtf8", NULL, 0, NULL }, { "utf8ToInt", NULL, 0, NULL },
    { "rawToChar", NULL, 0, NULL }, { "charToRaw", NULL, 0, NULL },
    { "rawToBits", NULL, 0, NULL }, { "intToBits", NULL, 0, NULL }, { "packBits", NULL, 0, NULL },
    { "rawShift", NULL, 0, NULL }, { "bitwAnd", NULL, 0, NULL }, { "bitwOr", NULL, 0, NULL },
    { "bitwXor", NULL, 0, NULL }, { "bitwNot", NULL, 0, NULL },
    { "bitwShiftL", NULL, 0, NULL }, { "bitwShiftR", NULL, 0, NULL },
    { "validUTF8", NULL, 0, NULL }, { "validEnc", NULL, 0, NULL },
    { "Encoding", NULL, 0, NULL }, { "Encoding<-", NULL, 0, NULL },
    { "encodeString", NULL, 0, eval_guard_encode },
    { "paste", NULL, 0, NULL }, { "paste0", NULL, 0, NULL },
    { "sprintf", NULL, 0, NULL }, { "formatC", NULL, 0, eval_guard_formatC },
    { "format", "format.default", 0, eval_guard_format }, { "format.info", NULL, 0, NULL },
    { "prettyNum", NULL, 0, eval_guard_prettyNum },
    { "toString", "toString.default", 0, NULL },
    /* Vectors, matrices and arrays. */
    { "vector", NULL, 0, NULL }, { "logical", NULL, 0, NULL }, { "integer", NULL, 0, NULL },
    { "double", NULL, 0, NULL }, { "numeric", NULL, 0, NULL }, { "complex", NULL, 0, NULL },
    { "character", NULL, 0, NULL }, { "raw", NULL, 0, NULL },
    { "rep_len", NULL, 0, NULL }, { "rep.int", NULL, 0, NULL },
    { "as.vector", NULL, 0, NULL }, { "is.vector", NULL, 0, NULL },
    { "as.list", "as.list.default", 0, NULL }, { "as.pairlist", NULL, 0, NULL },
    { "unlist", NULL, 0, NULL }, { "lengths", NULL, 0, NULL }, { "identical", NULL, 0, NULL },
    { "typeof", NULL, 0, NULL }, { "mode", NULL, 0, NULL }, { "storage.mode", NULL, 0, NULL },
    { "matrix", NULL, 0, NULL }, { "array", NULL, 0, NULL },
    { "t", "t.default", 0, NULL }, { "aperm", "aperm.default", 0, NULL },
    { "cbind", NULL, 0, NULL }, { "rbind", NULL, 0, NULL }, { "drop", NULL, 0, NULL },
    { "row", NULL, 0, NULL }, { "col", NULL, 0, NULL },
    { "nrow", NULL, 0, NULL }, { "ncol", NULL, 0, NULL },
    { "NROW", NULL, 0, NULL }, { "NCOL", NULL, 0, NULL },
    { "rowSums", NULL, 0, NULL }, { "colSums", NULL, 0, NULL },
    { "rowMeans", NULL, 0, NULL }, { "colMeans", NULL, 0, NULL },
    { "diag", NULL, 0, NULL }, { "diag<-", NULL, 0, NULL },
    { "lower.tri", NULL, 0, NULL }, { "upper.tri", NULL, 0, NULL },
    { "arrayInd", NULL, 0, NULL }, { "slice.index", NULL, 0, NULL },
    { "ifelse", NULL, 0, NULL }, { "isTRUE", NULL, 0, NULL }, { "isFALSE", NULL, 0, NULL },
    { "xor", NULL, 0, NULL },
    /* Numbers. */
    { "pmin", NULL, 0, NULL }, { "pmax", NULL, 0, NULL },
    { "pmin.int", NULL, 0, NULL }, { "pmax.int", NULL, 0, NULL },
    { "atan2", NULL, 0, NULL }, { "beta", NULL, 0, NULL }, { "lbeta", NULL, 0, NULL },
    { "choose", NULL, 0, NULL }, { "lchoose", NULL, 0, NULL },
    { "factorial", NULL, 0, NULL }, { "lfactorial", NULL, 0, NULL },
    { "polyroot", NULL, 0, NULL }, { "pretty", "pretty.default", 0, NULL },
};

/* Whether a hash-based closure can take this argument; see Tier 3. */
static int eval_closure_hashable(SEXP x)
{
    if (TYPEOF(x) != VECSXP && TYPEOF(x) != EXPRSXP)
        return 1;
    if (XLENGTH(x) > FUZZ_EVAL_MAX_HASHED_LIST)
        return 0;

    for (R_xlen_t i = 0; i < XLENGTH(x); i++) {
        SEXP element = VECTOR_ELT(x, i);
        if (element != R_NilValue && !Rf_isVectorAtomic(element))
            return 0;
    }
    return 1;
}

typedef struct {
    double written;   /* elements, string bytes and cells so far */
    double elements;  /* strings these can become, lists flattened */
    double widest;    /* bytes in the widest string an element can become */
} eval_measure_t;

static void eval_closure_charge(eval_measure_t *measure, double amount)
{
    measure->written += amount;
    if (measure->written > FUZZ_EVAL_MAX_STRING_WORK)
        Rf_error("arguments too large for the eval target");
}

static double eval_closure_measure(SEXP x, eval_measure_t *measure);

/* An element of a list or pairlist: coerced to a string it is all of
 * itself in one, and with nothing in it still one string. */
static void eval_closure_measure_element(SEXP x, eval_measure_t *measure)
{
    double written = measure->written, elements = measure->elements;
    eval_closure_measure(x, measure);

    if (measure->written - written > measure->widest)
        measure->widest = measure->written - written;
    if (measure->elements == elements)
        measure->elements++;
}

static SEXP eval_closure_measure_attribute(SEXP tag, SEXP value, void *data)
{
    (void)tag;
    eval_closure_measure(value, data);
    return NULL;
}

/* Charges x written out in full and returns its length; see Tier 3.
 * Nothing here takes the length of what has not been charged: a
 * pairlist's is a walk, and an environment's a count of its bindings. */
static double eval_closure_measure(SEXP x, eval_measure_t *measure)
{
    double length = 1, elements;

    if (x == R_NilValue)
        return 0;
    eval_closure_charge(measure, 1);

    switch (TYPEOF(x)) {
    case SYMSXP:
        length = (double)LENGTH(PRINTNAME(x));
        eval_closure_charge(measure, length);
        measure->elements++;
        if (length > measure->widest)
            measure->widest = length;
        return 1;

    case CLOSXP:
        elements = measure->elements;
        eval_closure_measure(R_ClosureFormals(x), measure);
        eval_closure_measure(R_ClosureExpr(x), measure);
        measure->elements = elements + 1;
        break;

    case LGLSXP: case INTSXP: case REALSXP: case CPLXSXP: case RAWSXP:
        length = (double)XLENGTH(x);
        eval_closure_charge(measure, length);
        measure->elements += length;
        break;

    case STRSXP:
        length = (double)XLENGTH(x);
        eval_closure_charge(measure, length);
        measure->elements += length;
        for (R_xlen_t i = 0; i < XLENGTH(x); i++) {
            int bytes = LENGTH(STRING_ELT(x, i));
            eval_closure_charge(measure, bytes);
            if (bytes > measure->widest)
                measure->widest = bytes;
        }
        break;

    case VECSXP: case EXPRSXP:
        length = (double)XLENGTH(x);
        eval_closure_charge(measure, length);
        for (R_xlen_t i = 0; i < XLENGTH(x); i++)
            eval_closure_measure_element(VECTOR_ELT(x, i), measure);
        break;

    case LISTSXP: case LANGSXP:
        length = 0;
        for (SEXP cell = x;
             TYPEOF(cell) == LISTSXP || TYPEOF(cell) == LANGSXP;
             cell = CDR(cell)) {
            length++;
            eval_closure_charge(measure, 1);
            if (TAG(cell) != R_NilValue)
                eval_closure_charge(measure, (double)LENGTH(PRINTNAME(TAG(cell))));
            eval_closure_measure_element(CAR(cell), measure);
        }
        break;

    default:
        measure->elements++;
        break;
    }

    /* Names and dimensions are not more strings for the call to make. */
    if (ANY_ATTRIB(x)) {
        elements = measure->elements;
        R_mapAttrib(x, eval_closure_measure_attribute, measure);
        measure->elements = elements;
    }
    return length;
}

/* Entry points of the shims.  eval_closure_enter runs before the base
 * closure is called, and before its guard, with the closure's flags, and
 * looks at the arguments in the `...` of the shim's frame; it returns
 * the strings they can become.  eval_closure_width takes that and what
 * the guard returned. */
static SEXP eval_closure_enter(SEXP call, SEXP op, SEXP args, SEXP frame)
{
    (void)call;
    (void)op;
    int flags = INTEGER(CADR(args))[0];

    eval_poll_budget();

    /* With no arguments `...` is bound to the missing argument, which
     * R_getVarEx reports as an error.  Only the first cell of the list
     * it is otherwise bound to has the type DOTSXP. */
    SEXP dots = R_NilValue;
    if (R_DotsLength(frame) > 0)
        dots = R_getVarEx(R_DotsSymbol, frame, FALSE, R_NilValue);

    double longest = 0, arguments = 0;
    eval_measure_t measure = { 0, 0, 0 };
    for (; dots != R_NilValue; dots = CDR(dots)) {
        SEXP argument = CAR(dots);
        if (argument == R_MissingArg)
            continue;
        if (TYPEOF(argument) == PROMSXP)
            argument = Rf_eval(argument, frame);

        if ((flags & EVAL_CLOSURE_HASHED) && !eval_closure_hashable(argument))
            Rf_error("list argument not hashed in the eval target");

        double length = eval_closure_measure(argument, &measure);
        if (length > longest)
            longest = length;
        arguments++;
    }
    if (longest * arguments * measure.widest > FUZZ_EVAL_MAX_STRING_WORK)
        Rf_error("strings too long for the eval target");

    return Rf_ScalarReal(measure.elements);
}

static SEXP eval_closure_width(SEXP elements, SEXP width)
{
    double strings = Rf_asReal(elements) > 1 ? Rf_asReal(elements) : 1;
    if (!(strings * Rf_asReal(width) <= FUZZ_EVAL_MAX_STRING_WORK))
        Rf_error("result too wide for the eval target");

    return R_NilValue;
}

static SEXP eval_closure_leave(SEXP entered, SEXP value)
{
    (void)entered;

    switch (TYPEOF(value)) {
    case NILSXP: case SYMSXP: case LISTSXP: case LANGSXP:
    case LGLSXP: case INTSXP: case REALSXP: case CPLXSXP:
    case STRSXP: case RAWSXP: case VECSXP: case EXPRSXP:
        break;
    default:
        Rf_error("result of this type not available in the eval target");
    }

    if (ALTREP(value) && Rf_xlength(value) > 1000000)
        Rf_error("sequence too long for the eval target");

    if (Rf_isObject(value)) {
        if (!Rf_isVector(value))
            Rf_error("classed result not available in the eval target");
        Rf_protect(value = Rf_shallow_duplicate(value));
        Rf_setAttrib(value, R_ClassSymbol, R_NilValue);
        Rf_unprotect(1);
    }
    return value;
}

/* A closure that dispatches would give the input's method the base
 * namespace; see Tier 3. */
static const char eval_closure_check_source[] = R"(
function(f) {
    any(c("UseMethod", "NextMethod", "standardGeneric") %in% all.names(body(f)))
}
)";

/* A guard: body, with the formals of f, in base's namespace as f is. */
static const char eval_closure_guard_source[] = R"(
local({
    helpers <- new.env(parent = .BaseNamespaceEnv)
    helpers$.intervals <- function(big, small) {
        ok <- is.numeric(big) && length(big) == 1L && big >= 1 && big <= 100 &&
            is.numeric(small) && length(small) == 1L && small >= 1 && small <= 100
        if (isTRUE(ok)) 0 else Inf
    }
    function(f, body) {
        as.function(c(formals(f), parse(text = body, keep.source = FALSE)[[1L]]),
                    envir = helpers)
    }
})
)";

/* Bind a shim for each of eval_closures in frame. */
static void eval_import_closures(SEXP frame)
{
    size_t n = sizeof(eval_closures) / sizeof(*eval_closures);
    SEXP closures, check_fn, guard_fn, native, pointer;
    SEXP call_name = Rf_install(".call"), external_name = Rf_install(".external2");
    SEXP enter_name = Rf_install(".enter"), leave_name = Rf_install(".leave");
    SEXP width_name = Rf_install(".width");
    Rf_protect(closures = R_NewEnv(R_EmptyEnv, TRUE, 197));
    Rf_protect(check_fn = eval_run_init(eval_closure_check_source, R_BaseEnv));
    Rf_protect(guard_fn = eval_run_init(eval_closure_guard_source, R_BaseEnv));

    native = Rf_install("native symbol");
    Rf_defineVar(call_name, eval_primitive(".Call"), closures);
    Rf_defineVar(external_name, eval_primitive(".External2"), closures);
    Rf_protect(pointer = R_MakeExternalPtrFn((DL_FUNC)(void (*)(void))eval_closure_enter,
                                             native,
                                             R_NilValue));
    Rf_defineVar(enter_name, pointer, closures);
    Rf_protect(pointer = R_MakeExternalPtrFn((DL_FUNC)(void (*)(void))eval_closure_leave,
                                             native,
                                             R_NilValue));
    Rf_defineVar(leave_name, pointer, closures);
    Rf_protect(pointer = R_MakeExternalPtrFn((DL_FUNC)(void (*)(void))eval_closure_width,
                                             native,
                                             R_NilValue));
    Rf_defineVar(width_name, pointer, closures);
    Rf_unprotect(3);

    for (size_t i = 0; i < n; i++) {
        const eval_closure_t *entry = &eval_closures[i];
        const char *base = entry->base != NULL ? entry->base : entry->name;
        SEXP name = Rf_install(entry->name);

        SEXP fn, check;
        Rf_protect(fn = Rf_findFun(Rf_install(base), R_BaseEnv));
        Rf_protect(check = Rf_lang2(check_fn, fn));
        if (TYPEOF(fn) != CLOSXP || Rf_asLogical(Rf_eval(check, R_BaseEnv)) != FALSE) {
            fprintf(stderr, "eval: %s is not a closure that does not dispatch\n", base);
            abort();
        }
        Rf_defineVar(name, fn, closures);

        /* .call(.leave, ENTERED, NAME(...)), where ENTERED is
         * .external2(.enter, FLAGS), or with a guard
         * .call(.width, .external2(.enter, FLAGS), .guard.NAME(...)):
         * arguments are evaluated in order, so the guard runs on
         * arguments that have been measured. */
        SEXP formals, flags, entered, called, body, shim;
        Rf_protect(formals = Rf_cons(R_MissingArg, R_NilValue));
        SET_TAG(formals, R_DotsSymbol);
        Rf_protect(flags = Rf_ScalarInteger(entry->flags));
        Rf_protect(entered = Rf_lang3(external_name, enter_name, flags));

        if (entry->guard != NULL) {
            char guard_name[64];
            snprintf(guard_name, sizeof(guard_name), ".guard.%s", entry->name);
            SEXP guard_symbol = Rf_install(guard_name);

            SEXP source, build, guard, width;
            Rf_protect(source = Rf_mkString(entry->guard));
            Rf_protect(build = Rf_lang3(guard_fn, fn, source));
            Rf_protect(guard = Rf_eval(build, R_BaseEnv));
            Rf_defineVar(guard_symbol, guard, closures);

            Rf_protect(width = Rf_lang2(guard_symbol, R_DotsSymbol));
            entered = Rf_lang4(call_name, width_name, entered, width);
            Rf_unprotect(5);
            Rf_protect(entered);
        }

        Rf_protect(called = Rf_lang2(name, R_DotsSymbol));
        Rf_protect(body = Rf_lang4(call_name, leave_name, entered, called));
        Rf_protect(shim = R_mkClosure(formals, body, closures));
        Rf_defineVar(name, shim, frame);
        Rf_unprotect(8);
    }

    R_LockEnvironment(closures, TRUE);
    Rf_unprotect(3);
}

static int eval_valid_utf8(const uint8_t *data, size_t size)
{
    size_t i = 0;
    while (i < size) {
        uint8_t c = data[i++];
        if (c < 0x80)
            continue;
        if (c >= 0xc2 && c <= 0xdf) {
            if (i >= size || (data[i++] & 0xc0) != 0x80)
                return 0;
            continue;
        }
        if (c >= 0xe0 && c <= 0xef) {
            if (i + 1 >= size || (data[i] & 0xc0) != 0x80 ||
                (data[i + 1] & 0xc0) != 0x80 ||
                (c == 0xe0 && data[i] < 0xa0) ||
                (c == 0xed && data[i] >= 0xa0))
                return 0;
            i += 2;
            continue;
        }
        if (c >= 0xf0 && c <= 0xf4) {
            if (i + 2 >= size || (data[i] & 0xc0) != 0x80 ||
                (data[i + 1] & 0xc0) != 0x80 ||
                (data[i + 2] & 0xc0) != 0x80 ||
                (c == 0xf0 && data[i] < 0x90) ||
                (c == 0xf4 && data[i] >= 0x90))
                return 0;
            i += 3;
            continue;
        }
        return 0;
    }
    return 1;
}

/* Bound the post-parse walk, including wide argument lists. This limits test
 * complexity, not execution time: even a tiny expression can loop forever.
 */
static int eval_tree_within_budget(SEXP x, unsigned depth, unsigned *nodes)
{
    if (depth > FUZZ_MAX_DEPTH || ++*nodes > FUZZ_MAX_NODES)
        return 0;

    switch (TYPEOF(x)) {
    case LANGSXP:
    case LISTSXP:
        for (SEXP p = x; p != R_NilValue; p = CDR(p)) {
            if (++*nodes > FUZZ_MAX_NODES ||
                !eval_tree_within_budget(CAR(p), depth + 1, nodes))
                return 0;
        }
        return 1;
    case EXPRSXP:
        for (R_xlen_t i = 0; i < XLENGTH(x); i++) {
            if (!eval_tree_within_budget(VECTOR_ELT(x, i), depth + 1, nodes))
                return 0;
        }
        return 1;
    default:
        return 1;
    }
}

/*
 * Byte-code.
 *
 * Nearly all R code that runs in a session is byte-compiled: packages at
 * install time, everything else by the JIT after a call or two.  The JIT
 * is not used here (R_ENABLE_JIT=0): it compiles on its own schedule and
 * keeps a cache across inputs, which would make one input's compilation
 * depend on an earlier one.  Instead the harness compiles each top-level
 * expression itself and evaluates the result.  Closures the input defines
 * are created with compiled bodies (MAKECLOSURE), top-level loops are
 * compiled too, and anything the compiler declines runs through the AST
 * interpreter, which is what the JIT falls back to as well.  Constant
 * folding evaluates base functions on literals only.
 *
 * The compiler (compiler:::cmp.R, or bccompile.c where features/0001 is
 * applied; both emit the same code) needs two things from the sandbox.  It
 * refuses an environment whose chain does not end in a frame topenv()
 * recognises, and it inlines base syntax and arithmetic only for names it
 * finds bound in a frame it classifies as base, by the frame's "name"
 * attribute.  So eval_builtins carries the name of base's package frame.
 * Its bindings are base's own primitives, so the BASEGUARD check that
 * compiled code makes before an inlined builtin call passes, and a name
 * the input rebinds is looked up like any other.  isBaseVar, which gates
 * whether break/next compile to a jump or to a loop context, compares
 * frames by identity instead, so it is rebound to accept the named frame;
 * without that every loop with a conditional break would compile with a
 * context, which a session's would not.  The rebinding cannot reach
 * bccompile.c's twin of isBaseVar; instrumentation/0007 changes that one.
 */
static const char eval_compiler_setup[] = R"(
local({
    ns <- asNamespace("compiler")
    isBaseVar <- function(var, cntxt) {
        info <- getInlineInfo(var, cntxt)
        !is.null(info) &&
            (identical(info$frame, .BaseNamespaceEnv) ||
             identical(info$frame, baseenv()) ||
             packFrameName(info$frame) == "base")
    }
    environment(isBaseVar) <- ns
    unlockBinding("isBaseVar", ns)
    assign("isBaseVar", isBaseVar, envir = ns)
    lockBinding("isBaseVar", ns)
    compiler::compile
})
)";

/* Run once at start-up, so the compiler's lazily loaded internals are in
 * memory before the first input and every input sees the same R. */
static const char eval_warmup_source[] = R"(
f <- function(n) {
    s <- 0
    for (i in 1:n) if (i %% 2 == 0) s <- s + i else next
    s
}
x <- c(f(10), 1)
x[[2]] <- x[1]
g <- function(...) list(...)
g(x, repeat break)
h <- function(x) UseMethod("h")
h.default <- function(x) switch(class(x), numeric = nargs(), 2)
h.function <- function(x) attr(unclass(x), "srcref")
h(x); h(g)
y <- seq_len(3); names(y) <- c("a", "b", "c"); dim(y) <- 3L; y[[2L]]
)";

/* Byte-code for expr, or expr itself if the compiler declined it.
 *
 * cmp.R is R code and runs under the input's budget like the code it
 * produces.  It used to run with the budget paused, bounded only by
 * the parsed-tree limits, but its cost is not linear in the tree: constant
 * folding re-walks every subtree at each level of nesting, so an
 * expression nested 62 calls deep compiles in about a second under ASAN
 * and four of them (270 bytes, within the tree limits) in over four,
 * which on the bots was the 25 s libFuzzer timeout.  A compile the
 * budget cuts off leaves eval_budget at zero; the caller stops the input
 * there rather than running the expression uncompiled.  bccompile.c
 * (features/0001) is bounded the same way: it polls every 1000 nodes it
 * visits, and its constant folds run R code, which polls too.
 */
static SEXP eval_compile(SEXP expr, SEXP env)
{
    SEXP quoted, call, code;
    int error = 0;

    Rf_protect(quoted = Rf_lang2(R_QuoteSymbol, expr));
    Rf_protect(call = Rf_lang3(eval_compile_fn, quoted, env));
    code = R_tryEvalSilent(call, R_BaseEnv, &error);
    Rf_unprotect(2);

    return error ? expr : code;
}

/* Caller protects the returned object immediately if it needs the result.
 * All errors (including parsing/allocation) must be under R_ToplevelExec.
 */
static SEXP eval_source(const eval_input_t *input, int *error)
{
    ParseStatus status;
    SEXP text, parsed, env, result = R_NilValue;
    Rf_protect(text = Rf_allocVector(STRSXP, 1));
    SET_STRING_ELT(text, 0,
                  Rf_mkCharLenCE((const char *)input->data, (int)input->size,
                                 CE_UTF8));
    Rf_protect(parsed = R_ParseVector(text, -1, &status, R_NilValue));
    unsigned nodes = 0;
    if (status != PARSE_OK || !eval_tree_within_budget(parsed, 0, &nodes)) {
        *error = 1;
        Rf_unprotect(2);
        return R_NilValue;
    }

    /* One budget covers all top-level expressions of an input. */
    Rf_protect(env = R_NewEnv(eval_wrappers, TRUE, 29));
    eval_cpu_start = clock();
    eval_budget = FUZZ_EVAL_BUDGET;
    for (R_xlen_t i = 0; i < XLENGTH(parsed); i++) {
        SEXP code;
        Rf_protect(code = eval_compile(VECTOR_ELT(parsed, i), env));
        if (eval_budget == 0) {
            /* The compiler used up the budget or the CPU limit. */
            *error = 1;
            Rf_unprotect(1);
            break;
        }
        result = R_tryEvalSilent(code, env, error);
        Rf_unprotect(1);
        if (*error)
            break;
    }
    eval_budget = 0;
    eval_reset_builtins();

    Rf_unprotect(3);
    return *error ? R_NilValue : result;
}

static void eval_one(void *data)
{
    int error = 0;
    eval_source((const eval_input_t *)data, &error);
}

static void eval_run(const uint8_t *data, size_t size)
{
    eval_input_t input = { data, size };
    /* A jump past eval_source (an interrupt, not an error) skips its resets. */
    if (!R_ToplevelExec(eval_one, &input)) {
        eval_budget = 0;
        R_ToplevelExec(eval_reset_builtins_exec, NULL);
    }
}

int fuzz_target_init(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    /* The harness compiles explicitly (eval_compile); nothing is attached
     * that a method lookup could reach. */
    setenv("R_ENABLE_JIT", "0", 1);
    setenv("R_DEFAULT_PACKAGES", "NULL", 1);
    if (getenv("R_VSIZE") == NULL)
        setenv("R_VSIZE", FUZZ_R_MAX_VSIZE, 1);
    fuzz_init_r();

    /* R has no start-up setting for this limit, and refuses one below the
     * heap's current size instead of raising an error. */
    char max_nodes[64];
    snprintf(max_nodes, sizeof(max_nodes), "mem.maxNSize(%d)", FUZZ_EVAL_MAX_NODES);
    if (Rf_asReal(eval_run_init(max_nodes, R_BaseEnv)) != FUZZ_EVAL_MAX_NODES) {
        fprintf(stderr, "eval: the node limit was not accepted\n");
        abort();
    }

    eval_reset_builtins_fn = eval_run_init(eval_reset_builtins_source, R_BaseEnv);
    R_PreserveObject(eval_reset_builtins_fn);
    eval_builtins_attributes = eval_run_init("list(name = \"package:base\")", R_BaseEnv);
    R_PreserveObject(eval_builtins_attributes);
    Rf_protect(eval_builtins = R_NewEnv(R_EmptyEnv, TRUE, 97));
    eval_reset_builtins();
    eval_import_primitives(eval_builtins, eval_primitives,
                           sizeof(eval_primitives) / sizeof(*eval_primitives));
    /* topenv() recognises a frame by this binding as well as by its name
     * attribute; the binding is the one the input cannot touch. */
    Rf_defineVar(Rf_install(".packageName"), Rf_mkString("base"), eval_builtins);
    R_LockEnvironment(eval_builtins, TRUE);

    Rf_protect(eval_wrappers = R_NewEnv(eval_builtins, TRUE, 29));
    SEXP private_env;
    size_t n_wrappers = sizeof(eval_wrapper_table) / sizeof(*eval_wrapper_table);
    Rf_protect(private_env = R_NewEnv(R_EmptyEnv, TRUE, 29));
    eval_import_primitives(private_env, eval_wrapper_primitives,
                           sizeof(eval_wrapper_primitives) / sizeof(*eval_wrapper_primitives));
    for (size_t i = 0; i < n_wrappers; i++)
        Rf_defineVar(Rf_install(eval_wrapper_table[i].primitive),
                     eval_primitive(eval_wrapper_table[i].name), private_env);
    R_LockEnvironment(private_env, TRUE);
    for (size_t i = 0; i < n_wrappers; i++) {
        SEXP wrapper;
        Rf_protect(wrapper = eval_run_init(eval_wrapper_table[i].source, private_env));
        Rf_defineVar(Rf_install(eval_wrapper_table[i].name), wrapper, eval_wrappers);
        Rf_unprotect(1);
    }
    Rf_unprotect(1);
    eval_import_closures(eval_wrappers);
    R_LockEnvironment(eval_wrappers, TRUE);

    eval_compile_fn = eval_run_init(eval_compiler_setup, R_BaseEnv);
    R_PreserveObject(eval_compile_fn);

    R_PolledEvents = eval_poll_budget;
    eval_run((const uint8_t *)eval_warmup_source, strlen(eval_warmup_source));
    return 0;
}

int fuzz_target_run(const uint8_t *data, size_t size)
{
    if (size == 0 || size > FUZZ_MAX_INPUT || memchr(data, '\0', size) ||
        !eval_valid_utf8(data, size))
        return 0;

    eval_run(data, size);
    return 0;
}
