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
 * shim, `function(...) .Call(<leave>, .Call(<enter>), NAME(...))`, whose
 * enclosure holds the base closures under their names and nothing else,
 * with the empty environment above it; .Call and the two entry points are
 * constants in the shim's body, not names, so there is nothing to look
 * up.  The base closure runs as it does in a session, in its own
 * namespace, and what it calls from there is base R's own code; the shim
 * is why that stays true of every path into it:
 *
 *   - A base closure that asks for its caller (parent.frame(), or a
 *     function looked up by name from there) gets the shim's frame, which
 *     leads to these closures and then to nothing, not to the input's
 *     environment and not to a namespace.
 *   - Entering charges the budget and checks the CPU backstop, so a loop
 *     of calls that each sort a heap-sized vector ends one call after the
 *     backstop, not when the interpreter next polls.
 *   - Leaving removes a class attribute from the result (row() can return
 *     a factor), so that internal dispatch stays out of reach as it does
 *     for the rest of the allowlist, and refuses a long compact sequence,
 *     which pretty() can return and the `:` wrapper exists to keep out.
 *
 * What is not here, and why:
 *
 *   - Generics.  A closure that calls UseMethod() would hand the method
 *     the base namespace as .GenericDefEnv, and the input can define the
 *     method.  The default method is bound under the generic's name
 *     instead (rev is rev.default); eval_closure_check refuses a closure
 *     that dispatches.
 *   - Anything that takes a function or the name of one (lapply, outer,
 *     Reduce, do.call, tryCatch), evaluates or parses, reads options or
 *     the environment for more than formatting, or touches files,
 *     connections, the clock or the random number generator (rank and
 *     max.col break ties at random).
 *   - Regular expressions, which the grep target covers and where a
 *     pattern of the input's choosing is a timeout, not a finding.
 *   - Work that is not bounded by the size of the arguments and does not
 *     poll: the Bessel functions and psigamma (linear in the order, for
 *     every element), pmatch and charmatch (every string against every
 *     other), chartr (a range specification expands to millions of
 *     entries).  The nmath and character targets cover these.
 *
 * The hash-based functions (EVAL_CLOSURE_HASHED) have the same problem
 * for one kind of argument.  R hashes a list element that is not a vector
 * by its type and length alone, so a list of distinct closures, calls or
 * nested lists is one long collision chain, and unique() of 50000
 * closures is 10^9 comparisons with no poll.  For those names the shim
 * passes its arguments to eval_closure_enter, which refuses a list longer
 * than FUZZ_EVAL_MAX_HASHED_LIST or with an element that is not an atomic
 * vector or NULL.  That forces the arguments before the closure does,
 * which these closures do at once themselves.
 */
#define EVAL_CLOSURE_HASHED 1
#define FUZZ_EVAL_MAX_HASHED_LIST 1000

typedef struct {
    const char *name;   /* bound in eval_wrappers */
    const char *base;   /* the closure in base, when its name differs */
    int flags;
} eval_closure_t;

static const eval_closure_t eval_closures[] = {
    /* Sorting, searching and sets. */
    { "sort.int", NULL, 0 }, { "order", NULL, 0 }, { "sort.list", NULL, 0 },
    { "rev", "rev.default", 0 }, { "is.unsorted", NULL, 0 },
    { "which", NULL, 0 }, { "which.min", NULL, 0 }, { "which.max", NULL, 0 },
    { "tabulate", NULL, 0 }, { "findInterval", NULL, 0 },
    { "diff", "diff.default", 0 }, { "append", NULL, 0 }, { "replace", NULL, 0 },
    /* range() and xtfrm() are primitives that hand over to these. */
    { "range.default", NULL, 0 }, { "xtfrm.default", NULL, 0 },
    { "make.unique", NULL, 0 }, { "make.names", NULL, 0 },
    { "match", NULL, EVAL_CLOSURE_HASHED },
    { "%in%", NULL, EVAL_CLOSURE_HASHED },
    { "duplicated", "duplicated.default", EVAL_CLOSURE_HASHED },
    { "unique", "unique.default", EVAL_CLOSURE_HASHED },
    { "anyDuplicated", "anyDuplicated.default", EVAL_CLOSURE_HASHED },
    { "setdiff", NULL, EVAL_CLOSURE_HASHED },
    { "union", NULL, EVAL_CLOSURE_HASHED },
    { "intersect", NULL, EVAL_CLOSURE_HASHED },
    { "is.element", NULL, EVAL_CLOSURE_HASHED },
    /* Strings, encodings, bits and number formatting. */
    { "nchar", NULL, 0 }, { "substr", NULL, 0 }, { "substr<-", NULL, 0 },
    { "substring", NULL, 0 }, { "substring<-", NULL, 0 }, { "strtoi", NULL, 0 },
    { "strtrim", NULL, 0 }, { "strrep", NULL, 0 }, { "casefold", NULL, 0 },
    { "toupper", NULL, 0 }, { "tolower", NULL, 0 },
    { "startsWith", NULL, 0 }, { "endsWith", NULL, 0 },
    { "intToUtf8", NULL, 0 }, { "utf8ToInt", NULL, 0 },
    { "rawToChar", NULL, 0 }, { "charToRaw", NULL, 0 },
    { "rawToBits", NULL, 0 }, { "intToBits", NULL, 0 }, { "packBits", NULL, 0 },
    { "rawShift", NULL, 0 }, { "bitwAnd", NULL, 0 }, { "bitwOr", NULL, 0 },
    { "bitwXor", NULL, 0 }, { "bitwNot", NULL, 0 },
    { "bitwShiftL", NULL, 0 }, { "bitwShiftR", NULL, 0 },
    { "validUTF8", NULL, 0 }, { "validEnc", NULL, 0 },
    { "Encoding", NULL, 0 }, { "Encoding<-", NULL, 0 },
    { "encodeString", NULL, 0 }, { "paste", NULL, 0 }, { "paste0", NULL, 0 },
    { "sprintf", NULL, 0 }, { "formatC", NULL, 0 },
    { "format", "format.default", 0 }, { "format.info", NULL, 0 },
    { "prettyNum", NULL, 0 }, { "toString", "toString.default", 0 },
    /* Vectors, matrices and arrays. */
    { "vector", NULL, 0 }, { "logical", NULL, 0 }, { "integer", NULL, 0 },
    { "double", NULL, 0 }, { "numeric", NULL, 0 }, { "complex", NULL, 0 },
    { "character", NULL, 0 }, { "raw", NULL, 0 },
    { "rep_len", NULL, 0 }, { "rep.int", NULL, 0 },
    { "as.vector", NULL, 0 }, { "is.vector", NULL, 0 },
    { "as.list", "as.list.default", 0 }, { "as.pairlist", NULL, 0 },
    { "unlist", NULL, 0 }, { "lengths", NULL, 0 }, { "identical", NULL, 0 },
    { "typeof", NULL, 0 }, { "mode", NULL, 0 }, { "storage.mode", NULL, 0 },
    { "matrix", NULL, 0 }, { "array", NULL, 0 },
    { "t", "t.default", 0 }, { "aperm", "aperm.default", 0 },
    { "cbind", NULL, 0 }, { "rbind", NULL, 0 }, { "drop", NULL, 0 },
    { "row", NULL, 0 }, { "col", NULL, 0 },
    { "nrow", NULL, 0 }, { "ncol", NULL, 0 }, { "NROW", NULL, 0 }, { "NCOL", NULL, 0 },
    { "rowSums", NULL, 0 }, { "colSums", NULL, 0 },
    { "rowMeans", NULL, 0 }, { "colMeans", NULL, 0 },
    { "diag", NULL, 0 }, { "diag<-", NULL, 0 },
    { "lower.tri", NULL, 0 }, { "upper.tri", NULL, 0 },
    { "arrayInd", NULL, 0 }, { "slice.index", NULL, 0 },
    { "ifelse", NULL, 0 }, { "isTRUE", NULL, 0 }, { "isFALSE", NULL, 0 },
    { "xor", NULL, 0 },
    /* Numbers. */
    { "pmin", NULL, 0 }, { "pmax", NULL, 0 },
    { "pmin.int", NULL, 0 }, { "pmax.int", NULL, 0 },
    { "atan2", NULL, 0 }, { "beta", NULL, 0 }, { "lbeta", NULL, 0 },
    { "choose", NULL, 0 }, { "lchoose", NULL, 0 },
    { "factorial", NULL, 0 }, { "lfactorial", NULL, 0 },
    { "polyroot", NULL, 0 }, { "pretty", "pretty.default", 0 },
    { "zapsmall", NULL, 0 },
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

/* .Call entry points of the shims.  eval_closure_enter runs before the
 * base closure is called; arguments is NULL, or the list of them for a
 * hash-based closure. */
static SEXP eval_closure_enter(SEXP arguments)
{
    eval_poll_budget();

    if (arguments != R_NilValue) {
        for (R_xlen_t i = 0; i < XLENGTH(arguments); i++) {
            if (!eval_closure_hashable(VECTOR_ELT(arguments, i)))
                Rf_error("list argument not hashed in the eval target");
        }
    }
    return R_NilValue;
}

static SEXP eval_closure_leave(SEXP entered, SEXP value)
{
    (void)entered;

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

/* Bind a shim for each of eval_closures in frame. */
static void eval_import_closures(SEXP frame)
{
    size_t n = sizeof(eval_closures) / sizeof(*eval_closures);
    SEXP closures, call_fn, list_fn, check_fn, native, enter, leave;
    Rf_protect(closures = R_NewEnv(R_EmptyEnv, TRUE, 197));
    Rf_protect(call_fn = eval_primitive(".Call"));
    Rf_protect(list_fn = eval_primitive("list"));
    Rf_protect(check_fn = eval_run_init(eval_closure_check_source, R_BaseEnv));
    native = Rf_install("native symbol");
    Rf_protect(enter = R_MakeExternalPtrFn((DL_FUNC)(void (*)(void))eval_closure_enter,
                                           native,
                                           R_NilValue));
    Rf_protect(leave = R_MakeExternalPtrFn((DL_FUNC)(void (*)(void))eval_closure_leave,
                                           native,
                                           R_NilValue));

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

        /* .Call(<leave>, .Call(<enter>[, list(...)]), NAME(...)) */
        SEXP formals, hashed, entered, called, body, shim;
        Rf_protect(formals = Rf_cons(R_MissingArg, R_NilValue));
        SET_TAG(formals, R_DotsSymbol);
        Rf_protect(hashed = Rf_lang2(list_fn, R_DotsSymbol));
        Rf_protect(entered = (entry->flags & EVAL_CLOSURE_HASHED)
                       ? Rf_lang3(call_fn, enter, hashed)
                       : Rf_lang3(call_fn, enter, R_NilValue));
        Rf_protect(called = Rf_lang2(name, R_DotsSymbol));
        Rf_protect(body = Rf_lang4(call_fn, leave, entered, called));
        Rf_protect(shim = R_mkClosure(formals, body, closures));
        Rf_defineVar(name, shim, frame);
        Rf_unprotect(8);
    }

    R_LockEnvironment(closures, TRUE);
    Rf_unprotect(6);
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
