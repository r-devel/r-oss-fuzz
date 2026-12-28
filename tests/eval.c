/* Standalone behavioral checks; include the harness to test its boundaries. */
#include <assert.h>
#include <limits.h>
#include <sys/wait.h>
#include "../harnesses/eval.c"

typedef struct {
    const char *source;
    int expect_error;
    double expected;
} eval_check_t;

static void check_source(void *data)
{
    eval_check_t *check = data;
    eval_input_t input = { (const uint8_t *)check->source, strlen(check->source) };
    int error = 0;
    SEXP result;
    Rf_protect(result = eval_source(&input, &error));
    if (!!error != check->expect_error) {
        fprintf(stderr, "unexpected error=%d for: %s\n", error, check->source);
        if (error)
            fprintf(stderr, "R said: %s", R_curErrorBuf());
        abort();
    }
    if (!error && (Rf_xlength(result) != 1 || Rf_asReal(result) != check->expected)) {
        fprintf(stderr, "expected %g for: %s\n", check->expected, check->source);
        Rf_PrintValue(result);
        abort();
    }
    Rf_unprotect(1);
}

/* The input's last value must be a closure with a byte-code body. */
static void check_compiled_source(void *data)
{
    const char *source = data;
    eval_input_t input = { (const uint8_t *)source, strlen(source) };
    int error = 0;
    SEXP result;
    Rf_protect(result = eval_source(&input, &error));
    if (error || TYPEOF(result) != CLOSXP || TYPEOF(R_ClosureBody(result)) != BCODESXP) {
        fprintf(stderr, "closure not compiled for: %s\n", source);
        abort();
    }
    Rf_unprotect(1);
}

static void check_compiled(const char *source)
{
    R_ToplevelExec(check_compiled_source, (void *)source);
    assert(eval_budget == 0);
}

typedef struct {
    const char *source;
    const char *instruction;
    int expected;
} ops_check_t;

/* Whether the byte-code the sandbox's compiler produces for source names
 * the instruction: the base-like frame makes the compiler inline what it
 * finds there, and the wrappers frame keeps it from inlining past a cap. */
static const char check_ops_fn_source[] = R"(
function(env, source, instruction) {
    code <- compiler::compile(parse(text = source)[[1L]], env)
    ops <- paste(deparse(compiler::disassemble(code)), collapse = "")
    grepl(instruction, ops, fixed = TRUE)
}
)";

static void check_ops_source(void *data)
{
    const ops_check_t *check = data;
    SEXP env, fn, call, result;
    Rf_protect(env = R_NewEnv(eval_wrappers, TRUE, 29));
    Rf_protect(fn = R_ParseEvalString(check_ops_fn_source, R_BaseEnv));
    Rf_protect(call = Rf_lang4(fn, env, Rf_mkString(check->source),
                               Rf_mkString(check->instruction)));
    result = Rf_eval(call, R_BaseEnv);
    if (Rf_asLogical(result) != check->expected) {
        fprintf(stderr, "%s %s in the byte-code of: %s\n",
                check->expected ? "expected" : "did not expect",
                check->instruction, check->source);
        abort();
    }
    Rf_unprotect(3);
}

static void check_ops(const char *source, const char *instruction, int expected)
{
    ops_check_t check = { source, instruction, expected };
    assert(R_ToplevelExec(check_ops_source, &check));
}

/* The allowlist frame's attributes are the one name the compiler keys on,
 * whatever an input did to .GenericDefEnv, and topenv() of an input
 * environment is that frame. */
static const char check_builtins_fn_source[] = R"(
function(env, input) {
    identical(attributes(env), list(name = "package:base")) &&
        !is.object(env) && identical(topenv(input), env)
}
)";

static void check_builtins_name(void)
{
    SEXP fn, input, call, result;
    Rf_protect(fn = R_ParseEvalString(check_builtins_fn_source, R_BaseEnv));
    Rf_protect(input = R_NewEnv(eval_wrappers, TRUE, 29));
    Rf_protect(call = Rf_lang3(fn, eval_builtins, input));
    result = Rf_eval(call, R_BaseEnv);
    assert(Rf_asLogical(result) == TRUE);
    Rf_unprotect(3);
}

/* topenv() must not rest on the name attribute: with it gone, the frame is
 * still recognised by its .packageName binding, so a method's lookup can
 * never fall through to R_GlobalEnv and base's S3 methods. */
static const char check_topenv_fn_source[] = R"(
function(env, input) {
    attributes(env) <- NULL
    identical(topenv(input), env)
}
)";

static void check_topenv_without_name(void *unused)
{
    (void)unused;
    SEXP fn, input, call, result;
    Rf_protect(fn = R_ParseEvalString(check_topenv_fn_source, R_BaseEnv));
    Rf_protect(input = R_NewEnv(eval_wrappers, TRUE, 29));
    Rf_protect(call = Rf_lang3(fn, eval_builtins, input));
    result = Rf_eval(call, R_BaseEnv);
    assert(Rf_asLogical(result) == TRUE);
    eval_reset_builtins();
    Rf_unprotect(3);
}

static void check(const char *source, int expect_error, double expected)
{
    eval_check_t test = { source, expect_error, expected };
    Rboolean completed = R_ToplevelExec(check_source, &test);
    if (!completed && !expect_error) {
        fprintf(stderr, "unexpected top-level error for: %s\n", source);
        abort();
    }
    /* Every path out of an input must leave the budget switched off. */
    assert(eval_budget == 0);
    check_builtins_name();
}

typedef struct {
    const char *source;
    int past_cpu_limit;
    int caught;
} handler_check_t;

static SEXP check_handler_body(void *data)
{
    return R_ParseEvalString(((handler_check_t *)data)->source, R_BaseEnv);
}

static SEXP check_handler_caught(SEXP cond, void *data)
{
    (void)cond;
    ((handler_check_t *)data)->caught = 1;
    return R_NilValue;
}

/* Runs source under the budget and a handler for errors and warnings, as
 * bccompile.c's constant folding evaluates a call on literals.  With
 * past_cpu_limit, the CPU clock starts already past the backstop, so the
 * first check ends the input with nearly all of the count left, the way
 * oss-fuzz 6657353897017344 ran out. */
static void check_handler_source(void *data)
{
    handler_check_t *check = data;
    SEXP classes;
    Rf_protect(classes = Rf_allocVector(STRSXP, 2));
    SET_STRING_ELT(classes, 0, Rf_mkChar("error"));
    SET_STRING_ELT(classes, 1, Rf_mkChar("warning"));

    eval_cpu_start = clock();
    if (check->past_cpu_limit)
        eval_cpu_start -= (clock_t)((FUZZ_EVAL_CPU_LIMIT + 1) * CLOCKS_PER_SEC);
    eval_budget = FUZZ_EVAL_BUDGET;

    R_tryCatch(check_handler_body, check, classes, check_handler_caught, check,
               NULL, NULL);
    Rf_unprotect(1);
}

/* Running out of budget, or past the CPU backstop, must end the input even
 * inside a handler that would catch an error; see eval_poll_budget. */
static void check_budget_past_handlers(const char *source, int past_cpu_limit)
{
    handler_check_t check = { source, past_cpu_limit, 0 };
    assert(!R_ToplevelExec(check_handler_source, &check));
    assert(!check.caught);
    assert(eval_budget == 0);
}

/* Whether compiler::compile() is bccompile.c (features/0001) rather than
 * cmp.R; stock R has no nativeCompiler internal. */
static int native_compiler(void)
{
    SEXP result = R_ParseEvalString(
        "tryCatch(.Internal(nativeCompiler(NA)), error = function(e) FALSE)",
        R_BaseEnv);
    return Rf_asLogical(result) == TRUE;
}


/* The repository root, for the dictionary and the seeds. */
static const char *check_repo;

/* The allowlisted names the fuzzer has no spelling for.  It does not find
 * a name by mutation: two weeks after the allowlist gained a hundred
 * primitives that neither file named, the bots' corpus (20900 inputs)
 * had never called cumsum, round, trunc, range, xtfrm, anyNA or as.call,
 * and nothing in nmath.  A replacement function is spelled as its getter
 * (`names(x) <- v`), and a one-character name needs no dictionary entry. */
static const char check_spelled_fn_source[] = R"(
function(names, paths) {
    setter <- nchar(names) > 2L & endsWith(names, "<-")
    stems <- unique(ifelse(setter, substr(names, 1L, nchar(names) - 2L), names))

    entries <- readLines(paths[[1L]])
    entries <- entries[startsWith(entries, "\"")]
    entries <- substr(entries, 2L, nchar(entries) - 1L)
    words <- stems[nchar(stems) > 1L]
    unlisted <- words[!(words %in% entries | paste0(words, "(") %in% entries)]

    used <- character()
    for (file in list.files(paths[[2L]], full.names = TRUE))
        used <- c(used, all.names(parse(file, keep.source = FALSE)))
    unused <- setdiff(stems, used)

    c(character(),
      if (length(unlisted)) paste("not in the dictionary:", unlisted),
      if (length(unused)) paste("not in any seed:", unused))
}
)";

static void check_names_spelled(void)
{
    size_t n_primitives = sizeof(eval_primitives) / sizeof(*eval_primitives);
    size_t n_wrappers = sizeof(eval_wrapper_table) / sizeof(*eval_wrapper_table);
    size_t n_closures = sizeof(eval_closures) / sizeof(*eval_closures);
    char dictionary[PATH_MAX], seeds[PATH_MAX];
    snprintf(dictionary, sizeof(dictionary), "%s/dictionaries/eval.dict", check_repo);
    snprintf(seeds, sizeof(seeds), "%s/seeds/eval", check_repo);

    SEXP names, paths, fn, call, missing;
    Rf_protect(names = Rf_allocVector(STRSXP,
                                      (R_xlen_t)(n_primitives + n_wrappers + n_closures)));
    for (size_t i = 0; i < n_primitives; i++)
        SET_STRING_ELT(names, (R_xlen_t)i, Rf_mkChar(eval_primitives[i]));
    for (size_t i = 0; i < n_wrappers; i++)
        SET_STRING_ELT(names, (R_xlen_t)(n_primitives + i),
                       Rf_mkChar(eval_wrapper_table[i].name));
    for (size_t i = 0; i < n_closures; i++)
        SET_STRING_ELT(names, (R_xlen_t)(n_primitives + n_wrappers + i),
                       Rf_mkChar(eval_closures[i].name));
    Rf_protect(paths = Rf_allocVector(STRSXP, 2));
    SET_STRING_ELT(paths, 0, Rf_mkChar(dictionary));
    SET_STRING_ELT(paths, 1, Rf_mkChar(seeds));

    Rf_protect(fn = R_ParseEvalString(check_spelled_fn_source, R_BaseEnv));
    Rf_protect(call = Rf_lang3(fn, names, paths));
    Rf_protect(missing = Rf_eval(call, R_BaseEnv));

    for (R_xlen_t i = 0; i < XLENGTH(missing); i++)
        fprintf(stderr, "eval: %s\n", CHAR(STRING_ELT(missing, i)));
    assert(XLENGTH(missing) == 0);
    Rf_unprotect(5);
}

typedef struct {
    const char *path;
    const uint8_t *data;
    size_t size;
} seed_check_t;

static void check_seed_source(void *data)
{
    const seed_check_t *seed = data;
    eval_input_t input = { seed->data, seed->size };
    int error = 0;
    eval_source(&input, &error);
    if (error) {
        fprintf(stderr, "seed %s stopped at an error: %s", seed->path, R_curErrorBuf());
        abort();
    }
}

/* A seed that stops at an error never runs the lines after it, so what
 * they call is in the corpus in name only.  The two allowlisted
 * primitives that cannot succeed here (is.single, and `@` without S4
 * objects) sit in closures the seeds define and do not call. */
static void check_seeds_run(void)
{
    char seeds[PATH_MAX];
    snprintf(seeds, sizeof(seeds), "%s/seeds/eval", check_repo);

    SEXP dir, fn, call, files;
    Rf_protect(dir = Rf_mkString(seeds));
    Rf_protect(fn = R_ParseEvalString("function(dir) list.files(dir, full.names = TRUE)",
                                      R_BaseEnv));
    Rf_protect(call = Rf_lang2(fn, dir));
    Rf_protect(files = Rf_eval(call, R_BaseEnv));
    assert(XLENGTH(files) > 0);

    for (R_xlen_t i = 0; i < XLENGTH(files); i++) {
        static uint8_t buffer[FUZZ_MAX_INPUT + 1];
        const char *path = CHAR(STRING_ELT(files, i));
        FILE *file = fopen(path, "rb");
        assert(file != NULL);
        size_t size = fread(buffer, 1, sizeof(buffer), file);
        fclose(file);

        /* What fuzz_target_run requires of an input before it runs it. */
        if (size == 0 || size > FUZZ_MAX_INPUT || memchr(buffer, '\0', size) ||
            !eval_valid_utf8(buffer, size)) {
            fprintf(stderr, "seed %s would be skipped by the harness\n", path);
            abort();
        }

        seed_check_t seed = { path, buffer, size };
        assert(R_ToplevelExec(check_seed_source, &seed));
        assert(eval_budget == 0);
    }
    Rf_unprotect(4);
}

static void leave_with_long_sequence(void *unused)
{
    (void)unused;
    SEXP sequence;
    Rf_protect(sequence = R_ParseEvalString("1:2000000", R_BaseEnv));
    assert(ALTREP(sequence));
    eval_closure_leave(R_NilValue, sequence);
    Rf_unprotect(1);
}

/* An input that ends as an R error whose message contains this. */
static void check_error(const char *source, const char *message)
{
    check(source, 1, 0);
    if (strstr(R_curErrorBuf(), message) == NULL) {
        fprintf(stderr, "expected \"%s\" for: %s\nR said: %s", message, source, R_curErrorBuf());
        abort();
    }
}

/* Whether the start-up check would refuse to bind this base closure. */
static int closure_dispatches(const char *source)
{
    SEXP check_fn, fn, call;
    Rf_protect(check_fn = eval_run_init(eval_closure_check_source, R_BaseEnv));
    Rf_protect(fn = R_ParseEvalString(source, R_BaseEnv));
    assert(TYPEOF(fn) == CLOSXP);
    Rf_protect(call = Rf_lang2(check_fn, fn));
    int dispatches = Rf_asLogical(Rf_eval(call, R_BaseEnv));
    Rf_unprotect(3);
    return dispatches;
}

static void poll_nothing(void)
{
}

/* One call of a shim and nothing else that polls, with the budget and the
 * CPU clock as given. */
static void call_one_shim(void *data)
{
    SEXP env;
    Rf_protect(env = R_NewEnv(eval_wrappers, TRUE, 29));
    eval_cpu_start = clock();
    if (*(int *)data < 0)
        eval_cpu_start -= (clock_t)((FUZZ_EVAL_CPU_LIMIT + 1) * CLOCKS_PER_SEC);
    eval_budget = *(int *)data < 0 ? FUZZ_EVAL_BUDGET : *(int *)data;

    R_ParseEvalString("typeof(1)", env);
    Rf_unprotect(1);
}

/* Tier 3: base closures behind shims. */
static void check_closures(void)
{
    /* They are base R's own, argument matching and defaults included. */
    check("sum(sort.int(c(3, 1, 2), dec = TRUE) * 1:3)", 0, 10);
    check("order(c('b', 'a', 'c'), decreasing = TRUE)[1]", 0, 3);
    check("sum(match(c(2, 9), c(5, 2), nomatch = 0L))", 0, 2);
    check("length(unique(list(1, 'a', 1, NULL)))", 0, 3);
    check("nchar(paste(1:3, c('a', 'b', 'c'), sep = '-', collapse = '+'))", 0, 11);
    check("format(3.14159, nsmall = 2L, digits = 3L) == '3.14'", 0, 1);
    check("formatC(42L, width = 6L, flag = '0') == '000042'", 0, 1);
    check("x <- 'abcdef'; substr(x, 2L, 3L) <- 'ZZ'; x == 'aZZdef'", 0, 1);
    check("m <- matrix(1:6, 2L); sum(dim(t(m)) * c(10, 1)) + sum(rowSums(m))", 0, 53);
    check("f <- function(x) rev(x)[1]; f(1:3)", 0, 3);
    check("sprintf('%5.1f|%s', 2.25, 'a') == '  2.2|a'", 0, 1);

    /* A function the input defines under a method's name is not what
     * base's code dispatches to, and one under a closure's name shadows
     * the closure for the input alone. */
    check("as.character.default <- function(x, ...) 'no'; paste(1) == '1'", 0, 1);
    check("length.default <- function(x) 99L; sum(lengths(list(1:3, 1)))", 0, 4);
    check("sort.int <- function(x) 7; rev(order(3:1))[1] + sort.int(1)", 0, 8);
    check("xtfrm.default <- function(x) 5; order(c(2, 1))[1]", 0, 2);

    /* A classed result loses its class, so nothing dispatches on it. */
    check("m <- matrix(1:4, 2L); f <- row(m, as.factor = TRUE); "
          "is.null(attr(f, 'class')) + length(attr(f, 'levels'))", 0, 3);
    check("m <- matrix(1:4, 2L); print.factor <- function(x) 9; "
          "is.null(oldClass(col(m, TRUE)))", 0, 1);

    /* Nothing they are given or return is a way out: no closure with
     * another enclosure, no environment, nothing of the shim's. */
    const char *blocked[] = {
        "as.vector(list(quote(system('true'))), 'function')()",
        "as.vector(list(quote(1)), 'function')", "as.vector(sum)", "unlist(sort.int)",
        "vector('function', 1L)", "vector('environment', 1L)",
        "as.vector(1, 'environment')", "as.vector(sort.int, 'list')",
        "as.list(sort.int)", "as.pairlist(sort.int)", "sort.int[[1]]",
        "unlist(list(sort.int))[[1]][[1]]", "as.vector(sort.int, 'expression')[[1]][[1]]",
        ".external2(.enter, 0L)", ".call(.width, 1, 1)", ".guard.strrep('a', 1)",
        ".leave", ".enter", ".width", "rev.default(1:3)", "format.default(1)",
        "lapply(1:3, sum)", "sapply(1:3, sum)", "do.call(sum, list(1))",
        "Reduce(sum, 1:3)", "outer(1:2, 1:2)", "match.fun('sum')", "body(sum)",
        "formals(sort.int)", "body(sort.int)", "rank(1:3)", "sample(3)",
        "grepl('a', 'a')", "chartr('a', 'b', 'a')", "besselJ(1, 1)",
        "zapsmall(1, 2L, function(x, ina) 1)", ".intervals(3, 5)",
        "as.symbol('x')", "mean(1:3)", "tryCatch(1)", "Sys.time()",
        "sort.int(1:3, method = 'radix', decreasing = environment())",
    };
    for (size_t i = 0; i < sizeof(blocked) / sizeof(*blocked); i++)
        check(blocked[i], 1, 0);
    check("is.character(format(sort.int))", 0, 1);
    check("f <- as.vector(list(quote(x)), 'list'); length(f)", 0, 1);

    /* Work the size of the arguments does not bound; each of these ran
     * for seconds to minutes, and strrep's wrote 2 GB outside the heap. */
    check("strrep('a', 2000000000)", 1, 0);
    check("strrep(times = 2000000000, 'a')", 1, 0);
    check("x <- rep_len('a', 100000); strrep(x, 1000)", 1, 0);
    check("nchar(strrep('ab', 1000L))", 0, 2000);
    const char *wide = "result too wide", *long_strings = "strings too long";
    check_error("encodeString('a', width = 2000000000)", wide);
    check_error("encodeString('a', 2000000000)", wide);
    check_error("encodeString('a', width = 4000001)", wide);
    check("nchar(encodeString('a', width = 2000000))", 0, 2000000);
    check_error("format('a', width = 2000000000)", wide);
    check_error("format('a', wid = 2000000000)", wide);
    check_error("formatC('a', width = -2000000000)", wide);
    check_error("formatC(rep_len(1, 1000), 4001)", wide);
    check_error("formatC(rep_len(1, 1000), 5, 4001)", wide);
    check("nchar(formatC(rep_len(1, 100), width = 4000)[100])", 0, 4000);
    check("nchar(format('a', width = 1000L))", 0, 1000);
    check_error("strrep('ab', 2000001)", wide);
    check("nchar(strrep('ab', 1000000))", 0, 2000000);
    check("s <- paste(rep_len('ab', 100000), collapse = ''); nchar(s)", 0, 200000);
    check_error("s <- paste(rep_len('ab', 100000), collapse = ''); substring(s, 1:100, 9)", long_strings);
    check_error("s <- paste(rep_len('ab', 100000), collapse = ''); startsWith(s, character(100))", long_strings);
    check("s <- paste(rep_len('ab', 100000), collapse = ''); nchar(toupper(list(1:100, s)))[2]", 0, 200000);

    /* An element of a list is one string when the list is coerced, as
     * long as all of it. */
    check_error("paste0(list(rep_len('a', 10000L)), character(100000L))", long_strings);
    check("length(paste0(list(rep_len('a', 100L)), character(1000L)))", 0, 1000);

    /* Each result takes a string from every argument, and from the
     * separator between each two. */
    check_error("paste(character(1000L), 'a', 'a', 'a', 'a', sep = strrep('x', 1000L))", long_strings);
    check("length(paste(character(1000L), 'a', sep = strrep('x', 1000L)))", 0, 1000);
    check("paste('a', 'b', 'c', sep = '-') == 'a-b-c'", 0, 1);

    /* The names in a call or a function's formals are part of it. */
    char named[2048], name[1001];
    memset(name, 'a', sizeof(name) - 1);
    name[sizeof(name) - 1] = '\0';
    snprintf(named, sizeof(named), "f <- function(%s = 1) 1; paste0(list(f), character(100000L))", name);
    check_error(named, long_strings);
    snprintf(named, sizeof(named), "x <- quote(g(%s = 1)); paste0(list(x), character(100000L))", name);
    check_error(named, long_strings);
    check("paste0(list(quote(g(a = 1))), character(3L))[3L] == 'g(a = 1)'", 0, 1);

    /* So is a symbol, as long as its name, and a function, as long as
     * its formals and body. */
    check_error("x <- call(strrep('a', 1000L))[[1L]]; paste0(list(x), character(100000L))", long_strings);
    check_error("x <- call(strrep('a', 1000L))[[1L]]; paste0(x, character(100000L))", long_strings);
    check("paste0(list(quote(abc)), character(3L))[3L] == 'abc'", 0, 1);
    check_error("f <- function(a = 'bcdefghijklmnopqrstuvwxyz', b = c(1, 2, 3, 4, 5, 6, 7, 8)) a; "
                "paste0(list(f), character(100000L))", long_strings);
    check("f <- function(a) a; length(paste0(list(f), character(3L)))", 0, 3);

    /* A list element with nothing in it is still a string to pad or to
     * recycle over. */
    check_error("encodeString(list(NULL), width = 2000000000)", wide);
    check_error("format(list(NULL, character(0)), width = 2000001)", wide);
    check_error("paste(vector('list', 10000L), strrep('a', 1000L))", long_strings);
    check("length(paste(vector('list', 1000L), strrep('a', 1000L)))", 0, 1000);

    /* The arguments are measured written out in full.  Forty lists that
     * share their elements are 2^40 paths, a vector can hold one string
     * many times, and identical() compares every path and attribute. */
    const char *large = "arguments too large";
    check_error("s <- paste(rep_len('ab', 100000), collapse = ''); nchar(rep_len(s, 100))", large);
    check_error("x <- double(200000); y <- double(200000); "
                "for (i in 1:19) { x <- list(x, x); y <- list(y, y) }; identical(x, y)", large);
    check_error("x <- list(1); for (i in 1:40) x <- list(x, x); "
                "a <- 1; attr(a, 'k') <- x; b <- 1; attr(b, 'k') <- x; identical(a, b)", large);
    check("a <- 1; attr(a, 'k') <- list(1, 'x'); b <- 1; attr(b, 'k') <- list(1, 'x'); identical(a, b)", 0, 1);
    check("x <- double(200000); y <- double(200000); identical(list(x, x), list(y, y))", 0, 1);

    /* Every object costs something, so that sharing ones with nothing in
     * them but attributes is not free. */
    check_error("x <- list(); for (i in 1:40) { y <- list(); attributes(y) <- list(a = x, b = x); x <- y }; "
                "typeof(x)", large);
    check("y <- list(); attributes(y) <- list(a = 1, b = 'x'); typeof(y) == 'list'", 0, 1);
    check_error("rawToChar(raw(4000001))", large);
    check_error("x <- list(1); for (i in 1:40) x <- list(x, x); typeof(x)", large);
    check_error("x <- list('a'); for (i in 1:40) x <- list(x, x); unlist(x)", large);
    check_error("x <- list('a'); for (i in 1:40) x <- list(x, x); encodeString(x, width = 1)", large);
    check_error("s <- as.character(1:1000); nchar(rep_len(list(s), 5000))", large);
    check("x <- list(1); for (i in 1:10) x <- list(x, x); length(unlist(x))", 0, 1024);

    /* Pairlists and calls are walked a cell at a time, within the same
     * bound, and what is not data counts as one. */
    check_error("x <- vector('pairlist', 100000L); for (i in 1:19) x <- list(x, x); typeof(x)", large);
    check_error("x <- quote(f(1)); x[[100000]] <- 2; for (i in 1:19) x <- list(x, x); typeof(x)", large);
    check("typeof(as.pairlist(list(1, 2))) == 'pairlist'", 0, 1);
    check("length(as.vector(vector('pairlist', 100000L), 'list'))", 0, 100000);
    check("typeof(sum) == 'builtin'", 0, 1);

    /* An empty argument is the closure's to default, or to refuse. */
    check("nrow(matrix(1:6, , 3L))", 0, 2);
    check("length(character())", 0, 0);
    check("substr('abc', , 2)", 1, 0);

    /* Every argument the caller supplies is forced, used or not. */
    check("ifelse(TRUE, 1, 2)", 0, 1);
    check("ifelse(TRUE, 1, missing_name)", 1, 0);
    check("prettyNum(1234567, big.mark = ',') == '1,234,567'", 0, 1);
    check("format(1234567, big.mark = ',', big.interval = 2L) == '1,23,45,67'", 0, 1);
    check_error("prettyNum(1234567, big.mark = ',', big.interval = '1}(a|aa)*b|x{1')", wide);
    check_error("format(1234567, big.mark = ',', big.interval = 1e6)", wide);
    check_error("formatC(1.5, small.mark = ' ', small.interval = '1}|x{1')", wide);
    check_error("prettyNum(list('a'), big.mark = ',', width = 30000000)", wide);
    check_error("prettyNum(123, width = 8L)", wide);
    const char *hashed[] = {
        "match(%s, 1)", "match(1, %s)", "%s %%in%% 1", "1 %%in%% %s", "duplicated(%s)",
        "unique(%s)", "anyDuplicated(%s)", "setdiff(%s, 1)", "setdiff(1, %s)",
        "union(%s, 1)", "union(1, %s)", "intersect(%s, 1)", "intersect(1, %s)",
        "is.element(%s, 1)", "is.element(1, %s)",
    };
    for (size_t i = 0; i < sizeof(hashed) / sizeof(*hashed); i++) {
        char source[64], counted[80];
        snprintf(source, sizeof(source), hashed[i], "list(list(1))");
        check_error(source, "list argument not hashed");
        snprintf(source, sizeof(source), hashed[i], "list(sum)");
        check_error(source, "list argument not hashed");
        snprintf(source, sizeof(source), hashed[i], "list(1, 'a')");
        snprintf(counted, sizeof(counted), "length(%s) >= 0", source);
        check(counted, 0, 1);
    }
    check("length(unique(as.list(1:1000)))", 0, 1000);
    check("unique(as.list(1:1001))", 1, 0);
    check("unique(list(sum, max))", 1, 0);
    check("match(list(1), list(list(1)))", 1, 0);
    check("duplicated(list(quote(x), quote(y)))", 1, 0);
    check("y <- vector('pairlist', 1e9)", 1, 0);
    assert(!R_ToplevelExec(leave_with_long_sequence, NULL));

    /* The start-up check on what is bound: a generic and anything else
     * that dispatches is refused, a default method is not. */
    assert(closure_dispatches("rev") == TRUE);
    assert(closure_dispatches("function(x) NextMethod()") == TRUE);
    assert(closure_dispatches("function(x) standardGeneric('f')") == TRUE);
    assert(closure_dispatches("rev.default") == FALSE);

    /* Entering a shim is itself a poll: with the interpreter's own
     * polling switched off, a call takes one unit of the budget, the
     * last unit ends the input, and so does a CPU clock past the
     * backstop with the whole budget left. */
    void (*polled)(void) = R_PolledEvents;
    R_PolledEvents = poll_nothing;
    int budget = 2;
    assert(R_ToplevelExec(call_one_shim, &budget));
    assert(eval_budget == 1);
    budget = 1;
    assert(!R_ToplevelExec(call_one_shim, &budget));
    assert(eval_budget == 0);
    budget = -1;
    assert(!R_ToplevelExec(call_one_shim, &budget));
    assert(eval_budget == 0);
    R_PolledEvents = polled;
    check("typeof(1) == 'double'", 0, 1);

    /* Every call is charged to the budget and checked against the CPU
     * backstop, so a loop of calls that never polls still ends. */
    for (int i = 0; i < 2; i++) {
        check("x <- double(100000); repeat sort.int(x)", 1, 0);
        check("s <- as.character(1:50000); repeat order(s, method = 'shell')", 1, 0);
        check("f <- function(x) unique(x); x <- 1:1000; repeat f(x)", 1, 0);
        check("x <- double(20000); diff(x, differences = 19999L)", 1, 0);
        check("sum(sort.int(c(2, 1)))", 0, 3);
    }
}

static void run_checks(void *unused)
{
    (void)unused;
    check_names_spelled();
    check_seeds_run();
    check_closures();
    check("1 + 2 * 3", 0, 7);
    check("f <- function(x, y = x + 1) y * 2; f(3)", 0, 8);
    check("f <- function(x, y) x; f(42, missing_name)", 0, 42);
    check("make <- function(x) function(y) x + y; f <- make(10); f(2)", 0, 12);
    check("f <- function(...) sum(c(...)); f(1, 2, 3)", 0, 6);
    check("x <- list(a = 1:3); x[[1]][2] <- 9L; x$a[2]", 0, 9);
    check("x <- 0; for (i in 1:4) x <- x + i; x", 0, 10);
    check("x <- 1:3; y <- x; y[1] <- 9; x[1]", 0, 1);

    /* Values, closures, and shadowed primitives must not survive an input. */
    check("x <- 99; f <- function() 1; length <- 7; length", 0, 7);
    check("x", 1, 0);
    check("f()", 1, 0);
    check("length(NULL)", 0, 0);

    /* Ordinary capability access must fail without side effects. These are
     * intentionally harmless probes even if the restriction regresses.
     */
    const char *blocked[] = {
        "system('true')", "base::identity(1)", "base:::identity(1)",
        "get('identity')", "getNamespace('base')", "library(base)",
        ".GlobalEnv", "globalenv()", "environment()", "parent.frame()",
        "eval(1)", "eval(quote(1))", ".Internal(inspect(NULL))",
        ".Call('eval_harness_nonexistent_symbol')", "file()", "quit()",
        "options(warn = 0)", "setTimeLimit(cpu = Inf)", "x <<- 1",
        "x <- 1; attr(x, 'class') <- 'example'",
        "x <- 1; attributes(x) <- list(class = 'example')",
        "x <- 1; attributes(x) <- list(names = 'a', class = 'example')",
        "x <- 1; class(x) <- 'example'", "x <- 1; oldClass(x) <- 'example'",
        "f <- function() { on.exit(return(1)); 2 }; f()",
        "f <- function(x) UseMethod('f'); f.default <- function(x) NextMethod(); f(1)",
        "inherits(1, 'numeric')", "environment(sum)", "sys.call()",
        "sys.function()", "parent.frame()", "Recall()", "standardGeneric('f')",
        "forceAndCall(1, sum, 1)", ".seq_len(1)", ".seq_int(1, 2)",
        ".attr_set(1, 'a', 1)", ".attributes_set(1, NULL)", ".colon(1, 2)"
    };
    for (size_t i = 0; i < sizeof(blocked) / sizeof(*blocked); i++)
        check(blocked[i], 1, 0);
    assert(!R_existsVarInFrame(R_GlobalEnv, Rf_install("x")));

    /* Warnings are suppressed (options(warn = -1) in fuzz_init_r), never
     * turned into errors: an error raised from inside C code would unwind
     * past its allocations and show up as a leak.  options() is unbound, so
     * the input cannot change that. */
    check("is.na(as.integer('a'))", 0, 1);
    check("is.na(2147483647L + 1L)", 0, 1);
    check("length(1:3 + 1:2)", 0, 3);
    check("f <- function() as.integer('a'); is.na(f())", 0, 1);

    check("if (", 1, 0);
    check("missing_name + 1", 1, 0);
    /* The 8Mb vector heap: a 4MB vector fits, a 16MB one is refused before
     * allocation, both as ordinary R errors. */
    check("x <- 1; x[500000] <- 1; length(x)", 0, 500000);
    check("x <- 1; x[2000000] <- 1", 1, 0);
    check("x <- 1; x[100000000] <- 1", 1, 0);

    /* The node limit: assigning far past the end of a call allocates a
     * cons cell per position, which the vector heap does not count
     * (oss-fuzz 5006192374775808 took 2 GB that way).  It ends as an R
     * error, repeatedly, and a call of ordinary length still grows.  The
     * first check is the one that fails, for the price of a few MB, if
     * the limit is gone or raised; the ones after it would take the
     * machine's memory first. */
    for (int i = 0; i < 3; i++) {
        check("x <- quote(f(y)); x[[500001]] <- 3L", 1, 0);
        check("x <- quote(f(y)); x[[1010213424]] <- 3L", 1, 0);
        check("x <- quote(f(y)); repeat x[[1010213424]] = 3L", 1, 0);
        check("x <- as.call(list(quote(f), 1)); x[[5000000]] <- 3L", 1, 0);
        check("x <- quote(f(y)); x[[100000]] <- 3L; length(x)", 0, 100000);
    }

    /* Runaway inputs: an infinite loop is stopped by the evaluation budget,
     * with a jump to the top level, and unbounded recursion by R's
     * expression or C stack limit, with an R error; either way the next
     * input is unaffected.  Repeated, because the budget and the stack
     * checks must recover as well as fire. */
    for (int i = 0; i < 3; i++) {
        check("repeat {}", 1, 0);
        check("i <- 0; while (TRUE) i <- i + 1", 1, 0);
        /* The fuzzer's own find: one evaluation per heap-sized vector op,
         * which the small heap and the CPU backstop keep to seconds. */
        check("x <- !1:40000; repeat !x", 1, 0);
        check("x <- !1:999999; repeat !x", 1, 0);
        check("f <- function() f(); f()", 1, 0);
        check("f <- function(n) if (n > 0) f(n - 1) else 0; f(100000)", 1, 0);
        /* Recursion through C, which byte-code's closure calls are not:
         * under ASAN each UseMethod level recurses in C deeply enough that
         * the expressions limit comes past the 64 MiB that ASAN unpoisons
         * after an error, and the harness's own reset then failed on the
         * stale redzones (oss-fuzz 5678622682447872).  R's C stack check
         * (FUZZ_R_CSTACK_LIMIT) now ends it first. */
        check("g <- function(x) UseMethod('g'); "
              "g.default <- function(x) UseMethod('g'); g(1)", 1, 0);
        check("40 + 2", 0, 42);
        R_gc();
    }

    /* Deep C recursion that R does not stack-check (bind.c, deparse.c)
     * over a list an input can build within the budget: the R thread's
     * stack absorbs it, so these complete rather than overflow.  deparse
     * of such a value is quadratic in the depth; instrumentation/0005
     * makes it poll, so the budget ends it instead of a timeout, while a
     * depth deparse can handle still completes. */
    const char *nest =
        "x <- list(); for (i in 1:15000) "
        "x <- list(list(list(list(list(list(list(list(x)))))))); ";
    char deep_source[512];
    snprintf(deep_source, sizeof(deep_source), "%s%s", nest, "length(c(x, recursive = TRUE))");
    check(deep_source, 0, 0);
    snprintf(deep_source, sizeof(deep_source), "%s%s", nest, "length(c(x, x)[[1]])");
    check(deep_source, 0, 1);
    snprintf(deep_source, sizeof(deep_source), "%s%s", nest, "as.character(x)");
    check(deep_source, 1, 0);
    check("x <- list(); for (i in 1:2000) x <- list(x); length(as.character(x))", 0, 1);
    /* And R's own check still fires, as an R error, for recursion it sees. */
    check("f <- function(n) if (n > 0) f(n - 1) else 0; f(100000)", 1, 0);
    assert(R_CStackLimit == FUZZ_R_CSTACK_LIMIT);

    /* The budget bounds work, not time: a loop that fits runs to the end,
     * and the same input gives the same answer every time. */
    for (int i = 0; i < 3; i++)
        check("x <- 0; for (i in 1:20000) x <- x + 1; x", 0, 20000);

    /* cmp.R runs under the budget too.  Its constant folding is
     * quadratic in nesting depth: a chain of 62 unary pluses costs about
     * 20000 interrupt checks to compile (one second under ASAN), so four
     * of them, within the tree limits, used to run for several seconds
     * with the budget paused.  Now the budget ends the input inside the
     * compiler, and a shallower chain still compiles and runs.
     * bccompile.c compiles all four in milliseconds, well within the
     * budget, so with it the input runs to the end. */
    char chain[128], chains_source[640];
    snprintf(chain, sizeof(chain), "x%.*sy\n", 62, "++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++");
    snprintf(chains_source, sizeof(chains_source), "x <- 1; y <- 2\n%s%s%s%s", chain, chain, chain, chain);
    int native = native_compiler();
    for (int i = 0; i < 2; i++) {
        if (native)
            check(chains_source, 0, 3);
        else
            check(chains_source, 1, 0);
        check("x <- 1; y <- 2; x++++++++++++++++++++y", 0, 3);
    }

    /* Both compilers fold under a handler for errors: bccompile.c through
     * R_tryCatch, cmp.R through tryCatch.  The budget used to raise an
     * error, which a fold swallowed, and the compilation ran on unbounded
     * (oss-fuzz 6657353897017344).  Whether the count or the CPU backstop
     * runs out, no handler may stop the input from ending. */
    for (int i = 0; i < 2; i++) {
        for (int past_cpu_limit = 0; past_cpu_limit < 2; past_cpu_limit++) {
            check_budget_past_handlers("repeat {}", past_cpu_limit);
            check_budget_past_handlers(
                "tryCatch(repeat {}, error = function(e) 1, warning = function(w) 1)",
                past_cpu_limit);
            check("40 + 2", 0, 42);
        }
    }

    /* Language objects are inert: substitute() and quote() hand back calls
     * the input can take apart but never run. */
    check("length(quote(f(x)))", 0, 2);
    check("f <- function(x) substitute(x); length(f(a + b))", 0, 3);
    check("f <- function(x) substitute(x); length(f(system('true')))", 0, 2);
    check("f <- function(x) substitute(x); e <- f(system('true')); e[[1]] <- quote(c); length(e)", 0, 2);
    check("e <- quote(f(x)); e[[1]] <- quote(sum); e[[2]] <- 3; length(e)", 0, 2);
    check("all(quote(x))", 1, 0);
    check("as.character(quote(x)) == 'x'", 0, 1);
    check("x <- quote(y); as.character(x) == 'y'", 0, 1);

    /* missing(), nargs() and switch() behave as in a session. */
    check("f <- function(x, y) missing(y) + nargs(); f(1)", 0, 2);
    check("f <- function(x) switch(x, a = 1, b = , c = 3, 9); f('b') + f('z')", 0, 12);
    check("is.null(switch('z', a = 1))", 0, 1);
    check("switch(2, 1, 2, 3)", 0, 2);

    /* Attributes other than class, through the primitives and through
     * attr<-, which refuses only the class attribute, by exact name. */
    check("x <- 1:3; names(x) <- c('a', 'b', 'c'); x[['b']]", 0, 2);
    check("x <- 1:4; dim(x) <- c(2, 2); x[2, 1]", 0, 2);
    check("x <- 1:4; dim(x) <- c(2, 2); dimnames(x) <- list(c('a', 'b'), NULL); x['b', 1]", 0, 2);
    check("x <- 1; attr(x, 'foo') <- 2; attr(x, 'foo')", 0, 2);
    check("x <- 1; attr(x, 'cls') <- 'foo'; attr(x, 'cls') == 'foo'", 0, 1);
    check("x <- 1:2; attributes(x) <- list(names = c('a', 'b')); names(x)[2] == 'b'", 0, 1);
    check("x <- 1:2; attributes(x) <- NULL; is.null(names(x))", 0, 1);
    check("x <- 1:2; levels(x) <- c('a', 'b'); length(attr(x, 'levels'))", 0, 2);
    check("x <- 1; levels(x) <- 'a'; class(x) == 'numeric'", 0, 1);
    check("x <- 1:4; attr(x, 'dim') <- c(2, 2); length(dim(x))", 0, 2);
    check("is.null(attr(1, 'class')) + is.null(oldClass(1)) + is.null(attributes(1))", 0, 3);
    check("class(1) == 'numeric'", 0, 1);
    check("x <- 1:4; dim(x) <- c(2, 2); class(x)[1] == 'matrix'", 0, 1);
    check("unclass(1)", 0, 1);
    check("x <- 1:3; names(x) <- 'a'; is.na(names(x)[3])", 0, 1);
    check("x <- 1:3; dim(x) <- 2", 1, 0);
    check("x <- 1; attr(x, c('a', 'b')) <- 1", 1, 0);
    check("x <- 1; attr(x, NA) <- 1", 1, 0);
    /* Environments keep their attributes: the input only ever holds its
     * own frames and the allowlist frame, and the latter's name is what
     * topenv() and the compiler go by. */
    check("foo <- function(x) UseMethod('foo'); foo.default <- function(x) { attr(.GenericDefEnv, 'name') <- 'x'; 1 }; foo(1)", 1, 0);
    check("foo <- function(x) UseMethod('foo'); foo.default <- function(x) { attributes(.GenericDefEnv) <- NULL; 1 }; foo(1)", 1, 0);
    check("foo <- function(x) UseMethod('foo'); foo.default <- function(x) { attr(.GenericCallEnv, 'a') <- 1; 1 }; foo(1)", 1, 0);
    check("foo <- function(x) UseMethod('foo'); foo.default <- function(x) { names(.GenericDefEnv) <- 'a'; 1 }; foo(1)", 1, 0);
    check("foo <- function(x) UseMethod('foo'); foo.default <- function(x) { dim(.GenericDefEnv) <- 1L; 1 }; foo(1)", 1, 0);
    /* The escape the environment rule closes: with the frame's name gone,
     * topenv() would fall back to R_GlobalEnv and the method lookup for
     * a generic named like a base one would reach base's method. */
    check("foo <- function(x) UseMethod('foo'); foo.default <- function(x) { "
          "attributes(.GenericDefEnv) <- NULL; w <- function(data, expr, ...) UseMethod('with'); "
          "w(1, 2) }; foo(1)", 1, 0);
    check("w <- function(data, expr, ...) UseMethod('with'); w(1, 2)", 1, 0);
    check("s <- function(...) UseMethod('seq'); length(s(1, 1000000000))", 1, 0);
    check("f <- function() 1; attr(f, 'a') <- 2; attr(f, 'a') + f()", 0, 3);

    /* S3 dispatch on the implicit class, to methods the input defines and
     * nothing else; the dispatch variables are set; .GenericDefEnv is the
     * locked allowlist frame, whose attributes do not survive the input. */
    check("foo <- function(x) UseMethod('foo'); foo.default <- function(x) 1; "
          "foo.numeric <- function(x) 2; foo(1) + 10 * foo('a')", 0, 12);
    check("foo <- function(x) UseMethod('foo'); foo.function <- function(x) 3; foo(foo)", 0, 3);
    check("foo <- function(x) UseMethod('foo'); foo.matrix <- function(x) 4; "
          "x <- 1:4; dim(x) <- c(2, 2); foo(x)", 0, 4);
    check("foo <- function(x) UseMethod('foo'); foo.integer <- function(x) 5; "
          "foo.numeric <- function(x) 6; foo(1L) + 10 * foo(1)", 0, 65);
    check("foo <- function(x, ...) UseMethod('foo'); foo.default <- function(x, ...) length(list(...)); foo(1, 2, 3)", 0, 2);
    check("foo <- function(x) UseMethod('foo'); foo(1)", 1, 0);
    check("foo <- function(x) UseMethod('foo'); foo.default <- function(x) .Generic == 'foo'; foo(1)", 0, 1);
    check("foo <- function(x) UseMethod('foo'); foo.default <- function(x) length(.Class); foo(1)", 0, 0);
    check("foo <- function(x) UseMethod('foo'); foo.default <- function(x) .GenericDefEnv$c(1, 2)[2]; foo(1)", 0, 2);
    check("foo <- function(x) UseMethod('foo'); foo.default <- function(x) { .GenericDefEnv$x <- 1; 1 }; foo(1)", 1, 0);
    check("foo <- function(x) UseMethod('foo'); foo.default <- function(x) { .GenericDefEnv[['sum']] <- 1; 1 }; foo(1)", 1, 0);
    /* levels<- is the one setter that reaches an environment's attributes;
     * a 2 MB one is gone before the next input needs 5 MB of the 8 MB heap
     * (base R holds about 1 MB of it). */
    check("foo <- function(x) UseMethod('foo'); foo.default <- function(x) { levels(.GenericDefEnv) <- as.double(seq_len(250000)); 1 }; foo(1)", 0, 1);
    check("x <- 1; x[650000] <- 1; length(x)", 0, 650000);
    check("foo <- function(x) UseMethod('foo'); foo.default <- function(x) { .GenericCallEnv$y <- 7; 1 }; foo(1); y", 0, 7);
    assert(R_ToplevelExec(check_topenv_without_name, NULL));
    check_builtins_name();
    /* Internal generics do not dispatch without a class attribute, so
     * base's own S3 methods stay out of reach. */
    check("x <- 1:4; dim(x) <- c(2, 2); length(x)", 0, 4);
    check("x <- list(a = 1); levels(x) <- 'z'; x$a", 0, 1);

    /* The compact sequence builders are capped on their result; rep()
     * allocates, so the heap bounds it. */
    check("length(seq_len(1000000))", 0, 1000000);
    check("seq_len(1000001)", 1, 0);
    check("prod(seq_len(1000000000))", 1, 0);
    check("seq_len(-1)", 1, 0);
    check("length(seq.int(1, 10))", 0, 10);
    check("seq.int(1, 3)[3]", 0, 3);
    check("length(seq.int(0, 1, by = 0.25))", 0, 5);
    check("seq.int(1, 1000000000)", 1, 0);
    check("seq.int(1, 1000000000, by = 1)", 1, 0);
    check("seq.int(length.out = 10000000)", 1, 0);
    check("seq.int(1, 1000000000, length.out = 1000000000)", 1, 0);
    check("sum(seq.int(1, 1000000000), 1)", 1, 0);
    check("f <- function() prod(seq_len(1000000000)); f()", 1, 0);
    check("f <- function() max(seq.int(1, 1000000000), 1L); f()", 1, 0);
    check("length(rep(1:2, 3))", 0, 6);
    check("rep(1L, 1000000000)", 1, 0);
    check("rep(1:2, length.out = 1000000000)", 1, 0);
    check("length(seq_along(c(1, 2, 3)))", 0, 3);

    /* `:` is a length-capped wrapper: long compact sequences are refused
     * before a reduction can walk them, short ones behave as usual, and
     * the wrapper's private environment stays out of reach. */
    check("length(1:1000000)", 0, 1000000);
    check("1:1000001", 1, 0);
    check("prod(1:1000000000)", 1, 0);
    check("max(1:1000000000, 1L)", 1, 0);
    check("(3:1)[1]", 0, 3);
    check("f <- `:`; f(2, 4)[2]", 0, 3);
    check("`:`(1, 3)[3]", 0, 3);
    check("1:NA", 1, 0);
    check("1:'a'", 1, 0);
    /* `:` takes the first element of a longer argument, and coerces a
     * character one; the cap must see those the same way. */
    check("c(1e12, 1):5", 1, 0);
    check("1:c(1e12, 1)", 1, 0);
    check("sum(1, -c(9999, 1)^3:9991)", 1, 0);
    check("'1':'1e9'", 1, 0);
    check("length(c(2, 9):4)", 0, 3);
    check("length('1':'3')", 0, 3);
    check(".colon(1, 2)", 1, 0);
    check(".Internal(stop(TRUE, 'x'))", 1, 0);

    /* The warm-up input exercises the new surface too, and must not have
     * been failing silently. */
    check(eval_warmup_source, 0, 2);

    /* Byte-code: closures are created with compiled bodies, top-level
     * loops are compiled, and every bound above holds on that path too. */
    check_compiled("function(x) x + 1");
    check_compiled("f <- function(n) { s <- 0; for (i in 1:n) if (i %% 2 == 0) s <- s + i; s }; f");
    check("f <- function(n) { s <- 0; for (i in 1:n) if (i %% 2 == 0) s <- s + i; s }; f(10)", 0, 30);
    check("f <- function() { x <- 0; for (i in 1:5) { if (i == 3) break; x <- i }; x }; f()", 0, 2);
    check("f <- function(x, ...) length(list(...)); f(1, 2, 3)", 0, 2);
    check("f <- function() g(); f()", 1, 0);
    check("f <- function() repeat {}; f()", 1, 0);
    check("f <- function() prod(1:1000000000); f()", 1, 0);
    check("f <- function() length(1:1000000); f()", 0, 1000000);
    check("f <- function() { x <- !1:999999; repeat !x }; f()", 1, 0);
    check("f <- function() { x <- 1; x[2000000] <- 1 }; f()", 1, 0);
    /* A loop with a conditional break compiles to a jump, not a loop
     * context, and a call on literals is folded, only while the isBaseVar
     * rebinding in eval_compiler_setup takes (for bccompile.c, while
     * instrumentation/0007 does); names in the base-like frame are
     * inlined, the wrappers are called. */
    check_ops("for (i in 1:3) if (i == 2) break", "STARTFOR", 1);
    check_ops("for (i in 1:3) if (i == 2) break", "STARTLOOPCNTXT", 0);
    check_ops("1 + 2", "ADD", 0);
    check_ops("seq_along(x)", "SEQALONG", 1);
    check_ops("switch(x, a = 1, 2)", "SWITCH", 1);
    check_ops("x + 1", "ADD", 1);
    check_ops("1:3", "COLON", 0);
    check_ops("seq_len(3)", "SEQLEN", 0);
    check_ops("prod(seq_len(1))", "LDCONST", 0);
    check_ops("prod(seq_along(1))", "LDCONST", 1);

    /* Construct the tree directly: older R parsers can fail on deep syntax
     * before our post-parse guard is reached. This check is for the guard.
     */
    SEXP deep = R_NilValue;
    PROTECT_INDEX deep_index;
    PROTECT_WITH_INDEX(deep, &deep_index);
    for (unsigned i = 0; i <= FUZZ_MAX_DEPTH; i++)
        REPROTECT(deep = Rf_lang2(Rf_install("("), deep), deep_index);
    unsigned nodes = 0;
    assert(!eval_tree_within_budget(deep, 0, &nodes));
    Rf_unprotect(1);
    nodes = FUZZ_MAX_NODES;
    assert(!eval_tree_within_budget(R_NilValue, 0, &nodes));

    const uint8_t nul[] = { '1', 0, '+', '2' };
    const uint8_t invalid_utf8[] = { 0xf0, 0x80, 0x80, 0x80 };
    const uint8_t valid_utf8[] = { 0xf0, 0x9f, 0x98, 0x80 };
    assert(!eval_valid_utf8(invalid_utf8, sizeof(invalid_utf8)));
    assert(eval_valid_utf8(valid_utf8, sizeof(valid_utf8)));
    LLVMFuzzerTestOneInput(nul, sizeof(nul));
    LLVMFuzzerTestOneInput(invalid_utf8, sizeof(invalid_utf8));
    LLVMFuzzerTestOneInput(nul, 0);
    LLVMFuzzerTestOneInput(nul, FUZZ_MAX_INPUT + 1);

    /* Tier 2: computational primitives are in ... */
    check("sum(cumsum(1:4))", 0, 20);
    check("x <- c(1, 2, 3, 4); dim(x) <- c(2, 2); crossprod(x)[1, 1]", 0, 5);
    check("x <- c(1, 2, 3, 4); dim(x) <- c(2, 2); (x %*% x)[2, 2]", 0, 22);
    check("round(log(exp(2)), 6) + signif(123.4, 2)", 0, 122);
    check("Mod(3+4i) + Re(1+2i) + Im(1+2i)", 0, 8);
    check("f <- function(...) ...length() + ...elt(2); f(1, 7)", 0, 9);
    check(".subset2(list(7), 1) + is.numeric(1) + is.call(quote(f(x)))", 0, 9);
    check("length(as.call(list(quote(f), 1)))", 0, 2);
    check("x <- 1:3; length(x) <- 5; is.na(x[5])", 0, 1);
    /* ... and capabilities, evaluation and the ways past a limit are not. */
    const char *tier2_blocked[] = {
        "baseenv()", "emptyenv()", "as.environment(1)", "pos.to.env(1)",
        "f <- ~x; 1", "Exec(quote(1))", "Tailcall(sum, 1)",
        ".Primitive('sum')", "x <- 1; x@class <- 'example'",
        "interactive()", "proc.time()", "tracemem(1)", "base::sum(1)"
    };
    for (size_t i = 0; i < sizeof(tier2_blocked) / sizeof(*tier2_blocked); i++)
        check(tier2_blocked[i], 1, 0);

    check("40 + 2", 0, 42);
    puts("eval harness checks passed");
}

/* AFL++'s driver forks its forkserver after LLVMFuzzerInitialize, so
 * every input runs in a child that inherited the initialized R but not
 * the R thread.  The child must grow a new one, with R's stack check
 * pointed at it, rather than wait forever on the old. */
static void run_forked_checks(void *unused)
{
    (void)unused;
    assert(R_CStackStart == fuzz_r_thread.stack_top);
    check("40 + 2", 0, 42);
    check("f <- function(n) if (n > 0) f(n - 1) else 0; f(100000)", 1, 0);
    check("x <- list(); for (i in 1:20000) x <- list(x); "
          "length(c(x, recursive = TRUE))", 0, 0);
    const uint8_t source[] = "1 + 1";
    LLVMFuzzerTestOneInput(source, sizeof(source) - 1);
    check("40 + 2", 0, 42);
}

static void check_after_fork(void)
{
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        fuzz_run_on_r_thread(run_forked_checks, NULL);
        exit(0);
    }
    int status;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    /* And the parent's R thread is untouched. */
    fuzz_run_on_r_thread(run_forked_checks, NULL);
    puts("eval harness fork checks passed");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <repository root>\n", argv[0]);
        return 2;
    }
    check_repo = argv[1];

    LLVMFuzzerInitialize(&argc, &argv);
    /* The checks call R directly, so they run where R does. */
    fuzz_run_on_r_thread(run_checks, NULL);
    check_after_fork();
    return 0;
}
