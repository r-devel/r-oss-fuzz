/*
 * Shared helpers for R fuzzing harnesses (libFuzzer).
 *
 * Provides:
 *   fuzz_suppress_warnings() - Suppress R warnings to avoid buffer overflow
 *   fuzz_run_on_r_thread()   - Run a function on the R thread (1 GiB stack)
 *   fuzz_init_r()            - Full R initialization sequence
 *   fuzz_set_string()        - Stage a string input under a toplevel context
 *   fuzz_set_string_ce()     - Stage a string with an explicit encoding mark
 *   fuzz_set_raw_arg()       - Stage a raw-vector input likewise
 *   fuzz_make_wrapper()      - Parse an R closure that implements a call slot
 *   fuzz_label_calls()       - Name a target's call slots in timeout dumps
 *   fuzz_scratch_file()      - Per-process temp file for path-only entry points
 *   fuzz_write_scratch()     - Rewrite that file with the current input
 *   fuzz_repeat_product_excessive() - Guard against TRE repeat blowup
 *   fuzz_pcre_limit()        - Lower PCRE2's match limit for a fuzzed pattern
 *   LLVMFuzzerInitialize / LLVMFuzzerTestOneInput - forward to the
 *       harness's fuzz_target_init / fuzz_target_run on the R thread
 *
 * Adapted from r-afl's fuzz.h for use with libFuzzer instead of AFL++.
 */

#ifndef FUZZ_COMMON_H
#define FUZZ_COMMON_H

#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define R_NO_REMAP 1
#include <Rembedded.h>
#include <Rinternals.h>
#define CSTACK_DEFNS 1    /* R_CStackStart, R_CStackLimit */
#define HAVE_UINTPTR_T 1
#include <Rinterface.h>   /* R_SignalHandlers */
#include <R_ext/Parse.h>

/*
 * Suppress R warnings globally.
 *
 * Many R functions emit warnings on invalid input (e.g., "NAs introduced
 * by coercion").  In persistent fuzzing, these accumulate and can overflow
 * R's warning buffer, triggering fatal errors.  Setting warn = -1
 * suppresses all warnings.
 */
static void fuzz_suppress_warnings(void)
{
    int error = 0;
    SEXP warn_call;
    Rf_protect(warn_call = Rf_lang2(Rf_install("options"),
                                    Rf_ScalarInteger(-1)));
    SET_TAG(CDR(warn_call), Rf_install("warn"));
    R_tryEval(warn_call, R_GlobalEnv, &error);
    Rf_unprotect(1);
}

/*
 * Set R_HOME based on the fuzzer binary's location.
 *
 * OSS-Fuzz places everything in $OUT.  The build.sh installs R to
 * $OUT/r-install, so R_HOME is at $OUT/r-install/lib/R.  We derive
 * this from /proc/self/exe so it works regardless of the mount path.
 */
static void fuzz_set_r_home(void)
{
    /* Skip if R_HOME is already set (e.g., for local testing) */
    if (getenv("R_HOME") != NULL)
        return;

    char exe[PATH_MAX];
    ssize_t len = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (len <= 0)
        return;
    exe[len] = '\0';

    /* Find the directory containing the binary */
    char *slash = strrchr(exe, '/');
    if (slash == NULL)
        return;
    *slash = '\0';

    char r_home[PATH_MAX];
    snprintf(r_home, sizeof(r_home), "%s/r-install/lib/R", exe);
    setenv("R_HOME", r_home, 1);
}

/*
 * Cap R's vector heap.
 *
 * Hostile input reaches R's allocator directly -- a serialized vector can
 * declare any length it likes, and coercion or scanning can be talked into
 * asking for one -- so a 64KB input can request gigabytes.
 *
 * R enforces R_MAX_VSIZE in allocVector and signals an ordinary R error
 * ("vector memory limit of N reached").  When it fires inside R_ToplevelExec
 * the iteration is discarded and fuzzing carries on; every per-iteration
 * allocation must therefore go through fuzz_set_string / fuzz_set_raw_arg
 * below, which run under such a context.  That catchability is the reason
 * to prefer this over a sanitizer-level RSS limit: ASAN's soft_rss_limit_mb
 * either aborts the process or starts handing NULL back to allocators that
 * never expected it, and both look like crashes.
 *
 * Caveats:
 *   - The cap bounds R's cumulative LIVE vector heap, not one input's
 *     allocations.  Interned symbols are never collected, so the parse and
 *     unserialize targets ratchet toward the cap over a long run.
 *   - It bounds R's vector heap ONLY.  malloc-based allocations, like TRE
 *     compiling a pattern, bypass it entirely; see
 *     fuzz_repeat_product_excessive for that guard.
 *   - It does cost coverage of code paths that need larger results.
 *     A target can change the default by defining FUZZ_R_MAX_VSIZE
 *     before including this header (eval, load and unserialize lower it).
 *     Raising it past ClusterFuzz's -rss_limit_mb=2560 is pointless:
 *     libFuzzer kills the process as out-of-memory before R's limit
 *     can turn the allocation into an error (decompress, Nov 2026).
 *   - R's suffix parsing is case-sensitive: "4Gb" works, "4gb" silently
 *     leaves the heap uncapped (R only warns on stderr at startup).  The
 *     env override is for local runs; the CI runner does not forward
 *     arbitrary environment variables.
 *
 * Local reproduction of vector-limit findings under plain Rscript needs
 * the same value exported; see README.md.
 */
#ifndef FUZZ_R_MAX_VSIZE
# define FUZZ_R_MAX_VSIZE "1Gb"
#endif

static void fuzz_set_vsize_limit(void)
{
    if (getenv("R_MAX_VSIZE") == NULL)
        setenv("R_MAX_VSIZE", FUZZ_R_MAX_VSIZE, 1);
}

/*
 * Run R on its own thread with a large stack.
 *
 * Several of R's recursive C walkers never call R_CheckStack(): bind.c's
 * AnswerType behind c(recursive = TRUE), deparse.c behind
 * as.character(<list>), and the coerce, duplicate, identical and subassign
 * walkers.  A list some tens of thousands deep, which an input can build
 * at run time, overflows the 8 MiB main-thread stack in them.  Plain R
 * reports "segfault from C stack overflow" and recovers, long-standing
 * behaviour rather than a defect to report; under the sanitizers it is a
 * stack-overflow crash that every target walking a nested value would
 * keep rediscovering.
 *
 * The main thread's stack is fixed before the process starts, so R runs
 * on a worker thread created with FUZZ_R_STACK_SIZE of stack instead:
 * deep enough that any recursion an input can afford within the per-input
 * limits completes, and virtual until touched, so it costs an idle target
 * nothing.
 *
 * Everything that touches R -- initialization, every input, the checks
 * under tests/ -- must run on that thread: R records its stack bounds
 * once, and R_CheckStack() measures against them.  The libFuzzer entry
 * points at the end of this header forward to fuzz_target_init and
 * fuzz_target_run there, and fuzz_init_r() refuses to run anywhere else.
 *
 * The thread does not survive a fork, and AFL++'s driver forks: its
 * forkserver starts after LLVMFuzzerInitialize, so every input runs in a
 * child that inherited the initialized R but no thread to run it on.
 * An atfork handler forgets the thread in the child, and the next job
 * starts a fresh one, which points R's stack check at its own stack.
 * Strict barrier's thread check would reject that new thread wherever
 * it gets a new pthread_t; instrumentation/0008 lets it in.
 */
#ifndef FUZZ_R_STACK_SIZE
# define FUZZ_R_STACK_SIZE ((size_t)1 << 30)
#endif

/*
 * R_CheckStack()'s limit, far below the stack it guards.  When an R error
 * longjmps out of more than 64 MiB of stack, ASAN does not unpoison the
 * frames it abandons -- a fixed cap in __asan_handle_no_return, which
 * says "ASan is ignoring requested __asan_handle_no_return" -- and the
 * next code to reuse that stack trips over their stale redzones: a
 * stack-buffer-overflow in whatever runs after the error, with no bug
 * behind it.  R's check is what ends recursion that goes through C
 * (UseMethod dispatch, the AST interpreter, deparse through the poll of
 * instrumentation/0005), and R handles the overflow error with another
 * 5% of stack, so a limit of 48 MiB keeps those errors inside ASAN's
 * cleanup.  The walkers that never check still have the whole stack.
 */
#ifndef FUZZ_R_CSTACK_LIMIT
# define FUZZ_R_CSTACK_LIMIT ((uintptr_t)48 << 20)
#endif

typedef struct {
    void (*fn)(void *);
    void *arg;
} fuzz_job_t;

static struct {
    pthread_t thread;
    int started;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    fuzz_job_t *job;        /* set by the caller, cleared by the thread */
    uintptr_t stack_top;    /* where the thread's frames begin */
} fuzz_r_thread = {
    .mutex = PTHREAD_MUTEX_INITIALIZER,
    .cond = PTHREAD_COND_INITIALIZER
};

/*
 * Timeout diagnostics.
 *
 * With the alarm confined to the main thread, libFuzzer's timeout report
 * would show that thread waiting in fuzz_run_on_r_thread and nothing of
 * where R is.  So once libFuzzer has installed its SIGALRM handler, a
 * wrapper takes its place: on a tick where libFuzzer may time the input
 * out, it first signals the R thread, which prints its own stack, and
 * then hands the alarm on to libFuzzer, which prints its report and
 * exits.  The wrapper goes in after libFuzzer's startup because libFuzzer
 * leaves an already-installed SIGALRM handler alone.
 *
 * libFuzzer's clock for the input is not visible, but it is bracketed:
 * it starts after the main thread last went idle (armed) and before the
 * R thread took the input (started).  Every tick (timeout/2+1 s apart)
 * comes through here.  One that finds the input within a second of the
 * timeout by the armed clock, so possibly out of time by libFuzzer's
 * after whatever delays this handler, holds until the input is out of
 * time by the started clock too, which means by libFuzzer's as well;
 * then the dump is requested and waited for, and the tick goes on to
 * libFuzzer, which reports the timeout.  A tick that finds the input
 * younger goes straight on, and only one delayed by over a second
 * between reading the armed clock and libFuzzer reading its own can
 * still leave a timeout without its dump.  The dump pauses the R
 * thread, so it is taken only for an input already out of time, never
 * for one that may still finish.
 *
 * An input that finishes while a tick is held is not handed to libFuzzer
 * at all, nor is any tick that queued up meanwhile: it finished within
 * its time by its own clock, and the hold would be blamed for it.  Inputs
 * are numbered so a dump outstanding from one cannot stand in for the
 * next's, and the R thread itself announces when an input is running, so
 * a tick during the handoff finds nothing to dump.
 */
#ifdef SIGRTMIN
# define FUZZ_DUMP_SIGNAL SIGRTMIN   /* untouched by libFuzzer, glibc and R */
#else
# define FUZZ_DUMP_SIGNAL SIGUSR2    /* macOS: displaces libFuzzer's graceful exit */
#endif

extern void __sanitizer_print_stack_trace(void) __attribute__((weak));

static struct {
    int timeout;                 /* -timeout=N, seconds */
    long poll_ns;                /* between looks while holding or waiting */
    int wrapped;
    struct sigaction chain;      /* libFuzzer's SIGALRM action */
    struct timespec armed;       /* main thread idle; libFuzzer's clock starts later */
    struct timespec started;     /* the R thread took the input; libFuzzer's clock started earlier */
    atomic_int running;          /* the R thread is inside an input */
    atomic_int finishing;        /* a held tick saw the input finish */
    atomic_uint input;           /* numbers the inputs from 1; 0 is none */
    atomic_uint requested;       /* input whose dump was requested */
    atomic_uint done;            /* input whose dump has been printed */
} fuzz_alarm = { .timeout = 1200, .poll_ns = 1000 * 1000 };  /* libFuzzer's default */

static void fuzz_write_stderr(const char *s)
{
    ssize_t rc = write(STDERR_FILENO, s, strlen(s));
    (void)rc;
}

/*
 * Slot labels for the timeout dump.
 *
 * The R thread's stack is mostly the byte-code interpreter, which says
 * little about which of a target's calls was running.  A harness
 * registers its calls once with fuzz_label_calls(), which deparses each
 * while its placeholders still hold their initial values, and the dump
 * prints the one last entered by fuzz_eval_silent() or fuzz_do_eval() in
 * the current input.  Harnesses that evaluate a registered call another
 * way note it with fuzz_label_enter().  The text is formatted up front,
 * so the dump handler only writes it.
 */
#define FUZZ_MAX_LABELS 128
#define FUZZ_LABEL_MAX 4096

static struct {
    SEXP call;
    char *text;
} fuzz_labels[FUZZ_MAX_LABELS];
static int fuzz_n_labels;
static atomic_int fuzz_label_current = -1;  /* index into fuzz_labels */

typedef struct {
    SEXP call;
    char *buf;      /* FUZZ_LABEL_MAX bytes, holding the header */
    size_t len;
} fuzz_deparse_job_t;

/* Append one deparsed line, indented; false if it does not fit with
 * room left for the closing "...". */
static int fuzz_label_append_line(fuzz_deparse_job_t *job, const char *line)
{
    size_t n = strlen(line);
    if (job->len + 4 + n + 1 >= FUZZ_LABEL_MAX - sizeof "    ...\n")
        return 0;
    memcpy(job->buf + job->len, "    ", 4);
    memcpy(job->buf + job->len + 4, line, n);
    job->buf[job->len + 4 + n] = '\n';
    job->len += 4 + n + 1;
    job->buf[job->len] = '\0';
    return 1;
}

static void fuzz_do_deparse(void *data)
{
    fuzz_deparse_job_t *job = data;
    SEXP quoted, expr, lines;
    Rf_protect(quoted = Rf_lang2(R_QuoteSymbol, job->call));
    Rf_protect(expr = Rf_lang2(Rf_install("deparse"), quoted));
    Rf_protect(lines = Rf_eval(expr, R_BaseEnv));
    for (R_xlen_t i = 0; i < XLENGTH(lines); i++) {
        if (!fuzz_label_append_line(job, CHAR(STRING_ELT(lines, i)))) {
            memcpy(job->buf + job->len, "    ...\n", sizeof "    ...\n");
            break;
        }
    }
    Rf_unprotect(3);
}

static void fuzz_label_call(SEXP call, int slot, int n_slots)
{
    if (call == NULL || call == R_NilValue)
        return;

    /* A call shared by several slots (run under different settings, say)
     * keeps one label naming them all. */
    for (int i = 0; i < fuzz_n_labels; i++) {
        if (fuzz_labels[i].call != call)
            continue;
        char *old = fuzz_labels[i].text;
        char *of = strstr(old, " of ");  /* "==fuzz== slot 7 of 9:" */
        size_t size = strlen(old) + 32;
        char *buf = malloc(size);
        if (of == NULL || buf == NULL) {
            free(buf);
            return;
        }
        snprintf(buf, size, "%.*s, %d%s", (int)(of - old), old, slot, of);
        fuzz_labels[i].text = buf;
        free(old);
        return;
    }
    if (fuzz_n_labels == FUZZ_MAX_LABELS)
        return;

    char *buf = malloc(FUZZ_LABEL_MAX);
    if (buf == NULL)
        return;
    int n = snprintf(buf, FUZZ_LABEL_MAX, "==fuzz== slot %d of %d:\n", slot, n_slots);

    /* A failed deparse leaves the header alone. */
    fuzz_deparse_job_t job = { call, buf, (size_t)n };
    R_ToplevelExec(fuzz_do_deparse, &job);

    fuzz_labels[fuzz_n_labels].call = call;
    fuzz_labels[fuzz_n_labels].text = buf;
    fuzz_n_labels++;
}

/* Label calls[0..n-1] as slots 0..n-1; NULL entries (slots run in C)
 * are skipped. */
static void fuzz_label_calls(const SEXP *calls, int n)
{
    for (int i = 0; i < n; i++)
        fuzz_label_call(calls[i], i, n);
}

/* Note the call about to be evaluated; an unregistered one clears it. */
static void fuzz_label_enter(SEXP call)
{
    int found = -1;
    for (int i = 0; i < fuzz_n_labels; i++) {
        if (fuzz_labels[i].call == call) {
            found = i;
            break;
        }
    }
    atomic_store(&fuzz_label_current, found);
}

/* Runs on the R thread, interrupting whatever the input is doing. */
static void fuzz_dump_handler(int sig, siginfo_t *info, void *context)
{
    (void)sig;
    (void)info;
    (void)context;
    unsigned input = atomic_load(&fuzz_alarm.requested);
    int label = atomic_load(&fuzz_label_current);
    if (label >= 0)
        fuzz_write_stderr(fuzz_labels[label].text);
    if (__sanitizer_print_stack_trace)
        __sanitizer_print_stack_trace();
    else
        fuzz_write_stderr("    (no sanitizer runtime to print it)\n");
    atomic_store(&fuzz_alarm.done, input);
}

/* Whole seconds since a moment. */
static long fuzz_seconds_since(const struct timespec *then)
{
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);

    long seconds = now.tv_sec - then->tv_sec;
    if (now.tv_nsec < then->tv_nsec)
        seconds--;
    return seconds;
}

/* Runs on the main thread, where libFuzzer's alarm lands. */
static void fuzz_alarm_handler(int sig, siginfo_t *info, void *context)
{
    if (atomic_load(&fuzz_alarm.finishing))
        return;

    if (atomic_load(&fuzz_alarm.running) &&
        fuzz_seconds_since(&fuzz_alarm.armed) >= fuzz_alarm.timeout - 1) {
        struct timespec tick = { 0, fuzz_alarm.poll_ns };

        /* Hold until the input is out of time by its own clock as well;
         * one that finishes first, even in the last sleep, was within
         * its time.  The clock is read before the input is looked at, so
         * an input seen running was running at a moment past the
         * timeout, whatever delay falls between the two. */
        for (;;) {
            long age = fuzz_seconds_since(&fuzz_alarm.started);
            if (!atomic_load(&fuzz_alarm.running)) {
                atomic_store(&fuzz_alarm.finishing, 1);
                return;
            }
            if (age >= fuzz_alarm.timeout)
                break;
            nanosleep(&tick, NULL);
        }

        unsigned input = atomic_load(&fuzz_alarm.input);
        if (atomic_load(&fuzz_alarm.requested) != input) {
            atomic_store(&fuzz_alarm.requested, input);
            fuzz_write_stderr("==fuzz== R thread, where the input is running:\n");
            if (pthread_kill(fuzz_r_thread.thread, FUZZ_DUMP_SIGNAL) != 0)
                atomic_store(&fuzz_alarm.done, input);
        }

        /* Symbolizing takes a moment; a thread that never answers (stuck
         * in the allocator, say) must not hold up the report, and an
         * input finishing now is reported all the same: it was out of
         * time already. */
        for (int i = 0; i < 5000; i++) {
            if (atomic_load(&fuzz_alarm.done) == input ||
                !atomic_load(&fuzz_alarm.running))
                break;
            nanosleep(&tick, NULL);
        }
    }
    fuzz_alarm.chain.sa_sigaction(sig, info, context);
}

/* Wrap libFuzzer's SIGALRM handler, once it exists.  Called before each
 * input; the first call after libFuzzer's startup sees the handler. */
static void fuzz_alarm_wrap(void)
{
    if (fuzz_alarm.wrapped)
        return;
    fuzz_alarm.wrapped = 1;

    struct sigaction current;
    if (sigaction(SIGALRM, NULL, &current) != 0 ||
        !(current.sa_flags & SA_SIGINFO) || current.sa_sigaction == NULL)
        return;  /* no alarm: AFL++'s driver, -timeout=0, tests */

    struct sigaction dump;
    memset(&dump, 0, sizeof dump);
    dump.sa_sigaction = fuzz_dump_handler;
    dump.sa_flags = SA_SIGINFO;
    sigemptyset(&dump.sa_mask);
    if (sigaction(FUZZ_DUMP_SIGNAL, &dump, NULL) != 0)
        return;

    fuzz_alarm.chain = current;
    struct sigaction wrapper = current;
    wrapper.sa_sigaction = fuzz_alarm_handler;
    if (sigaction(SIGALRM, &wrapper, NULL) != 0)
        sigaction(FUZZ_DUMP_SIGNAL, &(struct sigaction){ .sa_handler = SIG_DFL }, NULL);
}

static void *fuzz_r_thread_main(void *unused)
{
    (void)unused;
    /* The frame address rather than a local's: under ASAN an address-taken
     * local may sit on the fake stack, nowhere near this thread's stack.
     * R_CStackStart matters only once R is initialized; fuzz_init_r()
     * sets it again after Rf_initialize_R has overwritten it. */
    fuzz_r_thread.stack_top = (uintptr_t)__builtin_frame_address(0);
    R_CStackStart = fuzz_r_thread.stack_top;

    /* libFuzzer's -timeout alarm is acted on only by the thread running
     * its loop (the main thread); delivered here it would be ignored and
     * the input would run on.  Block it so the kernel cannot pick this
     * thread; fuzz_alarm_handler below gets this thread's stack into the
     * timeout report instead. */
    sigset_t alarm;
    sigemptyset(&alarm);
    sigaddset(&alarm, SIGALRM);
    pthread_sigmask(SIG_BLOCK, &alarm, NULL);

    pthread_mutex_lock(&fuzz_r_thread.mutex);
    for (;;) {
        while (fuzz_r_thread.job == NULL)
            pthread_cond_wait(&fuzz_r_thread.cond, &fuzz_r_thread.mutex);
        fuzz_job_t *job = fuzz_r_thread.job;
        pthread_mutex_unlock(&fuzz_r_thread.mutex);

        clock_gettime(CLOCK_REALTIME, &fuzz_alarm.started);
        atomic_store(&fuzz_alarm.running, 1);
        job->fn(job->arg);
        atomic_store(&fuzz_alarm.running, 0);

        pthread_mutex_lock(&fuzz_r_thread.mutex);
        fuzz_r_thread.job = NULL;
        pthread_cond_broadcast(&fuzz_r_thread.cond);
    }
    return NULL;
}

static int fuzz_on_r_thread(void)
{
    return fuzz_r_thread.started &&
           pthread_equal(pthread_self(), fuzz_r_thread.thread);
}

/* Child side of fork: only the forking thread survives, so the R thread
 * is gone, and if it was the one waiting in pthread_cond_wait the
 * condition variable still counts it.  Nothing holds the mutex during a
 * fork from either side of the handoff, so resetting both is safe;
 * pthread_cond_destroy would wait for the phantom waiter instead. */
static void fuzz_r_thread_forget(void)
{
    fuzz_r_thread.started = 0;
    fuzz_r_thread.job = NULL;
    fuzz_r_thread.mutex = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
    fuzz_r_thread.cond = (pthread_cond_t)PTHREAD_COND_INITIALIZER;
}

/* Run fn(arg) on the R thread and wait for it to return, starting the
 * thread on first use.  From the R thread itself this is a plain call. */
static void fuzz_run_on_r_thread(void (*fn)(void *), void *arg)
{
    if (!fuzz_r_thread.started) {
        static int atfork_registered = 0;
        if (!atfork_registered) {
            if (pthread_atfork(NULL, NULL, fuzz_r_thread_forget) != 0) {
                fprintf(stderr, "fuzz: cannot register the fork handler\n");
                abort();
            }
            atfork_registered = 1;
        }

        pthread_attr_t attr;
        if (pthread_attr_init(&attr) != 0 ||
            pthread_attr_setstacksize(&attr, FUZZ_R_STACK_SIZE) != 0 ||
            pthread_create(&fuzz_r_thread.thread, &attr,
                           fuzz_r_thread_main, NULL) != 0) {
            fprintf(stderr, "fuzz: cannot start the R thread\n");
            abort();
        }
        pthread_attr_destroy(&attr);
        fuzz_r_thread.started = 1;
    }

    if (fuzz_on_r_thread()) {
        fn(arg);
        return;
    }

    fuzz_job_t job = { fn, arg };
    if (atomic_fetch_add(&fuzz_alarm.input, 1) + 1 == 0)
        atomic_fetch_add(&fuzz_alarm.input, 1);  /* wrapped past 0, which is none */

    pthread_mutex_lock(&fuzz_r_thread.mutex);
    fuzz_r_thread.job = &job;
    pthread_cond_broadcast(&fuzz_r_thread.cond);
    while (fuzz_r_thread.job != NULL)
        pthread_cond_wait(&fuzz_r_thread.cond, &fuzz_r_thread.mutex);
    pthread_mutex_unlock(&fuzz_r_thread.mutex);

    /* Idle again: ticks count, and libFuzzer's clock for the next input
     * starts after this. */
    atomic_store(&fuzz_alarm.finishing, 0);
    clock_gettime(CLOCK_REALTIME, &fuzz_alarm.armed);
}

/*
 * Initialize R for fuzzing.  Call once from fuzz_target_init.
 *
 * Performs:
 *   1. Set R_HOME from binary location
 *   2. Cap the vector heap (must precede R's startup, which reads it)
 *   3. Initialize embedded R, without R's signal handlers
 *   4. Point R's C stack check at the R thread's stack
 *   5. Suppress warnings
 */
static void fuzz_init_r(void)
{
    if (!fuzz_on_r_thread()) {
        fprintf(stderr, "fuzz_init_r: must run on the R thread "
                        "(define fuzz_target_init, not LLVMFuzzerInitialize)\n");
        abort();
    }

    fuzz_set_r_home();
    fuzz_set_vsize_limit();

    /* GC consistency failures ("untraced old-to-new reference", a node
     * with a bad type) are memory corruption, not input errors.  R's
     * default is to report and carry on; this makes gc_error() fatal
     * (through R_Suicide, which instrumentation/0004 turns into abort)
     * so they surface as crashes at the collection that found them. */
    if (getenv("_R_GC_FAIL_ON_ERROR_") == NULL)
        setenv("_R_GC_FAIL_ON_ERROR_", "yes", 1);

    /* R's SIGSEGV/SIGILL/etc. handlers enter an interactive recovery
     * prompt instead of crashing, which would hang the fuzzer.  Telling
     * R not to install them (rather than resetting to SIG_DFL after
     * init) keeps the sanitizers' own handlers in place, so wild-pointer
     * faults still get full ASAN reports and clean deduplication. */
    R_SignalHandlers = 0;

    /* The two halves of Rf_initEmbeddedR, with the C stack check fixed
     * up in between.  On Linux Rf_initialize_R takes R_CStackStart from
     * __libc_stack_end, the main thread's stack, so from this thread
     * every R_CheckStack() while setup_Rmainloop loads base would see
     * terabytes of usage and R would abort ("unable to initialize the
     * JIT").  macOS never sets it when embedded, which hides this
     * locally.  Switch the check off for startup, then measure against
     * this thread: R_CheckStack() fires as an ordinary R error at
     * FUZZ_R_CSTACK_LIMIT (see there for why it is not the whole stack).
     * setup_Rmainloop itself would turn any limit above 100 MB into
     * "unlimited", hence setting it after. */
    char *r_argv[] = {"R", "--vanilla", "--no-echo", "--no-restore"};
    int r_argc = sizeof(r_argv) / sizeof(r_argv[0]);
    Rf_initialize_R(r_argc, r_argv);
    R_CStackStart = fuzz_r_thread.stack_top;
    R_CStackLimit = (uintptr_t)-1;
    R_Interactive = TRUE;   /* as Rf_initEmbeddedR */
    setup_Rmainloop();
    R_CStackLimit = FUZZ_R_CSTACK_LIMIT;

    fuzz_suppress_warnings();
}

/*
 * Helper for protected evaluation via R_ToplevelExec.
 *
 * R API calls that touch R objects can longjmp on error.  Without a
 * top-level context, R's error handler crashes.  Wrapping calls in
 * R_ToplevelExec catches the longjmp cleanly.
 */
typedef struct {
    SEXP call;
    SEXP env;
} fuzz_eval_data_t;

static void fuzz_do_eval(void *data)
{
    fuzz_eval_data_t *ed = (fuzz_eval_data_t *)data;
    fuzz_label_enter(ed->call);
    Rf_eval(ed->call, ed->env);
}

/* Evaluate malformed-input-heavy targets without printing each expected
 * R error. R_tryEvalSilent installs its own top-level error context.
 * FUZZ_PRINT_ERRORS prints them instead, for scripts/check-wrappers.sh. */
static void fuzz_eval_silent(SEXP call, SEXP env)
{
    int error = 0;
    fuzz_label_enter(call);
#ifdef FUZZ_PRINT_ERRORS
    R_tryEval(call, env, &error);
#else
    R_tryEvalSilent(call, env, &error);
#endif
}

/*
 * Stage per-iteration inputs under a toplevel context.
 *
 * Rf_mkChar and Rf_allocVector can themselves signal the vector-limit
 * error.  Outside a toplevel context that error longjmps into a stack
 * frame that returned during Rf_initEmbeddedR -- undefined behaviour --
 * so input staging must be wrapped just like evaluation.  Both helpers
 * return FALSE when the allocation failed; skip the iteration then.
 */
typedef struct {
    SEXP vec;
    const char *str;
} fuzz_string_data_t;

static void fuzz_do_set_string(void *data)
{
    fuzz_string_data_t *sd = (fuzz_string_data_t *)data;
    SET_STRING_ELT(sd->vec, 0, Rf_mkChar(sd->str));
}

static Rboolean fuzz_set_string(SEXP vec, const char *str)
{
    fuzz_string_data_t sd = { vec, str };
    return R_ToplevelExec(fuzz_do_set_string, &sd);
}

/*
 * Parse and evaluate one R function literal, once, at initialization.
 *
 * Harnesses whose calls need named arguments, on.exit(close(con)) or a
 * few R-level steps around the entry point express each slot as an R
 * closure and call it with Rf_lang*; that keeps the C side free of
 * argument plumbing.  The source is harness-authored (never fuzz
 * input), so a parse or evaluation failure is a harness bug: abort.
 *
 * The closure is created in the global environment so its body sees
 * the attached packages.  Created in base it would not: base's enclosure
 * is the empty environment, so every call to a grDevices, utils or
 * stats function fails with "could not find function", silently under
 * fuzz_eval_silent.  scripts/check-wrappers.sh checks for that.
 */
static SEXP fuzz_make_wrapper(const char *source)
{
    ParseStatus status;
    SEXP text, parsed, wrapper;
    Rf_protect(text = Rf_mkString(source));
    Rf_protect(parsed = R_ParseVector(text, -1, &status, R_NilValue));
    if (status != PARSE_OK || XLENGTH(parsed) != 1)
        abort();

    wrapper = Rf_eval(VECTOR_ELT(parsed, 0), R_GlobalEnv);
    Rf_unprotect(2);
    return wrapper;
}

/*
 * fuzz_set_string with an explicit encoding mark.
 *
 * R does not validate the mark (Encoding<- lets users set it on any
 * bytes), so handing the same payload over as UTF-8 or latin1 reaches
 * the multibyte branches and their handling of invalid sequences
 * without touching the process locale.
 */
typedef struct {
    SEXP vec;
    const char *str;
    cetype_t ce;
} fuzz_ce_string_data_t;

static void fuzz_do_set_string_ce(void *data)
{
    fuzz_ce_string_data_t *sd = (fuzz_ce_string_data_t *)data;
    SET_STRING_ELT(sd->vec, 0, Rf_mkCharCE(sd->str, sd->ce));
}

static Rboolean fuzz_set_string_ce(SEXP vec, const char *str, cetype_t ce)
{
    fuzz_ce_string_data_t sd = { vec, str, ce };
    return R_ToplevelExec(fuzz_do_set_string_ce, &sd);
}

typedef struct {
    SEXP call;
    const uint8_t *data;
    size_t size;
} fuzz_raw_data_t;

static void fuzz_do_set_raw(void *data)
{
    fuzz_raw_data_t *rd = (fuzz_raw_data_t *)data;

    /* The raw vector is reachable from the (protected) call as soon as
     * SETCADR runs, and nothing allocates before the memcpy completes,
     * so no extra protection is needed. */
    SEXP raw = Rf_allocVector(RAWSXP, (R_xlen_t)rd->size);
    SETCADR(rd->call, raw);
    memcpy(RAW(raw), rd->data, rd->size);
}

static Rboolean fuzz_set_raw_arg(SEXP call, const uint8_t *data, size_t size)
{
    fuzz_raw_data_t rd = { call, data, size };
    return R_ToplevelExec(fuzz_do_set_raw, &rd);
}

/*
 * Stage the input in a scratch file.
 *
 * Some R entry points only take a path (load() of a pre-1.4 save file,
 * unzip(), file(encoding=)), so those targets rewrite one per-process
 * file each iteration instead of handing R a raw vector.  The file lives
 * in the system temp directory, which OSS-Fuzz runners allow writes to,
 * and is created once in fuzz_target_init so fuzzing never pays a
 * mkstemp per input.  Returns a malloc'd path, or NULL on failure.
 */
static char *fuzz_scratch_file(const char *name)
{
    const char *tmpdir = getenv("TMPDIR");
    if (tmpdir == NULL || *tmpdir == '\0')
        tmpdir = "/tmp";

    char *path = malloc(PATH_MAX);
    if (path == NULL)
        return NULL;
    snprintf(path, PATH_MAX, "%s/fuzz-%s-XXXXXX", tmpdir, name);

    int fd = mkstemp(path);
    if (fd < 0) {
        free(path);
        return NULL;
    }
    close(fd);
    return path;
}

/* Replace the scratch file's contents.  Returns FALSE on any I/O error so
 * the iteration can be skipped rather than fuzzing a stale file. */
static Rboolean fuzz_write_scratch(const char *path, const uint8_t *data,
                                   size_t size)
{
    FILE *fp = fopen(path, "wb");
    if (fp == NULL)
        return FALSE;

    size_t written = size > 0 ? fwrite(data, 1, size, fp) : 0;
    int rc = fclose(fp);
    return written == size && rc == 0;
}

/*
 * Guard against TRE's bounded-repeat blowup.
 *
 * TRE compiles bounded repeats by duplicating the pattern AST, so nested
 * counted repeats multiply: a 36-byte pattern like
 * (?:a{2,101,})(?:a{2,101,}){100}{100} expands to ~10^8 nodes and >8GB of
 * allocations at compile time.  Those allocations are malloc, not R's
 * vector heap, so R_MAX_VSIZE cannot bound them; reject the pattern
 * before it reaches R instead.
 *
 * The product of all repeat bounds is a deliberate over-estimate --
 * sequential (non-nested) repeats add rather than multiply -- trading a
 * little coverage of repeat-heavy patterns for a hard bound on compile
 * cost.
 */
#define FUZZ_MAX_REPEAT_PRODUCT 1000000.0

static int fuzz_repeat_product_excessive(const char *pattern)
{
    double product = 1.0;

    for (const char *p = pattern; *p != '\0'; p++) {
        if (*p != '{')
            continue;

        /* The largest number inside the braces bounds this repeat. */
        unsigned long bound = 0, cur = 0;
        int counted = 0;
        const char *q = p + 1;
        for (; *q != '\0' && *q != '}'; q++) {
            if (*q >= '0' && *q <= '9') {
                cur = cur * 10 + (unsigned long)(*q - '0');
                if (cur > 10000000)
                    cur = 10000000;  /* saturate; already over any budget */
                counted = 1;
            } else if (*q == ',') {
                if (cur > bound)
                    bound = cur;
                cur = 0;
            } else {
                counted = 0;  /* not a counted repeat, e.g. "{a}" */
                break;
            }
        }
        if (!counted || *q != '}')
            continue;

        if (cur > bound)
            bound = cur;
        if (bound > 1)
            product *= (double)bound;
        if (product > FUZZ_MAX_REPEAT_PRODUCT)
            return 1;

        p = q;
    }

    return 0;
}

/*
 * Lower PCRE2's match limit for a fuzzed perl = TRUE pattern.
 *
 * PCRE2 gives up on a match after 10 million backtracking steps, and R
 * keeps that default.  A step is not a unit of time: each one copies the
 * offsets of every capture group, so with 5436 groups the limit took
 * 15 s to reach, per subject, in release R (oss-fuzz testcase
 * 6692299724357632, 18 KB of "v()()d").  And the steps are counted from
 * zero for each position of the subject a match is tried from, so the
 * limit bounds one attempt, not the call.
 *
 * R has no setting for the limit, but a pattern can lower it with a
 * leading (*LIMIT_MATCH=n), so the harness puts one in front, with n
 * such that starts attempts of n steps each stay within FUZZ_PCRE_WORK;
 * R then warns "match limit exceeded" as it does at the default.  The
 * unit of work is one group's offsets copied, and a step costs
 * FUZZ_PCRE_STEP of them besides: under ASAN, 1e7 steps took 0.11 s
 * with no group and 1.5e6 steps took 0.94 s with 1000.  Every "(" is
 * counted as a group, which can only lower the limit.  The last such
 * setting in a pattern is the one PCRE2 uses, so a pattern that brings
 * its own is refused.
 *
 * starts is the number of positions the call's subjects have between
 * them.  What one step compares, a literal run or a back reference, is
 * as long as the subject allows: a harness that also takes the subject
 * from the input has to bound its length.
 *
 * Returns 0 for a refused pattern, or one that does not fit in out.
 */
#define FUZZ_PCRE_WORK 5e8
#define FUZZ_PCRE_STEP 14
#define FUZZ_PCRE_MAX_LIMIT 100000
#define FUZZ_PCRE_PREFIX_MAX sizeof("(*LIMIT_MATCH=100000)")

static int fuzz_pcre_limit(char *out, size_t out_size, const char *pattern, size_t starts)
{
    if (strstr(pattern, "(*LIMIT_MATCH=") != NULL)
        return 0;

    size_t groups = 0;
    for (const char *p = pattern; *p != '\0'; p++)
        groups += *p == '(';

    double limit = FUZZ_PCRE_WORK / ((double)starts * (double)(groups + FUZZ_PCRE_STEP));
    if (limit > FUZZ_PCRE_MAX_LIMIT)
        limit = FUZZ_PCRE_MAX_LIMIT;
    if (limit < 1)
        limit = 1;

    int n = snprintf(out, out_size, "(*LIMIT_MATCH=%d)%s", (int)limit, pattern);
    return n >= 0 && (size_t)n < out_size;
}

/*
 * libFuzzer entry points.
 *
 * A harness defines fuzz_target_init and fuzz_target_run with the
 * LLVMFuzzerInitialize / LLVMFuzzerTestOneInput signatures; these run
 * them on the R thread, one condition-variable handoff each way per input.
 */
int fuzz_target_init(int *argc, char ***argv);
int fuzz_target_run(const uint8_t *data, size_t size);

typedef struct {
    int *argc;
    char ***argv;
    int result;
} fuzz_init_job_t;

static void fuzz_do_target_init(void *data)
{
    fuzz_init_job_t *job = data;
    job->result = fuzz_target_init(job->argc, job->argv);
}

typedef struct {
    const uint8_t *data;
    size_t size;
    int result;
} fuzz_run_job_t;

static void fuzz_do_target_run(void *data)
{
    fuzz_run_job_t *job = data;
    atomic_store(&fuzz_label_current, -1);
    job->result = fuzz_target_run(job->data, job->size);
    atomic_store(&fuzz_label_current, -1);
}

#ifdef FUZZ_ENGINE_LIBFUZZER
/*
 * Split the libFuzzer sessions on entropic exec-time scaling (README.md,
 * "Engine options").  Not `random(0, 1)` in the .options files: ClusterFuzz
 * expands it, but OSS-Fuzz's build check pastes option values into
 * `bash -c` unquoted, the parentheses are a syntax error, and every target
 * counts as broken.  libFuzzer parses its flags only after
 * LLVMFuzzerInitialize returns, so the flag is appended to argv here.  One
 * already on the command line wins; that also keeps a fork-mode parent's
 * choice in its children, which inherit its flags.
 */
#define FUZZ_EXEC_TIME_FLAG "-entropic_scale_per_exec_time="

/* Static so LeakSanitizer counts the array as reachable. */
static char **fuzz_split_argv;

static void fuzz_split_exec_time_scaling(int *argc, char ***argv)
{
    for (int i = 1; i < *argc; i++) {
        if (strncmp((*argv)[i], FUZZ_EXEC_TIME_FLAG,
                    strlen(FUZZ_EXEC_TIME_FLAG)) == 0)
            return;
    }

    /* Not rand(): unseeded, it gives every session the same answer. */
    unsigned char coin;
    FILE *urandom = fopen("/dev/urandom", "rb");
    if (urandom == NULL || fread(&coin, 1, 1, urandom) != 1)
        coin = (unsigned char)getpid();
    if (urandom != NULL)
        fclose(urandom);

    fuzz_split_argv = malloc((*argc + 2) * sizeof(char *));
    if (fuzz_split_argv == NULL)
        return;
    memcpy(fuzz_split_argv, *argv, *argc * sizeof(char *));
    fuzz_split_argv[*argc] = (coin & 1) ? FUZZ_EXEC_TIME_FLAG "1"
                                        : FUZZ_EXEC_TIME_FLAG "0";
    fuzz_split_argv[*argc + 1] = NULL;

    fprintf(stderr, "fuzz: this session runs with %s\n",
            fuzz_split_argv[*argc]);
    *argv = fuzz_split_argv;
    (*argc)++;
}
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
#ifdef FUZZ_ENGINE_LIBFUZZER
    fuzz_split_exec_time_scaling(argc, argv);
#endif

    /* libFuzzer parses this itself; the alarm wrapper needs the value. */
    for (int i = 1; i < *argc; i++) {
        const char *arg = (*argv)[i];
        if (strncmp(arg, "-timeout=", 9) == 0)
            fuzz_alarm.timeout = atoi(arg + 9);
    }

    fuzz_init_job_t job = { argc, argv, 0 };
    fuzz_run_on_r_thread(fuzz_do_target_init, &job);
    return job.result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_alarm_wrap();

    fuzz_run_job_t job = { data, size, 0 };
    fuzz_run_on_r_thread(fuzz_do_target_run, &job);
    return job.result;
}

#endif /* FUZZ_COMMON_H */
