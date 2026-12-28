# r-oss-fuzz

Fuzz harnesses and build logic for the [R programming language](https://www.r-project.org/),
maintained for continuous fuzzing on [OSS-Fuzz](https://github.com/google/oss-fuzz).

The OSS-Fuzz project `r` is intentionally thin: its `Dockerfile` checks out
the R source and clones this repository, then its `build.sh` delegates to
[`ossfuzz.sh`](./ossfuzz.sh) here. Keeping the harnesses in this repo lets
them be developed and updated on their own cadence — via ordinary git
pull requests — independently of both R (whose canonical source is SVN)
and the `google/oss-fuzz` monorepo.

Keeping it thin is a deliberate policy, not just a starting point: changes to
the upstream project definition are proposed only when absolutely necessary.
Anything that can live here (build steps, dependencies built from source,
harnesses, carried patches) lives here, so that the upstream footprint stays
at the checkout of R, the clone of this repository, and the apt list.

## Layout

```
harnesses/        <name>.c targets + shared common.h
dictionaries/     <name>.dict   (libFuzzer dictionaries)
options/          <name>.options (libFuzzer per-target options)
seeds/<name>/     static seed corpus files for that target
patches/          fixes for R defects not yet in trunk, applied to the R source
features/         unmerged upstream proposals carried for speed (C byte-code compiler)
instrumentation/  fuzzing-only changes to R (poll intervals, poisoning, aborts)
ossfuzz.sh        the build script OSS-Fuzz runs
docs/             notes for a target that needs more than its header comment
tests/, scripts/  standalone checks of a harness's boundaries (tests/eval.c),
                  of the datetime target's locale switching
                  (tests/datetime.c) and of common.h's timeout diagnostics
                  (tests/timeout.c), built and run by scripts/check-*.sh
                  against a local R;
                  scripts/check-wrappers.sh runs every target's seeds with
                  R's errors shown and fails on a call to a function R
                  cannot find (a slot that can never succeed);
                  scripts/build-local-macos.sh links one harness against a
                  local static ASAN R (see "Building natively on macOS");
                  scripts/ossfuzz-status.py summarizes the targets' recent
                  OSS-Fuzz sessions and the open testcases (needs an
                  oss-fuzz.com session cookie, see its header);
                  scripts/sync-compiler.sh regenerates features/0001
                  from its upstream pull request;
                  scripts/check-carries.py compares each patches/ entry
                  with the upstream pull request it cites
.clusterfuzzlite/ ClusterFuzzLite build definition (fuzzing from this repo's CI)
docker/base/      base image holding a prebuilt, instrumented R
```

## Fuzz targets

| Target         | Exercises                                              |
|----------------|--------------------------------------------------------|
| `agrep` \*     | `agrep` / `agrepl` — TRE approximate (edit-distance) matching |
| `character`    | character widths, substrings, quoting, names, and raw conversion |
| `coerce`       | string→type conversion (`as.numeric`, `as.complex`, `as.logical`, `type.convert`) |
| `colors`       | `col2rgb` / `palette` / `rgb` / `hsv` / `hcl` / `gray` — colour-string parsing and numeric colour construction (grDevices `colors.c`) |
| `compress`     | `memCompress`, writes through `gzfile` / `bzfile` / `xzfile` / `zstdfile` / `gzcon`, and lazy-load database records, each as a round trip that must return the payload unchanged — the write side of `connections.c` and the bundled libdeflate and zstd compressors |
| `connections`  | `file(encoding=)`, `gzfile`/`bzfile`/`xzfile`/`zstdfile`, `gzcon`, `rawConnection` — the connection layer's readers and re-encoding (`connections.c`) |
| `datetime`     | `strptime` / `as.Date` / `as.POSIXct` / `as.POSIXlt` (`Rstrptime.h`, `datetime.c`) |
| `dcf`          | `read.dcf()` — DESCRIPTION and PACKAGES metadata parsing |
| `decompress`   | `memDecompress` — R's gzip/bzip2/xz wrapper layer      |
| `encoding`     | `iconv()` — conversion among UTF, legacy, and native encodings |
| `eval`         | evaluation of R source over an allowlist of primitives, byte-compiled first as a session's code would be — closures, promises, scoping, control flow, vector indexing and arithmetic, attributes and S3 dispatch to the input's own methods, and about 115 base closures behind shims with arguments of the input's choosing: sorting, hashing, strings, matrices (`eval.c` including `bcEval`, `envir.c`, `subset.c`, `subassign.c`, `arithmetic.c`, `attrib.c`, `objects.c`, and `sort.c`, `unique.c`, `character.c`, `bind.c`, `array.c` from a second side); see [`docs/eval.md`](./docs/eval.md) |
| `format`       | `format` / `formatC` / `prettyNum` / `print` — number and string formatting (`format.c`, `paste.c`, `print*.c`) |
| `formula`      | `terms` / `update.formula` / `model.frame` / `model.matrix` and `D` / `deriv` — formula expansion, contrasts and symbolic differentiation (stats `model.c`, `deriv.c`) |
| `graphics`     | base graphics on the `pdf`, `postscript` and `pictex` devices — points, lines, polygons, axes, images, contours, `persp`, X-splines, `par` and `layout` at fuzzed coordinates (graphics `plot.c`, `graphics.c`, `par.c`, `plot3d.c`, `engine.c`, grDevices `devPS.c`) |
| `grep`         | the PCRE2 regex engine (`perl = TRUE`) through every `grep.c` entry point, plus `grepRaw()` |
| `htest`        | exact tests — `fisher.test` on r x c tables, `mantelhaen.test`, `loglin`, `psmirnov` / `ks.test`, `ansari.test`, Kendall and Spearman `cor.test`, `r2dtable` (stats `fexact.c`, `d2x2xk.c`, `loglin.c`, `ks.c`, `ansari.c`, `kendall.c`, `prho.c`, `rcont.c`) |
| `io`           | `readBin()` / `writeBin()` — typed binary I/O over raw vectors |
| `latex`        | `tools::parseLatex()` with `deparseLatex()` and `latexToUtf8()` — the LaTeX parser behind `bibentry` formatting (`gramLatex.y`) |
| `load`         | `load()` of `.RData` files — `loadFromConn2` and `RestoreToEnv` over a compressed or plain file (the deserializer is shared with `unserialize`; the formats before version 2 are defunct since r91114) |
| `nmath`        | the `d`/`p`/`q` functions of every distribution and the special functions (gamma, beta, `psigamma`, `choose`, Bessel) on raw doubles — convergence and work-array sizing in `src/nmath` |
| `optim`        | `optim` (every method), `optimHess`, `nlm`, `nlminb`, `optimize`, `uniroot` and `integrate`, with objectives that misbehave — the optimizers and quadrature in `src/appl` (`lbfgsb.c`, `uncmin.c`, `optim.c`, `integrate.c`) and stats (`optimize.c`, `port.c`) |
| `parse`        | `R_ParseVector` — the lexer/parser                     |
| `plotmath`     | text in graphics — plotmath expressions, the Hershey vector fonts, string metrics, and the devices' re-encoding of strings into a font's encoding (`plotmath.c`, `g_cntrlify.c`, `engine.c`, grDevices `devPS.c`) |
| `rd`           | `tools::parse_Rd()` — R documentation markup parsing  |
| `readtable`    | `read.table` / `read.csv` / `count.fields` / `write.table` — the header pre-reader, field counter and quoting writer in utils `io.c` that `scan` never reaches |
| `scan`         | `scan()` — the delimited-text parser (`scan.c`)        |
| `sockets`      | socket connections as a state machine over the loopback interface — `socketConnection` / `serverSocket` / `socketAccept` / `socketSelect` / `socketTimeout`, and reads and writes on sockets that were never opened, were refused, are connected, or have lost their peer (`sockconn.c`, `Rsock.c`, `connections.c`) |
| `sort`         | `sort` / `order` / `rank` / `unique` / `match` — radix, shell and hash-based ordering (`sort.c`, `radixsort.c`, `unique.c`) |
| `sprintf`      | `sprintf()` — C-style format-string parsing and dispatch |
| `unserialize`  | `unserialize()` / `readRDS` — the deserializer (security-critical) |
| `zip`          | `unzip()` / `unz()` — the bundled minizip (`dounzip.c`)  |

Targets marked \* are held back from OSS-Fuzz, and are only fuzzed by a
manual run of the (otherwise disabled) ClusterFuzzLite batch workflow, see
below. OSS-Fuzz findings land in a public
tracker with a 90-day disclosure clock, so each target is promoted
deliberately. Regex targets would mostly surface bugs in the bundled TRE
engine — whose upstream is dormant, so every fix must be hand-patched into R.

For the same reason no harness drives TRE at all: every regex call in the
harnesses passes `perl = TRUE` (or `fixed = TRUE` where there is no `perl`
argument, as in `grepRaw()`), so the PCRE2 engine is what gets fuzzed. TRE's
known problems — bounded-repeat expansion at compile time and exponential
backtracking once a back-reference is present — are not findings this
project pursues. Its internal assertions are: R turns a failed one into an R
error, which a harness would discard like any rejected input, so
`instrumentation/0009` makes it abort. `agrep` is TRE-only, which is why it
stays deferred; `grep` never reaches TRE and runs on OSS-Fuzz.
`ossfuzz.sh` implements the split via `DEFERRED_TARGETS`; promoting a target
to OSS-Fuzz means removing its name from that default list.

All targets embed R via `Rf_initEmbeddedR` and share the setup in
`harnesses/common.h` (suppress R's signal handlers via `R_SignalHandlers = 0`
so the sanitizers' own handlers stay in place and traps crash cleanly,
suppress warnings, and wrap each call in `R_ToplevelExec` to catch R's
longjmp-on-error).

R runs on a dedicated thread with a 1 GiB stack rather than on the
process's main thread. Several of R's recursive C walkers (`c(recursive =
TRUE)`, `as.character()` of a list, and the coerce, duplicate and identical
walkers) never call `R_CheckStack()`, so a list some tens of thousands deep
overflows the 8 MiB main-thread stack; plain R reports "segfault from C
stack overflow" and recovers, long-standing behaviour rather than a defect
to report, but under ASAN it is a crash every target walking a nested
value would keep finding. `common.h` defines the libFuzzer entry points
and forwards them to the harness's `fuzz_target_init` / `fuzz_target_run`
on that thread, with R's C stack check re-pointed at it. That check stops
at 48 MiB, not at the end of the stack: ASAN does not unpoison the frames
an R error abandons beyond 64 MiB, and their stale redzones would turn the
next stack access after the error into a false stack-buffer-overflow. The
walkers that never check still have the whole stack. The thread does
not survive a fork, and AFL++'s driver forks its forkserver after
`LLVMFuzzerInitialize`, so an atfork handler forgets it in the child and
the next input starts a fresh one. The one walker
whose cost, not just its depth, grows with nesting is `deparse` (its
output is quadratic in the depth), which `instrumentation/0005` makes
poll so the `eval` target's budget can end it.

Targets whose R entry point only takes a path (`load`, `zip`, `connections`,
`compress`) stage each input in one per-process scratch file under the temp directory
(`fuzz_scratch_file` / `fuzz_write_scratch` in `common.h`) rather than
passing a raw vector.

The harnesses also cap R's vector heap by defaulting `R_MAX_VSIZE=1Gb`
(lower for `eval`, `load` and `unserialize`), so a crafted length field cannot
allocate the whole machine. To reproduce a harness finding under plain `R`/`Rscript`,
export the same value first — R is otherwise uncapped on Linux, and any
behaviour that depends on the "vector memory limit reached" error path
will not reproduce without it.

The R bundled into the fuzzer output has no `internet` module where R
looks for it (`ossfuzz.sh` moves `modules/internet.so` aside after staging
`R_HOME`). Every network entry point -- `url()`, `download.file()`,
`socketConnection()`, `curlGetHeaders()`, the internal HTTP server --
loads that module on first use, so all of them fail with an ordinary R
error in the fuzzers. This makes sure a wider allowlist or a new target
cannot start generating outbound traffic or DNS-timeout hangs by accident.

The `sockets` target is the one deliberate exception. It loads the module
from where it was moved to, and uses it on the loopback interface only: it
connects to its own listening socket or to port 0, which refuses, and
never resolves a host name. R's server sockets would listen on every
interface, so `instrumentation/0006` binds them to 127.0.0.1, and no other
host can reach the port the target holds while an input runs. R's socket
code also waits in `select()` for up to a connection's timeout, so the
harness creates every connection with `timeout = 0` and only connects or
accepts where the answer is immediate; an operation that could wait would
starve the fuzzer and be reported as a timeout.

## Adding or updating a target

The build is convention-driven — there is no per-target wiring in
`ossfuzz.sh`. To add a target named `<name>`:

1. Add `harnesses/<name>.c`: include `"common.h"` for the shared R setup
   and define `fuzz_target_init` and `fuzz_target_run`, which take the
   `LLVMFuzzerInitialize` / `LLVMFuzzerTestOneInput` signatures (the header
   defines those two and runs the harness's functions on the R thread).
   Once the slot calls are built, and before anything stages input into
   their placeholders, register them with `fuzz_label_calls(calls,
   N_CALLS)`: a timeout report then names the slot that was running and
   prints its call.
2. Optionally add, all keyed on the same `<name>` stem:
   - `dictionaries/<name>.dict`
   - `options/<name>.options`
   - `seeds/<name>/` containing seed input files

`ossfuzz.sh` globs `harnesses/*.c`, builds each, and attaches the matching
dictionary/options/seed-corpus if present. Nothing else to edit. New targets
build everywhere by default; to hold one back from OSS-Fuzz initially, add
its name to `DEFERRED_TARGETS` in `ossfuzz.sh`.

Seed inputs that must be generated by R itself (the `.rds` blobs for
`unserialize` and typed binary streams for `io`) are produced at build time
by `ossfuzz.sh` using the R it just built, and staged into the same
`seeds/<name>/` layout.

## Engine options

Every target's `options/<name>.options` has a `[libfuzzer]` section that
sets `max_len` to the harness's `FUZZ_MAX_INPUT`; a new target should copy
it. Without it libFuzzer grows inputs towards 1 MB, and every mutation past
the harness's limit is an execution that does nothing.

The libFuzzer sessions are also split on `-entropic_scale_per_exec_time`:
at start-up, `LLVMFuzzerInitialize` in `harnesses/common.h` tosses a coin
and appends the flag to argv, so half the sessions run libFuzzer's entropic
schedule unchanged and half scale each input's energy down by how slowly it
runs. The session's log says which (`fuzz: this session runs with ...`),
and the flag given on the command line wins. `ossfuzz.sh` compiles this in
for libFuzzer builds only.

ClusterFuzz has a syntax for this, `random(0, 1)` as an option's value, but
it cannot go in `options/`: OSS-Fuzz's build check (`run_fuzzer`, under
`bad_build_check`) pastes option values into `bash -c` unquoted, the
parentheses are a syntax error, and every target counts as broken. The same
check runs after each OSS-Fuzz build, so this would fail the daily build,
not just CI.

The split exists because libFuzzer, unlike AFL, runs every slow input in
full. AFL++ calibrates a short per-execution timeout and skips inputs past
it; libFuzzer waits out the 25 s `-timeout`, and every session starts by
re-running the whole corpus, slow units included. On the heavy-tailed
targets (parse, connections, io, character, decompress, zip, eval) that cost
libFuzzer 25-50 times AFL's throughput, against 3-6 times on the uniform
ones. Scaling by execution time recovers most of it: locally, connections
ran 9 times faster and reached more coverage, though parse traded some
features for its 1.6 times. The sessions left on the default schedule are
the ones that keep finding performance bugs, which only libFuzzer reports.
Compare a week of `scripts/ossfuzz-status.py --by-day` before and after
before changing the split.

## Carried changes to R

Three directories of patches are applied to the R source before it is
built, by the same loop in `ossfuzz.sh`, in filename order: `patches/`,
then `features/`, then `instrumentation/`.

**`patches/`** carries fixes for defects in R that have not landed in trunk
yet. They exist because fuzzing an R with a known crash is worse than it
sounds: libFuzzer replays the whole stored corpus at start-up, so one
crashing input stops a target from fuzzing at all. Each one is temporary and
is deleted once the fix is in trunk; the CI check below reports a patch that
has become redundant for exactly that reason. Note that merging a fix here
also marks the corresponding OSS-Fuzz finding as verified and starts its
public disclosure clock.

Most patches are copies of an `r-devel/r-svn` pull request, named on the
header's `Upstream status:` line, and the CI check does not notice when the
two drift apart: a pull request revised after review still leaves a patch
that applies. `scripts/check-carries.py` compares each patch with its pull
request's current diff and reports the pull request's state and whether it
still merges (needs `gh`; see its header). A patch that carries less than
its pull request on purpose, beyond the regression test and the NEWS entry,
says so with a `Carried in part:` header line.

**`features/`** carries upstream proposals that have not landed, because
they make fuzzing faster. Each is generated from its pull request by a
script, never edited by hand, and deleted once it lands. Currently one:

| Patch | Does | Upstream | Sync with |
|-------|------|----------|-----------|
| `0001-compiler-native-byte-code-compiler` | R's byte-code compiler in C (`src/main/bccompile.c`), used by `compiler::compile()`, `cmpfun()` and the JIT in place of `cmp.R`, with identical output. The `eval` target compiles every input, and `cmp.R` is R code: in a strict-barrier build without sanitizers, compilation is 97-100% of the time each seed input takes, and the C compiler does it 53x faster. | [r-devel/r-svn#463](https://github.com/r-devel/r-svn/pull/463), R Bugzilla 19297 | `scripts/sync-compiler.sh` |

Run the sync script after the pull request changes (`--check` only reports
whether the patch is behind it), then the patch checks below. If the patch
stops applying, `compiler::compile()` falls back to `cmp.R`, so the targets
keep working, only slower. A crash whose stack is inside carried feature
code is a bug in that proposal, not in R: fix it in the pull request and
re-sync, rather than reporting it to R.

**`instrumentation/`** carries changes that make R easier to fuzz but fix
nothing. They are permanent, never meant for upstream, and may assume the
changes above are in place. Each header says what it is for. Currently:

| Patch | Does |
|-------|------|
| `0001-eval-poll-for-interrupts-more-often` | `eval()` checks for interrupts every 10 evaluations instead of 1000 (byte-code: 128 instead of 1024), so the `eval` target's execution budget, which counts those checks, can stop a loop of heap-sized vector operations; see [`docs/eval.md`](./docs/eval.md) |
| `0002-memory-fill-freed-node-payloads` | under `--enable-strict-barrier`, overwrite the payload of every small node the collector frees with a sentinel byte, so a read through a stale pointer that bypasses the checked accessors fails where it happens rather than seeing the old, plausible contents; R's node heap is its own allocator, invisible to ASAN |
| `0003-memory-abort-on-freed-object-access` | the checked accessors `abort()` on a freed node instead of signalling an R error, which the harnesses would otherwise catch and discard like any rejected input |
| `0004-sys-std-abort-on-fatal-error` | `R_Suicide()` aborts instead of exiting with status 2, so a fatal error gets a stack trace and deduplicates on it; the harnesses also set `_R_GC_FAIL_ON_ERROR_` so GC consistency failures take this path |
| `0005-deparse-poll-for-interrupts` | `deparse` polls for interrupts every 1024 appends to its line buffer (freeing the buffer if the poll unwinds), so the `eval` target's budget can stop `as.character()` of a list nested tens of thousands deep, whose deparse is quadratic in the depth and otherwise runs for minutes; R itself never polls there |
| `0006-sock-listen-on-loopback-only` | R's server sockets bind to 127.0.0.1 instead of every interface, so the listening port the `sockets` target holds while an input runs cannot be reached, or fed input, from another host |
| `0007-bccompile-accept-base-named-frame-as-base` | the C compiler of `features/0001` treats a frame named like base's package frame as base, as `cmp.R` does once the `eval` harness has rebound `isBaseVar`, so loops with a conditional `break` compile to jumps and calls on literals are folded under either compiler; goes when `features/0001` does |
| `0008-memory-thread-check-reset-on-fork` | in a forked child, the first thread to call into R becomes the one strict barrier's thread check accepts, so a child of AFL++'s forkserver can run R on the new thread the harness starts for it; macOS and glibc 2.43 give that thread a new `pthread_t`, which the check would otherwise kill ("Wrong thread calling 'Rf_protect'") |
| `0009-tre-abort-on-failed-assertion` | TRE's `assert()` aborts instead of raising an R error ("assertion ... failed in executing regexp"), which the harnesses would otherwise catch and discard like any rejected input; a failed one is a bug in TRE, which a stock build (where `configure` defines `NDEBUG`) runs straight past. Only the deferred `agrep` target reaches TRE with fuzzed patterns |
| `0010-memory-gc-torture-window` | `R_gc_torture_window()`: GC torture that forces a collection at each of a number of allocations and then ends by itself, which `gctorture()` cannot; the `eval` target runs one input in 64 under such a window to find objects used after a collection they were not protected from; see [`docs/eval.md`](./docs/eval.md) |

Three of these are adapted from the earlier `r-afl` work, which is where
the two memory-safety ones earned their keep.

## R build configuration

`ossfuzz.sh` builds R with `--enable-strict-barrier`, which turns on
strict checking of the generational GC's write barrier. This surfaces C
code that mutates R objects without the proper barrier — a class of
memory-safety bug the sanitizers would otherwise miss.

The [Fuzz Introspector](https://introspector.oss-fuzz.com/project-profile?project=r)
build (`SANITIZER=introspector`) builds R as a static `libR.a`, not
`libR.so`, and links all of it into every harness. Introspector's static
analysis runs as each fuzzer is linked and sees only what is linked in, so
against `libR.so` its report covered the harnesses and none of R. It is
still blind to package code that R `dlopen()`s (`utils`, `grDevices`,
`tools`, ...), and its call graph stops where `eval()` dispatches through
R's table of builtins; past that point only the runtime coverage it
overlays shows what the fuzzers reach.

## System dependencies

Building R needs a handful of system packages (gfortran, pcre2, readline,
lzma, bz2, zlib, curl, subversion, texinfo). Because the runtime image
(`base-runner`) is separate from the build image, `ossfuzz.sh` copies the
Fortran runtime (`libgfortran`, `libquadmath`) next to `libR.so`; the other
libraries R links are already present in `base-runner`. The full apt list
lives in the OSS-Fuzz project `Dockerfile` (`projects/r/Dockerfile` in
`google/oss-fuzz`); adding a library there requires a change in that
repository, so a new dependency is better built from source here.

Two dependencies are built from source this way: `ossfuzz.sh` clones pinned
releases of [libdeflate](https://github.com/ebiggers/libdeflate) and
[zstd](https://github.com/facebook/zstd) and builds static libraries with the
same sanitizer flags as R. R's `configure` uses libdeflate whenever it finds
it, as on CRAN's macOS and Windows builds, and requires libzstd as of R
4.7.0. Static linking means nothing extra has to ship to `base-runner`, the
libraries are instrumented, and the `google/oss-fuzz` Dockerfile stays
unchanged. Bump `LIBDEFLATE_VERSION` or `LIBZSTD_VERSION` in `ossfuzz.sh` to
update them.

## Building locally

With a checkout of [`google/oss-fuzz`](https://github.com/google/oss-fuzz):

```sh
python3 infra/helper.py build_fuzzers r
python3 infra/helper.py check_build r
python3 infra/helper.py run_fuzzer r parse
```

The project `Dockerfile` clones this repository, so pushed changes here are
what get built. To iterate on uncommitted local changes, mount this repo
into the builder in place of the clone.

### Building natively on macOS

That build takes about an hour. For a loop of seconds, build R once as a
static library with ASAN and libFuzzer's coverage instrumentation, then link
one harness at a time against it with `scripts/build-local-macos.sh`. It
needs Homebrew's LLVM (Apple's clang ships no libFuzzer runtime), gfortran,
and the libraries on the script's link line (pcre2, libdeflate, zstd, xz,
gettext).

```sh
# R trunk in src/r-source: an svn export, or a git mirror's `git archive`
# plus an SVNINFO file, which the build needs outside an svn checkout.
# Then apply patches/ and instrumentation/ as the OSS-Fuzz build does:
SRC=$PWD/src WORK=$PWD/work R_PATCH_ONLY=1 bash <this repo>/ossfuzz.sh

mkdir build && cd build
../src/r-source/configure --enable-R-static-lib --enable-strict-barrier \
    --without-x --without-recommended-packages --disable-openmp \
    --with-internal-tzcode --disable-java \
    CC='/opt/homebrew/opt/llvm/bin/clang -fsanitize=address,fuzzer-no-link' \
    CXX='/opt/homebrew/opt/llvm/bin/clang++ -fsanitize=address,fuzzer-no-link' \
    CFLAGS='-g -O1 -fno-omit-frame-pointer' \
    CXXFLAGS='-g -O1 -fno-omit-frame-pointer' \
    CPPFLAGS=-I/opt/homebrew/include LDFLAGS=-L/opt/homebrew/lib \
    FC=/opt/homebrew/bin/gfortran
make -j10
```

Then, from this repository:

```sh
export RB=<that build directory>
scripts/build-local-macos.sh parse        # writes out/parse
cp -R seeds/parse /tmp/parse-corpus       # libFuzzer adds to its first corpus
R_HOME=$RB DYLD_FALLBACK_LIBRARY_PATH=$RB/lib ASAN_OPTIONS=detect_leaks=0 \
    out/parse -max_total_time=300 /tmp/parse-corpus
```

`R_HOME` is needed because `common.h` finds it through `/proc/self/exe`,
which macOS lacks; the library path because package libraries such as
`stats.so` name `libRlapack.dylib` without a directory. Leak detection is
off because LeakSanitizer on macOS reports system allocations the Linux
runners never make (the Quartz default-device probe, libc's `dtoa` cache,
`getpwuid`'s per-thread buffer), and its per-input check stops the run at
the first one. A change under `patches/` or `instrumentation/` means
re-applying it to the source and re-running `make`; a harness change only
needs the script.

### Editor setup

The harnesses need R's headers, which live in an environment-specific
location. Generate a local (git-ignored) `compile_flags.txt` so clangd can
resolve `Rinternals.h` etc.:

```sh
printf -- '-I%s/include\n-DR_NO_REMAP=1\n' "$(R RHOME)" > compile_flags.txt
```

## Continuous integration

Continuous fuzzing happens on OSS-Fuzz, which builds trunk from source daily.
Pull requests are fuzzed by [`cifuzz.yml`](./.github/workflows/cifuzz.yml),
which runs OSS-Fuzz
[CIFuzz](https://google.github.io/oss-fuzz/getting-started/continuous-integration/)
against the real project definition (`projects/r` in `google/oss-fuzz`) with
this repository swapped for the pull request's checkout. That builds R from
source on every run (around an hour on a hosted runner) but tests a pull
request exactly as OSS-Fuzz will build it.

Before the `r` project was accepted upstream, fuzzing ran from this
repository's own CI via
[ClusterFuzzLite](https://google.github.io/clusterfuzzlite/). Those workflows
are kept but **disabled** (manual-only, their triggers commented out in the
files) so they can be revived if needed:

| Workflow | Trigger | Does |
|----------|---------|------|
| [`base-image.yml`](./.github/workflows/base-image.yml)   | weekly + manual, and pushes to `main` touching its inputs; pull requests touching them (build only, no push) | builds the base image (an instrumented R) and pushes it to GHCR |
| [`patches-apply.yml`](./.github/workflows/patches-apply.yml) | pull requests touching `patches/`, `features/` or `instrumentation/`, daily | checks that every patch still applies to R trunk, in order |
| [`cflite-pr.yml`](./.github/workflows/cflite-pr.yml)     | manual (disabled) | builds the harnesses and fuzzes what the change affects |
| [`cflite-batch.yml`](./.github/workflows/cflite-batch.yml) | manual (disabled) | fuzzes every target and grows the stored corpus; the only way the deferred targets get fuzzed |
| [`cflite-prune.yml`](./.github/workflows/cflite-prune.yml) | manual (disabled) | minimises the stored corpus |

Building R takes the better part of an hour, which is far too slow to repeat
per pull request. So `base-image.yml` builds R once into a container image and
the fuzzing workflows only compile the harnesses against it — seconds rather
than an hour. The trade-off is that ClusterFuzzLite fuzzes the R snapshot
baked into that image rather than live trunk; the weekly rebuild bounds the
lag. OSS-Fuzz proper is unaffected and still builds trunk from source daily.

The same [`ossfuzz.sh`](./ossfuzz.sh) drives both, so they cannot drift apart
in how R is configured. Two opt-in variables, both unset under OSS-Fuzz, do
the work: `R_BUILD_ONLY` (build and install R, then stop — used when baking
the base image) and `R_PREBUILT` (skip the R build, use an existing install —
used by [`.clusterfuzzlite/build.sh`](./.clusterfuzzlite/build.sh)).

Two more exist for the checks on `patches/`, `features/` and
`instrumentation/` (see [Carried changes to R](#carried-changes-to-r)):
`R_PATCH_ONLY` stops after applying the patches, and `R_PATCH_STRICT` turns
a patch that does not apply (or has already landed) into a failure rather
than a log line. `patches-apply.yml` uses both on every pull request
touching any of these directories and once a day, since trunk moves daily
and a patch can go stale without anyone touching this repository; the pull-request
runs of `base-image.yml` use the latter to also catch a patch that applies but
does not compile.

A prebuilt R is only valid for the sanitizer and engine it was instrumented
for. Mismatched, the harnesses would still build and run while reporting no
coverage at all from inside R — silent and useless — so the image records what
it was built for and the ClusterFuzzLite build refuses a mismatch. Adding a
second sanitizer therefore means publishing a second base image tag.

Corpora persist through ClusterFuzzLite's GitHub Actions filestore (the
Actions cache), which is subject to size limits and eviction. If the corpus
becomes valuable enough to guarantee, move it to a dedicated storage
repository via the actions' `storage-repo` input.

## License

Distributed under the same terms as R itself: **GPL-2 | GPL-3** (you may
use it under either the GNU General Public License version 2 or version 3).
The full text of GPL-2 is in [`LICENSE`](./LICENSE); GPL-3 is available at
<https://www.gnu.org/licenses/gpl-3.0.html>. The harnesses were adapted
from the earlier `r-afl` work.
