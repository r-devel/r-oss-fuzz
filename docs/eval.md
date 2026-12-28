# The `eval` target

`eval` parses UTF-8 R source and evaluates the expressions in order, in a
fresh environment whose locked parent holds a small allowlist of primitives.
Where `parse` stops at `R_ParseVector`, this target byte-compiles what was
parsed and runs it: the byte-code interpreter (`bcEval` in `eval.c`) with the
AST interpreter behind it, environments and promises (`envir.c`), closures
and argument matching, `[`/`[[`/`$` and their replacement forms (`subset.c`,
`subassign.c`), arithmetic and comparison (`arithmetic.c`, `relop.c`,
`logic.c`), coercion (`coerce.c`) and the `c()`/`list()` builders. Results are
discarded without printing. An ordinary R error ends that input; sanitizer
reports still terminate the process as usual.

## What the input can do

The parent environment contains exactly the primitives listed in
`eval_primitives` in [`harnesses/eval.c`](../harnesses/eval.c): control flow
and `function`, assignment with `<-` and `=`, arithmetic, comparison and
logical operators, `c`, `list`, the three subsetting operators and their
replacement forms, the `is.*`/`as.*` predicates and coercions, a few
elementwise maths functions, `sum`/`prod`/`min`/`max`/`any`/`all`, and
`invisible`. Since 2026-11 it also holds `quote`, `substitute`, `missing`,
`nargs` and `switch`; the attribute accessors `attr`,
`attributes`, `names`, `dim`, `dimnames`, `class`, `oldClass` and `unclass`
with the setters for names, dim, dimnames and levels; `UseMethod`; and
`rep` and `seq_along`. Its parent is `emptyenv()`. The harness checks at
start-up that every binding it imports into that frame really is a
primitive (the frame's one other binding is `.packageName`, a string), because
a base closure bound there would hand the input the base namespace it
closes over, and everything reachable from there. Base closures are bound
one frame down, behind shims; see [Base closures](#base-closures).

Five names are closures standing in for the primitive, bound in a frame of
their own below the allowlist with a shared private enclosure that holds
only what their bodies name, so they add no capability. `:`, `seq_len` and
`seq.int` are length-capped: a compact ALTREP sequence costs nothing to
create at any length, and the reductions without an ALTREP shortcut
(`prod`, or `min`/`max`/`sum` with two arguments) then walk a billion
elements in C with no interrupt check: 8 to 18 seconds under ASAN,
invisible to the budget below and a certain timeout report. `:` refuses
more than a million elements measured from the first element of each
argument, as `:` itself does; `seq_len` and `seq.int` have more argument
forms and are measured on their result, which is free to build. `rep`
allocates its result, so the heap bounds it. `attr<-` and `attributes<-`
refuse the class attribute, and `class<-` and `oldClass<-` are not imported
at all. An object with a class attribute would dispatch every internal
generic in the allowlist (`[`, `+`, `length`, `c`, ...) to the S3 methods
base registers for that class, `[.data.frame` or `Ops.Date` or
`$.DLLInfo`: closures over the base namespace running on input-shaped
data, where a crash on `class(x) <- "DLLInfo"` is the "you asked for it"
report this target is meant not to produce, and which would need their own
look at what they hand back to the input. `UseMethod` dispatches on the
implicit class instead (`matrix`, `integer`, `function`, ...), to methods
the input defines, which is the dispatch code the allowlist is for.

The method sees `.GenericDefEnv`, the top environment of the generic's
enclosure, which here is the allowlist frame itself. Its bindings are
locked, but attributes are not bindings, and the frame's name attribute is
what `topenv()` recognises it by: with the name gone, `topenv()` falls back
to the global environment, and `UseMethod`'s lookup from there reaches
base's own S3 methods (`with.default` evaluates its argument with all of
base in scope). So the two wrappers also refuse environments, the other
setters in the allowlist either reject environments or set only their own
attribute, and the frame carries a locked `.packageName` binding, which
`topenv()` accepts on its own, so recognition never rests on an attribute.
What is left is `levels<-`, which can hang a heap-sized attribute on the
frame that would outlive the input, so the harness puts the frame's
attributes back after every input.

### Base closures

Most of base R's vector code is not behind a primitive but behind a closure
that checks its arguments and calls `.Internal`. Since 2026-12 about 115 of
those are bound as well, listed in `eval_closures`: sorting and searching
(`sort.int`, `order`, `rev`, `which`, `tabulate`, `findInterval`, `diff`),
hashing and sets (`match`, `%in%`, `unique`, `duplicated`, `union`,
`make.unique`), strings and encodings (`nchar`, `substr`, `substring`,
`strtoi`, `toupper`, `intToUtf8`, `utf8ToInt`, `Encoding`, `toString`),
bits (`intToBits`, `packBits`, `bitwAnd`), construction and
coercion (`vector`, `rep_len`, `as.vector`, `unlist`, `identical`), matrices
and arrays (`matrix`, `array`, `t`, `aperm`, `cbind`, `rbind`, `rowSums`,
`diag`, `arrayInd`), and a few numeric ones (`choose`, `beta`,
`factorial`, `polyroot`, `pretty`). Some of that C code a
dedicated target already reaches, with one argument shape each (`sort`,
`character`, `encoding`, `coerce`); some no other target calls at all
(`polyroot`, the matrix and array code, `tabulate`, `findInterval`). Here
the input chooses the type, length and attributes of every argument, and
the result goes on into the rest of the program.

They are base's own closures, with their own argument matching and
defaults, running in the base namespace as they do in a session. The input
gets none of them. Each name is bound to a shim,
`function(...) .call(.leave, .external2(.enter, flags), NAME(...))`,
in the frame the five wrappers are in. The shim's enclosure holds the base
closures under their names, `.Call`, `.External2` and the harness's entry
points under names the input has no binding for, and nothing else; above it
is `emptyenv()`. A shim's body is names only, so one that was somehow taken
apart would give away nothing that can be called. The shim is what keeps
the closure's namespace out of reach on every path through it:

- A base closure that asks for its caller (`parent.frame()`, `match.arg()`)
  gets the shim's frame, which leads to these closures and then to
  nothing: not to the input's environment and not to a namespace.
- A generic is never bound. A closure that calls `UseMethod()` would give
  the method the base namespace as `.GenericDefEnv`, and the input can
  define the method. The default method is bound under the generic's name
  instead (`rev` is `rev.default`, `unique` is `unique.default`), and the
  harness refuses at start-up to bind a closure whose body dispatches.
  Dispatch from inside base's code starts its lookup in base's frames, so
  a function the input names `as.character.default` is never what
  `substring()` calls.
- Entering charges the budget and checks the CPU backstop, so a loop of
  calls that each sort a heap-sized vector ends one call after the
  backstop instead of when the interpreter next polls.
- Leaving refuses a result that is not data (a vector, list, `NULL`, symbol
  or call). This is not hypothetical: `as.vector(x, "function")` makes a
  closure of `x` whose enclosure is the global environment, and the first
  run of the checks below called `system()` through it. A function the
  input passed in can still come back inside a list, where it is the
  input's own.
- Leaving removes a class attribute from the result (`row(m, TRUE)` is a
  factor), for the reason `attr<-` refuses one.

What is left out, beyond the generics: anything that takes a function or
the name of one (`lapply`, `outer`, `Reduce`, `do.call`, `tryCatch`, and
`zapsmall` for its `mFUN` argument), since the function would run with a
base frame as its caller; anything that evaluates, parses, or touches
files, connections, the clock or the random number generator (`rank` and
`max.col` break ties at random); regular expressions, where a pattern of
the input's choosing is a timeout and not a finding, and which `grep`
covers; and functions whose work the size of their arguments does not
bound and which do not poll: the Bessel functions and `psigamma` (linear
in the order, per element), `pmatch` and `charmatch` (every string against
every other), `chartr` (a range expands to millions of table entries).

The functions that make strings are left out for the same reason, and
were in at first: `paste`, `paste0`, `sprintf`, `format`, `formatC`,
`prettyNum`, `encodeString` and `strrep`. What they write follows from
the values of their arguments and not from their size: a width, a repeat
count, a grouping mark between every three digits, a separator between
every two of five hundred arguments. The heap does not bound it either,
because R keeps one copy of equal strings: one `paste()` call whose 4,000
results were the same 500 kB string ran for 8 s, and `strrep("a", 2e9)`
wrote 2 GB outside the heap in 17 s. Guards on each argument that matters
were tried, and review kept finding another product they missed
(separators, numbers that become strings, widths inside a `sprintf`
format, marks); each of these functions needs a model of its own cost,
which is a change of its own. The `format` and `sprintf` targets reach two
of them with one argument shape each. `pmin`, `pmax` and their `.int`
forms are out for a like reason: they are the one family here that
recycles every one of hundreds of operands over the longest, and compares
them as strings if one is a string. 200,000 empty strings against 400
integers ran for 25 s.

Three kinds of call to what is bound have the same problem, and the shim
refuses them on entry. The harness looks at the arguments in the shim's
`...`: an empty one stays empty for the closure to default
(`matrix(x, , 3)`), and every other one is forced before the closure runs.
Base would leave one it does not use unevaluated, the branch `ifelse()`
does not take for instance, so a call can fail here that succeeds in R.

| Refused | Why | Limit |
|---------|-----|-------|
| arguments that come to more than 4,000,000 written out in full: every element, string byte, pairlist cell and attribute with its name, the name of a symbol and the formals and body of a function, a shared part once for every path to it, and one for every object; an environment is one object and is not looked into | `x <- list(x, x)`, forty times, is forty small lists and 2^40 paths, and `unlist()`, `identical()` and every coercion walk the paths; a character vector can hold one 4 MB string a hundred thousand times; an attribute can hold either. The limit is for all the arguments of a call together. Without sharing, the heap holds that much only as bytes, so what is refused is raw vectors or strings of more than 4 MB between them: `identical(raw(2e6), raw(2e6))` is 4,000,002. A number counts one, where deparsing it writes up to twenty bytes: the limit is for the order of magnitude | `FUZZ_EVAL_MAX_STRING_WORK` |
| the longest argument times the number of arguments times the widest string above 4,000,000, where an element of a list is as wide as all of it written out | a string function is linear in its string for every element it is recycled over, and a 4 MB string and a 500,000-element vector both fit in the heap: `substring()` of the one at each of the other's positions is 10^12 bytes. For each element a function reads at most one string from every argument: `substr<-` takes one from `x` and one from `value`. Coercing a list deparses each element into one string | the same |
| a list longer than 1000, or with an element that is not an atomic vector or `NULL`, in `match`, `%in%`, `unique`, `duplicated`, `anyDuplicated` and the set functions | R hashes a list element that is not a vector by type and length alone, so distinct closures, calls or nested lists form one collision chain: `unique()` of 50,000 closures is 10^9 comparisons | `FUZZ_EVAL_MAX_HASHED_LIST` |

The slowest single calls found by hand (timing one input at a time against
the instrumented R) are then about a second under ASAN: `order()` or
`sort.int()` of 150,000 strings (0.45 s), `match()` on a list of long
character vectors (0.7 s), and `diff(x, differences = 99999)`, an R loop
the CPU backstop ends at 1.2 s.

There are no bindings for filesystem, network or process access, `.Internal`,
`.Call` and friends, namespace or package loading, `eval`, environment
accessors or `<<-`, class setters, `on.exit`, `NextMethod` or S4 dispatch,
`options`, or time limits. Language objects from `quote` and `substitute` are inert
without `eval`. These are capability restrictions, not a denylist over the
source text: `base::system` fails because `::` is unbound. Closures the
input defines inherit the restricted environment, and primitive names can
be shadowed only in the input's own environment, which the next input never
sees. No default packages are attached, so nothing could leak through a
method lookup; the JIT is off because the harness compiles explicitly, as
the next section describes.

The allowlist is not a security sandbox and cannot contain a bug in the
interpreter; the fuzzing host is disposable, so it does not need to. It
exists for two other reasons. Fuzzing cycles go to the evaluator instead of
to the filesystem and process table. And every finding is reachable from
ordinary R code: nothing here needs `.Internal`, `body<-`, `environment<-`
or any other entry point that R-core treats as "you asked for it", which is
what makes a report from this target unambiguous.

## Byte-code

Nearly all R code that runs in a session is byte-compiled: package code at
install time, everything else by the JIT after a call or two. The harness
therefore compiles each top-level expression with `compiler::compile()`
before evaluating it. Closures the input defines are created with compiled
bodies (`MAKECLOSURE`), top-level loops are compiled, and an expression the
compiler declines runs through the AST interpreter, which is also the JIT's
fallback. The AST interpreter still
sees the `:` wrapper, promise code and whatever the compiler refuses, so
both interpreters are exercised, in roughly the proportion a session has.

The JIT itself is not used. It compiles on its own schedule (small closures
on their second call, top-level loops only in the global environment), keeps
a cache across inputs that would make one input's compilation depend on an
earlier one. Compiling from the harness avoids both.

Two compilers can sit behind `compiler::compile()`. Stock R's is written in
R (`cmp.R`) and takes 1 to 5 ms per expression under ASAN, which is most of
the time an input takes: in a strict-barrier build without sanitizers,
compilation is 97-100% of each seed input's compile and eval time.
[`features/0001`](../features/0001-compiler-native-byte-code-compiler.patch)
carries an upstream proposal for one written in C (`bccompile.c`), 53x
faster on the same expressions and emitting identical byte-code, which
`compiler::compile()` uses whenever it is built in. If that patch stops
applying, the harness compiles with `cmp.R` again; the rest of this section
holds for both, except where it says otherwise.

The compiler needs two things from the sandbox, both in
`fuzz_target_init`. It refuses an environment whose chain does not end
in a frame `topenv()` recognises, and it inlines base syntax and arithmetic
only for names it finds in a frame it classifies as base, going by the
frame's `name` attribute. The allowlist frame therefore carries the name of
base's package frame. Its bindings are base's own primitives, so the
`BASEGUARD` check compiled code makes before an inlined builtin call passes,
and a name the input rebinds is still looked up like any other. The
wrappers live in a separate frame below the allowlist, which the compiler
classifies as local and so calls rather than inlining or constant-folding;
the `COLON` and `SEQLEN` instructions, and `prod(seq_len(1e9))` folded at
compile time, would bypass the caps. Finally, the compiler's `isBaseVar()`
compares frames by identity with `baseenv()`, which decides whether a
`break` or `next` inside a conditional compiles to a jump or to a loop
context, and whether a call on literals is constant-folded; it is rebound
in the compiler namespace to accept the named frame, so loops compile the
way a session's do. The rebinding reaches only `cmp.R`: `bccompile.c` makes
the same identity test in C, and
[`instrumentation/0007`](../instrumentation/0007-bccompile-accept-base-named-frame-as-base.patch)
makes it accept the named frame too. `tests/eval.c` checks all of this:
closures come back with byte-code bodies, a loop with a conditional break
has no `STARTLOOPCNTXT`, `seq_along` is inlined where `seq_len` is called,
and every bound below holds on the compiled path.

Both compilers run under the same budget as the code they produce; a
compile the budget cuts off ends the input, since running the expression
uncompiled would evade the limit. `cmp.R` is byte-compiled base R and polls
as any R code does; `bccompile.c` polls every 1000 nodes it visits, and
both evaluate R code to fold constants. The budget used to pause for
compilation, leaving the parsed-tree limits as its only bound, but constant
folding re-walks every subtree at each level of nesting, so compile time is
quadratic in depth: four expressions nested 62 calls deep (270 bytes) took
over 4 s under ASAN with `cmp.R` and timed out on the bots. Compiling an
ordinary input costs a few hundred interrupt checks of the 20000, and
`bccompile.c` compiles those four expressions in 14 ms in the same build,
against 597 ms with `cmp.R`. Each fold is evaluated under a handler for
errors and warnings, though, which in both compilers is R's `tryCatch()`,
several closure calls per fold. 339 bytes (315 parsed nodes) make 8900
folds, which take 1.8 s to compile in release R and ran past the 25 s
timeout on the bots (oss-fuzz 6657353897017344). The CPU backstop ends
that input at one second, because running out of budget is not an error
the fold's handler could catch (see Limits). Constant folding evaluates
base functions on literals only, and a warm-up input at start-up loads the
compiler's internals before fuzzing begins, so every input sees the same R.

## Limits

| Limit | Value | Enforced by |
|-------|-------|-------------|
| input size | 8 KiB, valid UTF-8, no embedded NUL | harness, before parsing |
| parsed tree | depth 64, 1024 nodes | post-parse walk (`eval_tree_within_budget`) |
| vector heap | 8 MiB (`R_VSIZE` and `R_MAX_VSIZE`) | R's allocator; an ordinary R error |
| nodes | 500,000 cons cells and small vectors, 28 MB (`mem.maxNSize()`) | R's allocator; an ordinary R error |
| compilation | the input's budget and CPU backstop, like execution | the same hook; `eval_source` ends the input |
| execution | 20000 interrupt checks per input | `R_PolledEvents` hook (`eval_poll_budget`) |
| execution, backstop | 1 CPU second, checked at the same points | the same hook |
| recursion | R's `expressions` limit and its C stack check at 48 MiB, on the R thread's 1 GiB stack | R; an ordinary R error |

The execution budget is counted in work, not time. R calls
`R_CheckUserInterrupt()` at a fixed interval of evaluations in the AST
interpreter, at byte-code loop back-edges, and from the long-running C loops
that poll for interrupts; each call reaches `R_PolledEvents()`, which the
harness points at a counter. That is the same path `setTimeLimit()` is
checked on, so the interpreter is prepared for the input to end there, but
the budget is the same on every machine: an input cut off on a slow bot under
ASAN is cut off at the same point in a local reproduction, and libFuzzer's
coverage signal does not depend on timing. The counter in `eval()` is static
and carries over between inputs, so the budget is exact to within one check
interval. Under ASAN, `repeat {}` is stopped in about 40 ms; a
20000-iteration counting loop completes.

The unit of that budget is an evaluation, and one evaluation can be a
vector operation over the whole heap. The first local fuzz run found
exactly that: `x <- !1:4E4; repeat !x` ran for 15 seconds, well past
ClusterFuzz's timeout threshold, with the budget none the wiser. Three
things bound it now.

- **The heap is 8 MiB**, which caps the work of any one evaluation. Base R
  needs about 1 MiB of it. R silently ignores an `R_MAX_VSIZE` below its
  64 MiB initial heap, so the harness lowers `R_VSIZE` as well.
- **The check interval is short.** Stock R polls once per 1000
  evaluations, so a thousand heap-sized operations fit between two checks.
  [`instrumentation/0001`](../instrumentation/0001-eval-poll-for-interrupts-more-often.patch)
  makes the fuzzed R poll every 10 evaluations and every 128 byte-code
  instructions. It stays for as long as this target needs it, and the
  harness still works without it, only slower to cut inputs off.
- **A CPU backstop** ends the input at the first check after one CPU
  second, whatever the budget says. It is the only timing-dependent limit
  left. It decides whether a vector-heavy input completes or errors, never
  whether it crashes, and it sits far enough below the timeout threshold
  that bot speed cannot turn the difference into a report.

With all three, the worst inputs found so far (`repeat !x` over a 4 MB
vector, `repeat as.character(x)` over 100k doubles) end in under half a
second under ASAN.

The vector heap counts the data of vectors and nothing else. Cons cells,
which calls, pairlists and argument lists are made of, come from R's node
heap, and one evaluation can ask for any number of them: assigning past
the end of a call with `[[<-` allocates a cell for every position it
skips, so `x <- quote(f(y)); x[[1e9]] <- 1` took 2 GB before libFuzzer's
RSS limit ended the process (oss-fuzz 5006192374775808), where the same
assignment into a list is refused by the vector heap. The harness
therefore also sets R's node limit, to 500,000 nodes; base R with the
compiler loaded holds under 100,000. R has no start-up setting for it, so
`fuzz_target_init` calls `mem.maxNSize()` and stops if R does not accept
the value.

Running out of budget, or past the backstop, switches the check off and
jumps to the top level, where `R_tryEvalSilent` stops it as it stops an
error. It is not an R error because errors can be caught, and R code that
runs on the input's behalf catches them: the compilers evaluate each
constant fold under a handler for errors and warnings. When the budget was
an error, one raised inside a fold was swallowed with the check already
off, and the rest of the compilation ran unbounded (the 25 s input under
Byte-code). A jump signals no condition, so no handler sees it, and
`tests/eval.c` checks that neither a C `R_tryCatch()` nor an R `tryCatch()`
stops it.

What a jump does not get past is `on.exit`, and running out of budget ends
the input only because no input code runs on the way out. That is why
`on.exit` is not in the allowlist. Its expressions would run during the
unwind with the check off, so `on.exit(repeat {})` would run until
libFuzzer's timeout (`setTimeLimit()` has exactly this gap in plain R), and
reloading the check with a grace does not help, because
`on.exit(return(1))` redirects the unwind back into the function:
`h <- function() { on.exit(return(1)); repeat {} }; repeat h()` cancels
every unwind and never ends. Ending such an input needs a path R code
cannot redirect, which means a fuzzing-only change to `R_run_onexits`
under `instrumentation/`, not an allowlist entry.

The budget cannot see C loops that never poll, which is why `:`, `seq_len`
and `seq.int` are capped; nothing else in the allowlist builds a long
vector without allocating it.
The other way to spend unbounded time without polling is depth rather
than length: `as.character()` of a list nested tens of thousands deep
(built in a loop, well within the budget) deparses it, and deparse's
output is quadratic in the depth, so plain R takes a minute at 24k levels
and overflows its stack at 32k. `instrumentation/0005` adds a poll to
deparse's buffer so the budget and the CPU backstop reach it.

Unbounded recursion is left to R. `f <- function() f(); f()` hits the
`expressions` limit (5000) long before the C stack under ASAN, where
`R_CheckStack()` in `eval()` would otherwise catch it; both are plain R
errors and both were checked against an ASAN build. Recursion through
`UseMethod()` is different: byte-code runs a call to a compiled closure in
the same C frame, but each dispatch recurses in C, so
`g.default <- function(x) UseMethod("g")` needs over 64 MiB of stack
under ASAN to reach the `expressions` limit. That is why the C stack check
stops at 48 MiB (`FUZZ_R_CSTACK_LIMIT` in `common.h`) rather than near the
end of the stack. ASAN does not unpoison the frames an R error abandons
beyond 64 MiB (it warns `ASan is ignoring requested
__asan_handle_no_return`), and their stale redzones made the harness's
own reset after such an input fail as a stack-buffer-overflow in
`EnsureLocal()`, oss-fuzz testcase 5678622682447872. C recursion that R
does not check -- `c(x, recursive = TRUE)` or `as.character(x)` over a
list the input nested a hundred thousand deep in a loop -- is absorbed by
the R thread's 1 GiB stack (`common.h`), which outlasts any nesting the
budget lets an input build; on the 8 MiB main-thread stack those were
the first crashes the fuzzer found, and ones plain R also reports as
"segfault from C stack overflow".

## GC stress

The commonest memory bug in R's C code is an object that is not
`PROTECT`ed across an allocation. Nothing goes wrong unless a garbage
collection runs at exactly that allocation, and in an input that lives for
a millisecond almost none do, so the fuzzer can execute the faulty line a
million times and never see it fail. One input in 64 therefore runs under
GC stress: a collection is forced at every allocation, for a window of 8
allocations. An object the collector frees while C code still holds it is
then caught at its next use, a large vector by ASAN and a node by the
strict-barrier accessor checks, which
[`instrumentation/0002`](../instrumentation/0002-memory-fill-freed-node-payloads.patch)
and
[`0003`](../instrumentation/0003-memory-abort-on-freed-object-access.patch)
turn into a crash.

Everything about the window is a function of the input's bytes, so a
testcase replays with the window it was found with. A hash of them decides
whether the input is stressed, which allocation the window starts at, and
whether freed nodes are held back from the window's first collection until
it ends instead of being handed out again. The start is between the first
allocation and the 131072nd, with a uniformly chosen number of bits: about
one window in nine starts at the first allocation and one in thirty-six
past the 65536th, which favours the early allocations every input makes
without leaving the parser and the compiler as all a window ever covers.
Held back, a stale node is recognised at any use before the window ends;
after that it can be handed out again, and whether a later use is caught
depends on whether it has been. A large vector that is held back stays
allocated, where ASAN cannot see a stale read of its data; so half the
stressed inputs run each way. What the same window covers
can still differ between a fuzzing session and a fresh process, because
earlier inputs leave symbols behind and the parser then allocates
differently; that is true of any finding here, and a stress finding that
does not replay alone is replayed after the inputs that preceded it.

The window is short, and the stressed inputs few, because a forced
collection is expensive: the strict-barrier build makes every collection a
full one, about 12 ms under ASAN, which is ten ordinary executions. Over
one fixed corpus, one input in 32 with a window of 500 halved the target's
throughput (200 s to 396 s for 3010 inputs), one in 16 with a window of 32
still made it 1.8 times slower, and one in 64 with a window of 8 makes it
1.04 times slower (200 s to 208 s for 4237 inputs). None of the three
five-minute runs found anything, so what the stress buys is not yet known;
a target of its own, stressed on every input, would not slow this one down
and is the alternative if it proves worth more. The window also has to end
by itself: `gctorture()` stays on
until R code switches it off, and a C loop that allocates an element at a
time (`as.character()` of a long vector) would collect at every one, for
minutes.
[`instrumentation/0010`](../instrumentation/0010-memory-gc-torture-window.patch)
adds the bounded form. The harness looks the function up at start-up and
says on stderr whether it found it; without the patch every input runs
unstressed.

A finding made under stress often carries the collector in its stack or
an "unprotected object" message before it, but need not: code that reads
a freed node's payload without the accessor checks faults later, on an
address made of the `0xDE` fill. Replaying the testcase's bytes with the
instrumented harness opens the same window. Outside the harness, run the
testcase under `gctorture(TRUE)`, which collects at every allocation of
the whole input, not only the window's.

## Reproducing a finding

Every function the input can call is a base primitive or base's own
closure under its usual name, so the restricted environment is not needed
to reproduce a crash: run the testcase with

```sh
R_VSIZE=8Mb R_MAX_VSIZE=8Mb R_DEFAULT_PACKAGES=NULL Rscript --vanilla \
    -e 'stopifnot(mem.maxNSize(500000) == 500000)' -e 'source("testcase.R")'
```

The node limit has no environment variable, and R refuses one below what
the session already uses, which is why the command starts without the
default packages and checks that the limit took. Without it a testcase
that builds a long call or pairlist allocates gigabytes where the harness
gets an R error.

Plain R is the first attempt, not the same program. Where a testcase
behaves differently there, the differences to account for are those of
the [base closures](#base-closures): a generic's name is its default
method here (`rev(x)` is `rev.default(x)`, whatever `x` is), a result
loses its class (`row(m, TRUE)` is a factor in R and an integer matrix
here, which changes what later calls dispatch to), every supplied
argument is forced, and a call the shim refuses is an error that R does
not raise. Rewriting the testcase to match -- the default method by
name, `unclass()` around a classed result -- usually closes the gap;
failing that, replay the bytes in the instrumented harness.

If it crashes plain R, that is the report. If the crash is inside
`bccompile.c`, it is not an R bug but one in the carried `features/0001`,
and belongs on its pull request. Otherwise `Rscript` runs a compiler that
emits the same byte-code through the JIT, so a byte-code finding normally
reproduces there too; one that depends on a top-level loop or a closure
called only once being
compiled can be reproduced by wrapping the testcase in a function and
calling `compiler::cmpfun()` on it, or by compiling each top-level
expression with `compiler::compile()` before evaluating it. A testcase that
only errors outside the harness was relying on the budget or the heap cap,
which the exported variable and a `setTimeLimit()` call can stand in for.
The interrupt-check budget has no user-level equivalent, but an input that
needs it to crash would be a budget bug, not an R bug.

## What is deliberately left out, and what comes next

The current allowlist exercises the evaluator core and not much else. The
findings of the earlier AFL++ evaluation harness in `kevinushey/r-afl` are
instructive here: all eight of its bugs (`besselI(1, Inf)`,
`intToUtf8(-1L)`, `as.POSIXlt(-1e19)`, `all(quote(x))`, `x[1e300]`,
`file.choose(sum)`, and two more float-to-integer casts) came from handing
unusual argument types and magnitudes to C entry points, not from the
interpreter proper. Of those, only the subscript overflow is reachable
through this allowlist. The value of an evaluation target is argument-space
coverage of builtins that the string-driven targets cannot provide, so the
allowlist widens in tiers, each once the target has run quietly on the one
before:

1. **Inert language objects, attributes and dispatch** (done, 2026-11):
   `quote`, `substitute`, `missing`, `nargs`, `switch`, `rep`, `seq_len`,
   `seq.int`, `seq_along`, the attribute accessors and setters other than
   class, and `UseMethod`. Language objects are inert without `eval`;
   attributes exercise `attrib.c` and the dim/names handling in `subset.c`
   and `subassign.c`; `UseMethod` on the implicit class exercises
   `objects.c` with methods the input defines. `all(quote(x))` is in this
   tier. Two things it deliberately leaves out. The class attribute:
   `class<-`, `oldClass<-`, and `attr<-`/`attributes<-` for `"class"`. A
   classed object dispatches the internal generics to base's own S3
   methods, which are closures over the base namespace, so letting it in
   means deciding that a crash in `[.data.frame` on a number wearing the
   class is a report worth filing, and checking what those methods can
   hand back to the input. And `on.exit`, which can redirect the budget's
   unwind (see Limits) and so needs a fuzzing-only change to
   `R_run_onexits` that lets the harness drop pending handlers once an
   input is over its budget. Both are decisions still to make, not
   oversights.
2. **Every remaining computational primitive** (done, 2026-11): the full
   `names.c` table minus the capability set (`.Internal`, `.External*`,
   `.Call`, `.C`, `.Fortran`, `.Primitive`, `environment<-`,
   `as.environment`, `baseenv`, `globalenv`, `emptyenv`, `pos.to.env`,
   `lazyLoadDBfetch`, `browser`, `tracemem` and friends, `proc.time`,
   `gc.time`, `interactive`, `standardGeneric`). `is.*`, `log`/`exp`/trig/gamma,
   `cumsum`, `range`, complex accessors, `%*%`, `crossprod`, `xtfrm`,
   `anyNA`, `as.call`, `call`, `...elt`, `.subset2`, `length<-`,
   `storage.mode<-`. The list in `eval.c` is explicit, so a primitive R adds
   later stays out until someone reads it. The fuzzer only began calling
   these in 2026-12, when the seeds and the dictionary caught up with the
   list (see Seeds and dictionary), so that is when the tier's quiet
   period starts. Besides the capability set, the
   tier leaves out primitives that would undo a limit already in place:
   `<<-` (it assigns in the global environment when no enclosing frame has
   the name), `~` (a formula carries its caller's environment), `Exec`,
   `Tailcall` and `forceAndCall` (they evaluate or call what they are
   given), `@<-` (slots are attributes, `class` among them), and the tier 1
   exclusions `class<-`, `oldClass<-` and `on.exit`.
3. **Base closures over `.Internal`** (done, 2026-12): about 115 of them,
   each behind a shim whose enclosure is a private environment, so the
   namespace is never reachable; see [Base closures](#base-closures) for
   the list, the shim and what is left out. `intToUtf8(-1L)` is in this
   tier. `besselI` and `chartr` are not, because their cost is not bounded
   by their arguments, and neither is anything date-time: `as.POSIXlt`
   returns a classed object and dispatches on one. Those three have a
   target of their own already (`nmath`, `character`, `datetime`); what
   eval adds to the closures it binds is arguments of any type and
   shape, and results that flow on into other calls.

A denylist over all of base, which is what r-afl did and what PHP's
`execute` fuzzer does, is not the plan: R has first-class environments, so
any closure imported from base hands the input `environment(f)` and the
whole namespace unless reflection is also denied, and that list never
closes. PHP can get away with a `disable_functions` list because its
function table is flat.

Prior art the design follows: QuickJS's `fuzz_eval` bounds the script with
an interrupt-handler counter (100 calls), a 64 MB memory limit and a fresh
runtime per input; PHP's `execute` fuzzer counts opcodes (1000 per run) and
caps inputs at 8 KiB; SQLite's `ossfuzz.c` uses a progress-handler step
limit. CPython's targets compile but never execute, so there is no Python
evaluator fuzzer to compare with. None of them use wall-clock limits.

## Seeds and dictionary

An allowlist entry is only fuzzed once the fuzzer can spell it. Mutation
does not turn `sum(` into `cumsum(`, and R finds a symbol by hashing its
name, so libFuzzer's comparison tracing rarely sees the input next to a
name it could have used. Tier 2 showed how completely that holds: it added
about a hundred primitives to the allowlist and none to
[`dictionaries/eval.dict`](../dictionaries/eval.dict) or
[`seeds/eval`](../seeds/eval), and two weeks later the bots' corpus of
about 20900 inputs had never called `cumsum`, `round`, `trunc`, `range`,
`xtfrm`, `anyNA`, `as.call`, `length<-` or `storage.mode<-`, had reached
one function in `nmath`, and had entered the complex accessors twice
(coverage report of 2026-12-03). What it did reach was what the seeds and
the dictionary named. In a local five-minute run of one build, seeds and a
dictionary that name everything reach 9580 edges where the old ones reach
8010, and 126 more functions.

So every allowlisted name has a dictionary entry and a seed that calls it,
and `tests/eval.c` fails for one that has not; it also runs every seed and
fails if one stops at an error, since the calls after the error would be
in the corpus in name only. Writing the seeds showed that five tier 2
names do less here than their place in the allowlist suggests:

- `range` and `xtfrm` hand over to `range.default` and `xtfrm.default`,
  which they look up from the caller's environment. Until tier 3 bound
  base's own there they found neither, and worked only when the input
  defined them, as `seeds/eval/cumulative.R` still does; they then call
  the input's closure.
- `unCfillPOSIXlt` accepts an unclassed list of the nine date-time
  components only while their lengths agree or its `balanced` attribute is
  set; filling the short ones needs the `POSIXlt` class.
- `is.single` is an error for every argument, and `@` for every object
  that is not S4, which nothing here can make. The seeds name both in
  closures they do not call.

## Behavioural checks

```sh
scripts/check-eval.sh
# For an instrumented installation, choose matching flags, for example:
R_BIN=Rdevel CC=clang CFLAGS='-fsanitize=address,undefined' scripts/check-eval.sh
```

With `EVAL_CHECK_GC_STRESS=1` in the environment the checks fail, instead
of skipping the GC stress part, when the R they run on has no
`R_gc_torture_window`; set it wherever the R is built with
`instrumentation/`.

[`tests/eval.c`](../tests/eval.c) includes the harness and checks results
of closures, promises, lexical capture, indexing, copy-on-modify and loops;
that capability probes fail and nothing survives an input; recovery after
syntax errors, the heap cap, unbounded recursion, the budget and the
vector-heavy loops above (three rounds each); that a loop within budget
runs to completion with the same answer every time; the `:` cap,
including that its private environment is unreachable; and that the
dictionary and the seeds spell every allowlisted name and each seed runs
to its end (see above). They use fixed,
harmless inputs, force the 8 MiB heap, and need to be built without
`-DNDEBUG`. Against a stock R the budget checks still pass, just more
slowly, since the CPU backstop takes over from the poll interval.
