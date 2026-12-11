/*
 * libFuzzer harness for tools::parseLatex() and its companions: the
 * LaTeX lexer and bison grammar in src/library/tools/src/gramLatex.y,
 * and deparseLatex() / latexToUtf8() in parseLatex.R, which walk the
 * tree it returns.
 *
 * R uses this parser on text it did not write: bibentry() and citation
 * formatting run package authors' BibTeX fields through it, and
 * tools::toRd() and the Rd2txt converters through latexToUtf8().  The
 * lexer has its own pushback buffer, verbatim scanner (\verb and the
 * verbatim environments, whose names are arguments) and macro
 * definition handling (\newcommand, \def, \let, \newenvironment), none
 * of which the rd target's Rd grammar shares.
 *
 * Input layout: the first byte selects a slot; the rest is LaTeX text.
 * In the last slot the text's first line is not LaTeX but a
 * space-separated list of names, dealt out in turn as the verbatim
 * environments, the \verb-like macros, and the macro- and
 * environment-defining commands, so those tables are fuzzed too.
 */

#include <stdint.h>
#include <string.h>

#include "common.h"

#define FUZZ_MAX_INPUT (1024 * 16)
#define N_CALLS 4

static const char *const sources[N_CALLS] = {
    "function(x) tools::parseLatex(x)",

    "function(x) tools::deparseLatex(tools::parseLatex(x))",

    R"R(
function(x) {
    latex <- tools::latexToUtf8(tools::parseLatex(x))
    list(tools::deparseLatex(latex, dropBraces = TRUE),
         tools::deparseLatex(latex, math = c("\\(", "\\)")))
}
)R",

    R"R(
function(x) {
    lines <- strsplit(x, "\n", fixed = TRUE)[[1L]]
    words <- strsplit(lines[1L], " ", fixed = TRUE)[[1L]]
    table <- seq_along(words) %% 4L
    latex <- tools::parseLatex(
        paste(lines[-1L], collapse = "\n"),
        verbatim = words[table == 1L],
        verb = words[table == 2L],
        defcmd = words[table == 3L],
        defenv = words[table == 0L])
    tools::deparseLatex(latex)
}
)R",
};

static SEXP x_text;
static SEXP calls[N_CALLS];

int fuzz_target_init(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_init_r();

    /* Reusable text container -- each iteration swaps its CHARSXP. */
    Rf_protect(x_text = Rf_allocVector(STRSXP, 1));

    for (int i = 0; i < N_CALLS; i++) {
        SEXP wrapper;
        Rf_protect(wrapper = fuzz_make_wrapper(sources[i]));
        Rf_protect(calls[i] = Rf_lang2(wrapper, x_text));
    }

    fuzz_label_calls(calls, N_CALLS);

    /* Warmup: load tools and build the latexToUtf8 tables. */
    SET_STRING_ELT(x_text, 0, Rf_mkChar(
        "verbatim \\verb \\newcommand \\newenvironment\n"
        "\\newcommand{\\x}[1]{#1} \\'e $a^2$ \\begin{verbatim}%\n"
        "\\end{verbatim} \\verb|x|"));
    for (int i = 0; i < N_CALLS; i++)
        fuzz_eval_silent(calls[i], R_GlobalEnv);

    return 0;
}

int fuzz_target_run(const uint8_t *data, size_t size)
{
    if (size < 2 || size > FUZZ_MAX_INPUT || memchr(data + 1, '\0', size - 1))
        return 0;

    char buffer[FUZZ_MAX_INPUT];
    memcpy(buffer, data + 1, size - 1);
    buffer[size - 1] = '\0';
    if (!fuzz_set_string(x_text, buffer))
        return 0;

    fuzz_eval_silent(calls[data[0] % N_CALLS], R_GlobalEnv);
    return 0;
}
