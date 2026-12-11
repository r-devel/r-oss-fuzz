/*
 * libFuzzer harness for text in graphics: mathematical annotation
 * (src/main/plotmath.c), the Hershey vector fonts and their escape
 * sequences (g_cntrlify.c, g_alab_her.c), the engine's string metrics
 * and layout (engine.c), and the PDF, PostScript and PicTeX devices'
 * own handling of strings in grDevices: re-encoding into a
 * font's single-byte encoding, the symbol font, CID fonts, kerning and
 * metric lookups (devPS.c, devPicTeX.c).
 *
 * A plot's labels are the part of it most often taken from data: axis
 * and legend text, titles pasted together from column names, and
 * expressions built with parse(text = ) for plotmath.  The graphics
 * target draws fixed labels at fuzzed positions; this one draws fuzzed
 * text at fixed positions.
 *
 * Input layout: byte 0 selects the slot, byte 1 the device with its
 * font family and encoding (and four bits of per-slot options), byte 2
 * holds flags (the encoding the text is marked with, six option bits),
 * and the rest is the text.  The string slots draw its lines.  The
 * expression slots parse it as R source and draw what comes back; an
 * expression is walked by plotmath and never evaluated, so the text can
 * name any function without calling it.
 *
 * Each input opens its own device and closes it on the way out.  The
 * devices write to the null file, or nowhere (pdf(NULL)), and their
 * families and encodings come from fixed lists of the ones R ships:
 * devPS.c keeps every font and encoding it loads for the life of the
 * process, so a fuzzed font or encoding file would grow without bound
 * as well as needing a path.
 */

#include <stdint.h>
#include <string.h>

#include "common.h"

#define FUZZ_HEADER 3
#define FUZZ_MAX_INPUT (FUZZ_HEADER + 4096)
#define N_SLOTS 8
#define N_DEVICES 12

static const char plotmath_source[] = R"R(
function(k, dev, flags, x) {
    option <- flags %/% 4L
    extra <- dev %/% 16L
    lines <- head(strsplit(x, "\n", fixed = TRUE)[[1L]], 32L)
    slot <- k %% 8L
    if (slot >= 3L && slot <= 5L)
        exprs <- head(parse(text = x, keep.source = FALSE), 16L)

    switch(dev %% 12L + 1L,
           pdf(nullfile(), compress = FALSE),
           pdf(nullfile(), compress = FALSE, family = "Times",
               encoding = "ISOLatin2.enc"),
           pdf(nullfile(), compress = FALSE, family = "Courier",
               encoding = "CP1251.enc", useKerning = FALSE),
           pdf(nullfile(), compress = FALSE, family = "Japan1"),
           pdf(nullfile(), compress = TRUE, fonts = c("Times", "GB1"),
               useDingbats = TRUE),
           postscript(nullfile(), family = "Palatino", encoding = "Greek.enc",
                      fonts = c("serif", "sans", "mono", "Times", "Courier")),
           postscript(nullfile(), family = "ComputerModern",
                      encoding = "TeXtext.enc"),
           postscript(nullfile(), family = "URWHelvetica", useKerning = TRUE,
                      fonts = c("serif", "sans", "mono", "Times", "Courier",
                                "Korea1")),
           postscript(nullfile(), family = "Korea1"),
           postscript(nullfile(), onefile = FALSE, horizontal = FALSE,
                      paper = "special", width = 5, height = 5,
                      family = "NimbusRom", encoding = "KOI8-R.enc"),
           pictex(nullfile()),
           pdf(NULL))
    on.exit(dev.off())

    plot.new()
    plot.window(c(0, 1), c(0, 1))
    at <- seq(0.05, 0.95, length.out = 32L)
    font <- option %% 5L + 1L
    family <- c("", "serif", "sans", "mono", "Times", "Courier", "GB1",
                "Korea1")[option %/% 8L + 1L]
    units <- c("user", "inches", "figure")[extra %% 3L + 1L]

    switch(slot + 1L,
        text(at[seq_along(lines)], at[seq_along(lines)], lines, font = font,
             family = family, srt = 23 * extra, adj = c(extra %% 3L, extra %/% 4L) / 2,
             cex = extra / 4 + 0.25),
        list(strwidth(lines, units, cex = extra / 4 + 0.25, font = font,
                      family = family),
             strheight(lines, units, cex = extra / 4 + 0.25, font = font,
                       family = family)),
        {
            mtext(lines, side = extra %% 4L + 1L, line = seq_along(lines) - 2,
                  font = font, family = family, las = option %% 4L)
            title(main = lines[1L], sub = lines[2L], xlab = lines[3L],
                  ylab = lines[4L], font.main = font, family = family)
            axis(extra %% 4L + 1L, at = at[seq_along(lines)], labels = lines,
                 las = option %% 4L, font = font)
        },
        text(at[seq_along(exprs)], at[seq_along(exprs)], exprs, font = font,
             srt = 23 * extra, cex = extra / 4 + 0.25),
        list(strwidth(exprs, units, cex = extra / 4 + 0.25, font = font),
             strheight(exprs, units, cex = extra / 4 + 0.25, font = font)),
        {
            title(main = exprs[1L], sub = exprs[2L], xlab = exprs[3L],
                  ylab = exprs[4L])
            mtext(exprs, side = extra %% 4L + 1L, line = seq_along(exprs) - 2)
            axis(extra %% 4L + 1L, at = at[seq_along(exprs)], labels = exprs,
                 las = option %% 4L)
            legend("topright", legend = exprs, pch = 1L, lty = 1L,
                   ncol = option %% 3L + 1L, title = exprs[1L])
        },
        {
            # The Hershey fonts: eight typefaces, each with some of seven
            # font indices; the others are an error.
            vfont <- c(c("serif", "sans serif", "script", "gothic english",
                         "gothic german", "gothic italian", "serif symbol",
                         "sans serif symbol")[option %% 8L + 1L],
                       c("plain", "italic", "bold", "bold italic", "cyrillic",
                         "oblique cyrillic", "EUC")[option %/% 8L %% 7L + 1L])
            text(at[seq_along(lines)], at[seq_along(lines)], lines,
                 vfont = vfont, srt = 23 * extra, cex = extra / 4 + 0.25)
            list(strwidth(lines, units, vfont = vfont),
                 strheight(lines, units, vfont = vfont))
        },
        legend(c("topleft", "bottom", "center", "right")[extra %% 4L + 1L],
               legend = lines, pch = seq_along(lines),
               lty = if (option %% 2L == 1L) seq_along(lines),
               fill = if (option %% 4L >= 2L) seq_along(lines),
               density = if (option %% 8L >= 6L) 10,
               ncol = extra %% 3L + 1L, horiz = extra >= 12L,
               title = lines[1L], text.font = font,
               bty = c("o", "n")[option %/% 32L + 1L], cex = extra / 8 + 0.25))
}
)R";

static SEXP x_text;
static SEXP call;

int fuzz_target_init(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_init_r();

    /* A plotting call with no device open starts the default one, which
     * in an interactive R is X11 or a pdf() that writes Rplots.pdf into
     * the working directory.  Every slot opens its own device first, so
     * this is only reached if that ever fails. */
    SEXP no_file;
    Rf_protect(no_file = fuzz_make_wrapper(
        "quote(options(device = function(...) grDevices::pdf(NULL)))"));
    fuzz_eval_silent(no_file, R_GlobalEnv);
    Rf_unprotect(1);

    /* Reusable text container -- each iteration swaps its CHARSXP. */
    Rf_protect(x_text = Rf_allocVector(STRSXP, 1));

    SEXP wrapper, slot, device, flags;
    Rf_protect(wrapper = fuzz_make_wrapper(plotmath_source));
    Rf_protect(slot = Rf_ScalarInteger(0));
    Rf_protect(device = Rf_ScalarInteger(0));
    Rf_protect(flags = Rf_ScalarInteger(0));
    Rf_protect(call = Rf_lang5(wrapper, slot, device, flags, x_text));
    fuzz_label_calls(&call, 1);

    /* Warmup: every slot once on every device, which loads each family's
     * font metrics and encoding. */
    SET_STRING_ELT(x_text, 0, Rf_mkChar(
        "frac(alpha^2, sqrt(x[i])) * integral(f(t) * dt, 0, infinity)\n"
        "bar(x) == sum(x[i], i == 1, n) / n\n\"text\"\nhat(beta) %+-% 1.96"));
    for (int i = 0; i < N_SLOTS * N_DEVICES; i++) {
        INTEGER(slot)[0] = i % N_SLOTS;
        INTEGER(device)[0] = i / N_SLOTS;
        fuzz_eval_silent(call, R_GlobalEnv);
    }

    return 0;
}

int fuzz_target_run(const uint8_t *data, size_t size)
{
    if (size <= FUZZ_HEADER || size > FUZZ_MAX_INPUT ||
        memchr(data + FUZZ_HEADER, '\0', size - FUZZ_HEADER))
        return 0;

    /* The same bytes as a native, UTF-8 or Latin-1 string: R does not
     * validate the mark, and the devices convert by it. */
    static const cetype_t marks[4] = { CE_NATIVE, CE_UTF8, CE_LATIN1, CE_UTF8 };

    char buffer[FUZZ_MAX_INPUT];
    memcpy(buffer, data + FUZZ_HEADER, size - FUZZ_HEADER);
    buffer[size - FUZZ_HEADER] = '\0';
    if (!fuzz_set_string_ce(x_text, buffer, marks[data[2] & 3]))
        return 0;

    INTEGER(CADR(call))[0] = data[0];
    INTEGER(CADDR(call))[0] = data[1];
    INTEGER(CADDDR(call))[0] = data[2];

    fuzz_eval_silent(call, R_GlobalEnv);
    return 0;
}
