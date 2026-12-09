/*
 * libFuzzer harness for base graphics: the graphics package's C code
 * (plot.c, graphics.c, par.c, plot3d.c), the graphics engine
 * (src/main/engine.c, xspline.c, plot3d.c), and the devices that need
 * neither a display nor a library, the PDF and PostScript drivers in
 * grDevices' devPS.c and the PicTeX one in devPicTeX.c.
 *
 * About 17k lines that no target reached.  A plot's coordinates,
 * limits, margins and layout are numbers the user's data decides, and
 * the code between them and the device is coordinate transforms,
 * clipping, tick and contour and hidden-surface computations, and the
 * devices' own buffering of paths, dashes and rasters.  Shiny apps and
 * report generators draw whatever their input holds.
 *
 * Input layout: byte 0 selects the slot, byte 1 the device (and five
 * bits of per-slot options), byte 2 holds flags (how the payload is
 * read, log axes, five more option bits), and the rest is the payload:
 * the numbers every slot draws with.  It is read either as bytes, which
 * gives small non-negative values that land inside the plot (255 stands
 * for NA), or as little-endian doubles, which reach NaN, the infinities
 * and magnitudes no device can represent.  The first four numbers are
 * the plot's limits, the rest its coordinates.
 *
 * Each input opens its own device and closes it on the way out, so no
 * graphics state survives into the next.  The devices write to the null
 * file, or nowhere (pdf(NULL)): the drivers do all their work, and no
 * input can name a file, a printer command or a font file.
 *
 * Bounds: every count an argument sets (levels, ticks, grid lines,
 * layout cells) is reduced to a few dozen at most, since a plot with a
 * million ticks is slow without being a bug.  Hatched fills, whose line
 * count is the shape's size times the density, are drawn only from byte
 * payloads, in a window that holds every byte value.
 */

#include <stdint.h>
#include <string.h>

#include "common.h"

#define FUZZ_HEADER 3
#define FUZZ_MAX_INPUT (FUZZ_HEADER + 2048)
#define N_SLOTS 16

static const char graphics_source[] = R"R(
function(k, dev, flags, raw) {
    bytes <- flags %% 2L == 0L
    v <- if (bytes) as.numeric(as.integer(raw))
         else readBin(raw, "double", n = length(raw) %/% 8L, size = 8L,
                      endian = "little")
    if (length(v) < 8L)
        return(NULL)
    lim <- v[1:4]
    v <- v[-(1:4)]
    if (bytes)
        v[v == 255] <- NA
    m <- length(v) %/% 2L
    x <- v[2L * seq_len(m) - 1L]
    y <- v[2L * seq_len(m)]

    log <- c("", "x", "y", "xy")[flags %/% 2L %% 4L + 1L]
    option <- flags %/% 8L
    extra <- dev %/% 8L
    lty <- if (extra >= 16L)
               paste(sprintf("%X", as.integer(abs(lim) %% 15 + 1)), collapse = "")
           else abs(lim[3L]) %% 8
    # A matrix for the surface slots, as square as the payload allows.
    side <- max(2L, as.integer(sqrt(length(v))))
    z <- matrix(rep_len(v, side * side), side)

    switch(dev %% 6L + 1L,
           pdf(nullfile(), compress = FALSE),
           pdf(nullfile(), compress = TRUE, colormodel = "cmyk",
               useDingbats = TRUE, version = "1.7", paper = "a4r"),
           postscript(nullfile(), colormodel = "gray", horizontal = FALSE,
                      paper = "letter"),
           postscript(nullfile(), onefile = FALSE, horizontal = FALSE,
                      paper = "special", width = 4, height = 4,
                      colormodel = "srgb"),
           pictex(nullfile()),
           pdf(NULL, width = 3, height = 11))
    on.exit(dev.off())

    plot.new()
    plot.window(xlim = lim[1:2], ylim = lim[3:4], log = log,
                asp = if (extra %% 8L == 7L) abs(lim[1L]) %% 4 else NA)

    switch(k %% 16L + 1L,
        points(x, y, pch = as.integer(v[seq_len(m)] %% 290 - 32),
               cex = abs(y) %% 4, col = x %% 9, bg = y %% 9,
               lwd = abs(x) %% 5),
        lines(x, y,
              type = c("l", "b", "c", "o", "h", "s", "S", "n")[option %% 8L + 1L],
              lty = lty, lwd = abs(lim[1L]) %% 8, lend = extra %% 3L,
              ljoin = extra %/% 4L %% 3L, lmitre = abs(lim[2L]) %% 20 + 1,
              col = lim[4L] %% 9),
        {
            hatch <- bytes && option %% 4L == 1L
            if (hatch)
                plot.window(c(0, 255), c(0, 255))
            polygon(x, y, density = if (hatch) lim[1L] %% 16, angle = lim[2L],
                    border = x[1L] %% 9, col = y[1L] %% 9, lty = lty,
                    fillOddEven = option >= 16L)
            polypath(x, y, rule = c("winding", "evenodd")[extra %% 2L + 1L],
                     col = 2, border = 3)
        },
        {
            ends <- matrix(rep_len(v, 4L * max(1L, m %/% 2L)), ncol = 4L)
            hatch <- bytes && option %% 4L == 1L
            if (hatch)
                plot.window(c(0, 255), c(0, 255))
            segments(ends[, 1L], ends[, 2L], ends[, 3L], ends[, 4L],
                     lty = lty, lwd = abs(lim[1L]) %% 5, col = ends[, 1L] %% 9)
            arrows(ends[, 1L], ends[, 2L], ends[, 3L], ends[, 4L],
                   length = abs(lim[1L]) %% 1, angle = lim[2L],
                   code = extra %% 4L)
            rect(ends[, 1L], ends[, 2L], ends[, 3L], ends[, 4L],
                 density = if (hatch) lim[1L] %% 16, angle = lim[2L],
                 col = ends[, 2L] %% 9, border = ends[, 3L] %% 9)
            abline(a = lim[1L], b = lim[2L], untf = option >= 16L)
            abline(h = y, v = x, lty = lty)
        },
        {
            where <- option %% 4L + 1L
            axis(where, at = if (option >= 16L) x, labels = option %% 8L < 4L,
                 las = extra %% 4L, tck = lim[1L] %% 2 - 1, lty = lty,
                 lwd.ticks = abs(lim[2L]) %% 4,
                 pos = if (extra %% 8L >= 4L) y[1L] else NA,
                 outer = extra >= 16L, hadj = lim[3L] %% 2, padj = lim[4L] %% 2,
                 gap.axis = lim[2L] %% 3 - 1, cex.axis = abs(lim[3L]) %% 3 + 0.1)
            box(which = c("plot", "figure", "inner", "outer")[extra %% 4L + 1L],
                bty = c("o", "l", "7", "c", "u", "]", "n")[option %% 7L + 1L])
            grid(nx = abs(lim[3L]) %% 12, ny = if (extra >= 16L) NA,
                 equilogs = option %% 2L == 0L)
            axTicks(where, log = option >= 16L, nintLog = abs(lim[4L]) %% 20)
            rug(x, ticksize = lim[1L] %% 1 - 0.5, side = where)
        },
        {
            text(x, y, labels = seq_along(x), srt = lim[1L],
                 adj = lim[2:3] %% 2 - 0.5,
                 pos = if (option >= 16L) option %% 5L,
                 offset = lim[4L] %% 3, cex = abs(y) %% 3,
                 font = option %% 5L + 1L, xpd = c(FALSE, TRUE, NA)[extra %% 3L + 1L])
            mtext(c("a", "bb"), side = option %% 4L + 1L, line = lim[1L] %% 6 - 1,
                  at = x[1:2], adj = lim[2L] %% 2 - 0.5, padj = lim[3L] %% 2,
                  outer = extra >= 16L, las = extra %% 4L,
                  cex = abs(lim[4L]) %% 3 + 0.1)
            title(main = "m", sub = "s", xlab = "x", ylab = "y",
                  line = lim[1L] %% 5 - 1, outer = extra %% 8L >= 4L)
            units <- c("user", "inches", "figure")[extra %% 3L + 1L]
            list(strwidth("Mg", units, cex = abs(lim[2L]) %% 4 + 0.1),
                 strheight("Mg", units, cex = abs(lim[2L]) %% 4 + 0.1))
        },
        {
            size <- matrix(abs(rep_len(v, 5L * m)), ncol = 5L)
            inches <- if (option >= 16L) FALSE else abs(lim[1L]) %% 2
            switch(option %% 6L + 1L,
                   symbols(x, y, circles = size[, 1L], inches = inches,
                           add = TRUE, fg = x %% 9, bg = y %% 9),
                   symbols(x, y, squares = size[, 1L], inches = inches,
                           add = TRUE),
                   symbols(x, y, rectangles = size[, 1:2], inches = inches,
                           add = TRUE),
                   symbols(x, y, stars = size, inches = inches, add = TRUE),
                   symbols(x, y, thermometers = cbind(size[, 1:2],
                                                      size[, 3:4] %% 1),
                           inches = inches, add = TRUE),
                   symbols(x, y, boxplots = cbind(size[, 1:4], size[, 5L] %% 1),
                           inches = inches, add = TRUE))
        },
        {
            image(z = z, add = TRUE, useRaster = option %% 2L == 1L,
                  col = hcl.colors(option %% 16L + 1L))
            pixels <- abs(z) %% 256
            pixels[!is.finite(pixels)] <- 0
            rasterImage(as.raster(pixels, max = 255), lim[1L], lim[3L],
                        lim[2L], lim[4L], angle = lim[1L] * 7,
                        interpolate = option >= 16L)
        },
        {
            levels <- if (option >= 16L) head(sort(unique(x)), 20L)
                      else pretty(range(z, finite = TRUE), option %% 16L + 1L)
            contour(z = z, add = TRUE, levels = levels,
                    labcex = abs(lim[1L]) %% 2 + 0.1,
                    drawlabels = option %% 2L == 0L,
                    method = c("simple", "edge", "flattest")[extra %% 3L + 1L],
                    vfont = if (extra >= 16L) c("sans serif", "plain"),
                    lty = lty, lwd = abs(lim[2L]) %% 4)
            .filled.contour(seq_len(nrow(z)), seq_len(ncol(z)), z, levels,
                            hcl.colors(max(1L, length(levels) - 1L)))
            contourLines(z = z, nlevels = option %% 16L + 1L)
        },
        {
            view <- persp(z = z, theta = lim[1L], phi = lim[2L],
                          r = abs(lim[3L]) %% 10 + 0.1, d = abs(lim[4L]) %% 5 + 0.1,
                          scale = option %% 2L == 0L, expand = abs(lim[3L]) %% 2,
                          col = z[-1L, -1L] %% 9,
                          border = if (extra %% 2L == 1L) NA,
                          ltheta = lim[4L], lphi = lim[3L],
                          shade = if (option %% 4L >= 2L) 0.5 else NA,
                          box = option %% 8L < 4L, nticks = extra %% 6L + 2L,
                          ticktype = c("simple", "detailed")[option %/% 16L + 1L])
            lines(trans3d(x, y, x + y, view))
        },
        {
            xspline(x, y, shape = if (option >= 16L) lim[1L] else y %% 2 - 1,
                    open = option %% 2L == 0L, repEnds = option %% 4L < 2L,
                    draw = option %% 8L < 4L, border = 2, col = 3, lty = lty)
            finite <- is.finite(x) & is.finite(y)
            hull <- chull(x[finite], y[finite])
            clip(lim[2L], lim[1L], lim[4L], lim[3L])
            lines(x[finite][hull], y[finite][hull])
        },
        {
            # One graphical parameter, then a figure drawn under it.  The
            # counts are reduced whatever the payload; the rest is passed
            # as it comes from a double payload and folded into a
            # plausible range from a byte one.
            s <- if (bytes) lim %% 8 else lim
            u <- if (bytes) lim / 255 else lim
            few <- abs(lim) %% 4 %/% 1 + 1
            value <- switch(extra %% 32L + 1L,
                list(mfrow = few[1:2]), list(mfcol = few[1:2]),
                list(mfrow = few[1:2], mfg = few[c(3L, 4L, 1L, 2L)]),
                list(mar = s), list(mai = s / 4), list(oma = s),
                list(omi = s / 4), list(omd = u), list(fig = u),
                list(plt = u), list(fin = s + 0.5), list(pin = s / 2 + 0.1),
                list(usr = lim), list(mgp = s[1:3]),
                list(xaxp = c(lim[1:2], abs(lim[3L]) %% 30)),
                list(yaxp = c(lim[3:4], abs(lim[1L]) %% 30)),
                list(lab = c(abs(lim[1:2]) %% 30, 7)),
                list(cex = s[1L] / 2 + 0.1, mex = s[2L] / 4 + 0.1),
                list(ps = s[1L] * 4 + 1, lheight = s[2L]),
                list(tck = u[1L] * 2 - 1), list(tcl = s[1L] - 4),
                list(lwd = s[1L], lty = lty), list(pty = "s"),
                list(xpd = NA, las = few[1L] - 1),
                list(xlog = TRUE, ylog = option >= 16L),
                list(xaxs = "i", yaxs = "i", xaxt = "n"),
                list(bty = "l", ann = FALSE, adj = u[1L]),
                list(srt = lim[1L], crt = lim[2L], err = -1L),
                list(family = c("serif", "sans", "mono", "symbol")[few[1L]],
                     font = few[2L], font.axis = few[3L]),
                list(bg = "grey90", fg = "#00000080", col.axis = few[1L],
                     cex.axis = s[1L] / 4 + 0.1),
                list(new = TRUE), list(lend = few[1L] - 1, ljoin = few[2L] - 1,
                                       lmitre = s[1L] + 1))
            do.call(par, value)
            plot.new()
            plot.window(xlim = lim[1:2], ylim = lim[3:4], log = log)
            box()
            axis(1L)
            axis(2L)
            points(x, y)
            title("m")
            mtext("o", outer = TRUE)
            par("usr", "pin", "plt", "fig", "cxy", "cin", "din", "mfg", "xaxp",
                "yaxp", "page")
        },
        {
            nr <- option %% 4L + 1L
            nc <- option %/% 4L %% 4L + 1L
            ids <- rep_len(v, nr * nc)
            cells <- if (extra >= 16L) as.integer(abs(ids) %% 10)
                     else match(ids, unique(ids))
            layout(matrix(cells, nr),
                   widths = if (extra %% 2L == 1L) lcm(rep_len(abs(lim) %% 4 + 0.1, nc))
                            else rep_len(abs(lim) %% 4 + 0.1, nc),
                   heights = rep_len(rev(abs(lim)) %% 4 + 0.1, nr),
                   respect = extra %% 4L >= 2L)
            for (i in seq_len(min(max(cells, 1L, na.rm = TRUE), 6L))) {
                plot.new()
                box()
                text(0.5, 0.5, i)
            }
        },
        {
            plot(x, y,
                 type = c("p", "l", "b", "o", "h", "s", "n")[option %% 7L + 1L],
                 log = log, asp = if (extra %% 4L == 3L) abs(lim[1L]) %% 4 else NA,
                 main = "m", frame.plot = extra %% 2L == 0L,
                 panel.first = grid())
            rug(x)
            matplot(z, type = "b", lty = 1:5, add = TRUE)
        },
        {
            finite <- x[is.finite(x)]
            switch(option %% 6L + 1L,
                   barplot(abs(z), beside = extra %% 2L == 1L,
                           horiz = extra %% 4L >= 2L, space = abs(lim[1L]) %% 2),
                   boxplot(list(x, y, v), horizontal = extra %% 2L == 1L,
                           notch = extra %% 4L >= 2L, varwidth = extra >= 16L),
                   hist(finite, breaks = extra %% 20L + 1L),
                   pie(abs(head(finite, 12L)) + 0.001,
                       clockwise = extra %% 2L == 1L),
                   stripchart(list(x, y), method = c("overplot", "stack")[extra %% 2L + 1L],
                              vertical = extra %% 4L >= 2L),
                   dotchart(head(finite, 20L)))
        },
        {
            units <- c("user", "inches", "device", "ndc", "nfc", "npc", "nic",
                       "lines", "chars")
            from <- units[option %% 9L + 1L]
            to <- units[extra %% 9L + 1L]
            dev.control("enable")
            points(x, y)
            recorded <- recordPlot()
            plot.new()
            replayPlot(recorded)
            dev.hold()
            dev.flush()
            list(grconvertX(x, from, to), grconvertY(y, from, to),
                 xinch(lim[1L]), yinch(lim[2L]), xyinch(lim[3:4]),
                 dev.size("px"), dev.capabilities(), par("usr", "cxy"))
        })
}
)R";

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

    SEXP wrapper, slot, device, flags;
    Rf_protect(wrapper = fuzz_make_wrapper(graphics_source));
    Rf_protect(slot = Rf_ScalarInteger(0));
    Rf_protect(device = Rf_ScalarInteger(0));
    Rf_protect(flags = Rf_ScalarInteger(0));
    Rf_protect(call = Rf_lang5(wrapper, slot, device, flags, R_NilValue));
    fuzz_label_calls(&call, 1);

    /* Warmup: every slot once on every device, which loads graphics and
     * the devices' font metrics. */
    static const uint8_t warmup[] = {
        0, 100, 0, 100, 10, 20, 30, 80, 60, 40, 90, 10, 50, 50, 20, 70, 80, 30,
        15, 25, 35, 45, 55, 65, 75, 85, 95, 5
    };
    for (int i = 0; i < N_SLOTS * 6; i++) {
        INTEGER(slot)[0] = i % N_SLOTS;
        INTEGER(device)[0] = i / N_SLOTS;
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
     * passing the flags' cell stages the payload as the fourth. */
    if (!fuzz_set_raw_arg(CDDDR(call), data + FUZZ_HEADER, size - FUZZ_HEADER))
        return 0;

    fuzz_eval_silent(call, R_GlobalEnv);
    return 0;
}
