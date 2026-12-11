/*
 * libFuzzer harness for the write side of R's compression layer in
 * src/main/connections.c: memCompress(), the gzfile / bzfile / xzfile /
 * zstdfile writers, gzcon() over a file, and the R_compress1/2/3
 * routines behind lazy-load databases and save().
 *
 * The decompress and connections targets feed hostile streams to the
 * readers.  Nothing fed the writers, so the encoders' buffer sizing in
 * R (the output bounds memCompress guesses, the chunked writes of the
 * file connections, the type-tagged length headers of R_compress*) and
 * the statically linked libdeflate and zstd compressors ran on nothing
 * but R's start-up.
 *
 * Every slot is a round trip: compress the payload, decompress the
 * result, compare.  The harness aborts when the bytes that come back
 * differ, so silent corruption is a finding like any crash; an R error
 * on either leg (the vector heap limit, say) just ends the input.
 *
 * Input layout: byte 0 selects the slot, byte 1 is a variant that the
 * file slots split into a compression level and a write chunk size, the
 * rest is the payload.
 *
 * xzfile() is kept to presets 0-6: presets 7-9 make liblzma allocate
 * and clear a dictionary of up to 64 MiB for every input.  memCompress's
 * own xz preset is fixed in R, at the largest.
 */

#include <stdint.h>
#include <string.h>

#include "common.h"

#define FUZZ_MAX_INPUT (1024 * 64)
#define FUZZ_HEADER 2

/* Slot layout:
 *   [0,5)    memCompress / memDecompress: gzip, bzip2, xz, zstd, none;
 *            the result is also decompressed as type "unknown"
 *   [5,9)    gzfile / bzfile / xzfile / zstdfile written in chunks at
 *            the variant's level, read back through the same opener
 *   9        gzcon(file()) at the variant's level
 *   [10,13)  a lazy-load database record: R_compress1 (zlib), 2 (bzip2)
 *            and 3 (xz), fetched back through R_decompress*
 */
#define N_SLOTS 13

static const char compress_source[] = R"R(
function(k, v, x, path) {
    k <- k %% 13L
    if (k < 5L) {
        type <- c("gzip", "bzip2", "xz", "zstd", "none")[k + 1L]
        z <- memCompress(x, type)
        return(identical(memDecompress(z, type), x) &&
               (type == "none" || identical(memDecompress(z, "unknown"), x)))
    }

    if (k < 9L) {
        opener <- list(gzfile, bzfile, xzfile, zstdfile)[[k - 4L]]
        level <- c(v %% 10L, v %% 9L + 1L, v %% 13L - 6L, v %% 39L - 19L)[k - 4L]
        chunk <- c(13L, 1000L, 8192L, length(x))[v %/% 64L + 1L]

        con <- opener(path, "wb", compression = level)
        on.exit(close(con))
        for (start in seq(1L, length(x), by = chunk))
            writeBin(x[start:min(start + chunk - 1L, length(x))], con)
        on.exit()
        close(con)

        con <- opener(path, "rb")
        on.exit(close(con))
        return(identical(readBin(con, "raw", length(x) + 1L), x))
    }

    if (k == 9L) {
        # gzcon() takes over the file connection's slot in the connection
        # table, so closing either closes both.
        con <- file(path, "wb")
        on.exit(close(con))
        gz <- gzcon(con, level = v %% 10L, allowNonCompressed = v >= 128L)
        writeBin(x, gz)
        on.exit()
        close(gz)

        con <- file(path, "rb")
        on.exit(close(con))
        return(identical(readBin(gzcon(con), "raw", length(x) + 1L), x))
    }

    # The record is appended to the file, and R caches the files it reads
    # records from by name: start from an empty file and drop the cache
    # entry on both sides.
    .Internal(lazyLoadDBflush(path))
    on.exit(.Internal(lazyLoadDBflush(path)))
    file.create(path)
    value <- list(x, as.integer(x), v)
    key <- .Internal(lazyLoadDBinsertValue(value, path, FALSE, k - 9L, NULL))
    identical(lazyLoadDBfetch(key, path, k - 9L, NULL), value)
}
)R";

static SEXP call;
static char *scratch_path;

/* Evaluate the round trip; a clean FALSE means the payload came back
 * changed. */
static void compress_round_trip(void)
{
    int error = 0;
    fuzz_label_enter(call);
#ifdef FUZZ_PRINT_ERRORS
    SEXP same = R_tryEval(call, R_GlobalEnv, &error);
#else
    SEXP same = R_tryEvalSilent(call, R_GlobalEnv, &error);
#endif
    if (error)
        return;

    if (TYPEOF(same) == LGLSXP && XLENGTH(same) == 1 && LOGICAL(same)[0] == FALSE) {
        fprintf(stderr,
                "compress: slot %d, variant %d: the round trip changed the payload\n",
                INTEGER(CADR(call))[0] % N_SLOTS,
                INTEGER(CADDR(call))[0]);
        abort();
    }
}

int fuzz_target_init(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_init_r();

    scratch_path = fuzz_scratch_file("compress");
    if (scratch_path == NULL)
        abort();

    SEXP wrapper, slot, variant, path;
    Rf_protect(wrapper = fuzz_make_wrapper(compress_source));
    Rf_protect(slot = Rf_ScalarInteger(0));
    Rf_protect(variant = Rf_ScalarInteger(0));
    Rf_protect(path = Rf_mkString(scratch_path));
    Rf_protect(call = Rf_lang5(wrapper, slot, variant, R_NilValue, path));
    fuzz_label_calls(&call, 1);

    /* Warmup: every slot once, which also loads the compressors. */
    static const uint8_t warmup[] = "round trip round trip round trip";
    for (int i = 0; i < N_SLOTS; i++) {
        INTEGER(slot)[0] = i;
        if (fuzz_set_raw_arg(CDDR(call), warmup, sizeof warmup))
            compress_round_trip();
    }

    return 0;
}

int fuzz_target_run(const uint8_t *data, size_t size)
{
    if (size <= FUZZ_HEADER || size > FUZZ_MAX_INPUT)
        return 0;

    INTEGER(CADR(call))[0] = data[0];
    INTEGER(CADDR(call))[0] = data[1];

    /* fuzz_set_raw_arg sets the argument after the cell it is given, so
     * passing the variant's cell stages the payload as the third. */
    if (!fuzz_set_raw_arg(CDDR(call), data + FUZZ_HEADER, size - FUZZ_HEADER))
        return 0;

    compress_round_trip();
    return 0;
}
