/*
 * Exercise byte-, character-, width-, substring-, case-, translation- and
 * quoting operations on strings (src/main/character.c, raw.c, and the
 * strsplit entry of grep.c).
 *
 * Input layout: the first byte selects a call slot, the rest is the
 * payload.  Slots 0-8 take the whole payload as the string (the original
 * shape of this target, so the stored corpus keeps its meaning).  Slots 9
 * and up split the payload at its first newline into an auxiliary string
 * (regex or fixed split pattern, chartr translation spec, replacement
 * text) before the newline and the subject string after it; without a
 * newline a default auxiliary string is used.
 *
 * Several slots hand R the same bytes marked as UTF-8 or latin1 instead
 * of native.  R does not validate the mark (users can set it with
 * Encoding<-), so this reaches the multibyte branches and their handling
 * of invalid sequences without changing the process locale.
 */

#include <stdint.h>
#include <string.h>

#include "common.h"

#define FUZZ_MAX_INPUT (1024 * 64)
#define N_FIXED_CALLS 9
#define N_CALLS 34

#define DEFAULT_AUX "[ ,;]+"

/* Which input vectors a slot reads; only those are refilled. */
#define NEED_X      0x01
#define NEED_XU     0x02
#define NEED_XL     0x04
#define NEED_AUX    0x08
#define NEED_AUXU   0x10
#define NEED_REGEX  0x20   /* aux is a PCRE2 pattern: bound the match */
#define NEED_CHARTR 0x40   /* aux is a chartr spec: apply the table guard */

/*
 * Longest subject a perl = TRUE strsplit() slot is handed.
 *
 * PCRE2 retries a failed match from every position of the subject, and
 * its match limit counts the backtracking steps of one such attempt (see
 * fuzz_pcre_limit).  A step can compare a literal run as long as what is
 * left of the subject, so the work is cubic in the subject's length
 * before the limit has a say: a pattern of 104 spaces, " *" and 3610
 * more spaces before a "-", as one alternative of two, split 13 KB of
 * spaces in 252 s in release R, without an error (oss-fuzz testcase
 * 6436053945483264).  Under ASAN, the slowest pattern of that kind
 * tried took 0.9 s on 1024 bytes.
 */
#define FUZZ_MAX_SPLIT_SUBJECT 1024

/*
 * Guard against chartr()'s range expansion.
 *
 * In a multibyte locale do_chartr() expands every range of 'old' (and of
 * 'new') into one entry of a table it then sorts.  The table is bounded
 * per range by the 1114111 code points (patches/0049) but not per spec:
 * a 6.5 KB 'old' repeating "2-\U000E0078" 93 times is an 85-million-entry
 * table, 340 MB and a 17 s sort under ASAN (64 s on the bot).  A spec's
 * cost is linear in the size it declares, so refuse one whose entries,
 * counted the way do_chartr() parses ranges, exceed FUZZ_MAX_CHARTR_TABLE.
 * The count is taken on a lenient UTF-8 decode that also accepts the
 * withdrawn RFC 2279 5- and 6-byte forms: glibc's mbstowcs() still does,
 * so a native-encoded spec can name a code point up to 0x7FFFFFFF and
 * "W-\xfc\x84\xbb\xb3\xbb\x80" is an 83-million-entry range (patches/0049
 * only validates UTF-8-marked specs).  Decoding the lead byte as a 4-byte
 * form counted that range as 1.07 million.
 */
#define FUZZ_MAX_CHARTR_TABLE 2000000.0

static size_t fuzz_decode_utf8(const unsigned char *p, unsigned int *cp)
{
    unsigned int c = p[0];
    size_t len = c < 0x80 ? 1 : c < 0xe0 ? 2 : c < 0xf0 ? 3 : c < 0xf8 ? 4
        : c < 0xfc ? 5 : 6;
    unsigned int v = len == 1 ? c : c & (0x7f >> len);
    for (size_t i = 1; i < len; i++) {
        if ((p[i] & 0xc0) != 0x80) {
            *cp = c;   /* not a sequence: one entry per byte */
            return 1;
        }
        v = (v << 6) | (p[i] & 0x3f);
    }
    *cp = v;
    return len;
}

static int fuzz_chartr_table_excessive(const char *spec)
{
    const unsigned char *p = (const unsigned char *)spec;
    size_t n = strlen(spec);
    unsigned int cps[4];
    size_t lens[4];
    double entries = 0.0;

    size_t i = 0;
    while (i < n) {
        /* decode up to three characters: a range is "x-y" */
        size_t k = 0, j = i;
        while (k < 3 && j < n) {
            lens[k] = fuzz_decode_utf8(p + j, &cps[k]);
            j += lens[k];
            k++;
        }
        if (k == 3 && cps[1] == '-') {
            if (cps[2] >= cps[0])
                entries += (double)(cps[2] - cps[0]) + 1.0;
            i += lens[0] + lens[1] + lens[2];
        } else {
            entries += 1.0;
            i += lens[0];
        }
        if (entries > FUZZ_MAX_CHARTR_TABLE)
            return 1;
    }
    return 0;
}

static SEXP input_string;   /* native */
static SEXP input_utf8;     /* same bytes, marked UTF-8 */
static SEXP input_latin1;   /* same bytes, marked latin1 */
static SEXP aux_string;
static SEXP aux_utf8;

static SEXP calls[N_CALLS];
static unsigned needs[N_CALLS];

static SEXP tagged(SEXP call, int pos, const char *tag)
{
    SEXP cell = call;
    for (int i = 0; i < pos; i++)
        cell = CDR(cell);
    SET_TAG(cell, Rf_install(tag));
    return call;
}

int fuzz_target_init(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_init_r();

    SEXP bytes, chars, width, true_value, one, end, empty, quote, none;
    Rf_protect(input_string = Rf_allocVector(STRSXP, 1));
    Rf_protect(input_utf8 = Rf_allocVector(STRSXP, 1));
    Rf_protect(input_latin1 = Rf_allocVector(STRSXP, 1));
    Rf_protect(aux_string = Rf_allocVector(STRSXP, 1));
    Rf_protect(aux_utf8 = Rf_allocVector(STRSXP, 1));
    Rf_protect(bytes = Rf_mkString("bytes"));
    Rf_protect(chars = Rf_mkString("chars"));
    Rf_protect(width = Rf_mkString("width"));
    Rf_protect(true_value = Rf_ScalarLogical(TRUE));
    Rf_protect(one = Rf_ScalarInteger(1));
    Rf_protect(end = Rf_ScalarInteger(32));
    Rf_protect(empty = Rf_mkString(""));
    Rf_protect(quote = Rf_mkString("\""));
    Rf_protect(none = Rf_mkString("none"));

    SEXP nchar = Rf_install("nchar");
    Rf_protect(calls[0] = Rf_lang3(nchar, input_string, bytes));
    SET_TAG(CDDR(calls[0]), Rf_install("type"));
    Rf_protect(calls[1] = Rf_lang3(nchar, input_string, chars));
    SET_TAG(CDDR(calls[1]), Rf_install("type"));
    Rf_protect(calls[2] = Rf_lang3(nchar, input_string, width));
    SET_TAG(CDDR(calls[2]), Rf_install("type"));
    Rf_protect(calls[3] = Rf_lang4(Rf_install("substr"), input_string, one, end));
    Rf_protect(calls[4] = Rf_lang4(Rf_install("substring"), input_string, one, end));
    Rf_protect(calls[5] = Rf_lang4(Rf_install("strsplit"), input_string, empty,
                                   true_value));
    SET_TAG(CDDDR(calls[5]), Rf_install("fixed"));
    Rf_protect(calls[6] = Rf_lang5(Rf_install("encodeString"), input_string,
                                   quote, none, true_value));
    SET_TAG(CDDR(calls[6]), Rf_install("quote"));
    SET_TAG(CDDDR(calls[6]), Rf_install("justify"));
    SET_TAG(CDR(CDDDR(calls[6])), Rf_install("na.encode"));
    Rf_protect(calls[7] = Rf_lang3(Rf_install("make.names"), input_string,
                                   true_value));
    SET_TAG(CDDR(calls[7]), Rf_install("unique"));

    SEXP to_raw;
    Rf_protect(to_raw = Rf_lang2(Rf_install("charToRaw"), input_string));
    Rf_protect(calls[8] = Rf_lang3(Rf_install("rawToChar"), to_raw, true_value));
    SET_TAG(CDDR(calls[8]), Rf_install("multiple"));
    for (int i = 0; i < N_FIXED_CALLS; i++)
        needs[i] = NEED_X;

    SEXP strsplit = Rf_install("strsplit");
    SEXP strtoi = Rf_install("strtoi");
    SEXP toupper = Rf_install("toupper");
    SEXP chartr = Rf_install("chartr");
    SEXP utf8ToInt = Rf_install("utf8ToInt");
    SEXP intToUtf8 = Rf_install("intToUtf8");
    SEXP two, three, four, ten, sixteen, thirtysix, scale;
    Rf_protect(two = Rf_ScalarInteger(2));
    Rf_protect(three = Rf_ScalarInteger(3));
    Rf_protect(four = Rf_ScalarInteger(4));
    Rf_protect(ten = Rf_ScalarInteger(10));
    Rf_protect(sixteen = Rf_ScalarInteger(16));
    Rf_protect(thirtysix = Rf_ScalarInteger(36));
    Rf_protect(scale = Rf_ScalarInteger(4099));

    /* Inner calls are built first and protected, since the outer
     * Rf_lang* allocates while holding them. */
    SEXP upper_aux, upper_aux_utf8, codepoints, scaled_bytes;
    Rf_protect(upper_aux = Rf_lang2(toupper, aux_string));
    Rf_protect(upper_aux_utf8 = Rf_lang2(toupper, aux_utf8));
    Rf_protect(codepoints = Rf_lang2(utf8ToInt, input_string));
    Rf_protect(scaled_bytes = Rf_lang2(Rf_install("as.integer"), to_raw));
    Rf_protect(scaled_bytes = Rf_lang3(Rf_install("*"), scaled_bytes, scale));

    int k = N_FIXED_CALLS;

    /* strsplit: PCRE, fixed and byte-wise matching, on native and
     * UTF-8-marked input.  Only the empty fixed split ran before.  The
     * default engine, TRE, is left alone on purpose (see README.md), so
     * every regex slot passes perl = TRUE. */
    Rf_protect(calls[k] = tagged(tagged(Rf_lang5(strsplit, input_string,
                                                 aux_string, true_value,
                                                 true_value),
                                        3, "perl"), 4, "useBytes"));
    needs[k++] = NEED_X | NEED_AUX | NEED_REGEX;
    Rf_protect(calls[k] = tagged(Rf_lang4(strsplit, input_string, aux_string,
                                          true_value), 3, "perl"));
    needs[k++] = NEED_X | NEED_AUX | NEED_REGEX;
    Rf_protect(calls[k] = tagged(Rf_lang4(strsplit, input_string, aux_string,
                                          true_value), 3, "fixed"));
    needs[k++] = NEED_X | NEED_AUX;
    Rf_protect(calls[k] = tagged(tagged(Rf_lang5(strsplit, input_string,
                                                 aux_string, true_value,
                                                 true_value),
                                        3, "fixed"), 4, "useBytes"));
    needs[k++] = NEED_X | NEED_AUX;
    Rf_protect(calls[k] = tagged(tagged(Rf_lang5(strsplit, input_utf8,
                                                 aux_utf8, true_value,
                                                 true_value),
                                        3, "perl"), 4, "useBytes"));
    needs[k++] = NEED_XU | NEED_AUXU | NEED_REGEX;
    Rf_protect(calls[k] = tagged(Rf_lang4(strsplit, input_utf8, aux_utf8,
                                          true_value), 3, "perl"));
    needs[k++] = NEED_XU | NEED_AUXU | NEED_REGEX;
    Rf_protect(calls[k] = tagged(Rf_lang4(strsplit, input_utf8, aux_utf8,
                                          true_value), 3, "fixed"));
    needs[k++] = NEED_XU | NEED_AUXU;

    /* nchar on marked strings: the UTF-8 and latin1 branches of R_nchar,
     * including allowNA for invalid sequences. */
    Rf_protect(calls[k] = tagged(tagged(Rf_lang4(nchar, input_utf8, chars,
                                                 true_value), 2, "type"),
                                 3, "allowNA"));
    needs[k++] = NEED_XU;
    Rf_protect(calls[k] = tagged(tagged(Rf_lang4(nchar, input_utf8, width,
                                                 true_value), 2, "type"),
                                 3, "allowNA"));
    needs[k++] = NEED_XU;
    Rf_protect(calls[k] = tagged(tagged(Rf_lang4(nchar, input_latin1, chars,
                                                 true_value), 2, "type"),
                                 3, "allowNA"));
    needs[k++] = NEED_XL;

    /* chartr(old, new, x): old and new must have the same number of
     * characters, which toupper preserves, so the spec parser (ranges,
     * escapes) runs on fuzzed text while the call stays valid. */
    Rf_protect(calls[k] = Rf_lang4(chartr, aux_string, upper_aux, input_string));
    needs[k++] = NEED_X | NEED_AUX | NEED_CHARTR;
    Rf_protect(calls[k] = Rf_lang4(chartr, aux_utf8, upper_aux_utf8, input_utf8));
    needs[k++] = NEED_XU | NEED_AUXU | NEED_CHARTR;

    /* strtoi in the bases with distinct digit handling */
    Rf_protect(calls[k] = Rf_lang3(strtoi, input_string, ten));
    needs[k++] = NEED_X;
    Rf_protect(calls[k] = Rf_lang3(strtoi, input_string, sixteen));
    needs[k++] = NEED_X;
    Rf_protect(calls[k] = Rf_lang3(strtoi, input_string, thirtysix));
    needs[k++] = NEED_X;

    Rf_protect(calls[k] = Rf_lang3(Rf_install("strtrim"), input_utf8, ten));
    needs[k++] = NEED_XU;
    Rf_protect(calls[k] = Rf_lang2(toupper, input_utf8));
    needs[k++] = NEED_XU;
    Rf_protect(calls[k] = Rf_lang2(Rf_install("tolower"), input_latin1));
    needs[k++] = NEED_XL;
    Rf_protect(calls[k] = tagged(Rf_lang3(Rf_install("abbreviate"), input_string,
                                          four), 2, "minlength"));
    needs[k++] = NEED_X;

    /* substr(x, 2, 10) <- aux */
    Rf_protect(calls[k] = Rf_lang5(Rf_install("substr<-"), input_utf8, two, ten,
                                   aux_utf8));
    needs[k++] = NEED_XU | NEED_AUXU;

    Rf_protect(calls[k] = Rf_lang3(Rf_install("strrep"), input_string, three));
    needs[k++] = NEED_X;

    /* UTF-8 <-> code point conversion in raw.c, and intToUtf8 fed code
     * points scaled out of the bytes to reach surrogates and 4-byte
     * forms. */
    calls[k] = codepoints;
    needs[k++] = NEED_X;
    Rf_protect(calls[k] = tagged(Rf_lang3(intToUtf8, codepoints, true_value),
                                 2, "multiple"));
    needs[k++] = NEED_X;
    Rf_protect(calls[k] = Rf_lang2(intToUtf8, scaled_bytes));
    needs[k++] = NEED_X;

    Rf_protect(calls[k] = Rf_lang4(Rf_install("substr"), input_utf8, two, end));
    needs[k++] = NEED_XU;

    if (k != N_CALLS)
        abort();
    fuzz_label_calls(calls, N_CALLS);

    SET_STRING_ELT(input_string, 0, Rf_mkChar("fuzz"));
    SET_STRING_ELT(input_utf8, 0, Rf_mkCharCE("fuzz", CE_UTF8));
    SET_STRING_ELT(input_latin1, 0, Rf_mkCharCE("fuzz", CE_LATIN1));
    SET_STRING_ELT(aux_string, 0, Rf_mkChar(DEFAULT_AUX));
    SET_STRING_ELT(aux_utf8, 0, Rf_mkCharCE(DEFAULT_AUX, CE_UTF8));
    return 0;
}

int fuzz_target_run(const uint8_t *data, size_t size)
{
    if (size < 2 || size > FUZZ_MAX_INPUT || memchr(data + 1, '\0', size - 1))
        return 0;

    int selected = data[0] % N_CALLS;
    unsigned need = needs[selected];

    char buffer[FUZZ_MAX_INPUT];
    memcpy(buffer, data + 1, size - 1);
    buffer[size - 1] = '\0';

    const char *aux = DEFAULT_AUX;
    const char *subject = buffer;
    if (selected >= N_FIXED_CALLS) {
        char *nl = memchr(buffer, '\n', size - 1);
        if (nl != NULL) {
            *nl = '\0';
            aux = buffer;
            subject = nl + 1;
        }
    }

    char limited[FUZZ_PCRE_PREFIX_MAX + FUZZ_MAX_INPUT];
    if (need & NEED_REGEX) {
        /* The repeat guard was written for TRE; see harnesses/grep.c. */
        if (fuzz_repeat_product_excessive(aux))
            return 0;

        size_t length = strlen(subject);
        if (length > FUZZ_MAX_SPLIT_SUBJECT)
            return 0;
        if (!fuzz_pcre_limit(limited, sizeof(limited), aux, length + 1))
            return 0;
        aux = limited;
    }
    if ((need & NEED_CHARTR) && fuzz_chartr_table_excessive(aux))
        return 0;

    if ((need & NEED_X) && !fuzz_set_string(input_string, subject))
        return 0;
    if ((need & NEED_XU) && !fuzz_set_string_ce(input_utf8, subject, CE_UTF8))
        return 0;
    if ((need & NEED_XL) && !fuzz_set_string_ce(input_latin1, subject, CE_LATIN1))
        return 0;
    if ((need & NEED_AUX) && !fuzz_set_string(aux_string, aux))
        return 0;
    if ((need & NEED_AUXU) && !fuzz_set_string_ce(aux_utf8, aux, CE_UTF8))
        return 0;

    fuzz_eval_silent(calls[selected], R_GlobalEnv);
    return 0;
}
