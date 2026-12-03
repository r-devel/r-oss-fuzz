vals <- list(NULL, TRUE, 1L, 2.5, 3i, "a", as.raw(1), list(1), quote(x),
             quote(f(x)), expression(a, b), sum, function(x) x, NA)
n <- 0L
for (v in vals) {
    n <- n + is.null(v) + is.logical(v) + is.integer(v) + is.double(v) +
        is.complex(v) + is.character(v) + is.raw(v) + is.numeric(v) +
        is.list(v) + is.pairlist(v) + is.atomic(v) + is.recursive(v) +
        is.function(v) + is.language(v) + is.call(v) + is.name(v) +
        is.symbol(v) + is.expression(v) + is.object(v) + isS4(v) +
        is.array(v) + is.matrix(v)
}
z <- c(1, NA, NaN, Inf, -Inf)
single <- function(x) is.single(x)
c(n, sum(is.na(z)), sum(is.nan(z)), sum(is.finite(z)), sum(is.infinite(z)))
