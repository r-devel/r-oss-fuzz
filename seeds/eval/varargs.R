f <- function(...) {
    n <- ...length()
    if (n == 0L) return(NULL)
    nm <- ...names()
    out <- list(n, nm, ...elt(1L), ...elt(n))
    if (n > 2L) out[[5L]] <- ..2
    out
}
g <- function(first, ...) f(..., last = first)
h <- function(...) list(nargs(), missing(..1), ...length())
list(f(), f(1), f(a = 1, 2, b = "z"), g(0, x = 1:3, NULL), h(), h(, 2))
