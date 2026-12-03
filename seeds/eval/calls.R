f <- function(x, ...) UseMethod("f")
f.call <- function(x, ...) as.character(x[[1L]])
f.name <- function(x, ...) as.character(x)
f.default <- function(x, ...) .class2(x)
e <- expression(a + b, g(1, k = 2), n)
cl <- as.call(list(quote(sum), 1, 2L, quote(n)))
cl[[5L]] <- call("max", 3, na.rm = TRUE)
d <- call("f", e[[2L]], quote(expr = ))
m <- 1:4
dim(m) <- c(2L, 2L)
slot <- function(x) x@name
declare(n)
list(f(e[[1L]]), f(e[[3L]]), f(e), f(m), f(f), length(cl), names(e[[2L]]),
     is.call(d), is.name(d[[1L]]), is.expression(e[2L]), is.language(cl),
     as.call(c(quote(c), m[1L], "two")), is.object(cl), isS4(d))
