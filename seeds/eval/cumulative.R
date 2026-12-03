range.default <- function(..., na.rm = FALSE) c(min(..., na.rm = na.rm), max(..., na.rm = na.rm))
xtfrm.default <- function(x) if (is.numeric(x)) unclass(x) else seq_along(x)
x <- c(3L, 1L, NA, 4L, 1L, 5L)
y <- c(2.5, -1, 0, 1e308, 1e308)
a <- c(cumsum(x), cumprod(y), cummax(y), cummin(x))
r <- range(x, y, na.rm = TRUE)
q <- range(c("b", "a", "C"))
k <- xtfrm(c(b = 2, a = 1)) + xtfrm(q)[2]
c(anyNA(x), anyNA(list(1, list(NA)), recursive = TRUE), any(x > 3, na.rm = TRUE),
  all(y < 1), min(x, na.rm = TRUE), max(q, "z"), sum(r), length(a) + k[["a"]])
