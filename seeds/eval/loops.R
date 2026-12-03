n = 0L
i <- 10
while (i >= 1) {
    i <- i - 1
    if (i %/% 2 != i / 2) next
    n = n + 1L
}
repeat {
    n <- n * 2 ^ 2
    if (n > 100 || !(n < 50) && n <= 1e3) break
}
x <- c(TRUE, NA, FALSE)
y <- x & !x | x
invisible(c(any(y), all(y, na.rm = TRUE), min(n, i)))
