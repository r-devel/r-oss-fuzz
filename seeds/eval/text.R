s <- c(first = "abc", "caf\u00e9", NA, "")
n <- c(nchar(s), nchar(s, type = "bytes"), nchar(s[2], "width", allowNA = TRUE, keepNA = FALSE))
a <- substr(s, 2L, 3L)
substr(s[1], 2L, 2L) <- "ZZ"
b <- substring("abcdef", 1:3, 3:5)
substring(s[2], 2L) <- "x"
i <- strtoi(c("10", "077", "0xff", "zz", NA), base = 16L)
t <- strtrim(s[1:2], c(1L, 3L))
r <- strrep(c("ab", "-"), times = c(2L, 3L))
k <- c(casefold(s[1], upper = TRUE), toupper(s[2]), tolower("ABC"))
w <- c(startsWith(s, "a"), endsWith(s, "c"))
p <- paste(s, 1:2, sep = "-", collapse = "+")
q <- paste0(s, c("x", "y"), recycle0 = FALSE)
list(n, a, s, b, i, t, r, k, w, p, q)
