x <- c(a = "1", b = "2.5", c = "0x1A", d = "TRUE", e = NA)
i <- as.integer(x[1:3])
d <- as.double(x[2]) + as.numeric("1e-2")
l <- as.logical(c(x[["d"]], "F", "yes", 0))
z <- as.complex(c("1+2i", "3"))
r <- as.raw(c(0, 127, 255))
s <- as.character(list(1L, 2.5, TRUE, 3i, r, quote(f(x)), NULL))
storage.mode(i) <- "double"
storage.mode(d) <- "character"
length(r) <- 5L
length(s) <- 2L
k <- as.integer(c(2147483647, -1.9, NA)) + as.integer(r[1:3]) + TRUE
list(i, d, l, z, r, s, k, as.double(z[2]), as.logical(i))
