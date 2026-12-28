v <- vector("list", 2L)
z <- list(logical(2L), integer(1L), double(2L), numeric(1L), character(1L), raw(2L),
          complex(2L, real = 1, imaginary = -1), complex(modulus = 2, argument = 1))
r <- c(rep_len(1:3, 7L), rep.int(c(1L, 2L), times = c(2L, 3L)))
a <- as.vector(c(a = 1, b = 2), mode = "list")
b <- as.vector(list(1L, 2L), "integer")
d <- as.vector(quote(f(x, y)), "list")
e <- c(is.vector(r), is.vector(a, mode = "list"), is.vector(z, "numeric"))
l <- as.list(c(x = 1L, y = 2L))
p <- as.pairlist(list(u = 1, v = "w"))
n <- unlist(list(a = 1, b = list(c = 2, d = "e")), recursive = TRUE, use.names = TRUE)
k <- lengths(list(1:3, NULL, list(1, 2)), use.names = FALSE)
i <- c(identical(r, r), identical(c(a = 1), c(b = 1), attrib.as.set = FALSE),
       identical(NaN, NA_real_, num.eq = FALSE, single.NA = FALSE))
t <- c(typeof(v), typeof(sum), mode(quote(x)), mode(quote(f(x))), mode(1L),
       storage.mode(r), storage.mode(p))
list(v, z, r, a, b, d, e, l, names(p), n, k, i, t)
