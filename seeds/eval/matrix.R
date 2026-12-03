a <- c(1, 2, 3, 4, 5, 6)
dim(a) <- c(2L, 3L)
dimnames(a) <- list(c("r1", "r2"), NULL)
b <- 1:3
i <- c(1L, 0L, 2L, 1L)
dim(i) <- c(2L, 2L)
z <- c(1i, 2, 3, 4i)
dim(z) <- c(2L, 2L)
p <- a %*% b
q <- crossprod(a) + tcrossprod(b)
s <- tcrossprod(a, i %*% a) + crossprod(i, a[, 2:3])
v <- b %*% b + (z %*% i)[2, 1] + crossprod(1:3, c(NA, Inf, 0))
list(is.matrix(p), is.array(q), dim(s), dimnames(p), v, (i %*% i)[2, 2])
