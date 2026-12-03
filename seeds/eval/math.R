x <- c(-2.5, -0, 0.5, 1, 3.75, 170.2, NA)
p <- abs(x) + 0.25
u <- x / 200
a <- c(log(p), log(p, base = 2), log2(p), log10(p), log1p(p), exp(-p),
       expm1(u))
b <- c(sin(x), cos(x), tan(x), sinpi(x), cospi(x), tanpi(x / 3))
h <- c(asin(u), acos(u), atan(u), sinh(u), cosh(u), tanh(x), asinh(x),
       acosh(p + 1), atanh(u))
g <- c(gamma(p), lgamma(x), digamma(p), trigamma(p))
r <- c(round(x, 1), round(-x), signif(x * 1234.5678, 3L), sign(x), sqrt(p),
       floor(x), ceiling(x), trunc(x))
sum(a, b, h, g, r, na.rm = TRUE)
