z <- c(3+4i, -1i, 0i, 1e300+1e300i, NA)
w <- as.complex(c(2, -0.5))
m <- c(Re(z), Im(z), Mod(z), Arg(z))
k <- Conj(z) * z + w[1] ^ z[2] / (z[1] - 1)
f <- c(sqrt(z), exp(w), log(z[1:2]), sin(w), cos(w), tan(w), sinh(w),
       cosh(w), tanh(w), asin(w), acos(w), atan(w), asinh(w), acosh(w),
       atanh(w))
q <- c(round(z[1] / 7, 2), signif(z[2] * 3.14159, 3), cumsum(z)[2],
       cumprod(w)[2])
c(sum(f), prod(w), q, is.complex(k), is.finite(m[1]), z[1] == Conj(Conj(z[1])))
