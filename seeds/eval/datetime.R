lt <- list(sec = c(0, 59.5), min = c(30, 0), hour = c(23L, 0L),
           mday = c(31L, 1L), mon = c(11L, 0L), year = c(126, 127),
           wday = c(4L, 5L), yday = c(364L, 0L), isdst = c(0L, -1L),
           zone = c("UTC", ""), gmtoff = c(NA, 0L))
filled <- unCfillPOSIXlt(lt)
nine <- unCfillPOSIXlt(lt[1:9])
attr(lt, "tzone") <- "UTC"
attr(lt, "balanced") <- TRUE
lt$sec <- 61
kept <- unCfillPOSIXlt(lt)
list(attributes(filled), is.integer(nine$min), length(kept$sec))
