# Base image for the ClusterFuzzLite setup: an OSS-Fuzz builder image with an
# instrumented R already compiled into /opt/r-prebuilt.
#
# Building R takes the better part of an hour, which is far too slow to repeat
# on every pull request.  This image pays that cost on a schedule; each CI run
# then only compiles the eight harnesses against the R baked in here.
#
# Build from the repository root -- the context must include ossfuzz.sh:
#
#   docker build -f docker/base/Dockerfile -t ghcr.io/r-devel/r-oss-fuzz/r-base:address .
#
# The R installed here is instrumented for one specific sanitizer/engine pair
# (address/libfuzzer by default).  Which pair is recorded in
# /opt/r-prebuilt/.fuzz-build-info, and .clusterfuzzlite/build.sh refuses to
# build against a mismatched image.
#
# Note this pins R to whatever trunk looked like when the image was built, so
# ClusterFuzzLite fuzzes a snapshot rather than live trunk.  The scheduled
# rebuild in .github/workflows/base-image.yml bounds how stale that gets.
# (OSS-Fuzz proper is unaffected: it checks out trunk on every daily build.)

# Keep the tag and the package list in step with projects/r/Dockerfile in
# google/oss-fuzz.  Ubuntu 24.04's glibc has no <rpc/xdr.h>, and R's
# configure stops without libtirpc-dev there.
FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04

RUN apt-get update && apt-get install -y --no-install-recommends \
        gfortran \
        libbz2-dev \
        libcurl4-openssl-dev \
        liblzma-dev \
        libpcre2-dev \
        libreadline-dev \
        libtirpc-dev \
        subversion \
        texinfo \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

# R's canonical source is SVN trunk, matching the OSS-Fuzz project definition.
# The checkout is retried (and resumed) because the SVN server sometimes drops
# the connection partway through; see checkout-r.sh.
COPY docker/base/checkout-r.sh /opt/checkout-r.sh
RUN /opt/checkout-r.sh

# ossfuzz.sh performs the actual R build (via R_BUILD_ONLY), so the R baked in
# here is configured identically to the R that the OSS-Fuzz build produces --
# the two setups cannot drift apart in how R itself is built.
COPY ossfuzz.sh /opt/ossfuzz.sh
COPY patches /opt/patches
COPY features /opt/features
COPY instrumentation /opt/instrumentation
COPY docker/base/build-r.sh /opt/build-r.sh

# Pull-request builds of this image (base-image.yml) pass R_PATCH_STRICT=1 so
# a patch that no longer applies fails the build; the published image keeps
# ossfuzz.sh's tolerant default.
ARG R_PATCH_STRICT=
RUN /opt/build-r.sh && rm -rf $SRC/r-source/.svn
