# The Linux Test Project's syscall tests, for scripts/ci/conformance.sh. Built in CI only.
FROM ubuntu:24.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates git build-essential autoconf automake m4 pkgconf bison flex linux-libc-dev
ARG LTP=20260529
RUN git clone -q --depth 1 -b $LTP https://github.com/linux-test-project/ltp /src
WORKDIR /src
RUN (make autotools && ./configure --prefix=/opt/ltp && make -j$(nproc) && make install) >/tmp/log 2>&1 \
    || { tail -60 /tmp/log; exit 1; }
RUN find /opt/ltp/testcases/bin -type f -exec strip {} + 2>/dev/null; \
    cd /opt/ltp && find runtest -type f ! -name syscalls -delete

FROM ubuntu:24.04
COPY --from=build /opt/ltp/testcases/bin /opt/ltp/testcases/bin
COPY --from=build /opt/ltp/runtest /opt/ltp/runtest
ENV LTPROOT=/opt/ltp LTP_COLORIZE_OUTPUT=0 PATH=/opt/ltp/testcases/bin:/usr/sbin:/usr/bin:/sbin:/bin
WORKDIR /tmp
