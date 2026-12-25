# gVisor's syscall tests (test/syscalls/linux) as static binaries in /t, for scripts/ci/gvisor.sh.
# Built in CI only; CI caches the image by the hash of this file.
FROM ubuntu:22.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git unzip zip patch diffutils pkg-config python3 python-is-python3 \
    build-essential crossbuild-essential-amd64 crossbuild-essential-arm64 clang libffi-dev libssl-dev
ARG BAZELISK=v1.26.0
RUN curl -fsSL -o /usr/local/bin/bazel \
    https://github.com/bazelbuild/bazelisk/releases/download/$BAZELISK/bazelisk-linux-amd64 \
    && chmod +x /usr/local/bin/bazel && useradd -m b && mkdir /src /t && chown b /src /t
# Bazel rules refuse to run as root
USER b
WORKDIR /src
# release-20261214.0
ARG GVISOR=f1cf95c55505de6f1f4b4d6601f49f00c580a153
RUN git init -q . && git fetch -q --depth 1 https://github.com/google/gvisor $GVISOR && git checkout -q FETCH_HEAD
# -k: a test that does not build is left out, not the whole suite
RUN bazel build -k --color=no --curses=no --linkopt=-static //test/syscalls/linux:all >/tmp/log 2>&1; \
    echo "bazel exit $?"; grep -E '^(ERROR|FAILED)|error:' /tmp/log | head -40; tail -15 /tmp/log
RUN cd bazel-bin/test/syscalls/linux && for f in $(find . -maxdepth 1 -type f -executable -printf '%f\n'); do \
      cp $f /t/ && chmod u+w /t/$f && strip /t/$f; \
      if [ -d $f.runfiles ] && [ -n "$(find -L $f.runfiles -type f ! -name $f ! -name MANIFEST ! -name _repo_mapping -print -quit)" ]; \
      then cp -rL $f.runfiles /t/; fi; \
    done; n=$(ls /t | grep -c '_test$'); echo "$n test binaries"; du -sh /t; [ $n -ge 40 ]

FROM ubuntu:22.04
COPY --from=build /t /t
WORKDIR /tmp
