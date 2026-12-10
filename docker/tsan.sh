#!/usr/bin/env bash
#
# ThreadSanitizer runtime gate for the C++ pool. Builds the test suite with
# -DSANITIZE_THREAD=ON and runs the doctest corpus -- most importantly the
# cross-thread stress tests (reactor read loop vs. work-thread notify vs.
# EPOLLOUT flush on one SocketConnection) -- under TSan, so a data race or
# lock-order inversion fails the gate. Complements sanitize.sh (ASan+UBSan):
# TSan cannot combine with ASan, so it gets its own build tree and pass.
#
# Source is mounted read-only at /src; the instrumented build lives in /build.
# Invoke via the toolchain image:
#   docker run --rm --security-opt seccomp=unconfined -v "$PWD:/src:ro" \
#       -v erikslund-tsan-build:/build \
#       --entrypoint /usr/local/bin/tsan.sh erikslund-pool-build
#
set -euo pipefail

BUILD_DIR=/build/cmake
echo "==> configure (Debug + TSan)"
cmake -S /src -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Debug -DSANITIZE_THREAD=ON >/dev/null

# Every executable ctest will invoke (see the note in sanitize.sh). The sv2-noise tests are
# single-threaded, so TSan has nothing to find there; they are built so ctest can run the suite.
echo "==> build test targets (instrumented)"
cmake --build "$BUILD_DIR" -j"$(nproc)" --target \
    erikslund_tests sv2_noise_tests sv2_noise_credentials_tests sv2_noise_credentials

echo "==> test (TSan halt-on-error)"
export TSAN_OPTIONS=halt_on_error=1:abort_on_error=0:second_deadlock_stack=1
# TSan aborts ("incompatible memory layout ... unable to disable ASLR") on hosts whose ASLR
# entropy exceeds what its shadow mapping tolerates. setarch -R disables ASLR for the process and
# its children, so wrapping ctest sidesteps it; fall back to a plain run where setarch is missing
# or blocked (it needs the personality() syscall -- add `--security-opt seccomp=unconfined` to the
# docker run if setarch reports EPERM).
if command -v setarch >/dev/null 2>&1 && setarch -R true 2>/dev/null; then
    setarch -R ctest --test-dir "$BUILD_DIR" --output-on-failure
else
    ctest --test-dir "$BUILD_DIR" --output-on-failure
fi

echo "==> OK: TSan clean"
