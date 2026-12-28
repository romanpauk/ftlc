#!/usr/bin/env bash
# MIT License, see LICENSE
# Copyright (c) 2026 Rysana, Inc.
set -euo pipefail

ftlc=${1:-ftlc}
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
export TMPDIR="$root/build/scratch" FTLC_NOCACHE=1 LC_ALL=C
mkdir -p "$TMPDIR"
scratch=$(mktemp -d "$TMPDIR/freestanding.XXXXXX")
printf 'Freestanding test files and logs in %s\n' "$scratch"

cat > "$scratch/hosted.c" <<'EOF'
#if __STDC_HOSTED__ != 1
#error expected hosted C
#endif
int main(void) { return 0; }
EOF
cat > "$scratch/hosted.cpp" <<'EOF'
static_assert(__STDC_HOSTED__ == 1);
int main() { return 0; }
EOF
cat > "$scratch/tls.c" <<'EOF'
#if !defined(__STDC_HOSTED__) || __STDC_HOSTED__ != 0
#error expected freestanding C
#endif

static _Thread_local int tls_initialized = 19;
static _Thread_local int tls_zero;

int *initial_tls(void) { return &tls_initialized; }
int *zero_tls(void) { return &tls_zero; }
__attribute__((noinline)) int check_worker_tls(void) {
    return tls_initialized + tls_zero;
}
EOF
cat > "$scratch/callback.c" <<'EOF'
#if !defined(__STDC_HOSTED__) || __STDC_HOSTED__ != 0
#error expected freestanding C object
#endif
int apply_callback(int (*callback)(int), int value) { return callback(value); }
EOF
cat > "$scratch/default.c" <<'EOF'
#if !defined(__STDC_HOSTED__) || __STDC_HOSTED__ != 0
#error expected freestanding C entry
#endif
static _Thread_local volatile int single_init = 17;
static _Thread_local volatile int single_zero;
int main(void) { return single_init != 17 || single_zero != 0; }
EOF
cat > "$scratch/app.cpp" <<'EOF'
#include <atomic>
#include <cstdio>
#include <thread>
static_assert(__STDC_HOSTED__ == 0);

extern "C" int *initial_tls(void);
extern "C" int *zero_tls(void);
extern "C" int check_worker_tls(void);
extern "C" int apply_callback(int (*)(int), int);

volatile int ordinary_global = 7;
std::atomic<int> constructions{0};
std::atomic<int> destructions{0};

struct Lifecycle {
    Lifecycle() { ordinary_global = 8; }
    ~Lifecycle() { std::printf("global destructor after %d TLS destructors\n", destructions.load()); }
} lifecycle;

struct PerThread {
    int value;
    PerThread() : value(*initial_tls() + *zero_tls()) { ++constructions; }
    ~PerThread() { ++destructions; }
};
thread_local PerThread cpp_tls;

struct DuringThrow {
    int *cleanup;
    ~DuringThrow() { *cleanup = 1; }
};

__attribute__((noinline)) void throw_through_raii(int *cleanup) {
    DuringThrow guard{cleanup};
    throw 29;
}

bool check_exception() {
    int cleanup = 0;
    try {
        throw_through_raii(&cleanup);
    } catch (int value) {
        return value == 29 && cleanup == 1;
    }
    return false;
}

__attribute__((noinline)) int debug_location(int input) {
    int ordinary_local = input + ordinary_global;
    ordinary_global = ordinary_local + 1; // ordinary breakpoint
    return ordinary_local;
}

extern "C" int app(void) {
    if (apply_callback(debug_location, 13) != 21 || ordinary_global != 22)
        return 1;
    int *main_tls = initial_tls();
    if (*main_tls != 19 || *zero_tls() != 0)
        return 2;
    *main_tls = 31;
    *zero_tls() = 11;
    if (cpp_tls.value != 42 || !check_exception())
        return 3;

    int passed = 0;
    auto run_worker = [&] {
        int *initialized = initial_tls();
        int *zero = zero_tls();
        if (initialized == main_tls || *initialized != 19 || *zero != 0)
            return;
        *initialized = 23;
        *zero = 2;
        if (cpp_tls.value != 25 || check_worker_tls() != 25 || !check_exception())
            return;
        ++passed;
    };
    for (int attempt = 1; attempt <= 2; ++attempt) {
        std::thread worker(run_worker);
        worker.join();
        if (passed != attempt || constructions != attempt + 1 || destructions != attempt)
            return 4;
    }
    if (*main_tls != 31 || *zero_tls() != 11 || cpp_tls.value != 42)
        return 5;
    std::printf("workers=%d constructions=%d destructions=%d\n",
                passed, constructions.load(), destructions.load());
    return 17;
}
EOF

for source in hosted.c hosted.cpp; do
    "$ftlc" -E -dM "$scratch/$source" > "$scratch/$source.macros"
    grep -Fxq '#define __STDC_HOSTED__ 1' "$scratch/$source.macros"
    "$ftlc" "$scratch/$source" -o "$scratch/hosted"
    "$scratch/hosted"
    "$ftlc" -ffreestanding -fhosted -E -dM "$scratch/$source" > "$scratch/$source.override.macros"
    grep -Fxq '#define __STDC_HOSTED__ 1' "$scratch/$source.override.macros"
done
for source in tls.c app.cpp; do
    "$ftlc" -ffreestanding -E -dM "$scratch/$source" > "$scratch/$source.macros"
    grep -Fxq '#define __STDC_HOSTED__ 0' "$scratch/$source.macros"
done

"$ftlc" -ffreestanding -g -O0 "$scratch/default.c" -o "$scratch/default"
"$scratch/default"
"$ftlc" -ffreestanding -g -O0 -c "$scratch/callback.c" -o "$scratch/callback.o"
"$ftlc" -ffreestanding -g -O0 -e app "$scratch/app.cpp" "$scratch/tls.c" "$scratch/callback.o" -o "$scratch/app"
status=0
"$scratch/app" > "$scratch/run.log" || status=$?
if [[ $status != 17 ]]; then
    printf 'Expected app to return 17, got %d\n' "$status" >&2
    exit 1
fi
printf 'workers=2 constructions=3 destructions=2\nglobal destructor after 3 TLS destructors\n' > "$scratch/expected.log"
diff -u "$scratch/expected.log" "$scratch/run.log"

readelf -W -l "$scratch/app" > "$scratch/program-headers.log"
if grep -Eq '^ +(INTERP|DYNAMIC) ' "$scratch/program-headers.log"; then
    printf 'Expected a statically linked executable\n' >&2
    exit 1
fi

ordinary_line=$(awk '/ordinary breakpoint/ { print NR }' "$scratch/app.cpp")
cat > "$scratch/debug.gdb" <<EOF
set debuginfod enabled off
break app.cpp:$ordinary_line
break check_worker_tls
run
printf "ordinary %d %d %d\\n", input, ordinary_local, ordinary_global
continue
printf "worker C TLS %d %d\\n", tls_initialized, tls_zero
up
printf "worker C++ TLS %d\\n", cpp_tls.value
thread 1
printf "main C TLS %d %d\\n", tls_initialized, tls_zero
printf "main C++ TLS %d\\n", cpp_tls.value
EOF
gdb -nx -batch -x "$scratch/debug.gdb" "$scratch/app" > "$scratch/gdb.log" 2>&1
grep -Fxq 'ordinary 13 21 8' "$scratch/gdb.log"
grep -Fxq 'worker C TLS 23 2' "$scratch/gdb.log"
grep -Fxq 'worker C++ TLS 25' "$scratch/gdb.log"
grep -Fxq 'main C TLS 31 11' "$scratch/gdb.log"
grep -Fxq 'main C++ TLS 42' "$scratch/gdb.log"

gdb -nx -batch -ex 'set debuginfod enabled off' -ex start \
    -ex 'printf "single-thread TLS %d %d\n", single_init, single_zero' \
    "$scratch/default" > "$scratch/default.gdb.log" 2>&1
grep -Fxq 'single-thread TLS 17 0' "$scratch/default.gdb.log"
