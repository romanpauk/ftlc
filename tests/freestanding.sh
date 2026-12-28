#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
compiler=$(realpath "${1:-$root/build/stage1}")
if [[ ! -x $compiler ]]; then
    printf 'Expected an executable compiler at %s\n' "$compiler" >&2
    exit 1
fi

mkdir -p "$root/build/scratch"
work=$(mktemp -d "$root/build/scratch/freestanding.XXXXXX")
trap 'status=$?; if [[ $status == 0 ]]; then rm -rf -- "$work"; else printf "Test files are in %s\n" "$work" >&2; fi' EXIT
cd "$work"
export TMPDIR=$work FTLC_NOCACHE=1

cat >main.c <<'C'
extern int external_data;
extern int external_function(int);
extern void set_external(int);
__attribute__((section(".data.kernel"))) int configured = 7;
int *data_pointer = &external_data;

int answer(void) {
    int before = external_data;
    set_external(before + 3);
    return external_function(before) + configured + external_data;
}
C
cat >data.c <<'C'
extern int external_data;
void set_external(int value) { external_data = value; }
C
cat >start.s <<'ASM'
.section .text.start,"ax",@progbits
.globl _start
_start:
    call answer
    mov %eax, %edi
    mov $60, %eax
    syscall
.globl external_function
external_function:
    lea 12(%rdi), %eax
    ret
.data
.globl external_data
external_data:
    .long 10
.section .note.GNU-stack,"",@progbits
ASM
cat >link.ld <<'LD'
ENTRY(_start)
SECTIONS {
    . = 0x401000;
    .text : { *(.text.start) *(.text .text.*) }
    .rodata : { *(.rodata .rodata.*) }
    . = ALIGN(0x1000);
    .data : { *(.data.kernel) *(.data .data.*) }
    .bss : { *(.bss .bss.*) }
}
LD
cat >invalid-abi.c <<'C'
int variadic(int value, ...) { return value; }
C
cat >hosted.c <<'C'
#include <stdio.h>
int main(void) { return puts("hosted") < 0; }
C

as --64 start.s -o start.o
for opt in -O0 -O3; do
    "$compiler" -ffreestanding -mno-red-zone "$opt" -c main.c -o main.o
    "$compiler" -ffreestanding "$opt" -c data.c -o data.o
    readelf -h -S -s -r -W main.o > object.txt
    grep -Eq 'Type:[[:space:]]+REL \(Relocatable file\)' object.txt
    grep -Eq '\.data\.kernel[[:space:]]+PROGBITS' object.txt
    grep -Eq 'R_X86_64_64[[:space:]]+.*external_data' object.txt
    grep -Eq 'R_X86_64_.*external_function' object.txt
    ld -T link.ld start.o main.o data.o -o app
    status=0
    ./app || status=$?
    if [[ $status != 42 ]]; then
        printf 'Expected exit 42 from %s app and got %s\n' "$opt" "$status" >&2
        exit 1
    fi
done

"$compiler" -ffreestanding -E -dM main.c > freestanding.txt
"$compiler" -E -dM hosted.c > hosted.txt
grep -qx '#define __STDC_HOSTED__ 0' freestanding.txt
grep -qx '#define __STDC_HOSTED__ 1' hosted.txt
if "$compiler" -ffreestanding -c invalid-abi.c -o invalid-abi.o > invalid-abi.txt 2>&1; then
    printf 'Expected the variadic ABI to be rejected\n' >&2
    exit 1
fi
grep -q 'needs a prototyped SysV signature' invalid-abi.txt
"$compiler" -c hosted.c -o hosted.o
"$compiler" hosted.o -o hosted
[[ $(./hosted) == hosted ]]
