#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 ]]; then
    printf 'usage: %s TI_C6000_ROOT OUTDIR\n' "$0" >&2
    exit 2
fi
src=$(cd "$(dirname "$0")" && pwd)
cgt=$(cd "$1" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)

mkdir -p "$out/operators"
(
    cd "$out/operators"
    "$cgt/bin/cl6x" -mv6600 --abi=eabi -O3 -c "$src/operators.asm" "$src/compact_operators.asm"
    "$cgt/bin/cl6x" -mv6600 -z --entry_point=fixture_operators --unused_section_elimination=off \
        --output_file=operators.elf operators.obj compact_operators.obj "$src/layout.cmd"
    "$cgt/bin/strip6x" -p operators.elf -o operators.strip.elf
)

for name in O0 O3 O3-none O3-lzss; do
    opt=${name:1:1}
    variant="$out/$name"
    compression=()
    if [[ "$name" == O3-none ]]; then
        compression+=(--cinit_compression=off)
    elif [[ "$name" == O3-lzss ]]; then
        compression+=(--cinit_compression=lzss)
    fi
    mkdir -p "$variant"
    (
        cd "$variant"
        "$cgt/bin/cl6x" -mv6600 --abi=eabi --c99 -g "-O$opt" --gen_func_subsections=on \
            --include_path="$cgt/include" -c "$src/entry.c" "$src/kernels.c" "$src/switch.c"
        "$cgt/bin/cl6x" -mv6600 --abi=eabi -c "$src/wide_logic.asm" "$src/control_flow.asm" "$src/compact_logic.asm" \
            "$src/pointer_calls.asm" "$src/guarded_switch.asm" "$src/split_switch.asm" "$src/body_flow.asm" \
            "$src/scheduled_refs.asm" "$src/software_loops.asm" "$src/pointer_origins.asm" "$src/registry_callbacks.asm" \
            "$src/callback_tables.asm"
        "$cgt/bin/cl6x" -mv6600 -z --entry_point=c66_fixture_start --rom_model \
            "${compression[@]}" \
            -m fixture.map --xml_link_info=fixture.xml --output_file=fixture.elf \
            entry.obj kernels.obj switch.obj wide_logic.obj control_flow.obj compact_logic.obj pointer_calls.obj \
            guarded_switch.obj split_switch.obj body_flow.obj scheduled_refs.obj software_loops.obj pointer_origins.obj \
            registry_callbacks.obj callback_tables.obj \
            "$src/layout.cmd" -i"$cgt/lib" -lrts6600_elf.lib
        "$cgt/bin/strip6x" -p fixture.elf -o=fixture.strip.elf
    )
done
