#!/usr/bin/env bash
set -euo pipefail

sample_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
export SOURCE_DATE_EPOCH=0

need() {
    if ! command -v "$1" >/dev/null; then
        printf 'Compiler or linker missing: %s\n' "$1" >&2
        return 1
    fi
}

mode=${1:-all}
case "$mode" in
    all|elf|mingw|supplemental-pe) ;;
    *) printf 'Usage: %s [all|elf|mingw|supplemental-pe]\n' "$0" >&2; exit 2 ;;
esac

cd -- "$sample_dir"
mkdir -p bin
c_flags=(-std=c11 -g -O0 -fno-builtin -fno-inline -fdebug-prefix-map="$sample_dir"=.)
variants=(vulnerable corrected negative)
compiled_paths=()
missing_mingw=0

if [[ $mode == all || $mode == elf ]]; then
    native_compiler=${CC:-gcc}
    need "$native_compiler"
    for index in "${!variants[@]}"; do
        sources=(src/classroom.c)
        protection=(-fstack-protector-all -fPIE -pie -Wl,-z,relro,-z,now,-z,noexecstack)
        if [[ $index == 0 ]]; then
            sources+=(src/md5_fixture.c)
            protection=(-fno-stack-protector -fno-pie -no-pie -Wl,-z,norelro,-z,noexecstack)
        fi
        "$native_compiler" "${c_flags[@]}" "${protection[@]}" -DDEMO_VARIANT="$index" \
            "${sources[@]}" -o "bin/${variants[index]}.elf"
        compiled_paths+=("bin/${variants[index]}.elf")
    done
fi

if [[ $mode == all || $mode == mingw ]]; then
    windows_compiler=${MINGW_CC:-x86_64-w64-mingw32-gcc}
    if ! need "$windows_compiler"; then
        printf 'Ubuntu package: gcc-mingw-w64-x86-64\n' >&2
        missing_mingw=1
    else
        for index in "${!variants[@]}"; do
            sources=(src/classroom.c)
            protection=(-fstack-protector-strong -Wl,--nxcompat,--dynamicbase,--high-entropy-va)
            if [[ $index == 0 ]]; then
                sources+=(src/md5_fixture.c)
                protection=(-fno-stack-protector -Wl,--nxcompat,--disable-dynamicbase,--disable-high-entropy-va)
            fi
            "$windows_compiler" "${c_flags[@]}" "${protection[@]}" -Wl,--no-insert-timestamp \
                -DDEMO_VARIANT="$index" "${sources[@]}" -lbcrypt -o "bin/${variants[index]}.exe"
            compiled_paths+=("bin/${variants[index]}.exe")
        done
    fi
fi

if [[ $mode == supplemental-pe ]]; then
    need clang
    need ld
    dll_tool=${DLLTOOL:-llvm-dlltool-18}
    need "$dll_tool"
    build_dir=$(mktemp -d)
    trap 'rm -rf -- "$build_dir"' EXIT
    mkdir -p bin/supplemental
    for lib in msvcrt kernel32 bcrypt; do
        "$dll_tool" -m i386:x86-64 -d "src/$lib.def" -l "$build_dir/lib$lib.a"
    done
    clang_target=(--target=x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector)
    for index in "${!variants[@]}"; do
        clang "${clang_target[@]}" "${c_flags[@]}" -DOCTETVELLUM_FREESTANDING_PE \
            -DDEMO_VARIANT="$index" -c src/classroom.c -o "$build_dir/classroom.o"
        objects=("$build_dir/classroom.o")
        protection=(--dynamicbase --high-entropy-va --enable-reloc-section)
        if [[ $index == 0 ]]; then
            clang "${clang_target[@]}" "${c_flags[@]}" -c src/md5_fixture.c \
                -o "$build_dir/md5_fixture.o"
            objects+=("$build_dir/md5_fixture.o")
            protection=(--disable-dynamicbase --disable-high-entropy-va --disable-reloc-section)
        fi
        ld -mi386pep --subsystem console --entry classroom_pe_entry --no-insert-timestamp \
            --nxcompat "${protection[@]}" "${objects[@]}" -L "$build_dir" -lmsvcrt \
            -lkernel32 -lbcrypt -o "bin/supplemental/${variants[index]}.exe"
        compiled_paths+=("bin/supplemental/${variants[index]}.exe")
    done
fi
python3 - "${compiled_paths[@]}" <<'PY'
import hashlib
import json
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

manifest = json.loads(Path('expected_findings.json').read_text())
target = Path('build/sha256.json')
previous = json.loads(target.read_text()) if target.is_file() else {}
new_paths = set(sys.argv[1:])
compiled = {}
for sample in manifest['samples']:
    artifact = Path(sample['file'])
    if artifact.is_file() and not artifact.is_symlink():
        with artifact.open('rb') as stream:
            checksum = hashlib.file_digest(stream, 'sha256').hexdigest()
        relative = (Path('samples') / artifact).as_posix()
        if sample['file'] in new_paths or previous.get(checksum) == relative:
            compiled[checksum] = relative

target.parent.mkdir(exist_ok=True)
with NamedTemporaryFile(mode='w', encoding='utf-8', dir=target.parent, delete=False) as temporary:
    json.dump(compiled, temporary, indent=2, sort_keys=True)
    temporary.write('\n')
Path(temporary.name).replace(target)
PY
if (( ${#compiled_paths[@]} > 0 )); then
    printf 'Built %d fixture(s) in %s/bin\n' "${#compiled_paths[@]}" "$sample_dir"
fi
exit "$missing_mingw"
