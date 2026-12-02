"""Bounded binary metadata readers for educational PE and ELF files."""

import hashlib
import os
import stat
import struct
import xml.etree.ElementTree as ET
from pathlib import Path

MAX_BINARY_BYTES = 32 * 1024 * 1024
MAX_SECTIONS = 4096
MAX_SYMBOLS = 4096
MAX_NAME_BYTES = 512


class BinaryValidationError(ValueError):
    """The uploaded file is unsupported, oversized, or structurally invalid."""


class _Reader:
    def __init__(self, data, endian="<"):
        self.data = data
        self.endian = endian

    def unpack(self, layout, offset):
        fields = struct.Struct(self.endian + layout)
        if offset < 0 or offset + fields.size > len(self.data):
            raise BinaryValidationError("Binary header or table extends beyond the file")
        return fields.unpack_from(self.data, offset)

    def string(self, offset, end=None):
        if offset is None or not 0 <= offset < len(self.data):
            return ""
        end = min(len(self.data), offset + MAX_NAME_BYTES, end or len(self.data))
        terminator = self.data.find(b"\0", offset, end)
        if terminator < 0:
            return ""
        return self.data[offset:terminator].decode("utf-8", errors="replace")


def read_binary(path, *, max_bytes=MAX_BINARY_BYTES):
    """Read a regular file with hard bounds even if it changes while being read."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as stream:
            file_stat = os.fstat(stream.fileno())
            if not stat.S_ISREG(file_stat.st_mode):
                raise BinaryValidationError("A regular binary file is required")
            if not 0 < file_stat.st_size <= max_bytes:
                raise BinaryValidationError(f"The file must be nonempty and at most {max_bytes // (1024 ** 2)} MiB")
            data = stream.read(max_bytes + 1)
    except OSError as error:
        raise BinaryValidationError(f"Could not open the binary as a regular file ({error.strerror})") from error
    if len(data) != file_stat.st_size:
        raise BinaryValidationError("The binary changed size while it was being read")
    return data


def detect_format(data):
    """Classify a signature, checking the nested PE signature after the DOS stub."""
    if data.startswith(b"\x7fELF"):
        if len(data) < 16 or data[4] not in (1, 2) or data[5] not in (1, 2) or data[6] != 1:
            raise BinaryValidationError("Invalid ELF identification header")
        return "ELF"
    if data.startswith(b"MZ") and len(data) >= 64:
        (pe_offset,) = _Reader(data).unpack("I", 60)
        if pe_offset >= 64 and data[pe_offset:pe_offset + 4] == b"PE\0\0":
            return "PE"
    raise BinaryValidationError("Expected a Windows PE EXE/DLL or a Linux ELF executable/shared object")


def inspect_binary(path):
    return inspect_binary_data(read_binary(path), Path(path).name)


def inspect_binary_data(data, filename):
    if not 0 < len(data) <= MAX_BINARY_BYTES:
        raise BinaryValidationError(f"The file must be nonempty and at most {MAX_BINARY_BYTES // (1024 ** 2)} MiB")
    binary_format = detect_format(data)
    metadata = _parse_pe(data) if binary_format == "PE" else _parse_elf(data)
    return {"filename": Path(filename).name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "format": binary_format, **metadata}


def _parse_pe(data):
    reader = _Reader(data)
    (pe_offset,) = reader.unpack("I", 60)
    machine, section_count, _, _, _, optional_size, characteristics = reader.unpack("HHIIIHH", pe_offset + 4)
    if section_count == 0 or section_count > 96 or not characteristics & 0x0002:
        raise BinaryValidationError("Invalid PE image characteristics or section count")
    optional = pe_offset + 24
    (magic,) = reader.unpack("H", optional)
    if magic not in (0x10b, 0x20b):
        raise BinaryValidationError("Unsupported PE optional header")
    is_64 = magic == 0x20b
    directory_start = optional + (112 if is_64 else 96)
    if optional + optional_size < directory_start:
        raise BinaryValidationError("Truncated PE optional header")
    (entry,) = reader.unpack("I", optional + 16)
    (image_base,) = reader.unpack("Q" if is_64 else "I", optional + (24 if is_64 else 28))
    (headers_size,) = reader.unpack("I", optional + 60)
    (dll_flags,) = reader.unpack("H", optional + 70)
    (directory_count,) = reader.unpack("I", directory_start - 4)
    if directory_count > (optional + optional_size - directory_start) // 8:
        raise BinaryValidationError("PE data directories exceed the optional header")
    directories = [reader.unpack("II", directory_start + index * 8) for index in range(min(directory_count, 16))]
    directories += [(0, 0)] * (16 - len(directories))
    sections = []
    mapped_sections = []
    for index in range(section_count):
        name, vsize, addr, raw_size, raw_offset, _, _, _, _, flags = reader.unpack(
            "8sIIIIIIHHI", optional + optional_size + index * 40
        )
        if raw_size and raw_offset + raw_size > len(data):
            raise BinaryValidationError("A PE section extends beyond the file")
        mapped_sections.append((addr, max(vsize, raw_size), raw_offset, raw_size))
        sections.append({"name": name.split(b"\0", 1)[0].decode("ascii", errors="replace"),
                         "address": hex(image_base + addr), "size": vsize or raw_size,
                         "flags": _flag_names(flags, ((0x40000000, "R"), (0x80000000, "W"), (0x20000000, "X")))})

    def file_offset(rva, size=1):
        if 0 <= rva < headers_size and rva + size <= min(headers_size, len(data)):
            return rva
        for addr, extent, raw_offset, raw_size in mapped_sections:
            if addr <= rva < addr + extent and rva - addr + size <= raw_size:
                return raw_offset + rva - addr
        return None

    limitations = []
    imports, libraries = _pe_imports(reader, directories[1], directories[13], is_64,
                                     image_base, file_offset, limitations)
    exports = _pe_exports(reader, directories[0], image_base, file_offset, limitations)
    mitigations = _pe_mitigations(reader, directories, machine, is_64, dll_flags, characteristics, file_offset)
    execution_levels = _pe_execution_levels(reader, directories[2], file_offset, limitations)
    architecture = {0x14c: "x86", 0x8664: "x86-64", 0x1c0: "ARM", 0x1c4: "ARM Thumb-2",
                    0xaa64: "AArch64", 0x5064: "RISC-V 64", 0x6264: "LoongArch64"}.get(machine, f"PE machine {machine:#x}")
    return {"kind": "DLL" if characteristics & 0x2000 else "EXE", "architecture": architecture,
            "entry_point": hex(image_base + entry) if entry else None, "sections": sections,
            "libraries": libraries, "imports": imports, "exports": exports,
            "mitigations": mitigations, "execution_levels": execution_levels, "metadata_limitations": limitations}


def _pe_execution_levels(reader, directory, file_offset, limitations):
    """Read requestedExecutionLevel from RT_MANIFEST resource ID 1 translations."""
    rva, size = directory
    if not rva or size < 16:
        return []

    def uniform_table(relative):
        if relative + 16 > size or (address := file_offset(rva + relative, 16)) is None:
            raise BinaryValidationError("Invalid PE resource directory")
        named, numbered = reader.unpack("HH", address + 12)
        length = (named + numbered) * 8
        start = file_offset(rva + relative + 16, length) if length else None
        if length and (start is None or length > 8192 or relative + 16 + length > size):
            raise BinaryValidationError("Invalid PE resource table bounds")
        return [reader.unpack("II", start + index) for index in range(0, length, 8)]

    def find_directory(entries, identifier):
        return next((value & 0x7fffffff for key, value in entries if key == identifier and value & 0x80000000), None)

    levels = []
    try:
        manifest_type = find_directory(uniform_table(0), 24)
        if manifest_type is None:
            return levels
        manifest_id = find_directory(uniform_table(manifest_type), 1)
        if manifest_id is None:
            return levels
        for language, offset in uniform_table(manifest_id)[:16]:
            if language & 0x80000000 or offset & 0x80000000 or offset + 16 > size:
                continue
            descriptor = file_offset(rva + offset, 16)
            if descriptor is None:
                continue
            data_rva, length = reader.unpack("II", descriptor)
            if not 0 < length <= 64 * 1024 or (start := file_offset(data_rva, length)) is None:
                continue
            document = reader.data[start:start + length]
            encoding = "utf-16" if document.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
            text = document.decode(encoding).rstrip("\x00")
            if "<!DOCTYPE" in text or "<!ENTITY" in text:
                continue
            node = ET.fromstring(text).find("{*}trustInfo/{*}security/{*}requestedPrivileges/{*}requestedExecutionLevel")
            if node is not None and node.get("level") in {"asInvoker", "highestAvailable", "requireAdministrator"}:
                levels.append({"level": node.get("level"), "ui_access": node.get("uiAccess"), "language_id": language})
    except (BinaryValidationError, UnicodeError, ET.ParseError):
        limitations.append("An embedded Windows application manifest could not be fully interpreted.")
    return levels


def _pe_imports(reader, regular, delayed, is_64, image_base, file_offset, limitations):
    imports = []
    libraries = []
    word_size = 8 if is_64 else 4
    ordinal_bit = 1 << (word_size * 8 - 1)
    for (table_rva, table_size), descriptor_size in ((regular, 20), (delayed, 32)):
        if not table_rva or not table_size:
            continue
        for index in range(min(table_size // descriptor_size, MAX_SYMBOLS)):
            descriptor = file_offset(table_rva + index * descriptor_size, descriptor_size)
            if descriptor is None:
                limitations.append("Part of a PE import descriptor table is unavailable")
                break
            if descriptor_size == 20:
                lookup, _, _, name_rva, first_thunk = reader.unpack("IIIII", descriptor)
                thunk = lookup or first_thunk
            else:
                attrs, name_rva, _, address_table, name_table, _, _, _ = reader.unpack("IIIIIIII", descriptor)
                thunk = name_table or address_table
                if name_rva and not attrs & 1:
                    name_rva -= image_base
                    thunk -= image_base
            if name_rva == 0:
                break
            library = reader.string(file_offset(name_rva))
            if not library or not thunk:
                limitations.append("A PE imported library or thunk table is unavailable")
                continue
            if library not in libraries:
                libraries.append(library)
            for slot in range(MAX_SYMBOLS - len(imports)):
                offset = file_offset(thunk + slot * word_size, word_size)
                if offset is None:
                    break
                (reference,) = reader.unpack("Q" if is_64 else "I", offset)
                if not reference:
                    break
                if reference & ordinal_bit:
                    name = f"#{reference & 0xffff}"
                else:
                    name = reader.string(file_offset(reference + 2))
                if name:
                    imports.append({"library": library, "name": name, "delayed": descriptor_size == 32})
                else:
                    break
            if len(imports) >= MAX_SYMBOLS:
                limitations.append(f"PE imports capped at {MAX_SYMBOLS} entries")
                return imports, libraries
    return imports, libraries


def _pe_exports(reader, directory, image_base, file_offset, limitations):
    directory_rva, directory_size = directory
    if not directory_rva or not directory_size:
        return []
    offset = file_offset(directory_rva, 40)
    if offset is None:
        limitations.append("PE export directory is unavailable")
        return []
    _, _, _, _, _, ordinal_base, address_count, name_count, addresses, names, ordinals = reader.unpack("IIHHIIIIIII", offset)
    if max(address_count, name_count) > MAX_SYMBOLS:
        limitations.append(f"PE exports capped at {MAX_SYMBOLS} entries")
    named = {}
    for index in range(min(name_count, MAX_SYMBOLS)):
        name_offset = file_offset(names + index * 4, 4)
        ordinal_offset = file_offset(ordinals + index * 2, 2)
        if name_offset is None or ordinal_offset is None:
            limitations.append("Part of the PE export name table is unavailable")
            break
        (name_rva,) = reader.unpack("I", name_offset)
        (ordinal_index,) = reader.unpack("H", ordinal_offset)
        name = reader.string(file_offset(name_rva))
        if name:
            named.setdefault(ordinal_index, []).append(name)
    exports = []
    for index in range(min(address_count, MAX_SYMBOLS)):
        offset = file_offset(addresses + 4 * index, 4)
        if offset is None:
            limitations.append("Part of the PE export address table is unavailable")
            break
        (function_rva,) = reader.unpack("I", offset)
        if function_rva:
            forwarded = directory_rva <= function_rva < directory_rva + directory_size
            for name in named.get(index, [f"#{ordinal_base + index}"]):
                exports.append({"name": name, "address": None if forwarded else hex(image_base + function_rva),
                                "forwarder": reader.string(file_offset(function_rva)) if forwarded else None})
    return exports


def _pe_mitigations(reader, directories, machine, is_64, dll_flags, characteristics, file_offset):
    reloc_rva, reloc_size = directories[5]
    dynamic_base = bool(dll_flags & 0x40)
    aslr = "missing"
    if dynamic_base:
        aslr = "unavailable" if reloc_size and file_offset(reloc_rva) is None else _state(
            reloc_rva and reloc_size and not characteristics & 0x0001
        )
    load_rva, load_size = directories[10]
    load_offset = file_offset(load_rva, 4) if load_rva and load_size >= 4 else None
    load_struct_size = min(load_size, reader.unpack("I", load_offset)[0]) if load_offset is not None else 0
    guard_offset = 144 if is_64 else 88
    guard_position = file_offset(load_rva + guard_offset, 4) if load_struct_size >= guard_offset + 4 else None
    cfg = "missing"
    if dll_flags & 0x4000:
        cfg = "unavailable" if guard_position is None else _state(reader.unpack("I", guard_position)[0] & 0x100)
    safe_seh = "unavailable"
    if machine == 0x14c and not dll_flags & 0x0400:
        if not load_rva and not load_size:
            safe_seh = "missing"
        elif load_struct_size >= 72 and file_offset(load_rva + 64, 8) is not None:
            handler_table, handler_count = reader.unpack("II", file_offset(load_rva + 64, 8))
            safe_seh = _state(handler_table and handler_count)
    return {"nx": _state(dll_flags & 0x100), "aslr": aslr,
            "high_entropy_va": _state(dll_flags & 0x20) if is_64 else "unavailable",
            "cfg": cfg, "safe_seh": safe_seh}


def _parse_elf(data):
    is_64 = data[4] == 2
    reader = _Reader(data, "<" if data[5] == 1 else ">")
    (kind, machine, version, entry, phoff, shoff, _, ehsize, phsize, phnum,
     shsize, shnum, shnames) = reader.unpack("HHIQQQIHHHHHH" if is_64 else "HHIIIIIHHHHHH", 16)
    minimum_header = 64 if is_64 else 52
    section_layout = "IIQQQQIIQQ" if is_64 else "IIIIIIIIII"
    program_layout = "IIQQQQQQ" if is_64 else "IIIIIIII"
    if kind not in (2, 3) or version != 1 or ehsize < minimum_header or ehsize > len(data):
        raise BinaryValidationError("Invalid or unsupported ELF executable or shared-object header")
    if shoff and shsize < struct.calcsize("<" + section_layout):
        raise BinaryValidationError("Invalid ELF section header size")
    if shoff and (not shnum or phnum == 0xffff or shnames == 0xffff):
        section_zero = reader.unpack(section_layout, shoff)
        shnum = shnum or section_zero[5]
        phnum = section_zero[7] if phnum == 0xffff else phnum
        shnames = section_zero[6] if shnames == 0xffff else shnames
    if shnum > MAX_SECTIONS or phnum > MAX_SECTIONS:
        raise BinaryValidationError(f"ELF header count exceeds the supported limit of {MAX_SECTIONS}")
    if shnum and (shoff < minimum_header or shoff + shnum * shsize > len(data)):
        raise BinaryValidationError("Invalid ELF section table range")
    if phnum and (phsize < struct.calcsize("<" + program_layout) or phoff < minimum_header
                  or phoff + phnum * phsize > len(data)):
        raise BinaryValidationError("Invalid ELF program table range")

    program_headers = []
    for index in range(phnum):
        values = reader.unpack(program_layout, phoff + index * phsize)
        if is_64:
            header_type, flags, offset, address, _, size, _, _ = values
        else:
            header_type, offset, address, _, size, _, flags, _ = values
        if size and offset + size > len(data):
            raise BinaryValidationError("An ELF segment extends beyond the file")
        program_headers.append((header_type, flags, offset, address, size))

    section_headers = [reader.unpack(section_layout, shoff + index * shsize) for index in range(shnum)]
    if shnames >= shnum and shnames:
        raise BinaryValidationError("Invalid ELF section name table index")
    for _, header_type, _, _, offset, size, *_ in section_headers:
        if header_type not in (0, 8) and size and offset + size > len(data):
            raise BinaryValidationError("An ELF section extends beyond the file")
    names_position = section_headers[shnames][4] if shnames else 0
    names_end = names_position + section_headers[shnames][5] if shnames else 0
    sections = []
    for index, section in enumerate(section_headers):
        name_offset, _, flags, address, _, size, *_ = section
        name = reader.string(names_position + name_offset, names_end) if names_end else ""
        sections.append({"name": name or f"(section {index})", "address": hex(address), "size": size,
                         "flags": _flag_names(flags, ((0x2, "A"), (0x1, "W"), (0x4, "X")))})

    limitations = []
    dynamic, libraries = _elf_dynamic(reader, program_headers, is_64, limitations)
    imports, exports = _elf_symbols(reader, section_headers, is_64, limitations)
    if not shnum:
        limitations.append("ELF section names and dynamic symbols are unavailable without section headers")
    pie_flag = bool(dynamic.get(0x6ffffffb, 0) & 0x08000000)
    has_interpreter = any(header[0] == 3 for header in program_headers)
    executable = kind == 2 or has_interpreter or pie_flag
    mitigations = _elf_mitigations(program_headers, dynamic, executable, kind, imports, exports)
    architecture = {3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 22: "s390x", 40: "ARM",
                    62: "x86-64", 183: "AArch64", 243: "RISC-V", 258: "LoongArch"}.get(machine, f"ELF machine {machine:#x}")
    return {"kind": "executable" if executable else "shared object", "architecture": architecture,
            "entry_point": hex(entry) if entry else None, "sections": sections, "imports": imports,
            "libraries": libraries, "exports": exports, "mitigations": mitigations,
            "metadata_limitations": limitations}


def _elf_dynamic(reader, segments, is_64, limitations):
    dynamic = {}
    needed = []
    dynamic_segment = next((segment for segment in segments if segment[0] == 2), None)
    if dynamic_segment is None:
        return dynamic, []
    _, _, offset, _, size = dynamic_segment
    layout = "QQ" if is_64 else "II"
    step = struct.calcsize("<" + layout)
    for displacement in range(0, min(size // step, MAX_SYMBOLS) * step, step):
        tag, value = reader.unpack(layout, offset + displacement)
        if not tag:
            break
        if tag == 1:
            needed.append(value)
        dynamic[tag] = value
    else:
        limitations.append("The ELF dynamic table is incomplete or exceeds the scanning limit")
        dynamic.clear()
        return dynamic, []
    string_address, string_size = dynamic.get(5), dynamic.get(10, 0)
    if string_address is not None:
        for header_type, _, offset, address, size in segments:
            if header_type == 1 and address <= string_address < address + size:
                base = offset + string_address - address
                end = min(base + string_size, offset + size)
                names = [reader.string(base + name, end) for name in needed if base + name < end]
                return dynamic, list(dict.fromkeys(name for name in names if name))
    if needed:
        limitations.append("ELF imported library names are unavailable from the dynamic string table")
    return dynamic, []


def _elf_symbols(reader, headers, is_64, limitations):
    imports, exports = [], []
    layout = "IBBHQQ" if is_64 else "IIIBBH"
    minimum = struct.calcsize("<" + layout)
    for section in headers:
        _, header_type, _, _, offset, size, link, _, _, entry_size = section
        if header_type != 11:
            continue
        if not 0 <= link < len(headers) or entry_size < minimum:
            limitations.append("An ELF dynamic symbol table has invalid linkage or entry size")
            continue
        strings = headers[link]
        if strings[1] != 3:
            limitations.append("An ELF dynamic symbol table has no usable string table")
            continue
        start = strings[4]
        end = start + strings[5]
        if size // entry_size > MAX_SYMBOLS:
            limitations.append(f"ELF dynamic symbols capped at {MAX_SYMBOLS} entries")
        for index in range(min(size // entry_size, MAX_SYMBOLS)):
            item = reader.unpack(layout, offset + index * entry_size)
            if is_64:
                name_index, info, other, shndx, value, _ = item
            else:
                name_index, value, _, info, other, shndx = item
            if info >> 4 not in (1, 2, 10) or not name_index or start + name_index >= end:
                continue
            name = reader.string(start + name_index, end)
            if name and shndx == 0:
                imports.append({"library": None, "name": name})
            elif name and other & 3 in (0, 3):
                exports.append({"name": name, "address": hex(value)})
        break
    return imports, exports


def _elf_mitigations(segments, dynamic, executable, kind, imports, exports):
    stack = next((header for header in segments if header[0] == 0x6474e551), None)
    has_relro = any(header[0] == 0x6474e552 for header in segments)
    dynamic_segment = any(header[0] == 2 for header in segments)
    binding_now = 24 in dynamic or bool(dynamic.get(30, 0) & 8 or dynamic.get(0x6ffffffb, 0) & 1)
    return {
        "nx": _state(not stack[1] & 1) if stack else "unavailable",
        "pie": _state(kind == 3) if executable else "unavailable",
        "relro": _state(has_relro) if segments else "unavailable",
        "full_relro": _state(has_relro and binding_now) if dynamic_segment and dynamic else "unavailable",
        "stack_canary": "present" if any(symbol["name"] in ("__stack_chk_fail", "__stack_chk_fail_local")
                                        for symbol in imports + exports) else "unavailable",
    }


def _state(enabled):
    return "present" if enabled else "missing"


def _flag_names(flags, definitions):
    return "".join(name for mask, name in definitions if flags & mask)
