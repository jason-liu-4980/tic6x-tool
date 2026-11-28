# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Recover C6000 EABI ROM initialization tables and initialized words."""

import hashlib
import struct
from itertools import combinations_with_replacement

from elftools.elf.constants import SH_FLAGS

BOUND_NAMES = ("__TI_Handler_Table_Base", "__TI_Handler_Table_Limit",
               "__TI_CINIT_Base", "__TI_CINIT_Limit")
WORD = struct.Struct("<I")
RECORD = struct.Struct("<II")


def read_layout(elf):
    cinit = elf.get_section_by_name(".cinit")
    if cinit is None or not cinit["sh_size"]:
        return None
    destinations = {
        section["sh_addr"]: (section.name, section["sh_size"])
        for section in elf.iter_sections()
        if section["sh_type"] == "SHT_NOBITS" and section["sh_flags"] & SH_FLAGS.SHF_ALLOC
        and section["sh_size"]
    }
    symbols = elf.get_section_by_name(".symtab")
    values = {} if symbols is None else {symbol.name: symbol["st_value"] for symbol in symbols.iter_symbols()
                                          if symbol.name in BOUND_NAMES}
    bounds = tuple(values[name] for name in BOUND_NAMES) if len(values) == 4 else None
    return cinit["sh_addr"], cinit.data(), destinations, bounds


def parse_tables(layout, heads, bounds):
    base, raw, destinations, _ = layout
    handler, handler_end, table, table_end = bounds
    if (not base <= handler < handler_end <= table < table_end <= base + len(raw)
            or handler % 4 or (handler_end - handler) % 4 or handler_end - handler > 1024
            or table % 4 or (table_end - table) % RECORD.size):
        return None
    handlers = [value for (value,) in WORD.iter_unpack(raw[handler - base:handler_end - base])]
    if any(address not in heads for address in handlers):
        return None
    records = list(RECORD.iter_unpack(raw[table - base:table_end - base]))
    if (any(not base <= load < table or handler <= load < handler_end or run not in destinations
            for load, run in records)
            or len({load for load, _ in records}) != len(records)
            or len({run for _, run in records}) != len(records)
            or any(raw[load - base] >= len(handlers) for load, _ in records)):
        return None
    return handlers, records


def discover_tables(layout, heads, references):
    if layout[3]:
        parsed = parse_tables(layout, heads, layout[3])
        return (layout[3], parsed, "elf_symbols") if parsed else None

    sites = sorted((ref["sequence"][0]["address"], ref["address"]) for ref in references)
    matches = {}
    for index, (site, _) in enumerate(sites):
        nearby = set()
        for address, value in sites[index:]:
            if address - site > 0x80:
                break
            nearby.add(value)
        for bounds in combinations_with_replacement(sorted(nearby), 4):
            if bounds in matches:
                continue
            parsed = parse_tables(layout, heads, bounds)
            if parsed:
                matches[bounds] = parsed
    if len(matches) == 1:
        bounds, parsed = matches.popitem()
        return bounds, parsed, "startup_constants"
    return None


def decode_none(payload, expected, load):
    if load % 4 or len(payload) < 8 or WORD.unpack_from(payload, 4)[0] != expected:
        raise ValueError("invalid uncompressed record")
    end = 8 + expected
    if end > len(payload):
        raise ValueError("truncated uncompressed record")
    return payload[8:end], end


def decode_zero(payload, expected, load):
    if load % 4 or len(payload) < 8 or WORD.unpack_from(payload, 4)[0] != expected:
        raise ValueError("invalid zero-init record")
    return bytes(expected), 8


def decode_rle24(payload, expected, _load):
    # The first byte selects the handler; the following byte is the RLE delimiter.
    position = 1

    def take(count):
        nonlocal position
        end = position + count
        if end > len(payload):
            raise ValueError("truncated RLE24 record")
        value = int.from_bytes(payload[position:end], "big")
        position = end
        return value

    delimiter = take(1)
    result = bytearray()
    while True:
        value = take(1)
        run = 1
        if value == delimiter:
            run = take(1)
            if not run:
                run = take(2)
                if not run:
                    if len(result) != expected:
                        raise ValueError("RLE24 decoded size differs from destination")
                    return bytes(result), position
                if run <= 0xff:
                    run = (run << 16) | take(2)
                value = take(1)
            elif run >= 4:
                value = take(1)
        if run > expected - len(result):
            raise ValueError("RLE24 expands past destination")
        result.extend(bytes([value]) * run)


def decode_lzss(payload, expected, _load):
    position = 1
    result = bytearray()

    def byte():
        nonlocal position
        if position >= len(payload):
            raise ValueError("truncated LZSS record")
        value = payload[position]
        position += 1
        return value

    while True:
        flags = byte()
        for bit in range(8):
            if flags & (1 << bit):
                if len(result) >= expected:
                    raise ValueError("LZSS expands past destination")
                result.append(byte())
                continue
            token = (byte() << 8) | byte()
            distance, length = (token >> 4) + 1, (token & 15) + 3
            if length == 18:
                extension = byte()
                length += ((extension & 127) | (byte() << 7)) if extension & 128 else extension
            if distance == 4096:
                if len(result) != expected:
                    raise ValueError("LZSS decoded size differs from destination")
                return bytes(result), position
            if distance > len(result) or length > expected - len(result):
                raise ValueError("invalid LZSS back-reference")
            for _ in range(length):
                result.append(result[-distance])


def recover(layout, heads, references):
    """Return the serializable report and the separately decoded memory ranges."""
    if layout is None:
        return None, []
    discovered = discover_tables(layout, heads, references)
    if not discovered:
        return {"status": "table_unresolved"}, []
    bounds, (handlers, records), source = discovered
    base, raw, destinations, _ = layout
    stops = sorted({load for load, _ in records} | {bounds[0], bounds[2]})
    ends = dict(zip(stops, stops[1:]))
    decoded_by_handler = {}
    records_by_handler = {}
    for load, run in sorted(records):
        payload = raw[load - base:ends[load] - base]
        index = payload[0]
        records_by_handler.setdefault(index, []).append((load, run, payload))
    for index, records_for_handler in records_by_handler.items():
        options = []
        for name, decoder in (("none", decode_none), ("zero", decode_zero),
                              ("rle24", decode_rle24), ("lzss", decode_lzss)):
            try:
                outputs = []
                for load, run, payload in records_for_handler:
                    data, consumed = decoder(payload, destinations[run][1], load)
                    if len(payload) - consumed >= 8 or any(payload[consumed:]):
                        raise ValueError("unexpected bytes after encoded record")
                    outputs.append((data, consumed))
            except ValueError:
                continue
            options.append((name, outputs))
        if len(options) == 1:
            decoded_by_handler[index] = options[0]

    report_records = []
    pointers = []
    memory = []
    for index, records_for_handler in records_by_handler.items():
        codec, outputs = decoded_by_handler.get(index, (None, ()))
        for ordinal, (load, run, _) in enumerate(records_for_handler):
            name, size = destinations[run]
            record = {"section": name, "load": load, "run": run, "size": size, "handler_index": index, "codec": codec}
            if codec:
                data, consumed = outputs[ordinal]
                memory.append((run, data))
                record.update(encoded_size=consumed, sha256=hashlib.sha256(data).hexdigest())
                for offset in range(-run % 4, len(data) - 3, 4):
                    target = WORD.unpack_from(data, offset)[0]
                    if target in heads:
                        pointers.append({"slot": run + offset, "address": target, "record": name})
            report_records.append(record)

    return ({
        "status": "decoded" if len(decoded_by_handler) == len(records_by_handler) else "codec_unresolved",
        "bounds": dict(zip(BOUND_NAMES, bounds)),
        "source": source,
        "handlers": [{"pointer": bounds[0] + 4 * index, "address": address}
                     for index, address in enumerate(handlers)],
        "records": sorted(report_records, key=lambda record: record["load"]),
        "address_references": pointers,
    }, memory)
