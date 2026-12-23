#!/usr/bin/env python3
"""
A minimal, from-scratch, spec-level EVTX (Windows XML Event Log)
writer -- hand-built the same way other Afterimage boxes hand-build
other binary formats (e.g. the noob tier's raw FAT16), rather than
relying on a Windows-only API.

There is no maintained Python *writer* for EVTX (python-evtx, the
library every Afterimage box uses to independently re-verify these
files, is read-only). This module implements just enough of the
documented EVTX/BinXml structures -- file header, one chunk, event
records, and literal (non-shared) per-record BinXml templates -- to
produce files that are genuinely valid, spec-correct EVTX. Every
record's template is written *resident* (inline, immediately
following its own TemplateInstanceNode), the same placement real
Windows uses for a template the first time it appears -- confirmed
correct by round-tripping every box's output through python-evtx's
own parser (record iteration + full XML rendering, which exercises
the reader's template-residency and substitution-count logic) during
generation and build-time testing.

Simplifications made deliberately (documented, not hidden):
  - Every record's template is independent and non-shared (no
    cross-record template-id caching/back-referencing) -- real
    Windows reuses one template per event *type* across many records
    to save space; functionally equivalent for a reader, just less
    compact. Element tag *names*, however, ARE shared/back-referenced
    across the whole chunk (same as real EVTX).
  - Element attributes (e.g. <Data Name="...">) are not implemented;
    this writer uses plain nested child elements instead
    (<TargetUserName>...</TargetUserName> rather than
    <Data Name="TargetUserName">...</Data>). A real parser reads
    either shape identically as valid BinXml; only the specific tag
    names differ from a byte-for-byte real Windows Security log.
  - No substitutions: each record's root node declares zero
    substitutions (all values are baked directly into the template).
"""
import os
import struct
import zlib

FILE_MAGIC = b"ElfFile\x00"
CHUNK_MAGIC = b"ElfChnk\x00"
RECORD_MAGIC = 0x00002A2A
HEADER_CHUNK_SIZE = 0x1000
CHUNK_SIZE = 0x10000
FILETIME_EPOCH_DELTA = 11644473600  # seconds between 1601-01-01 and 1970-01-01


def to_filetime(unix_ts: float) -> int:
    """Windows FILETIME: 100ns intervals since 1601-01-01 UTC."""
    return int((unix_ts + FILETIME_EPOCH_DELTA) * 10_000_000)


class _Ctx:
    """Mutable build state for the chunk currently being written.
    `known_strings` is chunk-wide (shared across every record's
    template, so repeated tag names back-reference their first
    definition, same as real EVTX); `base`/`buf` are reset per call
    to _build_template_bytes to point at wherever that template's
    bytes will physically live."""

    def __init__(self):
        self.known_strings = {}  # tag name -> absolute chunk-relative offset
        self.base = 0
        self.buf = bytearray()

    def pos(self) -> int:
        return self.base + len(self.buf)


def _name_string_node_bytes(name: str) -> bytes:
    data = name.encode("utf-16-le")
    out = struct.pack("<I", 0)  # next_offset (no chain -- direct offset refs only)
    out += struct.pack("<H", 0)  # hash (unused by direct-offset lookups)
    out += struct.pack("<H", len(name))  # string_length, in UTF-16 code units
    out += data
    out += b"\x00\x00"  # trailing UTF-16 NUL, per NameStringNode.length() = tag_length()+2
    return out


def open_element(ctx: _Ctx, name: str):
    """Emits an OpenStartElementToken (0x01), inline-defining the
    element's NameStringNode the first time this tag name is used in
    this chunk, and back-referencing it (by absolute chunk-relative
    offset) on every later use -- the same inline-then-backreference
    economy real EVTX chunks use."""
    if name in ctx.known_strings:
        string_offset = ctx.known_strings[name]
        tag = bytes([0x01]) + struct.pack("<H", 0) + struct.pack("<I", 0) + struct.pack("<I", string_offset)
        ctx.buf += tag
    else:
        tag_start = ctx.pos()
        string_offset = tag_start + 11  # NameStringNode embedded immediately after this 11-byte tag
        ctx.known_strings[name] = string_offset
        tag = bytes([0x01]) + struct.pack("<H", 0) + struct.pack("<I", 0) + struct.pack("<I", string_offset)
        tag += _name_string_node_bytes(name)
        ctx.buf += tag


def close_start_element(ctx: _Ctx):
    ctx.buf += bytes([0x02])


def close_empty_element(ctx: _Ctx):
    ctx.buf += bytes([0x03])


def close_element(ctx: _Ctx):
    ctx.buf += bytes([0x04])


def value_wstring(ctx: _Ctx, text: str):
    chars = text.encode("utf-16-le")
    ctx.buf += bytes([0x05, 0x01]) + struct.pack("<H", len(text)) + chars


def text_element(ctx: _Ctx, name: str, text: str):
    """<name>text</name>"""
    open_element(ctx, name)
    close_start_element(ctx)
    value_wstring(ctx, text)
    close_element(ctx)


def empty_element(ctx: _Ctx, name: str):
    """<name/>"""
    open_element(ctx, name)
    close_empty_element(ctx)


def parent_element(ctx: _Ctx, name: str, build_children):
    """<name> ... children ... </name>"""
    open_element(ctx, name)
    close_start_element(ctx)
    build_children(ctx)
    close_element(ctx)


def _build_template_bytes(ctx: _Ctx, template_chunk_offset: int, build_event) -> bytes:
    """Builds ONE resident (inline) template's full bytes: the 0x18-byte
    TemplateNode header, followed by its BinXml fragment (a nested
    fragment header + the element tree + EndOfStreamToken). `ctx.base`
    is set to `template_chunk_offset` for the duration of this call so
    every NameStringNode offset written inside is a correct absolute
    chunk-relative value."""
    ctx.base = template_chunk_offset
    ctx.buf = bytearray()

    ctx.buf += bytes(0x18)  # placeholder: next_offset(4)+guid/template_id(16)+data_length(4)
    content_start = len(ctx.buf)
    ctx.buf += bytes([0x0F, 0x01, 0x01, 0x00])  # nested fragment header
    build_event(ctx)
    ctx.buf += bytes([0x00])  # EndOfStreamToken
    content_end = len(ctx.buf)
    data_length = content_end - content_start

    guid = os.urandom(16)
    header = struct.pack("<I", 0) + guid + struct.pack("<I", data_length)
    ctx.buf[0:0x18] = header

    return bytes(ctx.buf)


def _build_record_bytes(ctx: _Ctx, record_num: int, timestamp_unix: float,
                         record_chunk_offset: int, build_event) -> bytes:
    # Layout (all offsets below are chunk-relative):
    #   record_chunk_offset + 0x00 : record header (24 bytes)
    #   record_chunk_offset + 0x18 : StreamStart (4 bytes)
    #   record_chunk_offset + 0x1C : TemplateInstanceNode (10 bytes)
    #   record_chunk_offset + 0x26 : the template itself, RESIDENT/inline
    #                                 (immediately follows, so
    #                                 is_resident_template() is true)
    #   ... template bytes ...
    #   substitution count = 0 (4 bytes)
    #   padding to an 8-byte boundary
    #   size2 (4 bytes, trailing copy of the record's total size)
    template_offset = record_chunk_offset + 0x18 + 4 + 10

    template_bytes = _build_template_bytes(ctx, template_offset, build_event)

    root = bytes([0x0F, 0x01, 0x01, 0x00])  # StreamStart
    root += bytes([0x0C, 0x01]) + struct.pack("<I", 1) + struct.pack("<I", template_offset)  # TemplateInstance
    root += template_bytes
    root += struct.pack("<I", 0)  # substitution count = 0 (fully literal template)

    header_len = 24
    unpadded_len = header_len + len(root) + 4  # +4 for size2
    pad = (-unpadded_len) % 8
    total_len = unpadded_len + pad

    body = struct.pack("<I", RECORD_MAGIC)
    body += struct.pack("<I", total_len)
    body += struct.pack("<Q", record_num)
    body += struct.pack("<Q", to_filetime(timestamp_unix))
    body += root
    body += bytes(pad)
    body += struct.pack("<I", total_len)
    assert len(body) == total_len
    return body


def build_evtx(events, first_record_num: int = 1) -> bytes:
    """
    events: list of (timestamp_unix: float, build_event_fn) where
      build_event_fn(ctx) emits exactly one top-level element (e.g.
      parent_element(ctx, "Event", lambda c: ...)).

    Returns the complete EVTX file bytes (one chunk).
    """
    ctx = _Ctx()
    records = bytearray()
    cursor = 0x200  # chunk-relative write position
    n = len(events)

    for i, (ts, build_event) in enumerate(events):
        record_num = first_record_num + i
        record_bytes = _build_record_bytes(ctx, record_num, ts, cursor, build_event)
        records += record_bytes
        cursor += len(record_bytes)
        if cursor > CHUNK_SIZE:
            raise ValueError("too many/too large events for a single 64KB chunk in this minimal writer")

    last_record_offset = 0x200 + (len(records) - len(record_bytes))
    next_record_offset = 0x200 + len(records)

    chunk = bytearray(CHUNK_SIZE)
    chunk[0:8] = CHUNK_MAGIC
    first_rec = first_record_num
    last_rec = first_record_num + n - 1
    struct.pack_into("<Q", chunk, 0x08, first_rec)  # file_first_record_number
    struct.pack_into("<Q", chunk, 0x10, last_rec)  # file_last_record_number
    struct.pack_into("<Q", chunk, 0x18, first_rec)  # log_first_record_number
    struct.pack_into("<Q", chunk, 0x20, last_rec)  # log_last_record_number
    struct.pack_into("<I", chunk, 0x28, 0x80)  # header_size
    struct.pack_into("<I", chunk, 0x2C, last_record_offset)
    struct.pack_into("<I", chunk, 0x30, next_record_offset)

    chunk[0x200:0x200 + len(records)] = records

    data_checksum = zlib.crc32(bytes(chunk[0x200:next_record_offset])) & 0xFFFFFFFF
    struct.pack_into("<I", chunk, 0x34, data_checksum)
    # string/template bucket tables (0x80-0x200) intentionally left
    # zeroed -- every tag-name reference in this writer uses direct
    # (not bucket-indexed) offsets, and every template is resident
    # (inline), neither of which requires the bucket tables to be
    # populated for python-evtx's reader to resolve them correctly.
    header_checksum = zlib.crc32(bytes(chunk[0x00:0x78]) + bytes(chunk[0x80:0x200])) & 0xFFFFFFFF
    struct.pack_into("<I", chunk, 0x7C, header_checksum)

    file_header = bytearray(HEADER_CHUNK_SIZE)
    file_header[0:8] = FILE_MAGIC
    struct.pack_into("<Q", file_header, 0x08, 0)  # oldest_chunk
    struct.pack_into("<Q", file_header, 0x10, 0)  # current_chunk_number
    struct.pack_into("<Q", file_header, 0x18, last_rec + 1)  # next_record_number
    struct.pack_into("<I", file_header, 0x20, 0x80)  # header_size
    struct.pack_into("<H", file_header, 0x24, 1)  # minor_version
    struct.pack_into("<H", file_header, 0x26, 3)  # major_version
    struct.pack_into("<H", file_header, 0x28, HEADER_CHUNK_SIZE)  # header_chunk_size
    struct.pack_into("<H", file_header, 0x2A, 1)  # chunk_count
    file_checksum = zlib.crc32(bytes(file_header[0x00:0x78])) & 0xFFFFFFFF
    struct.pack_into("<I", file_header, 0x7C, file_checksum)

    return bytes(file_header) + bytes(chunk)
