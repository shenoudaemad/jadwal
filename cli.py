"""cli.py - read the CLI metadata of a .NET assembly with nothing but the standard library.

A .NET assembly is a PE file whose CLR data directory (index 14) points at a
COR20 header, and that header points at the metadata root. The root holds named
streams: #~ (the tables), #Strings, #US, #Blob and #GUID.

The tables are read schema-first: every table's columns are declared below, the
row size is computed from the heap sizes and the row counts, and only then are
rows addressed by offset. That is the only way to read a table in the middle of
the stream, because each table's offset depends on the size of every table before it.
"""

import hashlib
import struct

STRING = "string"
GUID = "guid"
BLOB = "blob"
U1 = "u1"
U2 = "u2"
U4 = "u4"

CODED = {
    # name: (tag bits, tables, one entry per tag value)
    "TypeDefOrRef": (2, ["TypeDef", "TypeRef", "TypeSpec"]),
    "HasConstant": (2, ["Field", "Param", "Property"]),
    "HasCustomAttribute": (5, ["MethodDef", "Field", "TypeRef", "TypeDef", "Param", "InterfaceImpl",
                               "MemberRef", "Module", "DeclSecurity", "Property", "Event",
                               "StandAloneSig", "ModuleRef", "TypeSpec", "Assembly", "AssemblyRef",
                               "File", "ExportedType", "ManifestResource", "GenericParam",
                               "GenericParamConstraint", "MethodSpec"]),
    "HasFieldMarshal": (1, ["Field", "Param"]),
    "HasDeclSecurity": (2, ["TypeDef", "MethodDef", "Assembly"]),
    "MemberRefParent": (3, ["TypeDef", "TypeRef", "ModuleRef", "MethodDef", "TypeSpec"]),
    "HasSemantics": (1, ["Event", "Property"]),
    "MethodDefOrRef": (1, ["MethodDef", "MemberRef"]),
    "MemberForwarded": (1, ["Field", "MethodDef"]),
    "Implementation": (2, ["File", "AssemblyRef", "ExportedType"]),
    "CustomAttributeType": (3, [None, None, "MethodDef", "MemberRef", None]),
    "ResolutionScope": (2, ["Module", "ModuleRef", "AssemblyRef", "TypeRef"]),
    "TypeOrMethodDef": (1, ["TypeDef", "MethodDef"]),
}

# table name -> (index, columns). Column forms: U1/U2/U4, STRING, GUID, BLOB,
# ("rid", table) for a simple index, ("coded", name) for a coded index.
TABLES = [
    ("Module", [U2, STRING, GUID, GUID, GUID]),
    ("TypeRef", [("coded", "ResolutionScope"), STRING, STRING]),
    ("TypeDef", [U4, STRING, STRING, ("coded", "TypeDefOrRef"), ("rid", "Field"), ("rid", "MethodDef")]),
    ("FieldPtr", [("rid", "Field")]),
    ("Field", [U2, STRING, BLOB]),
    ("MethodPtr", [("rid", "MethodDef")]),
    ("MethodDef", [U4, U2, U2, STRING, BLOB, ("rid", "Param")]),
    ("ParamPtr", [("rid", "Param")]),
    ("Param", [U2, U2, STRING]),
    ("InterfaceImpl", [("rid", "TypeDef"), ("coded", "TypeDefOrRef")]),
    ("MemberRef", [("coded", "MemberRefParent"), STRING, BLOB]),
    ("Constant", [U1, U1, ("coded", "HasConstant"), BLOB]),
    ("CustomAttribute", [("coded", "HasCustomAttribute"), ("coded", "CustomAttributeType"), BLOB]),
    ("FieldMarshal", [("coded", "HasFieldMarshal"), BLOB]),
    ("DeclSecurity", [U2, ("coded", "HasDeclSecurity"), BLOB]),
    ("ClassLayout", [U2, U4, ("rid", "TypeDef")]),
    ("FieldLayout", [U4, ("rid", "Field")]),
    ("StandAloneSig", [BLOB]),
    ("EventMap", [("rid", "TypeDef"), ("rid", "Event")]),
    ("EventPtr", [("rid", "Event")]),
    ("Event", [U2, STRING, ("coded", "TypeDefOrRef")]),
    ("PropertyMap", [("rid", "TypeDef"), ("rid", "Property")]),
    ("PropertyPtr", [("rid", "Property")]),
    ("Property", [U2, STRING, BLOB]),
    ("MethodSemantics", [U2, ("rid", "MethodDef"), ("coded", "HasSemantics")]),
    ("MethodImpl", [("rid", "TypeDef"), ("coded", "MethodDefOrRef"), ("coded", "MethodDefOrRef")]),
    ("ModuleRef", [STRING]),
    ("TypeSpec", [BLOB]),
    ("ImplMap", [U2, ("coded", "MemberForwarded"), STRING, ("rid", "ModuleRef")]),
    ("FieldRVA", [U4, ("rid", "Field")]),
    ("EncLog", [U4, U4]),
    ("EncMap", [U4]),
    ("Assembly", [U4, U2, U2, U2, U2, U4, BLOB, STRING, STRING]),
    ("AssemblyProcessor", [U4]),
    ("AssemblyOS", [U4, U4, U4]),
    ("AssemblyRef", [U2, U2, U2, U2, U4, BLOB, STRING, STRING, BLOB]),
    ("AssemblyRefProcessor", [U4, ("rid", "AssemblyRef")]),
    ("AssemblyRefOS", [U4, U4, U4, ("rid", "AssemblyRef")]),
    ("File", [U4, STRING, BLOB]),
    ("ExportedType", [U4, U4, STRING, STRING, ("coded", "Implementation")]),
    ("ManifestResource", [U4, U4, STRING, ("coded", "Implementation")]),
    ("NestedClass", [("rid", "TypeDef"), ("rid", "TypeDef")]),
    ("GenericParam", [U2, U2, ("coded", "TypeOrMethodDef"), STRING]),
    ("MethodSpec", [("coded", "MethodDefOrRef"), BLOB]),
    ("GenericParamConstraint", [("rid", "GenericParam"), ("coded", "TypeDefOrRef")]),
]
TABLE_INDEX = {name: index for index, (name, _columns) in enumerate(TABLES)}

TYPE_VISIBILITY = {
    0: "not-public", 1: "public", 2: "nested-public", 3: "nested-private",
    4: "nested-family", 5: "nested-assembly", 6: "nested-family-assembly", 7: "nested-family-or-assembly",
}
TYPE_SEMANTICS = {0: "class", 0x20: "interface", 0x40: "class", 0x80: "class"}
METHOD_FLAGS = {
    0x0006: "public", 0x0001: "private", 0x0003: "family", 0x0004: "assembly", 0x0005: "family-assembly",
}
ASSEMBLY_FLAGS = {0x0001: "public-key", 0x0100: "retargetable", 0x0080: "windows-runtime"}


class MetadataError(Exception):
    pass


def decode_compressed(data, offset):
    first = data[offset]
    if first & 0x80 == 0:
        return first, offset + 1
    if first & 0xC0 == 0x80:
        return ((first & 0x3F) << 8) | data[offset + 1], offset + 2
    return (((first & 0x1F) << 24) | (data[offset + 1] << 16) |
            (data[offset + 2] << 8) | data[offset + 3]), offset + 4


class Assembly(object):
    def __init__(self, path):
        self.path = path
        try:
            with open(path, "rb") as handle:
                self.data = handle.read()
        except (IOError, OSError) as error:
            raise MetadataError("cannot read %s: %s" % (path, error))
        self.warnings = []
        self._parse_pe()
        self._parse_metadata_root()
        self._parse_tables()

    # ---- PE

    def _parse_pe(self):
        data = self.data
        if len(data) < 0x40 or data[:2] != b"MZ":
            raise MetadataError("%s is not a PE file" % self.path)
        lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[lfanew:lfanew + 4] != b"PE\x00\x00":
            raise MetadataError("%s has no PE signature" % self.path)
        coff = lfanew + 4
        self.machine = struct.unpack_from("<H", data, coff)[0]
        section_count = struct.unpack_from("<H", data, coff + 2)[0]
        optional_size = struct.unpack_from("<H", data, coff + 16)[0]
        optional = coff + 20
        magic = struct.unpack_from("<H", data, optional)[0]
        self.is_64 = magic == 0x20B
        directory_start = optional + (112 if self.is_64 else 96)
        clr_rva, clr_size = struct.unpack_from("<II", data, directory_start + 14 * 8)
        if not clr_rva:
            raise MetadataError("%s has no CLR data directory, so it is not a .NET assembly" % self.path)
        self.sections = []
        table = optional + optional_size
        for index in range(section_count):
            base = table + index * 40
            name = data[base:base + 8].rstrip(b"\x00").decode("latin-1", "replace")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", data, base + 8)
            self.sections.append((name, virtual_address, virtual_size, raw_size, raw_pointer))
        self.clr_offset = self.rva_to_offset(clr_rva)
        if self.clr_offset is None:
            raise MetadataError("the CLR header RVA does not map to a file offset")
        header = data[self.clr_offset:self.clr_offset + 72]
        if len(header) < 72:
            raise MetadataError("the COR20 header is truncated")
        metadata_rva, metadata_size = struct.unpack_from("<II", header, 8)
        self.cor_flags, entry_point = struct.unpack_from("<II", header, 16)
        self.entry_point_token = entry_point
        self.metadata_offset = self.rva_to_offset(metadata_rva)
        self.metadata_size = metadata_size
        if self.metadata_offset is None:
            raise MetadataError("the metadata RVA does not map to a file offset")

    def rva_to_offset(self, rva):
        for _name, virtual_address, virtual_size, raw_size, raw_pointer in self.sections:
            if virtual_address <= rva < virtual_address + max(virtual_size, raw_size):
                delta = rva - virtual_address
                if delta >= raw_size:
                    return None
                return raw_pointer + delta
        return None

    # ---- metadata root and streams

    def _parse_metadata_root(self):
        start = self.metadata_offset
        signature, major, minor, reserved, version_length = struct.unpack_from("<IHHII", self.data, start)
        if signature != 0x424A5342:
            raise MetadataError("bad metadata signature 0x%x" % signature)
        self.runtime_version = self.data[start + 16:start + 16 + version_length].rstrip(b"\x00").decode("latin-1")
        position = start + 16 + version_length
        position += 2  # flags
        stream_count = struct.unpack_from("<H", self.data, position)[0]
        position += 2
        self.streams = {}
        for _index in range(stream_count):
            offset, size = struct.unpack_from("<II", self.data, position)
            position += 8
            end = self.data.index(b"\x00", position)
            name = self.data[position:end].decode("latin-1")
            position = end + 1
            position += (-(position - start)) % 4
            self.streams[name] = (start + offset, size)
        for required in ("#~", "#Strings"):
            if required not in self.streams and required != "#~":
                if "#-" not in self.streams:
                    raise MetadataError("metadata stream %s is missing" % required)

    def stream_bytes(self, name):
        entry = self.streams.get(name)
        if entry is None:
            return b""
        offset, size = entry
        return self.data[offset:offset + size]

    def string(self, index):
        heap = self.stream_bytes("#Strings")
        if index >= len(heap):
            return ""
        end = heap.find(b"\x00", index)
        if end < 0:
            end = len(heap)
        return heap[index:end].decode("utf-8", "replace")

    def blob(self, index):
        heap = self.stream_bytes("#Blob")
        if index >= len(heap):
            return b""
        length, position = decode_compressed(heap, index)
        return heap[position:position + length]

    def guid(self, index):
        heap = self.stream_bytes("#GUID")
        start = (index - 1) * 16
        if index == 0 or start + 16 > len(heap):
            return None
        raw = heap[start:start + 16]
        return "%08x-%04x-%04x-%s-%s" % (
            struct.unpack_from("<I", raw, 0)[0], struct.unpack_from("<H", raw, 4)[0],
            struct.unpack_from("<H", raw, 6)[0], raw[8:10].hex(), raw[10:16].hex())

    def user_strings(self, with_offsets=False):
        heap = self.stream_bytes("#US")
        values = []
        position = 1
        while position < len(heap):
            start_of_entry = position
            length, position = decode_compressed(heap, position)
            if length == 0:
                continue
            raw = heap[position:position + length]
            position += length
            if len(raw) < 2:
                continue
            try:
                text = raw[:-1].decode("utf-16-le", "replace")
            except UnicodeDecodeError:
                continue
            value = text[:-1] if text.endswith("\x00") else text
            values.append((start_of_entry, value) if with_offsets else value)
        return values

    # ---- tables

    def _parse_tables(self):
        stream_name = "#~" if "#~" in self.streams else "#-"
        stream = self.stream_bytes(stream_name)
        if not stream:
            raise MetadataError("no table stream")
        heap_sizes = stream[6]
        valid = struct.unpack_from("<Q", stream, 8)[0]
        position = 24
        self.row_counts = {}
        for index, (name, _columns) in enumerate(TABLES):
            if valid & (1 << index):
                self.row_counts[name] = struct.unpack_from("<I", stream, position)[0]
                position += 4
            else:
                self.row_counts[name] = 0
        self.string_size = 4 if heap_sizes & 0x01 else 2
        self.guid_size = 4 if heap_sizes & 0x02 else 2
        self.blob_size = 4 if heap_sizes & 0x04 else 2

        sizes = {}
        for name, columns in TABLES:
            sizes[name] = sum(self._column_size(column, sizes) for column in columns)
        self.row_sizes = sizes

        self.table_offsets = {}
        cursor = position
        for name, _columns in TABLES:
            self.table_offsets[name] = cursor
            cursor += sizes[name] * self.row_counts.get(name, 0)
        self.table_stream = stream

    def _column_size(self, column, sizes):
        if column == U1:
            return 1
        if column == U2:
            return 2
        if column == U4:
            return 4
        if column == STRING:
            return self.string_size
        if column == GUID:
            return self.guid_size
        if column == BLOB:
            return self.blob_size
        kind, target = column
        if kind == "rid":
            return 4 if self.row_counts.get(target, 0) >= 0x10000 else 2
        bits, tables = CODED[target]
        largest = max((self.row_counts.get(name, 0) for name in tables if name), default=0)
        return 4 if largest >= (1 << (16 - bits)) else 2

    def rows(self, table):
        """Yield (row index, dict of column values) for one table."""
        columns = dict(TABLES)[table]
        row_size = self.row_sizes[table]
        start = self.table_offsets[table]
        for index in range(self.row_counts.get(table, 0)):
            position = start + index * row_size
            row = {}
            for number, column in enumerate(columns):
                size = self._column_size(column, self.row_sizes)
                raw = self.table_stream[position:position + size]
                position += size
                if column in (U1, U2, U4):
                    row[number] = int.from_bytes(raw, "little")
                elif column == STRING:
                    row[number] = self.string(int.from_bytes(raw, "little"))
                elif column == BLOB:
                    row[number] = self.blob(int.from_bytes(raw, "little"))
                elif column == GUID:
                    row[number] = self.guid(int.from_bytes(raw, "little"))
                else:
                    row[number] = int.from_bytes(raw, "little")
            yield index + 1, row

    # ---- convenience

    def assembly_identity(self):
        for _index, row in self.rows("Assembly"):
            major, minor, build, revision = row[1], row[2], row[3], row[4]
            flags = row[5]
            public_key = row[6]
            token = None
            if public_key:
                token = hashlib.sha1(public_key).digest()[-8:][::-1].hex()
            return {
                "name": row[7],
                "version": "%d.%d.%d.%d" % (major, minor, build, revision),
                "culture": row[8] or "neutral",
                "flags": [label for bit, label in ASSEMBLY_FLAGS.items() if flags & bit],
                "public_key_token": token,
                "hash_algorithm": row[0],
            }
        return None

    def module_name(self):
        for _index, row in self.rows("Module"):
            return row[1]
        return None

    def type_definitions(self):
        """Every type, with its methods and fields resolved through the table ranges."""
        methods = [row for _index, row in self.rows("MethodDef")]
        fields = [row for _index, row in self.rows("Field")]
        type_refs = {index: row for index, row in self.rows("TypeRef")}
        type_defs = [(index, row) for index, row in self.rows("TypeDef")]
        nested = {}
        for _index, row in self.rows("NestedClass"):
            nested[row[0]] = row[1]

        results = []
        for position, (index, row) in enumerate(type_defs):
            flags, name, namespace = row[0], row[1], row[2]
            method_start = row[5]
            method_end = type_defs[position + 1][1][5] if position + 1 < len(type_defs) else len(methods) + 1
            field_start = row[4]
            field_end = type_defs[position + 1][1][4] if position + 1 < len(type_defs) else len(fields) + 1
            own_methods = methods[method_start - 1:method_end - 1]
            own_fields = fields[field_start - 1:field_end - 1]
            extends = None
            if row[3]:
                tag = row[3] & 0x3
                reference = row[3] >> 2
                if tag == 1 and reference in type_refs:
                    target = type_refs[reference]
                    extends = ("%s.%s" % (target[2], target[1])).strip(".")
                elif tag == 0:
                    extends = "(type-def #%d)" % reference
                elif tag == 2:
                    extends = "(type-spec #%d)" % reference
            results.append({
                "index": index,
                "name": name,
                "namespace": namespace,
                "full_name": ("%s.%s" % (namespace, name)).strip("."),
                "visibility": TYPE_VISIBILITY.get(flags & 0x7, "0x%x" % (flags & 0x7)),
                "semantics": TYPE_SEMANTICS.get(flags & 0xE0, "0x%x" % (flags & 0xE0)),
                "abstract": bool(flags & 0x80),
                "sealed": bool(flags & 0x100),
                "extends": extends,
                "enclosing": nested.get(index),
                "methods": [{"name": method[3], "rva": method[0], "flags": method[2],
                             "static": bool(method[2] & 0x10), "virtual": bool(method[2] & 0x40),
                             "access": METHOD_FLAGS.get(method[2] & 0x7, "0x%x" % (method[2] & 0x7))}
                            for method in own_methods],
                "fields": [{"name": field[1], "static": bool(field[0] & 0x10),
                            "public": bool(field[0] & 0x7 == 0x6)} for field in own_fields],
            })
        return results

    def assembly_references(self):
        results = []
        for _index, row in self.rows("AssemblyRef"):
            public_key = row[5]
            token = None
            if public_key:
                token = public_key[-8:][::-1].hex()
            results.append({
                "name": row[6],
                "version": "%d.%d.%d.%d" % (row[0], row[1], row[2], row[3]),
                "culture": row[7] or "neutral",
                "public_key_token": token,
            })
        return results

    def pinvoke(self):
        modules = {index: row[0] for index, row in self.rows("ModuleRef")}
        results = []
        for _index, row in self.rows("ImplMap"):
            member_tag = row[1] & 0x1
            member_index = row[1] >> 1
            results.append({
                "dll": modules.get(row[3], "(module #%d)" % row[3]),
                "entry": row[2],
                "kind": "method" if member_tag == 1 else "field",
                "member": member_index,
            })
        return results
