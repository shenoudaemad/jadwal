#!/usr/bin/env python3
"""jadwal - read what a .NET assembly says about itself, without dotnet.

    jadwal info     Newtonsoft.Json.dll
    jadwal types    Newtonsoft.Json.dll --public
    jadwal methods  Newtonsoft.Json.dll --type JsonConvert
    jadwal refs     Newtonsoft.Json.dll
    jadwal pinvoke  app.dll
    jadwal strings  app.dll --limit 40
    jadwal find     app.dll HttpClient

Read-only. No CLR is loaded, nothing is executed: the metadata tables and heaps
are read out of the file.
"""

import argparse
import json
import os
import sys

import cli


def command_info(assembly, args):
    identity = assembly.assembly_identity()
    types = assembly.type_definitions()
    data = {
        "path": assembly.path,
        "module": assembly.module_name(),
        "runtime": assembly.runtime_version,
        "identity": identity,
        "flags": "0x%x" % assembly.cor_flags,
        "entry_point_token": "0x%x" % assembly.entry_point_token if assembly.entry_point_token else None,
        "types": len(types),
        "methods": sum(len(item["methods"]) for item in types),
        "fields": sum(len(item["fields"]) for item in types),
        "references": assembly.assembly_references(),
        "pinvoke": assembly.pinvoke(),
        "user_strings": len(assembly.user_strings()),
        "warnings": assembly.warnings,
    }
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    print("jadwal %s" % assembly.path)
    if identity:
        print("  assembly     %s %s" % (identity["name"], identity["version"]))
        print("  culture      %s   public key token %s" % (identity["culture"], identity["public_key_token"]))
    print("  module       %s" % data["module"])
    print("  runtime      %s" % data["runtime"])
    print("  types        %d, methods %d, fields %d" % (data["types"], data["methods"], data["fields"]))
    print("  strings      %d user strings" % data["user_strings"])
    if data["entry_point_token"]:
        print("  entry point  %s" % data["entry_point_token"])
    if data["references"]:
        print("  references   %s" % ", ".join("%s %s" % (item["name"], item["version"])
                                               for item in data["references"]))
    if data["pinvoke"]:
        print("  p/invoke     %d native imports" % len(data["pinvoke"]))
        for item in data["pinvoke"][:10]:
            print("    %-24s %s" % (item["dll"], item["entry"]))
    return 0


def command_types(assembly, args):
    types = assembly.type_definitions()
    if args.public:
        types = [item for item in types if item["visibility"] in ("public", "nested-public")]
    if args.json:
        print(json.dumps(types, indent=2))
        return 0
    for item in types:
        marker = "abstract" if item["abstract"] else ""
        marker = "interface" if item["semantics"] == "interface" else marker
        print("%-58s %-16s %3d methods %3d fields  %s"
              % (item["full_name"][:58], item["visibility"], len(item["methods"]), len(item["fields"]),
                 marker or item["semantics"]))
    print("\n%d types" % len(types))
    return 0


def command_methods(assembly, args):
    types = assembly.type_definitions()
    rows = []
    for item in types:
        if args.type and args.type.lower() not in item["full_name"].lower():
            continue
        for method in item["methods"]:
            rows.append({"type": item["full_name"], "name": method["name"], "rva": method["rva"],
                         "access": method["access"], "static": method["static"], "virtual": method["virtual"]})
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    for row in rows:
        flags = "static" if row["static"] else "instance"
        print("%-48s %-30s %-8s %-8s 0x%x"
              % (row["type"][:48], row["name"][:30], row["access"], flags, row["rva"]))
    print("\n%d methods" % len(rows))
    return 0


def command_refs(assembly, args):
    references = assembly.assembly_references()
    if args.json:
        print(json.dumps(references, indent=2))
        return 0
    for item in references:
        print("%-40s %-12s %s" % (item["name"], item["version"], item["public_key_token"] or "-"))
    print("\n%d references" % len(references))
    return 0


def command_pinvoke(assembly, args):
    entries = assembly.pinvoke()
    types = assembly.type_definitions()
    method_names = {}
    for item in types:
        for method in item["methods"]:
            method_names[method["rva"]] = method["name"]
    if args.json:
        print(json.dumps(entries, indent=2))
        return 0
    if not entries:
        print("no P/Invoke entries: this assembly calls no native DLL directly")
        return 0
    for item in entries:
        print("%-28s %-34s %s" % (item["dll"], item["entry"], item["kind"]))
    print("\n%d native imports" % len(entries))
    return 0


def command_strings(assembly, args):
    values = assembly.user_strings()
    if args.json:
        print(json.dumps(values, indent=2))
        return 0
    for value in values[:args.limit]:
        print(value[:160])
    print("\n%d user strings%s" % (len(values), "" if len(values) <= args.limit else
                                   " (showing %d)" % args.limit))
    return 0


def command_find(assembly, args):
    needle = args.pattern.lower()
    hits = []
    for item in assembly.type_definitions():
        if needle in item["full_name"].lower():
            hits.append({"where": "type", "name": item["full_name"]})
        for method in item["methods"]:
            if needle in method["name"].lower():
                hits.append({"where": "method", "name": "%s.%s" % (item["full_name"], method["name"])})
        for field in item["fields"]:
            if needle in field["name"].lower():
                hits.append({"where": "field", "name": "%s.%s" % (item["full_name"], field["name"])})
    for value in assembly.user_strings():
        if needle in value.lower():
            hits.append({"where": "string", "name": value[:160]})
    if args.json:
        print(json.dumps(hits, indent=2))
        return 0
    for hit in hits[:args.limit]:
        print("%-7s %s" % (hit["where"], hit["name"]))
    print("\n%d matches" % len(hits))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="jadwal", description="read a .NET assembly's metadata")
    sub = parser.add_subparsers(dest="command")

    info = sub.add_parser("info", help="identity, counts, references, native imports")
    info.add_argument("assembly")
    info.add_argument("--json", action="store_true")

    types = sub.add_parser("types", help="type definitions")
    types.add_argument("assembly")
    types.add_argument("--public", action="store_true")
    types.add_argument("--json", action="store_true")

    methods = sub.add_parser("methods", help="method definitions")
    methods.add_argument("assembly")
    methods.add_argument("--type")
    methods.add_argument("--json", action="store_true")

    refs = sub.add_parser("refs", help="assembly references")
    refs.add_argument("assembly")
    refs.add_argument("--json", action="store_true")

    pinvoke = sub.add_parser("pinvoke", help="native imports")
    pinvoke.add_argument("assembly")
    pinvoke.add_argument("--json", action="store_true")

    strings = sub.add_parser("strings", help="the #US user-string heap")
    strings.add_argument("assembly")
    strings.add_argument("--limit", type=int, default=60)
    strings.add_argument("--json", action="store_true")

    find = sub.add_parser("find", help="search type, method, field and string names")
    find.add_argument("assembly")
    find.add_argument("pattern")
    find.add_argument("--limit", type=int, default=60)
    find.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    try:
        assembly = cli.Assembly(args.assembly)
    except cli.MetadataError as error:
        print("jadwal: %s" % error, file=sys.stderr)
        return 2
    handler = {"info": command_info, "types": command_types, "methods": command_methods,
               "refs": command_refs, "pinvoke": command_pinvoke, "strings": command_strings,
               "find": command_find}[args.command]
    return handler(assembly, args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        os._exit(0)
