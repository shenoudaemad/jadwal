"""verify.py - check jadwal against dnfile, an independent .NET metadata reader.

For every assembly in samples/:

  1. every type, with its namespace, and the names of its methods and fields,
     compared as sets against dnfile's own table walk.
  2. assembly references and the assembly identity (name, version, culture,
     public key token) compared field by field.
  3. a sample of the #US user-string heap: for each offset jadwal recorded,
     dnfile's heap is asked for the string at that offset and the two must agree.
  4. the P/Invoke list, compared against dnfile's ImplMap rows.
  5. time both readers.

    python3 verify.py
"""

import os
import sys
import time

import cli

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")


def mine_side(path):
    assembly = cli.Assembly(path)
    types = {}
    for item in assembly.type_definitions():
        key = item["full_name"]
        types[key] = (tuple(sorted(method["name"] for method in item["methods"])),
                      tuple(sorted(field["name"] for field in item["fields"])))
    return {
        "assembly": assembly,
        "types": types,
        "refs": {(ref["name"], ref["version"]) for ref in assembly.assembly_references()},
        "identity": assembly.assembly_identity(),
        "strings": assembly.user_strings(with_offsets=True),
        "pinvoke": {(item["dll"], item["entry"]) for item in assembly.pinvoke()},
    }


def reference_side(path):
    import dnfile
    pe = dnfile.dnPE(path)
    types = {}
    for row in pe.net.mdtables.TypeDef.rows:
        name = ("%s.%s" % (row.TypeNamespace, row.TypeName)).strip(".")
        methods = tuple(sorted(method.row.Name.value for method in row.MethodList))
        fields = tuple(sorted(field.row.Name.value for field in row.FieldList))
        types[name] = (methods, fields)
    refs = set()
    for row in (pe.net.mdtables.AssemblyRef.rows if pe.net.mdtables.AssemblyRef else []):
        refs.add((row.Name.value, "%d.%d.%d.%d" % (row.MajorVersion, row.MinorVersion,
                                                   row.BuildNumber, row.RevisionNumber)))
    identity = None
    if pe.net.mdtables.Assembly and pe.net.mdtables.Assembly.rows:
        row = pe.net.mdtables.Assembly.rows[0]
        token = None
        if row.PublicKey.raw_data:
            import hashlib
            # dnfile hands back the blob including its compressed length prefix;
            # the token is SHA-1 of the key bytes alone, last 8 reversed.
            key = row.PublicKey.raw_data
            prefix = 1 if key[0] & 0x80 == 0 else (2 if key[0] & 0xC0 == 0x80 else 4)
            key = key[prefix:]
            # an empty public key means the assembly is not strong-named, and
            # dnfile's hash of nothing is not a token
            token = hashlib.sha1(key).digest()[-8:][::-1].hex() if key else None
        identity = {
            "name": row.Name.value,
            "version": "%d.%d.%d.%d" % (row.MajorVersion, row.MinorVersion, row.BuildNumber, row.RevisionNumber),
            "culture": row.Culture.value or "neutral",
            "public_key_token": token,
        }
    pinvoke = set()
    module_refs = pe.net.mdtables.ModuleRef.rows if pe.net.mdtables.ModuleRef else []
    modules = {index: row.Name.value for index, row in enumerate(module_refs, 1)}
    for row in (pe.net.mdtables.ImplMap.rows if pe.net.mdtables.ImplMap else []):
        scope = row.ImportScope.row_index if hasattr(row.ImportScope, "row_index") else None
        pinvoke.add((modules.get(scope, "?"), row.ImportName.value))
    return {"pe": pe, "types": types, "refs": refs, "identity": identity, "pinvoke": pinvoke}


def main():
    if not os.path.isdir(SAMPLES):
        print("no samples directory; run samples.py first")
        return 2
    files = [os.path.join(SAMPLES, name) for name in sorted(os.listdir(SAMPLES)) if name.endswith(".dll")]
    if not files:
        print("no assemblies in samples/")
        return 2

    ok = True
    totals = {"types": 0, "methods": 0, "fields": 0, "strings": 0}

    for path in files:
        name = os.path.basename(path)
        started = time.time()
        mine = mine_side(path)
        mine_time = time.time() - started
        started = time.time()
        theirs = reference_side(path)
        theirs_time = time.time() - started

        only_mine = sorted(set(mine["types"]) - set(theirs["types"]))
        only_theirs = sorted(set(theirs["types"]) - set(mine["types"]))
        differing = [key for key in set(mine["types"]) & set(theirs["types"])
                     if mine["types"][key] != theirs["types"][key]]

        methods = sum(len(value[0]) for value in mine["types"].values())
        fields = sum(len(value[1]) for value in mine["types"].values())
        totals["types"] += len(mine["types"])
        totals["methods"] += methods
        totals["fields"] += fields

        print("%s" % name)
        print("  types    qayd-style %d, dnfile %d, only jadwal %d, only dnfile %d, differing %d"
              % (len(mine["types"]), len(theirs["types"]), len(only_mine), len(only_theirs), len(differing)))
        for key in differing[:3]:
            left, right = mine["types"][key], theirs["types"][key]
            print("    %s: methods %d vs %d, fields %d vs %d" % (key, len(left[0]), len(right[0]),
                                                                 len(left[1]), len(right[1])))
        print("  methods %d, fields %d" % (methods, fields))
        if only_mine or only_theirs or differing:
            ok = False

        print("  refs     jadwal %d, dnfile %d, differing %d"
              % (len(mine["refs"]), len(theirs["refs"]), len(mine["refs"] ^ theirs["refs"])))
        if mine["refs"] != theirs["refs"]:
            ok = False
            for item in sorted(mine["refs"] ^ theirs["refs"])[:4]:
                print("    %s" % (item,))

        if mine["identity"] and theirs["identity"]:
            same = all(mine["identity"].get(key) == theirs["identity"].get(key)
                       for key in ("name", "version", "culture", "public_key_token"))
            print("  identity %s %s: %s" % (mine["identity"]["name"], mine["identity"]["version"],
                                            "identical" if same else "DIFFERS"))
            if not same:
                ok = False
                print("    jadwal   %s" % mine["identity"])
                print("    dnfile   %s" % theirs["identity"])

        sample = mine["strings"][:400]
        heap = theirs["pe"].net.user_strings
        agreeing = sum(1 for offset, text in sample if heap.get(offset) == text)
        totals["strings"] += len(mine["strings"])
        print("  strings  %d in the heap, %d/%d sampled offsets read identically by dnfile"
              % (len(mine["strings"]), agreeing, len(sample)))
        if agreeing != len(sample):
            ok = False

        print("  p/invoke jadwal %d, dnfile %d, differing %d"
              % (len(mine["pinvoke"]), len(theirs["pinvoke"]), len(mine["pinvoke"] ^ theirs["pinvoke"])))
        if mine["pinvoke"] != theirs["pinvoke"]:
            ok = False
            for item in sorted(mine["pinvoke"] ^ theirs["pinvoke"])[:4]:
                print("    %s" % (item,))

        print("  time     jadwal %.2f s, dnfile %.2f s" % (mine_time, theirs_time))

    print("\ntotal: %d types, %d methods, %d fields, %d user strings across %d assemblies"
          % (totals["types"], totals["methods"], totals["fields"], totals["strings"], len(files)))
    print("everything identical to dnfile: %s" % ("yes" if ok else "no"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
