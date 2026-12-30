# jadwal — قارئ metadata لملفات .NET، بينافس Microsoft ILDasm (مقفول) و dotPeek (مقفول)

**بنافس:** Microsoft ILDasm (مقفول، بييجي مع .NET SDK وVisual Studio) و dotPeek من JetBrains (مقفول). البدائل المفتوحة الموجودة established: ILSpy، Mono.Cecil، dnlib، dnfile — والقارن مع dnfile بالأرقام تحت.
**بنكسب فين:** ملف Python واحد بالمكتبة الستاندرد بس، بيقرا جداول الميتاداتا والـheaps من الملف مباشرة من غير runtime ولا dotnet مثبت؛ أوامر ترياج جاهزة بدل ما تفتح decompiler: `info` (هوية الأسمبلي ونسخته وpublic key token)، `types` (الأنواع بقاعدة الوراثة وعدد الدوال والحقول)، `refs`، `pinvoke` (كل استدعاء لـDLL أصلية — أهم سطر في ترياج عيّنة .NET)، `strings` (heap الـ#US)، `find`، و JSON للكل.
**متأخرين فين:** مفيش تفكيك IL ولا decompile (مفيش opcodes) — ده شغل ILSpy وdnSpy. مفيش قراءة لموارد الـassembly المدمجة، مفيش فك كامل للـsignatures (بنعرض الـblob الخام)، مفيش تحقق من التوقيع القوي (بنحسب الـtoken ومش بنتحقق من الشهادة)، ومفيش دعم لملفات WinRT metadata (فورمات مختلف).

Read what a .NET assembly says about itself, without dotnet installed. One Python file, standard library only.

**Competes with:** Microsoft ILDasm (closed, ships with the .NET SDK and Visual Studio) and JetBrains dotPeek (closed). Established open alternatives: ILSpy, Mono.Cecil, dnlib, dnfile — compared against dnfile below.
**Ahead on:** one file with no dependencies, reading the metadata tables and heaps straight out of the file with no runtime and no dotnet; triage commands instead of a full decompiler (`info` for identity and counts, `types`, `refs`, `pinvoke` for native imports, `strings` for the #US heap, `find`), all with JSON.
**Behind on:** no IL disassembly and no decompilation (that is ILSpy and dnSpy territory); embedded resources are not read; signatures are shown as raw blobs, not decoded into types; the strong-name token is computed but the signature is not verified; WinRT metadata is a different format and is not supported.

## Run it

```bash
python3 jadwal.py info     samples/Newtonsoft.Json.dll
python3 jadwal.py types    samples/Newtonsoft.Json.dll --public
python3 jadwal.py methods  samples/Newtonsoft.Json.dll --type JsonConvert
python3 jadwal.py refs     samples/Dapper.dll
python3 jadwal.py pinvoke  samples/SkiaSharp.dll
python3 jadwal.py strings  samples/Serilog.dll --limit 20
python3 jadwal.py find     samples/Newtonsoft.Json.dll Deserialize
```

Every command takes `--json`. A file that is not a .NET assembly gives an error and exit 2 rather than an empty table.

## Measured against dnfile

Five real assemblies straight from NuGet: Newtonsoft.Json 13.0.3, Dapper 2.1.35, Serilog 3.1.1, System.Drawing.Common 4.7.0 and SkiaSharp 2.88.8 (the last one calls into native libraries, so it exercises the P/Invoke table). `samples.py` downloads them, so the numbers are reproducible.

| check | result |
|---|---|
| types (full name), including per-type method and field name lists | 2,027 vs 2,027, 0 differing |
| methods compared | 14,531 |
| fields compared | 5,117 |
| assembly references (name + version) | identical on all 5 |
| assembly identity (name, version, culture, public key token) | identical on all 5 |
| P/Invoke entries (DLL + entry point) | 20 vs 20 on SkiaSharp, identical |
| user strings in the #US heap | 2,499, with every sampled offset read identically by dnfile |
| runtime | jadwal 0.05 s against dnfile 0.58 s on Newtonsoft.Json |

Two places where the two readers disagreed at first, and the file settled it:

- **Public key token.** dnfile hashes the blob including its compressed-length prefix; the token is SHA-1 of the key bytes alone, last eight reversed. jadwal's token for Newtonsoft.Json (`30ad4fe6b2a6aeed`) is the well-known published one, which is how the disagreement was settled.
- **Unsigned assemblies.** Dapper has an empty public key, so it has no token. dnfile prints the SHA-1 of nothing (`0907d8af90186095`); jadwal prints no token at all, because the assembly is not strong-named.

**Read that honestly.** Agreement with dnfile means the tables are being addressed and decoded correctly, not that jadwal understands the program. Two readers can share a mistake, and both were written from ECMA-335. The user-string comparison samples offsets rather than comparing every entry, and nothing here looks at IL, so an assembly that does its work in a single obfuscated method looks the same as any other to this tool.

## Screenshots

![info](assets/info.png)
`jadwal info` and `jadwal pinvoke`: assembly identity with its public key token, counts, references, then SkiaSharp's native imports.

![types](assets/types.png)
`jadwal types --public`: the public surface of Newtonsoft.Json, with per-type method and field counts.

![verify](assets/verify.png)
`python3 verify.py`: the comparison against dnfile on all five assemblies.

## Limits, written down

- No IL: method bodies are not decoded, so the tool tells you what exists, not what it does.
- Signatures are raw blobs. Parameter and return types are not decoded from them.
- Embedded resources and the #Blob heap's structure beyond raw access are not exposed.
- Strong-name tokens are computed, never verified.
- `find` matches names and user strings, not IL instructions or attribute values.
- The corpus is five public libraries. No obfuscated assembly, no WinRT component, and no assembly from a real incident is in these numbers.
- Read-only by design.

## Files

`jadwal.py` the CLI · `cli.py` the metadata reader · `samples.py` the NuGet corpus · `verify.py` the comparison.

MIT.
