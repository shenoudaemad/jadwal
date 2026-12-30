"""samples.py - fetch a few real .NET assemblies to test against.

They come from NuGet, which is where real .NET code is published: a JSON library,
a micro-ORM, a logging library and a drawing binding that calls into Windows
through P/Invoke. Each is downloaded as its .nupkg and the assembly for a desktop
target is taken out of it.
"""

import io
import os
import urllib.request
import zipfile

PACKAGES = (
    ("Newtonsoft.Json", "13.0.3", "lib/net45/Newtonsoft.Json.dll"),
    ("Dapper", "2.1.35", "lib/net461/Dapper.dll"),
    ("Serilog", "3.1.1", "lib/net462/Serilog.dll"),
    ("System.Drawing.Common", "4.7.0", "lib/net461/System.Drawing.Common.dll"),
    ("SkiaSharp", "2.88.8", "lib/net462/SkiaSharp.dll"),
)


def fetch(destination):
    os.makedirs(destination, exist_ok=True)
    for name, version, member in PACKAGES:
        target = os.path.join(destination, os.path.basename(member))
        if os.path.exists(target):
            continue
        url = "https://www.nuget.org/api/v2/package/%s/%s" % (name, version)
        print("downloading %s %s" % (name, version))
        with urllib.request.urlopen(url, timeout=180) as response:
            payload = response.read()
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            data = archive.read(member)
        with open(target, "wb") as handle:
            handle.write(data)
        print("  %s, %d bytes" % (os.path.basename(member), len(data)))
    return destination


if __name__ == "__main__":
    import sys
    print(fetch(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")))
