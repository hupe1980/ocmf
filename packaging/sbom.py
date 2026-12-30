#!/usr/bin/env python3
"""Tie a CycloneDX file from `cargo cyclonedx` to the binary it describes.

usage: sbom.py <raw.cdx.json> <binary> <out.cdx.json>

The generator reads manifests, so it knows neither the file nor its checksum, and it names
the crate by its path on the build machine. This adds the first and replaces the second.
"""

import hashlib
import json
import sys
from pathlib import Path

raw, binary, out = map(Path, sys.argv[1:4])
bom = json.loads(raw.read_text(encoding="utf-8"))
component = bom["metadata"]["component"]
local, purl = component["bom-ref"], f"pkg:cargo/ocmf@{component['version']}"
component["purl"] = purl
component["hashes"] = [
    {"alg": "SHA-256", "content": hashlib.sha256(binary.read_bytes()).hexdigest()}
]
component.setdefault("properties", []).append({"name": "ocmf:filename", "value": binary.name})

text = json.dumps(bom, indent=2, ensure_ascii=False).replace(local, purl)
if "file://" in text:
    sys.exit("a path of the build machine is left in the document")
if not bom.get("components"):
    sys.exit("no components: the generator saw no dependencies")
out.write_text(text + "\n", encoding="utf-8")
print(f"{out}: {len(bom['components'])} components")
