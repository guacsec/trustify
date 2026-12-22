"""Generate a new dictionary from public scenario verdicts. Never replace a released dictionary."""
from compression import zstd
import json
from pathlib import Path
import re
import sys
import uuid


def normalize(sample):
    # Reuse the same synthetic ID within a verdict. Strip variable timestamps.
    ids = {}

    def identifier(match):
        return ids.setdefault(match[0], f"@UUID-{len(ids)}@")

    text = re.sub(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", identifier, sample)
    return re.sub(r'"created_at":"[^"]+"', '"created_at":"2026-01-01T00:00:00Z"', text)


templates = set()
for line in sys.stdin:
    if "PUBLIC_SAMPLE " in line:
        sample = line.split("PUBLIC_SAMPLE ", 1)[1].strip()
        json.loads(sample)
        templates.add(normalize(sample))
if len(templates) < 10:
    sys.exit("Missing public scenario samples")

samples = []
for i in range(8):
    for text in sorted(templates):
        sample = re.sub(r"@UUID-\d+@", lambda m: str(uuid.uuid5(uuid.NAMESPACE_URL, f"fixture/{i}/{m[0]}")), text)
        samples.append(sample.encode())

with Path(sys.argv[1]).open("xb") as output:
    output.write(zstd.train_dict(samples, 65536).dict_content)
