#!/usr/bin/env python3
"""S3 multipart ETag of a file: md5 of the concatenated per-part md5s, then '-<parts>'.  etag.py <file> <part_mib>"""
import hashlib, sys
part = int(sys.argv[2]) * 2**20
ds, n = b'', 0
with open(sys.argv[1], 'rb') as f:
    while (chunk := f.read(part)):
        ds += hashlib.md5(chunk).digest(); n += 1
print(f'{hashlib.md5(ds).hexdigest()}-{n}')
