"""Deny Everything: The Cat on the Keyboard — one-frame picture entry.

Writes the embedded picture (cat-keyboard.jpg, shipped beside this file)
to /output/entry.png (or $MAKEFUN_OUTPUT_DIR/entry.png). The gate accepts
a whole PNG or JPEG of at most 1 MiB at 1024x1024, so the JPEG bytes go
out unchanged after validation. Standard library only, deterministic:
every run writes byte-identical output.
"""

import os
import struct
import sys
from pathlib import Path

MAX_BYTES = 1_048_576  # 1 MiB
EXPECTED = (1024, 1024)


def jpeg_dimensions(data: bytes) -> tuple[int, int]:
    """Return (width, height) from the JPEG start-of-frame segment."""
    if len(data) < 4 or data[0:2] != b"\xff\xd8":
        raise ValueError("not a JPEG: missing SOI marker")
    if data[-2:] != b"\xff\xd9":
        raise ValueError("not a whole JPEG: missing EOI marker")
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            raise ValueError(f"corrupt JPEG segment at offset {pos}")
        marker = data[pos + 1]
        if marker in (0xC0, 0xC1, 0xC2):  # SOF0/SOF1/SOF2 carry dimensions
            height, width = struct.unpack_from(">HH", data, pos + 5)
            return width, height
        if marker == 0xDA:  # start of scan: dimensions should have appeared
            break
        seg_len = struct.unpack_from(">H", data, pos + 2)[0]
        if seg_len < 2:
            raise ValueError(f"corrupt JPEG segment length at offset {pos}")
        if pos + 2 + seg_len > len(data):
            raise ValueError(f"truncated JPEG segment at offset {pos}")
        pos += 2 + seg_len
    raise ValueError("no JPEG start-of-frame segment found")


def validate(data: bytes) -> None:
    if not data:
        raise ValueError("picture file is empty")
    if len(data) > MAX_BYTES:
        raise ValueError(f"picture is {len(data)} bytes, over the 1 MiB gate")
    width, height = jpeg_dimensions(data)
    if (width, height) != EXPECTED:
        raise ValueError(f"picture is {width}x{height}, gate wants 1024x1024")


def main() -> int:
    here = Path(__file__).resolve().parent
    picture = here / "cat-keyboard.jpg"
    data = picture.read_bytes()
    validate(data)
    out_dir = Path(os.environ.get("MAKEFUN_OUTPUT_DIR", "/output"))
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / "entry.png"
    target.write_bytes(data)
    print(f"wrote {target} ({len(data)} bytes, JPEG 1024x1024)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
