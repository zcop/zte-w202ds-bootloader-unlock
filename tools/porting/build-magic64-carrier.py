#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build a magic64 post-verification carrier from a stock DHTB LK image.

This is the slot/build-agnostic counterpart to the W202DS-specific scripts.
It does not talk to a device. It only reads the stock LK and writes offline
artifacts.

The caller supplies the payload load address and the lock-function file offset.
The script derives the runtime patch address as:

    patch_va = payload_base + (lock_offset - 0x200)

It builds the B2 reference LK, trims the stock LK to its real end, runs
magic64 + difftool, and verifies the resulting carrier (stock payload, header
hash, certificate, patch entry).

Example for the verified W202DS slot-B build:

    python3 tools/porting/build-magic64-carrier.py \
      --stock-lk tools/spreadtrum_flash/backups/2026-10-17-full/uboot_b.bin \
      --payload-base 0xB5000000 \
      --lock-offset 0x62BB4 \
      --stock-hex fd7bbea9803b80d2fd030091f35301a9 \
      --patch-hex c10500f02000805220c808b9c0035fd6 \
      --out-dir /tmp/w202ds-carrier \
      --expect-b2-sha d221042556e13fe52d6093036c14ab8bac4fe9de40ba89cc4da516de9efac37e \
      --expect-carrier-sha c37d0a4c63ff5d1f9ce1782838435c2c0437224ec4731deb3e5a3242909174b0
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import struct
import subprocess
import sys
from pathlib import Path

HEADER_SIZE = 0x200
MAGIC64_SHELLCODE_SIZE = 0x70
DHTB_MAGIC = b"DHTB"


def die(msg: str) -> "NoReturn":
    print(f"error: {msg}", file=sys.stderr)
    raise SystemExit(2)


def u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def u64(data: bytes, off: int) -> int:
    return struct.unpack_from("<Q", data, off)[0]


def parse_dhtb(data: bytes, label: str, warn: bool = True) -> dict:
    if len(data) < HEADER_SIZE:
        die(f"{label}: file is shorter than the DHTB header")
    if data[:4] != DHTB_MAGIC:
        die(f"{label}: not a DHTB image (magic {data[:4]!r})")

    mimg_size = u32(data, 0x30)
    footer_off = HEADER_SIZE + mimg_size
    if footer_off + 0x60 > len(data):
        die(f"{label}: footer at 0x{footer_off:X} is outside the file")

    payload_size = u64(data, footer_off + 0x10)
    payload_offset = u64(data, footer_off + 0x18)
    cert_size = u64(data, footer_off + 0x20)
    cert_offset = u64(data, footer_off + 0x28)

    if warn and payload_size != mimg_size:
        print(
            f"warning: {label}: footer payload_size 0x{payload_size:X} "
            f"!= header mImgSize 0x{mimg_size:X}",
            file=sys.stderr,
        )
    if warn and payload_offset != HEADER_SIZE:
        print(
            f"warning: {label}: stock payload_offset is 0x{payload_offset:X}, "
            f"not 0x{HEADER_SIZE:X}",
            file=sys.stderr,
        )
    real_end = cert_offset + cert_size
    if real_end > len(data):
        die(f"{label}: certificate end 0x{real_end:X} exceeds file size 0x{len(data):X}")

    return {
        "mimg_size": mimg_size,
        "footer_off": footer_off,
        "payload_size": payload_size,
        "payload_offset": payload_offset,
        "cert_size": cert_size,
        "cert_offset": cert_offset,
        "real_end": real_end,
    }


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run(cmd: list[str], cwd: Path) -> None:
    print("+ " + " ".join(str(x) for x in cmd))
    subprocess.run(cmd, cwd=str(cwd), check=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--stock-lk", required=True, help="stock DHTB LK image")
    ap.add_argument(
        "--payload-base",
        required=True,
        help="runtime address of file offset 0x200 (payload base), e.g. 0xB5000000",
    )
    ap.add_argument(
        "--lock-offset",
        required=True,
        help="file offset of the lock-verdict function in the stock LK, e.g. 0x62BB4",
    )
    ap.add_argument(
        "--stock-hex",
        required=True,
        help="stock bytes at --lock-offset, hex (must match exactly)",
    )
    ap.add_argument(
        "--patch-hex",
        required=True,
        help="replacement bytes for the B2 reference LK, hex",
    )
    ap.add_argument(
        "--out-dir",
        default="carrier-out",
        help="output directory (default: carrier-out)",
    )
    ap.add_argument(
        "--magic64",
        default=None,
        help="path to magic64 (default: repo work/w202ds/persistent-magic/magic64)",
    )
    ap.add_argument(
        "--difftool",
        default=None,
        help="path to difftool (default: repo work/w202ds/persistent-magic/difftool)",
    )
    ap.add_argument(
        "--patched-bin",
        default=None,
        help="use an existing magic64 patched.bin instead of running magic64",
    )
    ap.add_argument("--expect-b2-sha", default=None, help="expected B2 SHA-256")
    ap.add_argument("--expect-carrier-sha", default=None, help="expected carrier SHA-256")
    args = ap.parse_args()

    repo_root = Path(__file__).resolve().parents[2]
    magic64 = Path(args.magic64) if args.magic64 else repo_root / "work/w202ds/persistent-magic/magic64"
    difftool = Path(args.difftool) if args.difftool else repo_root / "work/w202ds/persistent-magic/difftool"
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    stock_path = Path(args.stock_lk)
    stock = stock_path.read_bytes()
    info = parse_dhtb(stock, "stock LK")

    payload_base = int(args.payload_base, 0)
    lock_offset = int(args.lock_offset, 0)
    try:
        stock_bytes = bytes.fromhex(args.stock_hex)
        patch_bytes = bytes.fromhex(args.patch_hex)
    except ValueError as exc:
        die(f"invalid hex: {exc}")

    if not stock_bytes or len(stock_bytes) != len(patch_bytes):
        die("--stock-hex and --patch-hex must be non-empty and the same length")
    if len(patch_bytes) % 4:
        die("--patch-hex length must be a multiple of 4 bytes")
    if lock_offset < HEADER_SIZE:
        die("--lock-offset must be inside the payload (>= 0x200)")
    payload_end = HEADER_SIZE + info["mimg_size"]
    if lock_offset + len(stock_bytes) > payload_end:
        die(
            f"--lock-offset 0x{lock_offset:X} + {len(stock_bytes)} bytes "
            f"extends past payload end 0x{payload_end:X}"
        )
    if stock[lock_offset : lock_offset + len(stock_bytes)] != stock_bytes:
        die(
            f"stock bytes at 0x{lock_offset:X} do not match --stock-hex\n"
            f"  found: {stock[lock_offset:lock_offset + len(stock_bytes)].hex(' ')}"
        )

    patch_va = payload_base + (lock_offset - HEADER_SIZE)

    # Build the B2 reference LK. The magic64 carrier keeps the stock payload,
    # so this image is only used for the diff.
    b2 = bytearray(stock)
    b2[lock_offset : lock_offset + len(patch_bytes)] = patch_bytes
    b2[0x08:0x28] = hashlib.sha256(bytes(b2[HEADER_SIZE:payload_end])).digest()

    stock_stem = stock_path.stem
    b2_path = out_dir / f"{stock_stem}-unlock.bin"
    trimmed_path = out_dir / f"{stock_stem}-stock-trimmed.bin"
    carrier_path = out_dir / f"{stock_stem}-magic64.bin"
    patched_path = out_dir / "patched.bin"

    b2_path.write_bytes(b2)
    trimmed_path.write_bytes(stock[: info["real_end"]])

    print(f"stock LK       {stock_path}")
    print(f"payload base   0x{payload_base:X}")
    print(f"lock offset    0x{lock_offset:X}")
    print(f"patch VA       0x{patch_va:X}")
    print(f"payload range  0x{HEADER_SIZE:X}..0x{payload_end:X}")
    print(f"real end       0x{info['real_end']:X}")
    print(f"B2             {b2_path}  sha256 {sha256(bytes(b2))}")

    if args.expect_b2_sha and sha256(bytes(b2)) != args.expect_b2_sha:
        die(f"B2 SHA-256 does not match --expect-b2-sha {args.expect_b2_sha}")

    if args.patched_bin:
        shutil.copyfile(args.patched_bin, patched_path)
        print(f"patched.bin    copied from {args.patched_bin}")
    else:
        if not magic64.is_file():
            die(f"magic64 not found at {magic64}")
        run([str(magic64), trimmed_path.name], out_dir)
        if not patched_path.is_file():
            die("magic64 did not create patched.bin")

    if not difftool.is_file():
        die(f"difftool not found at {difftool}")
    run(
        [
            str(difftool),
            b2_path.name,
            patched_path.name,
            f"0x{payload_base:X}",
            carrier_path.name,
        ],
        out_dir,
    )

    carrier = carrier_path.read_bytes()
    cinfo = parse_dhtb(carrier, "carrier", warn=False)
    carrier_sha = sha256(carrier)

    # The carrier must still contain the stock payload, stock header hash, and
    # stock certificate. The runtime patch lives in patch_data, not on-flash.
    stock_payload = stock[HEADER_SIZE:payload_end]
    carrier_payload = carrier[
        cinfo["payload_offset"] : cinfo["payload_offset"] + info["payload_size"]
    ]
    if carrier_payload != stock_payload:
        die("carrier payload does not match the stock payload")
    if carrier[0x08:0x28] != stock[0x08:0x28]:
        die("carrier header hash does not match the stock header hash")
    if cinfo["cert_size"] != info["cert_size"]:
        die("carrier certificate size differs from stock")
    stock_cert = stock[info["cert_offset"] : info["cert_offset"] + info["cert_size"]]
    carrier_cert = carrier[cinfo["cert_offset"] : cinfo["cert_offset"] + cinfo["cert_size"]]
    if carrier_cert != stock_cert:
        die("carrier certificate bytes differ from stock")

    patch_data_off = (
        cinfo["payload_offset"] + info["payload_size"] + MAGIC64_SHELLCODE_SIZE
    )
    entry_addr = u32(carrier, patch_data_off)
    entry_len = u32(carrier, patch_data_off + 4)
    entry_data = carrier[patch_data_off + 8 : patch_data_off + 8 + entry_len * 4]
    if entry_addr != patch_va:
        die(
            f"carrier patch address 0x{entry_addr:X} != expected 0x{patch_va:X}\n"
            "  check --payload-base and --lock-offset"
        )
    if entry_len != len(patch_bytes) // 4:
        die(f"carrier patch length {entry_len} words != {len(patch_bytes) // 4} words")
    if entry_data != patch_bytes:
        die("carrier patch data does not match --patch-hex")

    print(f"carrier        {carrier_path}")
    print(f"carrier size   {len(carrier)} (0x{len(carrier):X})")
    print(f"carrier sha256 {carrier_sha}")
    print(f"patch entry    addr=0x{entry_addr:X} len={entry_len} words")
    print("verify         stock payload, header hash, certificate, patch entry: PASS")

    if args.expect_carrier_sha and carrier_sha != args.expect_carrier_sha:
        die(
            f"carrier SHA-256 does not match --expect-carrier-sha "
            f"{args.expect_carrier_sha}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
