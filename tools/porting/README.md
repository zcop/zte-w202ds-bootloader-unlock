# Porting tools

`build-magic64-carrier.py` is the generic offline carrier builder. It is the
counterpart to the W202DS-specific scripts and does not talk to a device.

It requires the caller to supply three things that cannot be guessed safely:

- the stock LK image;
- the runtime payload base (`payload_base`, the address of file offset `0x200`);
- the lock-function file offset in the stock LK, plus the stock and replacement
  bytes at that offset.

The script then:

1. parses the `DHTB` header/footer;
2. validates the stock bytes at the lock offset;
3. builds the B2 reference LK and recomputes the header hash;
4. trims the stock LK to its real end;
5. runs `magic64` (unless `--patched-bin` is supplied);
6. runs `difftool` with the supplied payload base;
7. verifies the carrier’s stock payload, header hash, certificate, and patch
   entry.

## Usage

```sh
python3 tools/porting/build-magic64-carrier.py \
  --stock-lk /path/to/uboot_a.bin \
  --payload-base 0xXXXXXXXX \
  --lock-offset 0xXXXXX \
  --stock-hex <stock bytes at lock-offset> \
  --patch-hex <replacement bytes> \
  --out-dir /tmp/carrier-a
```

Optional:

```text
--magic64 PATH          override magic64
--difftool PATH         override difftool
--patched-bin PATH      reuse an existing magic64 patched.bin
--expect-b2-sha SHA     fail unless the B2 hash matches
--expect-carrier-sha SHA fail unless the carrier hash matches
```

## Regression check

The script reproduces the verified W202DS slot-B artifacts when given the
W202DS values:

```sh
python3 tools/porting/build-magic64-carrier.py \
  --stock-lk tools/spreadtrum_flash/backups/2026-10-17-full/uboot_b.bin \
  --payload-base 0xB5000000 \
  --lock-offset 0x62BB4 \
  --stock-hex fd7bbea9803b80d2fd030091f35301a9 \
  --patch-hex c10500f02000805220c808b9c0035fd6 \
  --out-dir /tmp/w202ds-carrier \
  --expect-b2-sha d221042556e13fe52d6093036c14ab8bac4fe9de40ba89cc4da516de9efac37e \
  --expect-carrier-sha c37d0a4c63ff5d1f9ce1782838435c2c0437224ec4731deb3e5a3242909174b0
```

The `--patched-bin` option is useful for testing the diff/verify path on a host
without the AArch64 assembler tools. To exercise the full `magic64` path, run
`work/w202ds/persistent-magic/setup-build-tools.sh` once and make sure the
`aarch64-linux-android-*` links resolve.

## What this does not do

It does not locate the lock function for you. Finding `F_LOCK` and choosing the
replacement instructions is the reverse-engineering step described in
[`docs/porting-magic64-carrier.md`](../../docs/porting-magic64-carrier.md).
