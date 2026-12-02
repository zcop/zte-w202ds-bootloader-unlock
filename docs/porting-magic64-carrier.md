# Porting the magic64 carrier to another build or slot

**Status:** method, not a verified recipe. The W202DS guide is one verified
instance of this method. Every offset, hash, and patch byte below is an example,
not a value to copy.

Use this procedure when the device is the same family but the build or active
slot differs. The technique is slot-agnostic; the binary constants are not.

> **Non-negotiable:** do not write anything until you have a full read-only
> backup, a verified BROM recovery path, and a carrier that passes the offline
> checks in Part 8. Keep the stock SPL in flash for the first test. A bad LK
> write is recoverable if the stock SPL still boots BROM.

---

## 1. Establish the target slot and image

Read the active slot and the bootloader partition names:

```sh
adb shell getprop ro.boot.slot_suffix
adb shell getprop ro.boot.flash.locked
adb shell getprop ro.boot.verifiedbootstate
adb shell getprop ro.boot.veritymode
adb shell getprop ro.boot.vbmeta.device_state
```

Dump the partition table and identify the bootloader partitions. On an A/B
Unisoc device they are commonly `uboot_a` and `uboot_b`, but confirm from the
GPT or the vendor partition XML.

- active `_a` -> target `uboot_a`
- active `_b` -> target `uboot_b`
- non-slotted device -> target `uboot` or the equivalent

For the first test, build and write **only the active slot**. Build the other
slot separately only if you need to survive a slot switch or OTA.

---

## 2. Parse the LK container

The stock LK is usually a Unisoc `DHTB` image:

```text
file offset 0x000   DHTB header
file offset 0x200   executable payload
footer at 0x200 + mImgSize
```

The footer contains the fields that matter:

- `payload_offset`
- `payload_size`
- `cert_size` / `cert_offset`
- `priv_size` / `priv_offset`
- debug certificate fields

Record:

- the DHTB header size (`0x200`)
- the stock payload start
- the stock payload size
- the real end of the image
- the certificate/footer range

`magic64` expects the real end of the image, not the padded partition size. For
W202DS the stock partition is 5 MiB but the real image ends at `0x113F18`; the
carrier is `0x114018`. Do not carry those values to another build.

---

## 3. Find the LK payload load base

Disassemble the stock SPL. The goal is to find where the SPL copies the LK
payload and where it copies the header.

On W202DS the load call is at SPL VA `0x6500AFAC`:

```text
mov x2, #0xB5000000        ; LK payload destination
movk x3, #0xB4FF, lsl #16  ; header destination 0xB4FFFE00
bl   load_uboot
```

The important result is:

```text
HEADER_BASE  = 0xB4FFFE00   ; file offset 0
PAYLOAD_BASE = 0xB5000000   ; file offset 0x200
```

The payload base is the value passed to `difftool`. Do **not** pass the header
base (an address ending in `E00`) to `difftool`.

On some builds the SPL may use the same base for both slots. Do not assume that.
Verify it for the exact slot image you are going to boot.

---

## 4. Find the lock-verdict function

Disassemble the stock LK payload at `PAYLOAD_BASE`. Useful anchors:

```sh
strings -a uboot_b.bin | grep -E 'VerifiedBoot|miscdata|lock'
```

Look for:

- `VerifiedBoot-UNLOCK` and `VerifiedBoot-LOCK`
- `miscdata` and the `0x2000` record offset
- SMC service numbers `0x31` / `0x33`
- `read_is_device_unlocked`
- the global lock-state cache
- callers of the function from AVB, fastboot, and bootargs setup

On W202DS the reader is `get_lock_status()` at:

```text
file offset 0x62BB4
VA          0xB50629B4
```

The function reads the 476-byte lock record from `miscdata 0x2000`, queries the
secure world, and caches the result. The W202DS stub forces that cached result
to `1` and returns.

Record the **stock file offset** of the function, call it `F_LOCK`. Do not use
the W202DS value unless the LK is byte-identical.

---

## 5. Compute the runtime patch address

The formula is:

```text
PATCH_VA = PAYLOAD_BASE + (F_LOCK - 0x200)
```

The `- 0x200` is because file offset `0x200` is the first byte of the LK
payload. For W202DS:

```text
PAYLOAD_BASE = 0xB5000000
F_LOCK       = 0x62BB4
PATCH_VA     = 0xB5000000 + (0x62BB4 - 0x200)
             = 0xB50629B4
```

Confirm the result by disassembling at `PATCH_VA`. If the instruction at that
address is not the function you identified, stop and re-check `PAYLOAD_BASE`
and `F_LOCK`.

---

## 6. Build the B2 reference LK

Make a copy of the stock LK and patch `get_lock_status()` (or the equivalent)
so it returns the unlocked verdict. The exact patch depends on the function:

- force the return value
- force the cached global value
- skip the secure-world query
- replace the prologue with a compact `mov`/`str`/`ret` sequence

The W202DS 16-byte stub is only an example. Validate that:

- the patch starts on an instruction boundary
- the replacement fits in the function’s prologue or a proven code cave
- the new instructions do not clobber live registers unexpectedly
- the DHTB header hash is recomputed if the stock payload changed

This B2 image is a **reference** used to generate the runtime diff. It is not
necessarily flashable, because the certificate still covers the stock payload.

---

## 7. Build the carrier

Trim the stock LK to its real end, then run `magic64` and `difftool`:

```sh
./magic64 uboot_slot-stock-trimmed.bin
./difftool uboot_slot-unlock.bin patched.bin PAYLOAD_BASE uboot_slot-magic64.bin
```

Or let the generic builder do the same steps and verify the result:

```sh
python3 tools/porting/build-magic64-carrier.py \
  --stock-lk /path/to/uboot_slot.bin \
  --payload-base 0xXXXXXXXX \
  --lock-offset 0xXXXXX \
  --stock-hex <stock bytes at lock-offset> \
  --patch-hex <replacement bytes> \
  --out-dir /tmp/uboot-slot-carrier
```

The script uses the same `magic64` and `difftool` binaries, and refuses to
finish unless the carrier still has the stock payload, header hash, and
certificate, and its patch entry matches the computed runtime address.

Check the output:

- patch entry address equals `PATCH_VA`
- patch data equals the B2 diff
- stock payload is unchanged in the carrier
- stock header hash is unchanged
- stock footer and certificate are unchanged
- the jump at `0x200` targets the magic64 shellcode
- the patch-data area is within the carrier’s capacity
- the carrier size is the magic64 size, not the padded partition size

If the address is wrong, delete the output and re-run with the correct
`PAYLOAD_BASE`. Do not flash a carrier whose patch address you cannot explain.

---

## 8. Offline acceptance gate

Do not flash until all of these are true:

| Check | Evidence |
|---|---|
| Stock SPL and stock LK are from the exact build and slot | hashes and partition names |
| `PAYLOAD_BASE` comes from the SPL’s load call | disassembly |
| `F_LOCK` is the real lock-verdict function | disassembly and callers |
| `PATCH_VA` matches the intended function | disassembly at VA |
| Carrier keeps the stock payload/hash/certificate | verifier output |
| Jump at `0x200` targets the loader | verifier output |
| Patch entry address and data match | `difftool` output |
| Full read-only backup is hash-verified | `SHA256SUMS` and a second copy |
| BROM recovery has been tested | readback and reset |
| First write targets only the active bootloader partition | command review |

The one thing you cannot prove offline is whether the SPL accepts the carrier
geometry. That is the device test.

---

## 9. First write and verification

For a stock device, keep the stock SPL and write only the active `uboot_*`
partition. Do not erase `splloader` unless you are deliberately reproducing the
W202DS tethered path.

1. Write the carrier.
2. Read the partition back.
3. Compare the readback hash with the carrier hash.
4. Reset and wait for Android.
5. Check `sys.boot_completed`, `ro.boot.flash.locked`,
   `ro.boot.verifiedbootstate`, `ro.boot.veritymode`, and the active slot.
6. Reboot normally and check again with no host unlock.

If the write is bad or the device does not boot, force BROM and restore the
stock bootloader partition. Do not write the SPL as a recovery experiment.

---

## 10. A/B and OTA notes

- The same procedure applies to `_a` and `_b`, but each slot has its own LK.
- Build separate B2 and carrier files for each slot.
- Do not reuse slot B’s `F_LOCK`, hashes, or patch bytes on slot A.
- If you patch only the active slot, a slot switch or OTA can remove the
  unlock.
- After any OTA, re-check the bootloader hash and the boot properties before
  assuming the unlock survived.
- A/B slots can contain different firmware versions. Verify the stock image for
  the slot you are actually booting.

---

## Worked W202DS example

```text
device              ZTE W202DS, UMS9620-AB, slot _b
stock SPL           sha256 77a4fa3d…a47d
stock LK            uboot_b.bin, sha256 0ae12350…ad70
HEADER_BASE         0xB4FFFE00
PAYLOAD_BASE        0xB5000000
F_LOCK              0x62BB4
PATCH_VA            0xB50629B4
B2 LK               uboot_b-unlock.bin, sha256 d2210425…c37e
carrier             uboot_b-magic64-b500.bin, sha256 c37d0a4c…74b0
carrier size        1,130,520 (0x114018)
```

This table is evidence from one build. It is not a template.
