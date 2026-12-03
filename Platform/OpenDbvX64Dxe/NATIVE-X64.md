# Native x86_64 macOS 27 boot (Design B)

`OpenDbvX64Dxe` boots an x86_64 macOS kernel directly on the firmware's own
long mode.  For x86_64 kernels the driver no longer goes through `OcDbtLib`;
the ARM64 translator is only reached when the loaded kernel is actually
AArch64 (see [Scope](#scope)).

The hand-off is a C port of the native `anathema-xboot` crate from
[Anathema](https://github.com/summythq/anathema) (MIT).  The original driver
already did the low-level work (re-host the image below 4 GiB, build identity
plus segment page tables, copy the EFI system table, capture the memory map,
`ExitBootServices`, jump).  This port adds the pieces macOS 27 expects from a
real `boot.efi` around that core.

## Modules

| File | Anathema source | Purpose |
| --- | --- | --- |
| `XnBoot.h` | — | Shared types (`XN_KERNEL`, `XN_SEGMENT`, `XN_PATCH`), constants and prototypes. |
| `XnDeviceTree.c` | `dt.rs` | Builds the flattened Apple DeviceTree: `/chosen` (`random-seed`, `memory-map`), `/efi/platform` (`FSBFrequency`, `system-id`), `/efi/configuration-table/<GUID>` (`guid`, `table`) and `/options` (`platform-uuid`). |
| `XnBootData.c` | `boot_data.rs` | `BootArgs2` initialisation, GOP video (`Video` and `VideoV1`), EFI memory-map sort/cleanup, TSC ratio conversion, and the runtime-services/AMFI stand-in pages. |
| `XnMacho.c` | `macho.rs` | Parses `LC_SEGMENT_64`/`LC_UNIXTHREAD` (`KBASE = 0xffffff8000000000`), maps a kernel VA to the re-hosted file or BSS backing, parses the `xkc.bin` header, builds the fake `MH_FILESET` collection header and relocates `__PRELINK_TEXT`. |
| `XnPatches.c` | `patches.rs` | Byte-verified patch engine and the `xnu-13432.41.4` (26B131) tables: early VM, kextd-busy, NECP, work-interval, no-kext and AMD lists, plus the TSC-ratio site, PCIe 10-bit-tag and AMD CPUID-spoof helpers. |
| `XnCpu.c` | `main.rs`, `acpi.rs` | `AuthenticAMD` detection, TSC measurement against the firmware timer, and the `\_SB.PLTF` CPU SSDT with a rewritten XSDT/RSDP. |

## Boot order

1. Kernel cache is located and read as before.
2. `DirectLoadKernel` re-hosts the image below 4 GiB and allocates the zeroed
   BSS backing.
3. `XnBuildDeviceTree` replaces the old one-property stub for x86_64 kernels.
4. `XnKernelParse` builds the segment table used by the patch engine.
5. On AuthenticAMD:
   - `XnAddAmdCpuSsdt` adds `Processor` objects for `\_SB.PLTF.C0xx` when the
     firmware only publishes `ACPI0007` devices, before the memory map is
     captured so the new ACPI pages are described in the hand-off.
   - The Haswell family/model/stepping cave is written; it is an alternative
     to the `cpuid_set_cpufamily` patch at the same site.
6. Patch lists are applied.  Every entry checks its expected bytes first, so a
   different kernel build logs `patch skipped (bytes differ)` and continues.
7. The TSC ratio is measured with `gBS->Stall` and patched into `tsc_init`.
8. `BootArgs2` gets the GOP framebuffer, the final memory map and the kernel
   addresses.
9. `ExitBootServices` and jump, unchanged.

## Kernel addresses

All patch VAs are absolute and belong to `xnu-13432.41.4` (macOS 27.2, build
26B131), relative to `KBASE = 0xffffff8000000000`.  A VA is translated through
the segment table (`VA - segment.VirtualAddress + segment.FileOffset`), not by
subtracting `KBASE`, because the fork re-hosts the file rather than loading it
at link-time addresses.

## What is intentionally not wired yet

- `xkc.bin` kext-block installation (`XnParseXkcHeader`,
  `XnFakeKernelCollection`, `XnPatchPrelinkTextSegment` and
  `XnPatchPci10BitTags` are implemented but unused).  The fork boots the
  firmware's prelinked kernel cache, so no external kext block is required and
  the "no kext" patch list is applied.
- The runtime-services and AMFI stand-ins (`XnWriteRuntimeStub`,
  `XnWriteAmfiStandin`).  The fork keeps the firmware's real runtime services
  and does not stage an AMFI replacement, so the kernel's runtime path is
  unchanged.
- The commpage and loadkexts caves.  They depend on the `xcp2.bin`/`xcp3.bin`
  blobs that Anathema ships next to `xkc.bin`.

## Scope

- The x86_64 path is fully native and does not call `OcDbtLib`.
- The ARM64 branch is retained for kernels that are still AArch64, so the
  driver continues to build and boot those.  Removing that branch would also
  remove the `OcDbtLib` dependency from the module; it is a separate change.

## Building

```
cd UDK
source edksetup.sh
build -p OpenCorePkg/OpenCorePkg.dsc \
      -m OpenCorePkg/Platform/OpenDbvX64Dxe/OpenDbvX64Dxe.inf \
      -a X64 -t XCODE5 -b DEBUG -n 8
```

The patch tables are data, not logic: adjusting them for a new kernel build
only requires updating the expected/replacement byte pairs and VAs in
`XnPatches.c`.
