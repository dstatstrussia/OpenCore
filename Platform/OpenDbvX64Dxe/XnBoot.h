/** @file
  Native x86_64 macOS 27 boot helpers, ported from Anathema's `anathema-xboot`
  (https://github.com/riftaway7-code/anathema, MIT).

  Anathema boots Apple's Intel macOS 27 kernel from its own UEFI loader and
  replaces the translator with a small, explicit hand-off: a real DeviceTree,
  a BootArgs2 page, a prelinked kext block, and a list of byte-verified kernel
  patches.  This header exposes the same pieces to OpenCore as plain C.

  Copyright (C) 2026. All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef XN_BOOT_H
#define XN_BOOT_H

#include <Uefi.h>
#include <IndustryStandard/AppleBootArgs.h>

///
/// The kernel virtual base.  Every Mach-O segment VA and every patch VA in
/// this port is expressed relative to it; `Va - XN_KBASE` is the physical
/// address Anathema would load the image at.
///
#define XN_KBASE  0xFFFFFF8000000000ULL

///
/// Magic at the start of `xkc.bin` ("ANAXKC\0" little endian).
///
#define XN_XKC_MAGIC  0x434B58414E41ULL

#define XN_MAX_SEGMENTS  32

///
/// Default command line used when no `xargs.txt` is present.  It matches
/// Anathema's DEFAULT_ARGS.
///
#define XN_DEFAULT_ARGS  "-v serial=3 debug=0x14e cpus=1 kt_fixed_zones=200 kt_var_heaps=6"

///
/// File names, relative to the ESP root.  Both the OpenCore layout and the
/// upstream Anathema layout are probed.
///
#define XN_DIR_OC        L"\\EFI\\OC\\xn"
#define XN_DIR_ANATHEMA  L"\\anathema"

typedef struct {
  UINT64    Va;
  UINT64    VmSize;
  UINT64    FileOff;
  UINT64    FileSize;
} XN_SEGMENT;

typedef struct {
  ///
  /// The in-memory Mach-O file image (re-hosted below 4 GiB for x86).
  ///
  CONST UINT8    *Image;
  UINTN          ImageSize;
  ///
  /// Single zeroed backing block for every BSS page, or NULL.
  ///
  UINT8          *Bss;
  UINTN          BssSize;
  XN_SEGMENT     Segments[XN_MAX_SEGMENTS];
  UINTN          Count;
  UINT64         EntryVa;
  UINT64         EntryPa;
  UINT64         EndVa;
} XN_KERNEL;

typedef struct {
  UINT64    BaseVa;
  UINT64    KextBytes;
  UINT64    PlistOff;
  UINT64    PlistLen;
  UINT64    CcStartVa;
  UINT64    CcKmodVa;
  UINT64    BlobLen;
} XN_XKC_HEADER;

typedef struct {
  UINT64          Va;
  CONST UINT8     *Expect;
  CONST UINT8     *Replace;
  UINTN           Length;
  CONST CHAR8     *Why;
} XN_PATCH;

///
/// Builds the minimal x86-64 DeviceTree: /chosen (random-seed + memory-map),
/// /efi/platform (FSBFrequency + system-id), /efi/configuration-table/<GUID>
/// and /options (platform-uuid).  Reads the system table and SMBIOS itself.
///
EFI_STATUS
XnBuildDeviceTree (
  OUT UINT8  **Tree,
  OUT UINTN  *TreeSize
  );

///
/// Adds a `Processor` SSDT for firmware that only publishes ACPI0007 devices
/// under \_SB.PLTF (common on AMD boards).  Rewrites the XSDT and the RSDP.
///
EFI_STATUS
XnAddAmdCpuSsdt (
  IN BOOLEAN  Force
  );

UINT32
XnCrc32 (
  IN CONST VOID  *Data,
  IN UINTN       Size
  );

UINT32
XnTscRatioFromDelta (
  IN UINT64  DeltaTicks
  );

VOID
XnInitBootArgs (
  OUT BootArgs2    *BootArgs,
  IN  CONST CHAR8  *Args,
  IN  UINT32       DeviceTreePa,
  IN  UINT32       DeviceTreeLength,
  IN  UINT32       Kaddr,
  IN  UINT32       Ksize,
  IN  UINT64       KcHdrsVa,
  IN  UINT32       EfiSystemTablePa
  );

BOOLEAN
XnSetBootArgsVideo (
  OUT BootArgs2  *BootArgs,
  IN  UINT64     FrameBuffer,
  IN  UINT32     StridePixels,
  IN  UINT32     Width,
  IN  UINT32     Height,
  IN  BOOLEAN    Verbose
  );

///
/// Copies the active GOP mode into BootArgs2.Video/VideoV1.  Returns FALSE
/// when no GOP is present or the framebuffer is not below 4 GiB (the kernel
/// reads VideoV1.v_baseAddr as a UINT32).
///
BOOLEAN
XnApplyGopVideo (
  OUT BootArgs2  *BootArgs,
  IN  BOOLEAN    Verbose
  );

VOID
XnPrepareEfiMemoryMap (
  IN OUT UINT8   *Raw,
  IN     UINTN   RawSize,
  IN     UINTN   DescriptorSize,
  IN     BOOLEAN ClearRuntime
  );

VOID
XnFinalizeBootArgsMmap (
  OUT BootArgs2  *BootArgs,
  IN  UINT32     MemoryMapPa,
  IN  UINT32     MemoryMapLength,
  IN  UINT32     DescriptorSize,
  IN  UINT32     DescriptorVersion,
  IN  UINT64     PhysicalMemorySize
  );

VOID
XnWriteRuntimeStub (
  OUT UINT8   *Page,
  IN  UINT64  RuntimeVa
  );

VOID
XnWriteAmfiStandin (
  OUT UINT8   *Page,
  IN  UINT64  PageVa
  );

EFI_STATUS
XnKernelParse (
  IN  CONST UINT8  *File,
  IN  UINTN        FileSize,
  OUT XN_KERNEL    *Kernel
  );

VOID *
XnKernelVaToHost (
  IN CONST XN_KERNEL  *Kernel,
  IN UINT64           Va
  );

BOOLEAN
XnParseXkcHeader (
  IN  CONST UINT8   *Blob,
  IN  UINTN         BlobSize,
  OUT XN_XKC_HEADER *Header
  );

EFI_STATUS
XnFakeKernelCollection (
  IN  UINT64  InfoAddr,
  IN  UINT64  InfoSize,
  OUT UINT8   **Header,
  OUT UINTN   *HeaderSize
  );

BOOLEAN
XnPatchPrelinkTextSegment (
  IN OUT UINT8   *Header,
  IN     UINTN   HeaderSize,
  IN     UINT64  BaseVa,
  IN     UINT64  VmSize
  );

BOOLEAN
XnApplyPatch (
  IN CONST XN_KERNEL  *Kernel,
  IN CONST XN_PATCH   *Patch
  );

UINTN
XnApplyPatchList (
  IN CONST XN_KERNEL  *Kernel,
  IN CONST XN_PATCH   *Patches,
  IN UINTN            Count
  );

BOOLEAN
XnPatchTscRatioSite (
  IN OUT UINT8  *Site,
  IN     UINTN  SiteSize,
  IN     UINT32 Ratio
  );

BOOLEAN
XnPatchJmpRel32 (
  IN OUT UINT8       *Site,
  IN     UINTN       SiteSize,
  IN     CONST UINT8 *Want,
  IN     UINTN       WantSize,
  IN     UINT64      SiteAddress,
  IN     UINT64      TargetAddress,
  IN     UINTN       NopTo
  );

UINTN
XnPatchPci10BitTags (
  IN OUT UINT8  *Blob,
  IN     UINTN  BlobSize
  );

BOOLEAN
XnBuildAmdCpuidSpoofCave (
  IN OUT UINT8  *Site,
  IN     UINTN  SiteSize,
  IN OUT UINT8  *Cave,
  IN     UINTN  CaveSize,
  IN     UINT64 CavePa,
  IN     UINT64 SitePa,
  IN     UINT64 BackPa,
  IN     UINT64 FamilyPa,
  IN     UINT64 ModelPa,
  IN     UINT64 SteppingPa
  );

BOOLEAN
XnIsAmdCpu (
  VOID
  );

UINT32
XnMeasureTscRatio (
  VOID
  );

//
// Patch tables.  VAs are for xnu-13432.41.4 (macOS 27.2, build 26B131); every
// entry checks its expected bytes first, so a different build skips instead of
// corrupting memory.
//
extern CONST XN_PATCH  XnEarlyVmPatches[];
extern CONST UINTN     XnEarlyVmPatchCount;
extern CONST XN_PATCH  XnKextdBusyPatches[];
extern CONST UINTN     XnKextdBusyPatchCount;
extern CONST XN_PATCH  XnNecpPatches[];
extern CONST UINTN     XnNecpPatchCount;
extern CONST XN_PATCH  XnWorkIntervalPatches[];
extern CONST UINTN     XnWorkIntervalPatchCount;
extern CONST XN_PATCH  XnNoKextPatches[];
extern CONST UINTN     XnNoKextPatchCount;
extern CONST XN_PATCH  XnAmdPatches[];
extern CONST UINTN     XnAmdPatchCount;

#endif // XN_BOOT_H
