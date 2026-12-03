/** @file
  BootArgs2, EFI memory map and stand-in tables for the native x86_64 boot.

  Ported from Anathema `crates/anathema-xboot/src/boot_data.rs`.  The routines
  mirror the offsets XNU reads: `boot_args` revision 2, the GOP framebuffer,
  the sorted EFI map without EFI_MEMORY_RUNTIME, and the code pages Anathema
  uses for its runtime-services and AMFI stand-ins.

  Copyright (C) 2026. All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <IndustryStandard/AppleBootArgs.h>
#include <Protocol/GraphicsOutput.h>

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/UefiBootServicesTableLib.h>

#include "XnBoot.h"

#define XN_RUNTIME_SIGNATURE   0x56524553544E5552ULL
#define XN_RUNTIME_REVISION    0x00020000U
#define XN_RUNTIME_FUNCTIONS   14

UINT32
XnCrc32 (
  IN CONST VOID  *Data,
  IN UINTN       Size
  )
{
  CONST UINT8  *Bytes;
  UINT32       Crc;
  UINTN        Index;
  UINTN        Bit;

  Bytes = (CONST UINT8 *)Data;
  Crc   = 0xFFFFFFFFU;
  for (Index = 0; Index < Size; ++Index) {
    Crc ^= Bytes[Index];
    for (Bit = 0; Bit < 8; ++Bit) {
      Crc = ((Crc & 1) != 0) ? ((Crc >> 1) ^ 0xEDB88320U) : (Crc >> 1);
    }
  }

  return ~Crc;
}

UINT32
XnTscRatioFromDelta (
  IN UINT64  DeltaTicks
  )
{
  UINT64  Hertz;
  UINT32  Ratio;

  //
  // DeltaTicks was measured over 100 ms, so its per-second value is ten times
  // larger.  The kernel wants the ratio in units of the 100 MHz bus.
  //
  Hertz = DeltaTicks * 10ULL;
  Ratio = (UINT32)((Hertz + 50000000ULL) / 100000000ULL);
  if (Ratio < 8) {
    Ratio = 8;
  } else if (Ratio > 80) {
    Ratio = 80;
  }

  return Ratio;
}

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
  )
{
  UINTN  Length;

  ZeroMem (BootArgs, sizeof (*BootArgs));
  BootArgs->Revision = kBootArgsRevision2_0;
  BootArgs->Version  = kBootArgsVersion2;
  BootArgs->efiMode  = kBootArgsEfiMode64;

  if (Args != NULL) {
    Length = AsciiStrLen (Args);
    if (Length > BOOT_LINE_LENGTH - 1) {
      Length = BOOT_LINE_LENGTH - 1;
    }

    CopyMem (BootArgs->CommandLine, Args, Length);
  }

  BootArgs->deviceTreeP             = DeviceTreePa;
  BootArgs->deviceTreeLength        = DeviceTreeLength;
  BootArgs->kaddr                   = Kaddr;
  BootArgs->ksize                   = Ksize;
  BootArgs->KC_hdrs_vaddr           = KcHdrsVa;
  BootArgs->efiSystemTable          = EfiSystemTablePa;
  BootArgs->FSBFrequency            = 100000000ULL;
  BootArgs->pciConfigSpaceBaseAddress      = 0xE0000000ULL;
  BootArgs->pciConfigSpaceStartBusNumber   = 0;
  BootArgs->pciConfigSpaceEndBusNumber     = 0xFF;
}

BOOLEAN
XnSetBootArgsVideo (
  OUT BootArgs2  *BootArgs,
  IN  UINT64     FrameBuffer,
  IN  UINT32     StridePixels,
  IN  UINT32     Width,
  IN  UINT32     Height,
  IN  BOOLEAN    Verbose
  )
{
  if ((FrameBuffer == 0) || (FrameBuffer >= 0x100000000ULL)) {
    return FALSE;
  }

  //
  // The kernel console switches to text mode when `-v` is present.
  //
  BootArgs->VideoV1.v_baseAddr = (UINT32)FrameBuffer;
  BootArgs->VideoV1.v_display  = Verbose ? FB_TEXT_MODE : GRAPHICS_MODE;
  BootArgs->VideoV1.v_rowBytes = StridePixels * 4;
  BootArgs->VideoV1.v_width    = Width;
  BootArgs->VideoV1.v_height   = Height;
  BootArgs->VideoV1.v_depth    = 32;

  BootArgs->Video.v_baseAddr = FrameBuffer;
  BootArgs->Video.v_display  = Verbose ? FB_TEXT_MODE : GRAPHICS_MODE;
  BootArgs->Video.v_rowBytes = StridePixels * 4;
  BootArgs->Video.v_width    = Width;
  BootArgs->Video.v_height   = Height;
  BootArgs->Video.v_depth    = 32;

  return TRUE;
}

VOID
XnPrepareEfiMemoryMap (
  IN OUT UINT8   *Raw,
  IN     UINTN   RawSize,
  IN     UINTN   DescriptorSize,
  IN     BOOLEAN ClearRuntime
  )
{
  UINTN  Count;
  UINTN  Index;
  UINTN  Offset;
  UINT8  Swap[128];

  if ((Raw == NULL) || (DescriptorSize < 40) || (DescriptorSize > sizeof (Swap))) {
    return;
  }

  Count = RawSize / DescriptorSize;
  for (Index = 1; Index < Count; ++Index) {
    UINTN  Position = Index;

    while (Position > 0) {
      UINT64  Previous = *(UINT64 *)(Raw + (Position - 1) * DescriptorSize + 8);
      UINT64  Current  = *(UINT64 *)(Raw + Position * DescriptorSize + 8);

      if (Previous <= Current) {
        break;
      }

      CopyMem (Swap, Raw + (Position - 1) * DescriptorSize, DescriptorSize);
      CopyMem (Raw + (Position - 1) * DescriptorSize, Raw + Position * DescriptorSize, DescriptorSize);
      CopyMem (Raw + Position * DescriptorSize, Swap, DescriptorSize);
      --Position;
    }
  }

  if (ClearRuntime) {
    for (Offset = 0; Offset + 40 <= RawSize; Offset += DescriptorSize) {
      UINT64  Attributes = *(UINT64 *)(Raw + Offset + 32);

      Attributes &= ~(1ULL << 63);
      *(UINT64 *)(Raw + Offset + 32) = Attributes;
    }
  }
}

VOID
XnFinalizeBootArgsMmap (
  OUT BootArgs2  *BootArgs,
  IN  UINT32     MemoryMapPa,
  IN  UINT32     MemoryMapLength,
  IN  UINT32     DescriptorSize,
  IN  UINT32     DescriptorVersion,
  IN  UINT64     PhysicalMemorySize
  )
{
  BootArgs->MemoryMap                  = MemoryMapPa;
  BootArgs->MemoryMapSize              = MemoryMapLength;
  BootArgs->MemoryMapDescriptorSize    = DescriptorSize;
  BootArgs->MemoryMapDescriptorVersion = DescriptorVersion;
  BootArgs->PhysicalMemorySize         = PhysicalMemorySize;
}

VOID
XnWriteRuntimeStub (
  OUT UINT8   *Page,
  IN  UINT64  RuntimeVa
  )
{
  UINT64  StubVa;
  UINT32  Size;
  UINTN   Index;

  //
  // mov rax, EFI_NOT_FOUND ; ret
  //
  STATIC CONST UINT8  StubCode[] = {
    0x48, 0xB8, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xC3
  };

  ZeroMem (Page, EFI_PAGE_SIZE);
  StubVa = RuntimeVa + 0x100;
  CopyMem (Page + 0x100, StubCode, sizeof (StubCode));

  Size = (UINT32)(24 + XN_RUNTIME_FUNCTIONS * sizeof (UINT64));
  *(UINT64 *)(Page + 0)  = XN_RUNTIME_SIGNATURE;
  *(UINT32 *)(Page + 8)  = XN_RUNTIME_REVISION;
  *(UINT32 *)(Page + 12) = Size;
  for (Index = 0; Index < XN_RUNTIME_FUNCTIONS; ++Index) {
    *(UINT64 *)(Page + 24 + Index * sizeof (UINT64)) = StubVa;
  }

  *(UINT32 *)(Page + 16) = XnCrc32 (Page, Size);
}

VOID
XnWriteAmfiStandin (
  OUT UINT8   *Page,
  IN  UINT64  PageVa
  )
{
  UINT64  StubVa;
  UINTN   Index;

  //
  // xor eax, eax ; ret
  //
  STATIC CONST UINT8  StubCode[] = { 0x31, 0xC0, 0xC3 };

  ZeroMem (Page, EFI_PAGE_SIZE);
  StubVa = PageVa + 0x800;
  CopyMem (Page + 0x800, StubCode, sizeof (StubCode));

  for (Index = 0; Index < 0x800 / sizeof (UINT64); ++Index) {
    *(UINT64 *)(Page + Index * sizeof (UINT64)) = StubVa;
  }
}

BOOLEAN
XnApplyGopVideo (
  OUT BootArgs2  *BootArgs,
  IN  BOOLEAN    Verbose
  )
{
  EFI_GRAPHICS_OUTPUT_PROTOCOL  *Gop;
  EFI_STATUS                    Status;

  if (BootArgs == NULL) {
    return FALSE;
  }

  Gop = NULL;
  Status = gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop);
  if (EFI_ERROR (Status) || (Gop == NULL) || (Gop->Mode == NULL) || (Gop->Mode->Info == NULL)) {
    return FALSE;
  }

  return XnSetBootArgsVideo (
           BootArgs,
           Gop->Mode->FrameBufferBase,
           Gop->Mode->Info->PixelsPerScanLine,
           Gop->Mode->Info->HorizontalResolution,
           Gop->Mode->Info->VerticalResolution,
           Verbose
           );
}
