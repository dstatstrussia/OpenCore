/** @file
  Mach-O and kernel-collection parsing for the native x86_64 boot path.

  Ported from Anathema `crates/anathema-xboot/src/macho.rs`.  The kernel is a
  standalone Mach-O whose segments are linked at XN_KBASE; `xkc.bin` is the
  prelinked kext block Anathema's `kcbuild.py` produces, and the fake
  MH_FILESET header makes the kernel take its kernel-collection code paths.

  Copyright (C) 2026. All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>

#include "XnBoot.h"

#define XN_MH_MAGIC_64        0xFEEDFACFU
#define XN_CPU_TYPE_X86_64    0x01000007U
#define XN_MH_FILESET         0x0000000CU
#define XN_LC_SEGMENT_64      0x19U
#define XN_LC_UNIXTHREAD      0x05U
#define XN_LC_FILESET_ENTRY   0x80000035U

STATIC
UINT32
XnReadU32 (
  IN CONST UINT8  *Data,
  IN UINTN        Offset
  )
{
  return *(UINT32 *)(Data + Offset);
}

STATIC
UINT64
XnReadU64 (
  IN CONST UINT8  *Data,
  IN UINTN        Offset
  )
{
  return *(UINT64 *)(Data + Offset);
}

STATIC
UINTN
XnBssPages (
  IN CONST XN_KERNEL  *Kernel,
  IN UINTN            SegmentIndex
  )
{
  UINT64  VmPages;
  UINT64  FilePages;

  VmPages   = (Kernel->Segments[SegmentIndex].VmSize + 0xFFF) >> 12;
  FilePages = (Kernel->Segments[SegmentIndex].FileSize + 0xFFF) >> 12;
  if (VmPages <= FilePages) {
    return 0;
  }

  return (UINTN)(VmPages - FilePages);
}

EFI_STATUS
XnKernelParse (
  IN  CONST UINT8  *File,
  IN  UINTN        FileSize,
  OUT XN_KERNEL    *Kernel
  )
{
  UINT32  NumCommands;
  UINT32  Index;
  UINTN   Offset;
  UINT64  EndVa;

  if ((File == NULL) || (Kernel == NULL) || (FileSize < 32)) {
    return EFI_INVALID_PARAMETER;
  }

  ZeroMem (Kernel, sizeof (*Kernel));
  if (XnReadU32 (File, 0) != XN_MH_MAGIC_64) {
    DEBUG ((DEBUG_ERROR, "XnMacho: not a 64-bit Mach-O\n"));
    return EFI_UNSUPPORTED;
  }

  if (XnReadU32 (File, 4) != XN_CPU_TYPE_X86_64) {
    DEBUG ((DEBUG_ERROR, "XnMacho: not an x86_64 kernel\n"));
    return EFI_UNSUPPORTED;
  }

  Kernel->Image     = File;
  Kernel->ImageSize = FileSize;
  NumCommands       = XnReadU32 (File, 16);
  Offset            = 32;
  EndVa             = 0;

  for (Index = 0; Index < NumCommands; ++Index) {
    UINT32  Command;
    UINT32  CommandSize;

    if ((Offset > FileSize) || (FileSize - Offset < 8)) {
      DEBUG ((DEBUG_ERROR, "XnMacho: truncated load command\n"));
      return EFI_VOLUME_CORRUPTED;
    }

    Command     = XnReadU32 (File, Offset);
    CommandSize = XnReadU32 (File, Offset + 4);
    if ((CommandSize < 8) || (CommandSize > FileSize - Offset)) {
      DEBUG ((DEBUG_ERROR, "XnMacho: invalid load command size %u\n", CommandSize));
      return EFI_VOLUME_CORRUPTED;
    }

    if (Command == XN_LC_SEGMENT_64) {
      UINT64  VmAddr;
      UINT64  VmSize;
      UINT64  FileOff;
      UINT64  Take;

      if (CommandSize < 72) {
        return EFI_VOLUME_CORRUPTED;
      }

      VmAddr  = XnReadU64 (File, Offset + 24);
      VmSize  = XnReadU64 (File, Offset + 32);
      FileOff = XnReadU64 (File, Offset + 40);
      Take    = XnReadU64 (File, Offset + 48);

      if (VmSize == 0) {
        Offset += CommandSize;
        continue;
      }

      if (VmAddr < XN_KBASE) {
        DEBUG ((DEBUG_ERROR, "XnMacho: segment below kernel base: 0x%llx\n", VmAddr));
        return EFI_VOLUME_CORRUPTED;
      }

      if (Take > VmSize) {
        Take = VmSize;
      }

      if ((Take > FileSize) || (FileOff > FileSize - Take)) {
        DEBUG ((DEBUG_ERROR, "XnMacho: segment data out of bounds\n"));
        return EFI_VOLUME_CORRUPTED;
      }

      if (Kernel->Count < XN_MAX_SEGMENTS) {
        Kernel->Segments[Kernel->Count].Va       = VmAddr;
        Kernel->Segments[Kernel->Count].VmSize   = VmSize;
        Kernel->Segments[Kernel->Count].FileOff  = FileOff;
        Kernel->Segments[Kernel->Count].FileSize = Take;
        ++Kernel->Count;
      }

      if (VmAddr + VmSize > EndVa) {
        EndVa = VmAddr + VmSize;
      }
    } else if (Command == XN_LC_UNIXTHREAD) {
      UINT64  EntryVa;

      if (CommandSize < 16 + 16 * 8 + 8) {
        return EFI_VOLUME_CORRUPTED;
      }

      EntryVa = XnReadU64 (File, Offset + 16 + 16 * 8);
      if (EntryVa >= XN_KBASE) {
        Kernel->EntryVa = EntryVa;
        Kernel->EntryPa = EntryVa - XN_KBASE;
      }
    }

    Offset += CommandSize;
  }

  if (Kernel->EntryVa < XN_KBASE) {
    DEBUG ((DEBUG_ERROR, "XnMacho: no x86_64 entry point\n"));
    return EFI_NOT_FOUND;
  }

  Kernel->EndVa = EndVa;
  DEBUG ((DEBUG_INFO, "XnMacho: %u segments, entry 0x%llx, end 0x%llx\n",
          Kernel->Count, Kernel->EntryVa, Kernel->EndVa));
  return EFI_SUCCESS;
}

VOID *
XnKernelVaToHost (
  IN CONST XN_KERNEL  *Kernel,
  IN UINT64           Va
  )
{
  UINTN  Index;
  UINTN  BssPages;

  BssPages = 0;
  for (Index = 0; Index < Kernel->Count; ++Index) {
    UINT64  Delta;

    if ((Va < Kernel->Segments[Index].Va) ||
        (Va >= Kernel->Segments[Index].Va + Kernel->Segments[Index].VmSize))
    {
      BssPages += XnBssPages (Kernel, Index);
      continue;
    }

    Delta = Va - Kernel->Segments[Index].Va;
    if (Delta < Kernel->Segments[Index].FileSize) {
      UINTN  Offset = (UINTN)(Kernel->Segments[Index].FileOff + Delta);
      if (Offset < Kernel->ImageSize) {
        return (VOID *)(UINTN)(Kernel->Image + Offset);
      }

      return NULL;
    }

    if ((Kernel->Bss != NULL) && (Delta < Kernel->Segments[Index].VmSize)) {
      UINT64  VmPage     = Delta >> 12;
      UINTN   FilePages  = (UINTN)((Kernel->Segments[Index].FileSize + 0xFFF) >> 12);
      UINTN   PageOffset = (UINTN)(VmPage - FilePages);
      UINTN   Offset     = (BssPages + PageOffset) * EFI_PAGE_SIZE + (UINTN)(Delta & 0xFFF);

      if (Offset < Kernel->BssSize) {
        return Kernel->Bss + Offset;
      }
    }

    return NULL;
  }

  return NULL;
}

BOOLEAN
XnParseXkcHeader (
  IN  CONST UINT8   *Blob,
  IN  UINTN         BlobSize,
  OUT XN_XKC_HEADER *Header
  )
{
  if ((Blob == NULL) || (Header == NULL) || (BlobSize < 64)) {
    return FALSE;
  }

  if (XnReadU64 (Blob, 0) != XN_XKC_MAGIC) {
    return FALSE;
  }

  Header->BaseVa    = XnReadU64 (Blob, 8);
  Header->KextBytes = XnReadU64 (Blob, 16);
  Header->PlistOff  = XnReadU64 (Blob, 24);
  Header->PlistLen  = XnReadU64 (Blob, 32);
  Header->CcStartVa = XnReadU64 (Blob, 40);
  Header->CcKmodVa  = XnReadU64 (Blob, 48);
  Header->BlobLen   = XnReadU64 (Blob, 56);

  if ((Header->BaseVa < XN_KBASE) || (Header->BlobLen > BlobSize - 64)) {
    return FALSE;
  }

  return TRUE;
}

STATIC
VOID
XnWriteU32 (
  IN OUT UINT8  *Buffer,
  IN OUT UINTN  *Offset,
  IN     UINT32 Value
  )
{
  *(UINT32 *)(Buffer + *Offset) = Value;
  *Offset += sizeof (Value);
}

STATIC
VOID
XnWriteU64 (
  IN OUT UINT8  *Buffer,
  IN OUT UINTN  *Offset,
  IN     UINT64 Value
  )
{
  *(UINT64 *)(Buffer + *Offset) = Value;
  *Offset += sizeof (Value);
}

STATIC
VOID
XnWriteName (
  IN OUT UINT8       *Buffer,
  IN OUT UINTN       *Offset,
  IN     UINTN       FieldSize,
  IN     CONST CHAR8 *Name
  )
{
  ZeroMem (Buffer + *Offset, FieldSize);
  AsciiStrnCpyS ((CHAR8 *)(Buffer + *Offset), FieldSize, Name, FieldSize - 1);
  *Offset += FieldSize;
}

EFI_STATUS
XnFakeKernelCollection (
  IN  UINT64  InfoAddr,
  IN  UINT64  InfoSize,
  OUT UINT8   **Header,
  OUT UINTN   *HeaderSize
  )
{
  UINT8  *Buffer;
  UINTN  Offset;
  UINT64 InfoVmAddr;
  UINT64 InfoVmSize;
  UINT64 LinkEditVa;

  STATIC CONST UINTN  Size = 32 + 72 + 152 + 72 + 56;

  if ((Header == NULL) || (HeaderSize == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  Buffer = AllocateZeroPool (Size);
  if (Buffer == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  InfoVmAddr = (InfoSize > 0) ? InfoAddr : (XN_KBASE + 0x200000 + 0x1052000);
  InfoVmSize = (InfoSize + 0xFFF) & ~0xFFFULL;
  LinkEditVa = XN_KBASE + 0x200000 + 0x1052000;

  Offset = 0;
  XnWriteU32 (Buffer, &Offset, XN_MH_MAGIC_64);
  XnWriteU32 (Buffer, &Offset, XN_CPU_TYPE_X86_64);
  XnWriteU32 (Buffer, &Offset, 3);
  XnWriteU32 (Buffer, &Offset, XN_MH_FILESET);
  XnWriteU32 (Buffer, &Offset, 4);
  XnWriteU32 (Buffer, &Offset, 72 + 152 + 72 + 56);
  XnWriteU32 (Buffer, &Offset, 0);
  XnWriteU32 (Buffer, &Offset, 0);

  //
  // __TEXT
  //
  XnWriteU32 (Buffer, &Offset, XN_LC_SEGMENT_64);
  XnWriteU32 (Buffer, &Offset, 72);
  XnWriteName (Buffer, &Offset, 16, "__TEXT");
  XnWriteU64 (Buffer, &Offset, XN_KBASE + 0x200000);
  XnWriteU64 (Buffer, &Offset, 0x1052000);
  XnWriteU64 (Buffer, &Offset, 0);
  XnWriteU64 (Buffer, &Offset, 0);
  XnWriteU32 (Buffer, &Offset, 5);
  XnWriteU32 (Buffer, &Offset, 5);
  XnWriteU32 (Buffer, &Offset, 0);
  XnWriteU32 (Buffer, &Offset, 0);

  //
  // __PRELINK_INFO with an __info section: the kernel looks it up without a
  // null check.
  //
  XnWriteU32 (Buffer, &Offset, XN_LC_SEGMENT_64);
  XnWriteU32 (Buffer, &Offset, 72 + 80);
  XnWriteName (Buffer, &Offset, 16, "__PRELINK_INFO");
  XnWriteU64 (Buffer, &Offset, InfoVmAddr);
  XnWriteU64 (Buffer, &Offset, InfoVmSize);
  XnWriteU64 (Buffer, &Offset, 0);
  XnWriteU64 (Buffer, &Offset, 0);
  XnWriteU32 (Buffer, &Offset, 3);
  XnWriteU32 (Buffer, &Offset, 3);
  XnWriteU32 (Buffer, &Offset, 1);
  XnWriteU32 (Buffer, &Offset, 0);

  XnWriteName (Buffer, &Offset, 16, "__info");
  XnWriteName (Buffer, &Offset, 16, "__PRELINK_INFO");
  XnWriteU64 (Buffer, &Offset, InfoVmAddr);
  XnWriteU64 (Buffer, &Offset, InfoSize);
  XnWriteU32 (Buffer, &Offset, 0);
  XnWriteU32 (Buffer, &Offset, 0);
  XnWriteU32 (Buffer, &Offset, 0);
  XnWriteU32 (Buffer, &Offset, 0);
  XnWriteU32 (Buffer, &Offset, 0);
  XnWriteU32 (Buffer, &Offset, 0);
  XnWriteU32 (Buffer, &Offset, 0);
  XnWriteU32 (Buffer, &Offset, 0);

  //
  // Empty __LINKEDIT: the kernel jettisons it and panics if it is absent.
  //
  XnWriteU32 (Buffer, &Offset, XN_LC_SEGMENT_64);
  XnWriteU32 (Buffer, &Offset, 72);
  XnWriteName (Buffer, &Offset, 16, "__LINKEDIT");
  XnWriteU64 (Buffer, &Offset, LinkEditVa);
  XnWriteU64 (Buffer, &Offset, 0);
  XnWriteU64 (Buffer, &Offset, 0);
  XnWriteU64 (Buffer, &Offset, 0);
  XnWriteU32 (Buffer, &Offset, 1);
  XnWriteU32 (Buffer, &Offset, 1);
  XnWriteU32 (Buffer, &Offset, 0);
  XnWriteU32 (Buffer, &Offset, 0);

  //
  // LC_FILESET_ENTRY com.apple.kernel
  //
  XnWriteU32 (Buffer, &Offset, XN_LC_FILESET_ENTRY);
  XnWriteU32 (Buffer, &Offset, 56);
  XnWriteU64 (Buffer, &Offset, XN_KBASE + 0x200000);
  XnWriteU64 (Buffer, &Offset, 0);
  XnWriteU32 (Buffer, &Offset, 32);
  XnWriteU32 (Buffer, &Offset, 0);
  XnWriteName (Buffer, &Offset, 24, "com.apple.kernel");

  ASSERT (Offset == Size);
  *Header     = Buffer;
  *HeaderSize = Size;
  return EFI_SUCCESS;
}

BOOLEAN
XnPatchPrelinkTextSegment (
  IN OUT UINT8   *Header,
  IN     UINTN   HeaderSize,
  IN     UINT64  BaseVa,
  IN     UINT64  VmSize
  )
{
  UINT32  NumCommands;
  UINT32  Index;
  UINTN   Offset;

  if ((Header == NULL) || (HeaderSize < 32) || (XnReadU32 (Header, 0) != XN_MH_MAGIC_64)) {
    return FALSE;
  }

  NumCommands = XnReadU32 (Header, 16);
  Offset      = 32;
  for (Index = 0; Index < NumCommands; ++Index) {
    UINT32  Command;
    UINT32  CommandSize;

    if ((Offset > HeaderSize) || (HeaderSize - Offset < 8)) {
      return FALSE;
    }

    Command     = XnReadU32 (Header, Offset);
    CommandSize = XnReadU32 (Header, Offset + 4);
    if ((CommandSize < 8) || (CommandSize > HeaderSize - Offset)) {
      return FALSE;
    }

    if ((Command == XN_LC_SEGMENT_64) && (CommandSize >= 40) &&
        (CompareMem (Header + Offset + 8, "__PRELINK_TEXT", 14) == 0) &&
        (Header[Offset + 22] == 0))
    {
      *(UINT64 *)(Header + Offset + 24) = BaseVa;
      *(UINT64 *)(Header + Offset + 32) = VmSize;
      return TRUE;
    }

    Offset += CommandSize;
  }

  return FALSE;
}
