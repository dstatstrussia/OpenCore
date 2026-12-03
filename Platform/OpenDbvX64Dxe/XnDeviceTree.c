/** @file
  DeviceTree builder for the native x86_64 macOS 27 boot path.

  Ported from Anathema `crates/anathema-xboot/src/dt.rs`.  The x86 kernel still
  consumes a flattened Apple DeviceTree; boot.efi normally supplies one, and
  this module builds the same minimal set: /chosen with the random seed and the
  memory-map node, /efi/platform with the bus frequency and system id,
  /efi/configuration-table with one node per firmware table, and /options with
  the platform UUID.

  Copyright (C) 2026. All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiBootServicesTableLib.h>

#include "XnBoot.h"

#define XN_DT_CAPACITY  0x4000

#define XN_SMBIOS_TABLE_GUID \
  { 0xeb9d2d31, 0x2d88, 0x11d3, { 0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d }}

#define XN_SMBIOS3_TABLE_GUID \
  { 0xf2fd1544, 0x9794, 0x4a2c, { 0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94 }}

typedef struct {
  UINT8      *Data;
  UINTN      Length;
  UINTN      Capacity;
  BOOLEAN    Overflow;
} XN_DT_BUFFER;

STATIC
VOID
XnDtWrite (
  IN OUT XN_DT_BUFFER  *Buffer,
  IN     CONST VOID    *Data,
  IN     UINTN         Size
  )
{
  if (Buffer->Overflow || (Size > Buffer->Capacity - Buffer->Length)) {
    Buffer->Overflow = TRUE;
    return;
  }

  CopyMem (Buffer->Data + Buffer->Length, Data, Size);
  Buffer->Length += Size;
}

STATIC
VOID
XnDtWriteU32 (
  IN OUT XN_DT_BUFFER  *Buffer,
  IN     UINT32        Value
  )
{
  XnDtWrite (Buffer, &Value, sizeof (Value));
}

STATIC
VOID
XnDtProp (
  IN OUT XN_DT_BUFFER  *Buffer,
  IN     CONST CHAR8   *Name,
  IN     CONST VOID    *Value OPTIONAL,
  IN     UINT32        Length
  )
{
  CHAR8  NameField[32];
  UINT8  Zero;

  ZeroMem (NameField, sizeof (NameField));
  AsciiStrnCpyS (NameField, sizeof (NameField), Name, sizeof (NameField) - 1);

  XnDtWrite (Buffer, NameField, sizeof (NameField));
  XnDtWriteU32 (Buffer, Length);
  if ((Value != NULL) && (Length != 0)) {
    XnDtWrite (Buffer, Value, Length);
  }

  Zero = 0;
  while ((Buffer->Length & 3) != 0) {
    XnDtWrite (Buffer, &Zero, 1);
  }
}

STATIC
VOID
XnDtNodeHeader (
  IN OUT XN_DT_BUFFER  *Buffer,
  IN     UINT32        Properties,
  IN     UINT32        Children
  )
{
  XnDtWriteU32 (Buffer, Properties);
  XnDtWriteU32 (Buffer, Children);
}

STATIC
UINT64
XnRandomU64 (
  VOID
  )
{
  UINT64  Value;

  if (AsmRdRand64 (&Value)) {
    return Value;
  }

  Value = AsmReadTsc ();
  Value ^= Value << 13;
  Value ^= Value >> 7;
  Value ^= Value << 17;
  return Value;
}

STATIC
VOID
XnRandomBytes (
  OUT UINT8  *Bytes,
  IN  UINTN  Size
  )
{
  UINTN  Index;

  for (Index = 0; Index < Size; Index += sizeof (UINT64)) {
    UINT64  Value = XnRandomU64 ();
    UINTN   Copy  = Size - Index;

    if (Copy > sizeof (Value)) {
      Copy = sizeof (Value);
    }

    CopyMem (Bytes + Index, &Value, Copy);
  }
}

///
/// Returns the raw 16-byte SMBIOS type 1 UUID when the firmware publishes one.
///
STATIC
BOOLEAN
XnSmbiosUuid (
  OUT UINT8  Uuid[16]
  )
{
  EFI_GUID  SmbiosGuid  = XN_SMBIOS_TABLE_GUID;
  EFI_GUID  Smbios3Guid = XN_SMBIOS3_TABLE_GUID;
  UINTN     Index;
  UINT8     *Table;
  UINT8     *Structures;
  UINTN     StructuresSize;
  UINT8     *Cursor;

  Table = NULL;
  for (Index = 0; Index < gST->NumberOfTableEntries; ++Index) {
    if (CompareGuid (&gST->ConfigurationTable[Index].VendorGuid, &Smbios3Guid)) {
      Table = (UINT8 *)gST->ConfigurationTable[Index].VendorTable;
      break;
    }
  }

  if (Table != NULL) {
    Structures     = (UINT8 *)(UINTN)*(UINT64 *)(Table + 16);
    StructuresSize = *(UINT32 *)(Table + 12);
  } else {
    for (Index = 0; Index < gST->NumberOfTableEntries; ++Index) {
      if (CompareGuid (&gST->ConfigurationTable[Index].VendorGuid, &SmbiosGuid)) {
        Table = (UINT8 *)gST->ConfigurationTable[Index].VendorTable;
        break;
      }
    }

    if (Table == NULL) {
      return FALSE;
    }

    Structures     = (UINT8 *)(UINTN)*(UINT32 *)(Table + 0x18);
    StructuresSize = *(UINT16 *)(Table + 0x16);
  }

  if ((Structures == NULL) || (StructuresSize == 0)) {
    return FALSE;
  }

  Cursor = Structures;
  while (Cursor + 4 <= Structures + StructuresSize) {
    UINT8  Type   = Cursor[0];
    UINT8  Length = Cursor[1];

    if (Length < 4) {
      break;
    }

    if ((Type == 1) && (Length >= 0x19)) {
      CopyMem (Uuid, Cursor + 8, 16);
      return TRUE;
    }

    Cursor += Length;
    while ((Cursor + 1 < Structures + StructuresSize) && !((Cursor[0] == 0) && (Cursor[1] == 0))) {
      ++Cursor;
    }

    Cursor += 2;
  }

  return FALSE;
}

STATIC
VOID
XnGuidToString (
  IN  CONST UINT8  Guid[16],
  OUT CHAR8        Text[37]
  )
{
  AsciiSPrint (
    Text,
    37,
    "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
    *(UINT32 *)(Guid + 0),
    *(UINT16 *)(Guid + 4),
    *(UINT16 *)(Guid + 6),
    Guid[8],
    Guid[9],
    Guid[10],
    Guid[11],
    Guid[12],
    Guid[13],
    Guid[14],
    Guid[15]
    );
}

EFI_STATUS
XnBuildDeviceTree (
  OUT UINT8  **Tree,
  OUT UINTN  *TreeSize
  )
{
  XN_DT_BUFFER  Buffer;
  UINT8         Seed[64];
  UINT8         SystemId[16];
  UINT64        FsbFrequency;
  UINTN         Index;

  if ((Tree == NULL) || (TreeSize == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  *Tree     = NULL;
  *TreeSize = 0;

  Buffer.Data     = AllocatePool (XN_DT_CAPACITY);
  Buffer.Length   = 0;
  Buffer.Capacity = XN_DT_CAPACITY;
  Buffer.Overflow = FALSE;
  if (Buffer.Data == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  XnRandomBytes (Seed, sizeof (Seed));
  if (!XnSmbiosUuid (SystemId)) {
    XnRandomBytes (SystemId, sizeof (SystemId));
  }

  //
  // device-tree { compatible = "ACPI"; model = "OpenCore1,1"; ... }
  //
  XnDtNodeHeader (&Buffer, 3, 3);
  XnDtProp (&Buffer, "name", "device-tree", sizeof ("device-tree"));
  XnDtProp (&Buffer, "compatible", "ACPI", sizeof ("ACPI"));
  XnDtProp (&Buffer, "model", "OpenCore1,1", sizeof ("OpenCore1,1"));

  //
  // /chosen { random-seed; memory-map {} }
  //
  XnDtNodeHeader (&Buffer, 2, 1);
  XnDtProp (&Buffer, "name", "chosen", sizeof ("chosen"));
  XnDtProp (&Buffer, "random-seed", Seed, sizeof (Seed));

  XnDtNodeHeader (&Buffer, 1, 0);
  XnDtProp (&Buffer, "name", "memory-map", sizeof ("memory-map"));

  //
  // /efi { platform { FSBFrequency; system-id }, configuration-table { ... } }
  //
  XnDtNodeHeader (&Buffer, 1, 2);
  XnDtProp (&Buffer, "name", "efi", sizeof ("efi"));

  FsbFrequency = 100000000ULL;
  XnDtNodeHeader (&Buffer, 3, 0);
  XnDtProp (&Buffer, "name", "platform", sizeof ("platform"));
  XnDtProp (&Buffer, "FSBFrequency", &FsbFrequency, sizeof (FsbFrequency));
  XnDtProp (&Buffer, "system-id", SystemId, sizeof (SystemId));

  XnDtNodeHeader (&Buffer, 1, (UINT32)gST->NumberOfTableEntries);
  XnDtProp (&Buffer, "name", "configuration-table", sizeof ("configuration-table"));
  for (Index = 0; Index < gST->NumberOfTableEntries; ++Index) {
    CHAR8  GuidText[37];
    UINT8  Guid[16];
    UINT64 Address;

    CopyMem (Guid, &gST->ConfigurationTable[Index].VendorGuid, sizeof (Guid));
    Address = (UINT64)(UINTN)gST->ConfigurationTable[Index].VendorTable;
    XnGuidToString (Guid, GuidText);

    XnDtNodeHeader (&Buffer, 3, 0);
    XnDtProp (&Buffer, "name", GuidText, (UINT32)AsciiStrSize (GuidText));
    XnDtProp (&Buffer, "guid", Guid, sizeof (Guid));
    XnDtProp (&Buffer, "table", &Address, sizeof (Address));
  }

  //
  // /options { platform-uuid }
  //
  XnDtNodeHeader (&Buffer, 2, 0);
  XnDtProp (&Buffer, "name", "options", sizeof ("options"));
  XnDtProp (&Buffer, "platform-uuid", SystemId, sizeof (SystemId));

  if (Buffer.Overflow) {
    DEBUG ((DEBUG_ERROR, "XnDeviceTree: tree overflowed %u bytes\n", XN_DT_CAPACITY));
    FreePool (Buffer.Data);
    return EFI_BUFFER_TOO_SMALL;
  }

  *Tree     = Buffer.Data;
  *TreeSize = Buffer.Length;
  DEBUG ((DEBUG_INFO, "XnDeviceTree: %u bytes, %u configuration tables\n",
          Buffer.Length, gST->NumberOfTableEntries));
  return EFI_SUCCESS;
}
