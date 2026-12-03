/** @file
  CPU identification and ACPI fixes for the native x86_64 boot path.

  Ported from Anathema `main.rs` (CPU detection, TSC measurement) and
  `crates/anathema-xboot/src/acpi.rs` (the `\_SB.PLTF.C0xx` CPU SSDT).  On AMD
  firmware the CPUs are frequently published only as `ACPI0007` devices under
  `\_SB.PLTF`, which macOS does not recognise; the SSDT adds a legacy
  `Processor` object per thread and points the RSDP at a new XSDT that lists it.

  Copyright (C) 2026. All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Guid/Acpi.h>

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>

#include "XnBoot.h"

#define XN_ACPI_LIMIT  0x400000U

STATIC
UINT32
XnRd32 (
  IN CONST UINT8  *Data
  )
{
  UINT32  Value;

  CopyMem (&Value, Data, sizeof (Value));
  return Value;
}

STATIC
UINT64
XnRd64 (
  IN CONST UINT8  *Data
  )
{
  UINT64  Value;

  CopyMem (&Value, Data, sizeof (Value));
  return Value;
}

STATIC
UINT8
XnAcpiSum (
  IN CONST UINT8  *Data,
  IN UINTN        Size
  )
{
  UINT8  Sum;
  UINTN  Index;

  Sum = 0;
  for (Index = 0; Index < Size; ++Index) {
    Sum = (UINT8)(Sum + Data[Index]);
  }

  return (UINT8)(0U - Sum);
}

STATIC
CONST UINT8 *
XnAcpiTable (
  IN UINT64  Address
  )
{
  UINT8   *Table;
  UINT32  Length;

  if (Address == 0) {
    return NULL;
  }

  Table = (UINT8 *)(UINTN)Address;
  Length = XnRd32 (Table + 4);
  if ((Length < 36) || (Length > XN_ACPI_LIMIT)) {
    return NULL;
  }

  return Table;
}

STATIC
BOOLEAN
XnFindBytes (
  IN CONST UINT8  *Data,
  IN UINTN        Size,
  IN CONST CHAR8  *Needle,
  IN UINTN        NeedleSize
  )
{
  UINTN  Index;

  if ((Data == NULL) || (Size < NeedleSize)) {
    return FALSE;
  }

  for (Index = 0; Index + NeedleSize <= Size; ++Index) {
    if (CompareMem (Data + Index, Needle, NeedleSize) == 0) {
      return TRUE;
    }
  }

  return FALSE;
}

STATIC
VOID
XnScanAml (
  IN  CONST UINT8  *Aml,
  IN  UINTN        Length,
  OUT BOOLEAN      *HasProcessor,
  OUT UINTN        *PltfCpus
  )
{
  CONST UINT8  *Body;
  UINTN        BodySize;
  UINTN        Index;
  UINTN        Found;

  if ((Aml == NULL) || (Length <= 36)) {
    return;
  }

  Body     = Aml + 36;
  BodySize = Length - 36;

  for (Index = 0; Index + 1 < BodySize; ++Index) {
    if ((Body[Index] == 0x5B) && (Body[Index + 1] == 0x83)) {
      *HasProcessor = TRUE;
    }
  }

  Found = 0;
  for (Index = 0; Index + 8 <= BodySize; ++Index) {
    if (CompareMem (Body + Index, "ACPI0007", 8) == 0) {
      ++Found;
    }
  }

  if ((Found > 0) &&
      XnFindBytes (Body, BodySize, "PLTF", 4) &&
      XnFindBytes (Body, BodySize, "C000", 4))
  {
    *PltfCpus = (Found > 32) ? 32 : Found;
  }
}

STATIC
EFI_STATUS
XnBuildCpuSsdt (
  IN  UINTN   Threads,
  OUT UINT8   **Table,
  OUT UINTN   *TableSize
  )
{
  UINT8   *Ssdt;
  UINT8   *Scope;
  UINTN   ScopeSize;
  UINTN   Plen;
  UINTN   Index;
  UINT32  Length;

  STATIC CONST CHAR8  Hex[] = "0123456789ABCDEF";
  STATIC CONST UINT8  ScopePrefix[] = "\\_SB_";

  if ((Table == NULL) || (TableSize == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  *Table     = NULL;
  *TableSize = 0;

  if (Threads > 32) {
    Threads = 32;
  }

  //
  // The scope body: one Processor per thread plus a Return of
  // \_SB.PLTF.C0xx so the object points at the real ACPI0007 device.
  //
  ScopeSize = sizeof (ScopePrefix) - 1 + Threads * 40 + 32;

  Ssdt = AllocateZeroPool (36 + 3 + ScopeSize);
  if (Ssdt == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  Scope = AllocateZeroPool (ScopeSize);
  if (Scope == NULL) {
    FreePool (Ssdt);
    return EFI_OUT_OF_RESOURCES;
  }

  CopyMem (Scope, ScopePrefix, sizeof (ScopePrefix) - 1);
  Plen = sizeof (ScopePrefix) - 1;
  for (Index = 0; Index < Threads; ++Index) {
    UINT8  Name[4];

    Name[0] = 'P';
    Name[1] = 'R';
    Name[2] = (UINT8)('0' + (Index / 10));
    Name[3] = (UINT8)('0' + (Index % 10));
    CopyMem (Scope + Plen, "\x5B\x83\x1B", 3);
    CopyMem (Scope + Plen + 3, Name, 4);
    Scope[Plen + 7]  = (UINT8)Index;
    Scope[Plen + 8]  = 0x10;
    Scope[Plen + 9]  = 0x08;
    Scope[Plen + 10] = 0;
    Scope[Plen + 11] = 0;
    Scope[Plen + 12] = 6;
    CopyMem (Scope + Plen + 13, "\xA4\\\x2F\x03_SB_PLTFC0", 14);
    Scope[Plen + 27] = Hex[(Index >> 4) & 15];
    Scope[Plen + 28] = Hex[Index & 15];
    Plen += 29;
  }

  //
  // SSDT header + Scope(\_SB_) with the PkgLength that covers the body.
  //
  CopyMem (Ssdt, "SSDT", 4);
  Ssdt[8]  = 2;
  CopyMem (Ssdt + 10, "ANTHMA", 6);
  CopyMem (Ssdt + 16, "CPUR", 4);
  Ssdt[24] = 1;
  CopyMem (Ssdt + 28, "ANTH", 4);
  Ssdt[32] = 1;

  Length = (UINT32)(36 + 3 + Plen);
  Ssdt[36] = 0x10;
  Ssdt[37] = (UINT8)(0x40 | ((Plen + 2) & 0x0F));
  Ssdt[38] = (UINT8)((Plen + 2) >> 4);
  CopyMem (Ssdt + 39, Scope, Plen);

  *(UINT32 *)(Ssdt + 4) = Length;
  Ssdt[9] = XnAcpiSum (Ssdt, Length);

  FreePool (Scope);
  *Table     = Ssdt;
  *TableSize = Length;
  return EFI_SUCCESS;
}

EFI_STATUS
XnAddAmdCpuSsdt (
  IN BOOLEAN  Force
  )
{
  EFI_GUID    Acpi20Guid;
  UINTN       Index;
  UINT8       *Rsdp;
  UINT8       *Xsdt;
  UINT32      XsdtLength;
  UINT64      DsdtAddress;
  UINT64      TableAddress;
  BOOLEAN     HasProcessor;
  UINTN       PltfCpus;
  UINT8       *Ssdt;
  UINTN       SsdtSize;
  EFI_STATUS  Status;
  UINT64      BaseAddress;
  UINTN       SsdtOffset;
  UINTN       TotalSize;

  CopyMem (&Acpi20Guid, &gEfiAcpi20TableGuid, sizeof (Acpi20Guid));

  Rsdp = NULL;
  for (Index = 0; Index < gST->NumberOfTableEntries; ++Index) {
    if (CompareGuid (&gST->ConfigurationTable[Index].VendorGuid, &Acpi20Guid)) {
      Rsdp = (UINT8 *)gST->ConfigurationTable[Index].VendorTable;
      break;
    }
  }

  if ((Rsdp == NULL) || (Rsdp[15] < 2)) {
    DEBUG ((DEBUG_INFO, "XnAcpi: no ACPI 2.0 RSDP, CPU table not added\n"));
    return EFI_NOT_FOUND;
  }

  Xsdt = (UINT8 *)(UINTN)XnRd64 (Rsdp + 24);
  if ((Xsdt == NULL) || (CompareMem (Xsdt, "XSDT", 4) != 0)) {
    DEBUG ((DEBUG_WARN, "XnAcpi: invalid XSDT\n"));
    return EFI_VOLUME_CORRUPTED;
  }

  XsdtLength   = XnRd32 (Xsdt + 4);
  HasProcessor = FALSE;
  PltfCpus     = 0;
  if ((XsdtLength < 36) || (XsdtLength > XN_ACPI_LIMIT)) {
    return EFI_VOLUME_CORRUPTED;
  }

  for (Index = 36; Index + 8 <= XsdtLength; Index += 8) {
    TableAddress = XnRd64 (Xsdt + Index);
    if (TableAddress == 0) {
      continue;
    }

    if (CompareMem ((UINT8 *)(UINTN)TableAddress, "SSDT", 4) == 0) {
      XnScanAml (XnAcpiTable (TableAddress), XnRd32 ((UINT8 *)(UINTN)TableAddress + 4), &HasProcessor, &PltfCpus);
    } else if (CompareMem ((UINT8 *)(UINTN)TableAddress, "FACP", 4) == 0) {
      UINT8  *Fadt = (UINT8 *)(UINTN)TableAddress;

      DsdtAddress = XnRd64 (Fadt + 140);
      if (DsdtAddress == 0) {
        DsdtAddress = XnRd32 (Fadt + 40);
      }

      if (DsdtAddress != 0) {
        XnScanAml (XnAcpiTable (DsdtAddress), XnRd32 ((UINT8 *)(UINTN)DsdtAddress + 4), &HasProcessor, &PltfCpus);
      }
    }
  }

  if ((PltfCpus == 0) || (HasProcessor && !Force)) {
    DEBUG ((DEBUG_INFO, "XnAcpi: CPU table not needed (processors=%u, pltf=%u)\n",
            HasProcessor ? 1 : 0, PltfCpus));
    return EFI_SUCCESS;
  }

  Status = XnBuildCpuSsdt (PltfCpus, &Ssdt, &SsdtSize);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  SsdtOffset = (XsdtLength + 8 + 63) & ~63ULL;
  TotalSize  = SsdtOffset + SsdtSize;

  BaseAddress = 0xFFFFFFFFULL;
  Status = gBS->AllocatePages (
                  AllocateMaxAddress,
                  EfiACPIReclaimMemory,
                  EFI_SIZE_TO_PAGES (TotalSize),
                  &BaseAddress
                  );
  if (EFI_ERROR (Status)) {
    BaseAddress = 0;
    Status = gBS->AllocatePages (
                    AllocateAnyPages,
                    EfiACPIMemoryNVS,
                    EFI_SIZE_TO_PAGES (TotalSize),
                    &BaseAddress
                    );
  }

  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "XnAcpi: cannot allocate CPU table memory - %r\n", Status));
    FreePool (Ssdt);
    return Status;
  }

  ZeroMem ((VOID *)(UINTN)BaseAddress, EFI_PAGES_TO_SIZE (EFI_SIZE_TO_PAGES (TotalSize)));

  //
  // Copy the XSDT and append the new SSDT entry, then fix length and checksum.
  //
  CopyMem ((VOID *)(UINTN)BaseAddress, Xsdt, XsdtLength);
  *(UINT64 *)(UINTN)(BaseAddress + XsdtLength) = BaseAddress + SsdtOffset;
  *(UINT32 *)(UINTN)(BaseAddress + 4)          = XsdtLength + 8;
  *((UINT8 *)(UINTN)BaseAddress + 9)           = 0;
  *((UINT8 *)(UINTN)BaseAddress + 9)           = XnAcpiSum ((UINT8 *)(UINTN)BaseAddress, XsdtLength + 8);

  CopyMem ((VOID *)(UINTN)(BaseAddress + SsdtOffset), Ssdt, SsdtSize);

  //
  // Point the RSDP at the new XSDT and refresh its extended checksum.
  //
  *(UINT64 *)(Rsdp + 24) = BaseAddress;
  Rsdp[32] = 0;
  Rsdp[32] = XnAcpiSum (Rsdp, 36);

  DEBUG ((DEBUG_INFO, "XnAcpi: added CPU SSDT for %u threads at 0x%llx\n",
          PltfCpus, BaseAddress + SsdtOffset));

  FreePool (Ssdt);
  return EFI_SUCCESS;
}

BOOLEAN
XnIsAmdCpu (
  VOID
  )
{
  UINT32  Eax;
  UINT32  Ebx;
  UINT32  Ecx;
  UINT32  Edx;

  AsmCpuid (0, &Eax, &Ebx, &Ecx, &Edx);

  //
  // "AuthenticAMD"
  //
  return (BOOLEAN)((Ebx == 0x68747541U) &&
                   (Edx == 0x69746E65U) &&
                   (Ecx == 0x444D4163U));
}

UINT32
XnMeasureTscRatio (
  VOID
  )
{
  UINT64  Start;
  UINT64  End;

  if (gBS == NULL) {
    return 0;
  }

  //
  // Measure the TSC over 100 ms with the firmware's own stall service.
  //
  gBS->Stall (1000);
  Start = AsmReadTsc ();
  gBS->Stall (100000);
  End = AsmReadTsc ();

  return XnTscRatioFromDelta (End - Start);
}
