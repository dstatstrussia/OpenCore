/** @file
  Byte-verified kernel patch engine for the native x86_64 macOS 27 boot.

  Ported from Anathema `crates/anathema-xboot/src/patches.rs` (MIT).  Every
  patch carries the bytes it expects, so a different kernel build skips the
  patch (and says so) instead of corrupting memory.  The VAs below belong to
  xnu-13432.41.4 (macOS 27.2, build 26B131).

  Copyright (C) 2026. All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>

#include "XnBoot.h"

#define PAT(va, expect, replace, why) \
  { (va), (CONST UINT8 *)(expect), (CONST UINT8 *)(replace), sizeof (expect) - 1, (why) }

//
// Always applied.  These keep the stock kernel alive on a PC: the early VM
// reservations run before virtual_space_start/end are set, the standalone
// header must look like a static collection, and a few interrupt-time updates
// fault on this platform.
//
CONST XN_PATCH  XnEarlyVmPatches[] = {
  PAT (0xFFFFFF8000402EA0ULL, "\x55\x48\x89\xe5", "\xc3\x90\x90\x90", "skip commpage_update_mach_approximate_time (interrupt-time write that faults sporadically)"),
  PAT (0xFFFFFF8000402EF0ULL, "\x55\x48\x89\xe5", "\xc3\x90\x90\x90", "skip commpage_update_mach_continuous_time"),
  PAT (0xFFFFFF8000267DE0ULL, "\x55\x48\x89\xe5", "\xc3\x90\x90\x90", "skip arcade_ast (kills user processes that never register with the arcade daemon)"),
  PAT (0xFFFFFF80003D6B20ULL, "\x55\x48\x89\xe5", "\xc3\x90\x90\x90", "skip x86_64_protect_data_const (kexts that start late write to constant data)"),
  PAT (0xFFFFFF8000826A90ULL, "\x55\x48\x89\xe5", "\xc3\x90\x90\x90", "skip trust_cache_runtime_init (needs the 27 amfi interface, absent with Tahoe's amfi)"),
  PAT (0xFFFFFF8000C42700ULL,
       "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
       "\x50\x48\x8d\x3d\xf8\x3e\x29\x00\x48\x8d\x35\xf9\x3e\x29\x00\xe8\x6c\x2e\x79\xff\x58\x48\xc7\x05\x68\x77\x58\x00\x00\x40\x00\x00\xe9\xe8\xd2\xeb\xff",
       "early vm stub"),
  PAT (0xFFFFFF8000AFFA02ULL, "\x48\xc7\x05\x7b\xa4", "\xe9\xf9\x2c\x14\x00", "early vm entry"),
  PAT (0xFFFFFF8000AFE504ULL, "\x48\x89\xde\x4c\x89\xf2", "\x4c\x89\xf6\x48\x89\xda", "early kernel map range bounds"),
  PAT (0xFFFFFF8000C42800ULL,
       "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
       "\x57\x56\x52\x51\x41\x50\x41\x51\x50\x41\x52\x41\x53\x48\x8d\x05\x1c\x00\x00\x00\xff\xd0\x41\x5b\x41\x5a\x58\x41\x59\x41\x58\x59\x5a\x5e\x5f\x48\xb8\xe0\xe6\x3d\x00\x80\xff\xff\xff\xff\xe0\x00\x48\x89\xd0\x48\x29\xf0\x0f\x96\xc1\x48\x3d\x01\x00\x00\x10\x0f\x93\xc0\x08\xc8\x75\x7e\x55\x48\x89\xe5\x41\x57\x41\x56\x41\x55\x41\x54\x53\x50\x48\x89\xd3\x49\x89\xf6\x49\x89\xff\x48\xb8\x30\xaa\x3d\x00\x80\xff\xff\xff\x4c\x8b\xa8\xd8\xd2\xc1\x00\x4c\x8b\xa0\xe0\xd2\xc1\x00\x49\x81\xe6\x00\xf0\xff\xff\xeb\x0e\x66\x90\x49\x81\xc6\x00\x10\x00\x00\x49\x39\xde\x73\x2a\x4c\x89\xff\x4c\x89\xf6\x48\xb8\x30\xaa\x3d\x00\x80\xff\xff\xff\xff\xd0\x48\x3d\x00\x10\x00\x00\x72\xda\x48\xc1\xe8\x0c\x4c\x39\xe8\x77\xd1\x41\x80\x24\x04\xfe\xeb\xca\x48\x83\xc4\x08\x5b\x41\x5c\x41\x5d\x41\x5e\x41\x5f\x5d\xc3",
       "early pv repair code"),
  PAT (0xFFFFFF8000AFBC36ULL, "\xe8\xa5\x2a\x8e\xff", "\xe8\xc5\x6b\x14\x00", "early pv repair hook"),
  PAT (0xFFFFFF8000AB5F10ULL, "\xb8\x02\x00\x00\x00", "\xb8\x01\x00\x00\x00", "standalone kernel counts as a static collection"),
  PAT (0xFFFFFF8000200018ULL, "\x01\x80\x21\x00", "\x01\x80\x21\x80", "kernel header says it is in a collection"),
};
CONST UINTN  XnEarlyVmPatchCount = ARRAY_SIZE (XnEarlyVmPatches);

//
// Applied only when no corecrypto image (xkc.bin) is staged.
//
CONST XN_PATCH  XnNoKextPatches[] = {
  PAT (0xFFFFFF8000B03AFDULL, "\x55\x48\x89\xe5", "\xc3\x90\x90\x90", "skip exe boothash salt check (no corecrypto image)"),
};
CONST UINTN  XnNoKextPatchCount = ARRAY_SIZE (XnNoKextPatches);

//
// Always applied.  StartIOKitMatching() holds the registry root busy until the
// kext daemon reports; that report never comes with the stand-ins, so every
// IOKitWaitQuiet caller without a timeout blocks.  Turn the tail call into
// adjustBusy(0).
//
CONST XN_PATCH  XnKextdBusyPatches[] = {
  PAT (0xFFFFFF80009D42CDULL, "\xbe\x01\x00\x00\x00", "\xbe\x00\x00\x00\x00", "StartIOKitMatching: do not hold the registry root busy waiting for the kext daemon"),
};
CONST UINTN  XnKextdBusyPatchCount = ARRAY_SIZE (XnKextdBusyPatches);

//
// Always applied.  work_interval_ctl() needs PRIV_WORK_INTERVAL, which no
// process holds with the AMFI stand-in; WindowServer passes the null handle to
// work_interval_instance_alloc and crashes.  Replace the privileged call.
//
CONST XN_PATCH  XnWorkIntervalPatches[] = {
  PAT (0xFFFFFF8000839E22ULL, "\xe8\xd9\x6d\xfb\xff", "\x31\xc0\x90\x90\x90", "work_interval_ctl: allow creating work intervals without the PRIV_WORK_INTERVAL grant (no amfi to grant it)"),
};
CONST UINTN  XnWorkIntervalPatchCount = ARRAY_SIZE (XnWorkIntervalPatches);

//
// Always applied.  NECP drops socket traffic on management interfaces unless
// the process holds the management entitlement; with the AMFI stand-in nothing
// does.  Set necp_drop_management_level to 0.
//
CONST XN_PATCH  XnNecpPatches[] = {
  PAT (0xFFFFFF8000E8ABF0ULL, "\x03\x00\x00\x00", "\x00\x00\x00\x00", "necp_drop_management_level: 0, so programs without the management entitlement can use the network"),
};
CONST UINTN  XnNecpPatchCount = ARRAY_SIZE (XnNecpPatches);

//
// Applied on AuthenticAMD (or with xpatch-amd/xpatch-spoof): the kernel's CPU
// identification refuses anything that is not an Intel CPU, and several MSRs
// it reads are Intel-only.
//
CONST XN_PATCH  XnAmdPatches[] = {
  PAT (0xFFFFFF80003E80EEULL, "\x8b\x88\xdc\x00\x00\x00", "\xb9\x01\x00\x00\x00\x90", "cpu topology: the kernel is told 1 thread per package, so the shared cache must say 1 too or it divides by zero"),
  PAT (0xFFFFFF80003E8102ULL, "\x8b\x88\xe0\x00\x00\x00", "\xb9\x01\x00\x00\x00\x90", "cpu topology: the kernel is told 1 thread per package, so the shared cache must say 1 too or it divides by zero"),
  PAT (0xFFFFFF80003E589BULL, "\x0f\x85\x04\x03\x00\x00", "\x90\x90\x90\x90\x90\x90", "cpuid_set_info vendor check"),
  PAT (0xFFFFFF80003E6567ULL, "\x8b\x5d\xbc\x85\xdb\x75\x0b\x8b\x5d\xb8\x85\xdb", "\xbb\x40\x00\x00\x00\xeb\x0b\x90\x90\x90\x90\x90", "cpuid cache line size fallback"),
  PAT (0xFFFFFF80003E5E00ULL, "\x55", "\xc3", "cpuid mitigation setup uses intel only tsx/spec ctrl msrs, return at once"),
  PAT (0xFFFFFF800041BC20ULL, "\x55", "\xc3", "xcpm_bootstrap: intel xcpm power management (rapl, hwp, tsc deadline msrs) does not exist on amd, return at once"),
  PAT (0xFFFFFF800041C700ULL, "\x55", "\xc3", "xcpm_init: intel xcpm power management (rapl, hwp, tsc deadline msrs) does not exist on amd, return at once"),
  PAT (0xFFFFFF8000401719ULL, "\xb9\x98\x01\x00\x00\x0f\x32", "\x31\xc0\x31\xd2\x90\x90\x90", "tsc_init: rdmsr 0x198 is intel only and faults on amd, return zero (tsc ratio is patched in separately)"),
  PAT (0xFFFFFF8000401755ULL, "\xb9\x94\x01\x00\x00\x0f\x32", "\x31\xc0\x31\xd2\x90\x90\x90", "tsc_init: rdmsr 0x194 is intel only and faults on amd, return zero (tsc ratio is patched in separately)"),
  PAT (0xFFFFFF800040175EULL, "\xb9\xce\x00\x00\x00\x0f\x32", "\x31\xc0\x31\xd2\x90\x90\x90", "tsc_init: rdmsr 0xce is intel only and faults on amd, return zero (tsc ratio is patched in separately)"),
  PAT (0xFFFFFF80003E35C4ULL, "\x0f\x30", "\x66\x90", "cpu_syscall_init: wrmsr 0x174 SYSENTER_CS faults on amd (64 bit sysenter address), unused on x86_64"),
  PAT (0xFFFFFF80003E35FEULL, "\x0f\x30", "\x66\x90", "cpu_syscall_init: wrmsr 0x176 SYSENTER_EIP faults on amd (64 bit sysenter address), unused on x86_64"),
  PAT (0xFFFFFF80003E361BULL, "\x0f\x30", "\x66\x90", "cpu_syscall_init: wrmsr 0x175 SYSENTER_ESP faults on amd (64 bit sysenter address), unused on x86_64"),
  PAT (0xFFFFFF80003E5A89ULL, "\x0f\x32\x09\xc2", "\x31\xc0\x31\xd2", "core thread count msr 0x35 is intel only, report 1 core 1 thread"),
  PAT (0xFFFFFF80003E5AA5ULL, "\x0f\x32\x09\xc2", "\x31\xc0\x31\xd2", "core thread count msr 0x35 is intel only, report 1 core 1 thread"),
  PAT (0xFFFFFF8000401FFCULL, "\xb9\xa0\x01\x00\x00\x0f\x32", "\x66\x90\x66\x90\x66\x90\x90", "commpage_populate: remove rdmsr 0x1a0 (amd_vanilla)"),
  PAT (0xFFFFFF80003E65E3ULL, "\xb8\x04\x00\x00\x00\x44\x89\xf1\x44\x89", "\xb8\x1d\x00\x00\x80\x44\x89\xf1\x44\x89", "cpuid_set_cache_info: use leaf 0x8000001d instead of 4 (amd_vanilla)"),
  PAT (0xFFFFFF80003E4AC5ULL, "\xb9\x8b\x00\x00\x00\x31\xc0\x31\xd2\x0f\x30", "\x66\x90\x66\x90\x66\x90\x66\x90\x66\x90\x90", "cpuid_set_generic_info: remove wrmsr 0x8b (amd_vanilla)"),
  PAT (0xFFFFFF80003E4B0DULL, "\xb9\x8b\x00\x00\x00\x0f\x32", "\xba\xba\x00\x00\x00\x66\x90", "cpuid_set_generic_info: rdmsr 0x8b -> constant (amd_vanilla)"),
  PAT (0xFFFFFF80003E4B85ULL, "\xb9\x17\x00\x00\x00\x0f\x32\xc1\xea\x12\x80\xe2\x07", "\xb2\x01\x66\x0f\x1f\x84\x00\x00\x00\x00\x00\x66\x90", "cpuid_set_generic_info: platform id flag = 1 (amd_vanilla)"),
  PAT (0xFFFFFF80003E4EC4ULL, "\x00\x05\x0f\x82", "\x00\x00\x0f\x82", "cpuid_set_generic_info: allow leaf 7 (amd_vanilla)"),
  PAT (0xFFFFFF80003E58A5ULL, "\x80\x3d\xa0\x88\xcd\x00\x06\x75", "\xba\xbc\x4f\xea\x78\x31\xdb\xeb", "cpuid_set_cpufamily: force PENRYN (amd_vanilla)"),
  PAT (0xFFFFFF80003F04B4ULL,
       "\xb9\x99\x01\x00\x00\x0f\x32\x48\xc1\xe2\x20\x89\xc6\x48\x09\xd6\xb9\x98\x01\x00\x00\x0f\x32\x48\xc1\xe2\x20\x89\xc0\x48\x09\xc2\xbf\x58\x02\x31\x05\x31\xc9\x45\x31\xc0",
       "\x66\x0f\x1f\x84\x00\x00\x00\x00\x00\x66\x0f\x1f\x84\x00\x00\x00\x00\x00\x66\x0f\x1f\x84\x00\x00\x00\x00\x00\x66\x0f\x1f\x84\x00\x00\x00\x00\x00\x66\x0f\x1f\x44\x00\x00",
       "i386_vm_init: remove 3 rdmsr (amd_vanilla)"),
  PAT (0xFFFFFF8000B0290BULL,
       "\xb9\x99\x01\x00\x00\x0f\x32\x48\xc1\xe2\x20\x89\xc6\x48\x09\xd6\xb9\x98\x01\x00\x00\x0f\x32\x48\xc1\xe2\x20\x89\xc0\x48\x09\xc2\xbf\x58\x02\x31\x05\x31\xc9\x45\x31\xc0",
       "\x66\x0f\x1f\x84\x00\x00\x00\x00\x00\x66\x0f\x1f\x84\x00\x00\x00\x00\x00\x66\x0f\x1f\x84\x00\x00\x00\x00\x00\x66\x0f\x1f\x84\x00\x00\x00\x00\x00\x66\x0f\x1f\x44\x00\x00",
       "i386_init: remove 3 rdmsr (amd_vanilla)"),
  PAT (0xFFFFFF8000B02DEBULL,
       "\xb9\x99\x01\x00\x00\x0f\x32\x48\xc1\xe2\x20\x89\xc6\x48\x09\xd6\xb9\x98\x01\x00\x00\x0f\x32\x48\xc1\xe2\x20\x89\xc0\x48\x09\xc2\xbf\x58\x02\x31\x05\x31\xc9\x45\x31\xc0",
       "\x66\x0f\x1f\x84\x00\x00\x00\x00\x00\x66\x0f\x1f\x84\x00\x00\x00\x00\x00\x66\x0f\x1f\x84\x00\x00\x00\x00\x00\x66\x0f\x1f\x84\x00\x00\x00\x00\x00\x66\x0f\x1f\x44\x00\x00",
       "i386_init: remove 3 rdmsr #2 (amd_vanilla)"),
  PAT (0xFFFFFF800040645AULL, "\x25\xfc\x00\x00\x00\x83\xf8\x13", "\x25\xfc\x00\x00\x00\x0f\x1f\x00", "remove version check and panic (amd_vanilla)"),
  PAT (0xFFFFFF800040DCBAULL, "\x89\xc0\x81\xe2\xff\xff\x00\xff\x81\xca\x00\x00\x01\x00\x0f\x30", "\x89\xc0\xb8\x06\x01\x07\x00\xba\x06\x01\x07\x00\x0f\x30\x90\x90", "mtrr_update_action: fix PAT (amd_vanilla)"),
  PAT (0xFFFFFF800040E34AULL, "\x89\xc0\x81\xe2\xff\xff\x00\xff\x81\xca\x00\x00\x01\x00\x0f\x30", "\x89\xc0\xb8\x06\x01\x07\x00\xba\x06\x01\x07\x00\x0f\x30\x90\x90", "mtrr_update_action: fix PAT #2 (amd_vanilla)"),
};
CONST UINTN  XnAmdPatchCount = ARRAY_SIZE (XnAmdPatches);

BOOLEAN
XnApplyPatch (
  IN CONST XN_KERNEL  *Kernel,
  IN CONST XN_PATCH   *Patch
  )
{
  VOID  *Host;

  if ((Kernel == NULL) || (Patch == NULL) || (Patch->Expect == NULL) ||
      (Patch->Replace == NULL) || (Patch->Length == 0))
  {
    return FALSE;
  }

  Host = XnKernelVaToHost (Kernel, Patch->Va);
  if (Host == NULL) {
    DEBUG ((DEBUG_VERBOSE, "XnPatch: skipped (not mapped) 0x%llx: %a\n", Patch->Va, Patch->Why));
    return FALSE;
  }

  if (CompareMem (Host, Patch->Expect, Patch->Length) != 0) {
    DEBUG ((DEBUG_WARN, "XnPatch: skipped (bytes differ) 0x%llx: %a\n", Patch->Va, Patch->Why));
    return FALSE;
  }

  CopyMem (Host, Patch->Replace, Patch->Length);
  DEBUG ((DEBUG_INFO, "XnPatch: applied 0x%llx: %a\n", Patch->Va, Patch->Why));
  return TRUE;
}

UINTN
XnApplyPatchList (
  IN CONST XN_KERNEL  *Kernel,
  IN CONST XN_PATCH   *Patches,
  IN UINTN            Count
  )
{
  UINTN  Index;
  UINTN  Applied;

  Applied = 0;
  for (Index = 0; Index < Count; ++Index) {
    if (XnApplyPatch (Kernel, &Patches[Index])) {
      ++Applied;
    }
  }

  return Applied;
}

BOOLEAN
XnPatchTscRatioSite (
  IN OUT UINT8  *Site,
  IN     UINTN  SiteSize,
  IN     UINT32 Ratio
  )
{
  if ((Site == NULL) || (SiteSize < 7)) {
    return FALSE;
  }

  if ((Site[0] != 0x48) || (Site[1] != 0x8B) || (Site[2] != 0x0D)) {
    return FALSE;
  }

  Site[0] = 0xB9;
  *(UINT32 *)(Site + 1) = Ratio;
  Site[5] = 0x90;
  Site[6] = 0x90;
  return TRUE;
}

BOOLEAN
XnPatchJmpRel32 (
  IN OUT UINT8       *Site,
  IN     UINTN       SiteSize,
  IN     CONST UINT8 *Want,
  IN     UINTN       WantSize,
  IN     UINT64      SiteAddress,
  IN     UINT64      TargetAddress,
  IN     UINTN       NopTo
  )
{
  UINTN   Need;
  INT32   Relative;

  Need = WantSize;
  if (Need < NopTo) {
    Need = NopTo;
  }

  if (Need < 5) {
    Need = 5;
  }

  if ((Site == NULL) || (Want == NULL) || (SiteSize < Need) || (SiteSize < WantSize)) {
    return FALSE;
  }

  if (CompareMem (Site, Want, WantSize) != 0) {
    return FALSE;
  }

  Relative = (INT32)(TargetAddress - (SiteAddress + 5));
  Site[0]  = 0xE9;
  *(INT32 *)(Site + 1) = Relative;
  while (WantSize < NopTo) {
    Site[WantSize++] = 0x90;
  }

  return TRUE;
}

UINTN
XnPatchPci10BitTags (
  IN OUT UINT8  *Blob,
  IN     UINTN  BlobSize
  )
{
  STATIC CONST UINT8  Signature[] = {
    0x0F, 0xBA, 0xE3, 0x11, 0x73, 0x4A, 0x48, 0x8B, 0x41, 0x78, 0x48, 0x8B
  };
  UINTN  Index;
  UINTN  Hits;
  UINTN  Hit;

  Hits = 0;
  Hit  = 0;
  for (Index = 0; Index + sizeof (Signature) <= BlobSize; ++Index) {
    if (CompareMem (Blob + Index, Signature, sizeof (Signature)) == 0) {
      ++Hits;
      Hit = Index;
    }
  }

  if (Hits == 1) {
    Blob[Hit + 4] = 0xEB;
  }

  return Hits;
}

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
  )
{
  UINT8  Code[26];
  INT32  Relative;

  if ((Site == NULL) || (Cave == NULL) || (SiteSize < 7) || (CaveSize < sizeof (Code))) {
    return FALSE;
  }

  if ((Site[0] != 0x80) || (Site[1] != 0x3D) || (Site[6] != 0x06)) {
    return FALSE;
  }

  ZeroMem (Code, sizeof (Code));

  Relative = (INT32)(FamilyPa - (CavePa + 7));
  Code[0]  = 0xC6;
  Code[1]  = 0x05;
  *(INT32 *)(Code + 2) = Relative;
  Code[6]  = 0x06;

  Relative = (INT32)(ModelPa - (CavePa + 14));
  Code[7]  = 0xC6;
  Code[8]  = 0x05;
  *(INT32 *)(Code + 9) = Relative;
  Code[13] = 0x3C;

  Relative = (INT32)(SteppingPa - (CavePa + 21));
  Code[14] = 0xC6;
  Code[15] = 0x05;
  *(INT32 *)(Code + 16) = Relative;
  Code[20] = 0x03;

  Relative = (INT32)(BackPa - (CavePa + 26));
  Code[21] = 0xE9;
  *(INT32 *)(Code + 22) = Relative;

  CopyMem (Cave, Code, sizeof (Code));

  Relative = (INT32)(CavePa - (SitePa + 5));
  Site[0]  = 0xE9;
  *(INT32 *)(Site + 1) = Relative;
  Site[5]  = 0x90;
  Site[6]  = 0x90;

  return TRUE;
}
