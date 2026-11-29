/** @file
  TPM ready signalling for the Google Cr50 I2C TPM.

  The Cr50 cannot stretch the I2C clock. After processing each I2C write it
  pulses its interrupt line instead, and the host must wait for that pulse
  before the next transfer (see common/i2cp_tpm.c in the Chromium EC Cr50
  firmware, BSD-3-Clause). The interrupt line is routed to an ACPI
  general-purpose event, whose status bit latches the pulse. This polls and
  clears that bit in the FADT GPE0 block, with the semantics of coreboot's
  acpi_get_gpe().

  Copyright (c) 2026, codgician. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <PiDxe.h>
#include <IndustryStandard/Acpi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/HobLib.h>
#include <Library/IoLib.h>
#include <Library/PcdLib.h>
#include <Library/TimerLib.h>
#include <UniversalPayload/AcpiTable.h>

#include "Cr50I2c.h"

#define CR50_READY_POLL_INTERVAL_US  10
#define CR50_READY_CLEAR_TIMEOUT_US  1000

STATIC UINT16  mGpeStatusPort;
STATIC UINT8   mGpeMask;

/**
  Find a table in the bootloader's ACPI tables.

  @param[in] Signature  Table signature.

  @return The table, or NULL if not found.
**/
STATIC
EFI_ACPI_DESCRIPTION_HEADER *
FindAcpiTable (
  IN UINT32  Signature
  )
{
  EFI_HOB_GUID_TYPE                             *GuidHob;
  UNIVERSAL_PAYLOAD_ACPI_TABLE                  *AcpiTableHob;
  EFI_ACPI_2_0_ROOT_SYSTEM_DESCRIPTION_POINTER  *Rsdp;
  EFI_ACPI_DESCRIPTION_HEADER                   *Sdt;
  EFI_ACPI_DESCRIPTION_HEADER                   *Table;
  UINTN                                         EntrySize;
  UINTN                                         Count;
  UINTN                                         Index;
  UINT64                                        Entry;

  GuidHob = GetFirstGuidHob (&gUniversalPayloadAcpiTableGuid);
  if ((GuidHob == NULL) || (GET_GUID_HOB_DATA_SIZE (GuidHob) < sizeof (UNIVERSAL_PAYLOAD_ACPI_TABLE))) {
    return NULL;
  }

  AcpiTableHob = (UNIVERSAL_PAYLOAD_ACPI_TABLE *)GET_GUID_HOB_DATA (GuidHob);
  Rsdp         = (EFI_ACPI_2_0_ROOT_SYSTEM_DESCRIPTION_POINTER *)(UINTN)AcpiTableHob->Rsdp;
  if (Rsdp == NULL) {
    return NULL;
  }

  if ((Rsdp->Revision >= EFI_ACPI_2_0_ROOT_SYSTEM_DESCRIPTION_POINTER_REVISION) && (Rsdp->XsdtAddress != 0)) {
    Sdt       = (EFI_ACPI_DESCRIPTION_HEADER *)(UINTN)Rsdp->XsdtAddress;
    EntrySize = sizeof (UINT64);
  } else {
    Sdt       = (EFI_ACPI_DESCRIPTION_HEADER *)(UINTN)Rsdp->RsdtAddress;
    EntrySize = sizeof (UINT32);
  }

  if ((Sdt == NULL) || (Sdt->Length < sizeof (EFI_ACPI_DESCRIPTION_HEADER))) {
    return NULL;
  }

  Count = (Sdt->Length - sizeof (EFI_ACPI_DESCRIPTION_HEADER)) / EntrySize;
  for (Index = 0; Index < Count; Index++) {
    Entry = 0;
    CopyMem (&Entry, (UINT8 *)(Sdt + 1) + Index * EntrySize, EntrySize);
    Table = (EFI_ACPI_DESCRIPTION_HEADER *)(UINTN)Entry;
    if ((Table != NULL) && (Table->Signature == Signature)) {
      return Table;
    }
  }

  return NULL;
}

/**
  Locate the ACPI GPE status bit the TPM's interrupt line latches into.

  @param[in] Gpe  GPE number of the TPM interrupt.

  @retval EFI_SUCCESS    The GPE status bit is in the I/O GPE0 block.
  @retval EFI_NOT_FOUND  The GPE is not configured or not in an I/O GPE0 block.
**/
EFI_STATUS
Cr50ReadyInit (
  IN UINT32  Gpe
  )
{
  EFI_ACPI_2_0_FIXED_ACPI_DESCRIPTION_TABLE  *Fadt;

  if (Gpe == MAX_UINT32) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: no TPM interrupt GPE configured\n"));
    return EFI_NOT_FOUND;
  }

  Fadt = (EFI_ACPI_2_0_FIXED_ACPI_DESCRIPTION_TABLE *)FindAcpiTable (EFI_ACPI_2_0_FIXED_ACPI_DESCRIPTION_TABLE_SIGNATURE);
  if (Fadt == NULL) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: no FADT\n"));
    return EFI_NOT_FOUND;
  }

  //
  // The GPE0 status register occupies the first half of the I/O GPE0
  // block, one bit per GPE. GPE registers are byte-accessible.
  //
  if ((Fadt->Gpe0Blk == 0) || (Fadt->Gpe0Blk > MAX_UINT16) || (Gpe / 8 >= Fadt->Gpe0BlkLen / 2u)) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: GPE %u is not in the I/O GPE0 block\n", Gpe));
    return EFI_NOT_FOUND;
  }

  mGpeStatusPort = (UINT16)(Fadt->Gpe0Blk + Gpe / 8);
  mGpeMask       = (UINT8)(1 << (Gpe % 8));
  DEBUG ((DEBUG_INFO, "Cr50I2c: TPM ready signalled by GPE %u\n", Gpe));
  return EFI_SUCCESS;
}

/**
  Read the GPE status bit and clear it until it reads back clear, for at
  most CR50_READY_CLEAR_TIMEOUT_US.

  @retval TRUE   The TPM pulsed its interrupt line since the last call.
  @retval FALSE  No pulse was latched.
**/
STATIC
BOOLEAN
Cr50ReadyTestAndClear (
  VOID
  )
{
  BOOLEAN  Latched;
  UINT32   Waited;

  Latched = FALSE;
  for (Waited = 0; Waited < CR50_READY_CLEAR_TIMEOUT_US; Waited += CR50_READY_POLL_INTERVAL_US) {
    if ((IoRead8 (mGpeStatusPort) & mGpeMask) == 0) {
      break;
    }

    Latched = TRUE;
    //
    // Status bits are write-one-to-clear; leave the other GPEs untouched.
    //
    IoWrite8 (mGpeStatusPort, mGpeMask);
    MicroSecondDelay (CR50_READY_POLL_INTERVAL_US);
  }

  return Latched;
}

/**
  Discard a stale TPM ready indication before starting a transfer.
**/
VOID
Cr50ReadyClear (
  VOID
  )
{
  Cr50ReadyTestAndClear ();
}

/**
  Wait until the TPM has processed the preceding I2C write.

  @retval EFI_SUCCESS   The TPM is ready for the next transfer.
  @retval EFI_TIMEOUT   The TPM did not signal readiness in time.
**/
EFI_STATUS
Cr50ReadyWait (
  VOID
  )
{
  UINT64  Timeout;
  UINT64  Waited;

  Timeout = MultU64x32 (FixedPcdGet32 (PcdTpmI2cReadyTimeoutMs), 1000);
  for (Waited = 0; Waited < Timeout; Waited += CR50_READY_POLL_INTERVAL_US) {
    if (Cr50ReadyTestAndClear ()) {
      return EFI_SUCCESS;
    }

    MicroSecondDelay (CR50_READY_POLL_INTERVAL_US);
  }

  return EFI_TIMEOUT;
}
