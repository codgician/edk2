/** @file
  Internal interfaces of the Google Cr50 I2C TPM 2.0 instance library.

  Copyright (c) 2026, codgician. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#pragma once

#include <PiDxe.h>

//
// Largest I2C transfer this library performs: one register address byte
// followed by up to CR50_MAX_FIFO_CHUNK bytes of FIFO data.
//
#define CR50_MAX_FIFO_CHUNK  62

/**
  Locate and validate the DesignWare I2C controller left configured by the
  bootloader.

  @param[in] PciDevFn  PCI device (bits 7:3) and function (bits 2:0) on bus 0.

  @retval EFI_SUCCESS       The controller is usable.
  @retval EFI_NOT_FOUND     The controller is absent, disabled or unconfigured.
**/
EFI_STATUS
DwI2cInit (
  IN UINT8  PciDevFn
  );

/**
  Write bytes to an I2C target in one transaction ending with STOP.

  @param[in] Target  7-bit target address.
  @param[in] Buffer  Bytes to write.
  @param[in] Length  Number of bytes, at most 1 + CR50_MAX_FIFO_CHUNK.

  @retval EFI_SUCCESS       The target acknowledged all bytes.
  @retval EFI_DEVICE_ERROR  The transfer was aborted, e.g. on NACK.
  @retval EFI_TIMEOUT       The controller did not complete the transfer in time.
**/
EFI_STATUS
DwI2cWrite (
  IN UINT8        Target,
  IN CONST UINT8  *Buffer,
  IN UINTN        Length
  );

/**
  Read bytes from an I2C target in one transaction ending with STOP.

  @param[in]  Target  7-bit target address.
  @param[out] Buffer  Receives the bytes read.
  @param[in]  Length  Number of bytes to read, at least 1.

  @retval EFI_SUCCESS       All bytes were read.
  @retval EFI_DEVICE_ERROR  The transfer was aborted, e.g. on NACK.
  @retval EFI_TIMEOUT       The controller did not complete the transfer in time.
**/
EFI_STATUS
DwI2cRead (
  IN  UINT8  Target,
  OUT UINT8  *Buffer,
  IN  UINTN  Length
  );

/**
  Locate the ACPI GPE status bit the TPM's interrupt line latches into.

  @param[in] Gpe  GPE number of the TPM interrupt.

  @retval EFI_SUCCESS    The GPE status bit is in the I/O GPE0 block.
  @retval EFI_NOT_FOUND  The GPE is not configured or not in an I/O GPE0 block.
**/
EFI_STATUS
Cr50ReadyInit (
  IN UINT32  Gpe
  );

/**
  Discard a stale TPM ready indication before starting a transfer.
**/
VOID
Cr50ReadyClear (
  VOID
  );

/**
  Wait until the TPM has processed the preceding I2C write.

  Polls the GPE status bit, which latches the TPM's interrupt pulse, and
  clears it.

  @retval EFI_SUCCESS   The TPM is ready for the next transfer.
  @retval EFI_TIMEOUT   The TPM did not signal readiness in time.
**/
EFI_STATUS
Cr50ReadyWait (
  VOID
  );
