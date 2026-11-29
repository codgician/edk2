/** @file
  Minimal polled master transfers on a Synopsys DesignWare I2C controller.

  The controller is an Intel LPSS I2C function that the bootloader already
  took out of reset, powered and configured for the bus speed of the TPM. This
  code reuses that configuration and only performs transfers, so it needs no
  SoC clock or timing data. The transfer sequence follows Slim Bootloader's
  BaseSerialIoI2cLib (BSD-2-Clause-Patent): disable the controller, program
  the target address, enable it, queue DATA_CMD entries with STOP on the last
  one and poll for STOP_DET or TX_ABRT. Every wait is bounded.

  Copyright (c) 2026, codgician. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>
#include <IndustryStandard/Pci.h>
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>
#include <Library/PciLib.h>
#include <Library/TimerLib.h>

#include "Cr50I2c.h"
#include "DwI2cRegs.h"

#define DW_I2C_POLL_INTERVAL_US   5
#define DW_I2C_ENABLE_TIMEOUT_US  10000
#define DW_I2C_XFER_TIMEOUT_US    100000

STATIC UINTN   mDwI2cBase;
STATIC UINT32  mDwI2cRxFifoDepth;

/**
  Return the power state field of the PCI power management capability.

  @param[in] PciAddress  PCI_LIB_ADDRESS of the function's configuration space.

  @return Bits 1:0 of PMCSR (0 is D0), or 0 if the function has no
          power management capability.
**/
STATIC
UINT8
GetPciPowerState (
  IN UINTN  PciAddress
  )
{
  UINT8  CapPtr;
  UINTN  Count;

  if ((PciRead16 (PciAddress + PCI_PRIMARY_STATUS_OFFSET) & EFI_PCI_STATUS_CAPABILITY) == 0) {
    return 0;
  }

  CapPtr = PciRead8 (PciAddress + PCI_CAPBILITY_POINTER_OFFSET) & ~0x3;
  for (Count = 0; CapPtr >= 0x40 && Count < 48; Count++) {
    if (PciRead8 (PciAddress + CapPtr) == EFI_PCI_CAPABILITY_ID_PMI) {
      return PciRead8 (PciAddress + CapPtr + 4) & 0x3;
    }

    CapPtr = PciRead8 (PciAddress + CapPtr + 1) & ~0x3;
  }

  return 0;
}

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
  )
{
  UINTN   PciAddress;
  UINT32  Bar;
  UINT64  Base;
  UINT32  Con;
  UINT32  Param;

  PciAddress = PCI_LIB_ADDRESS (0, PciDevFn >> 3, PciDevFn & 0x7, 0);
  if (PciRead16 (PciAddress + PCI_VENDOR_ID_OFFSET) == MAX_UINT16) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: no I2C controller at 00:%02x.%x\n", PciDevFn >> 3, PciDevFn & 0x7));
    return EFI_NOT_FOUND;
  }

  if ((PciRead16 (PciAddress + PCI_COMMAND_OFFSET) & EFI_PCI_COMMAND_MEMORY_SPACE) == 0) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: I2C controller memory decoding is disabled\n"));
    return EFI_NOT_FOUND;
  }

  if (GetPciPowerState (PciAddress) != 0) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: I2C controller is not in D0\n"));
    return EFI_NOT_FOUND;
  }

  Bar = PciRead32 (PciAddress + PCI_BASE_ADDRESSREG_OFFSET);
  if ((Bar & BIT0) != 0) {
    return EFI_NOT_FOUND;
  }

  Base = Bar & ~(UINT64)0xF;
  if ((Bar & (BIT2 | BIT1)) == BIT2) {
    Base |= LShiftU64 (PciRead32 (PciAddress + PCI_BASE_ADDRESSREG_OFFSET + 4), 32);
  }

  if ((Base == 0) || (Base != (UINTN)Base)) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: I2C controller has no usable BAR\n"));
    return EFI_NOT_FOUND;
  }

  if (MmioRead32 ((UINTN)Base + R_I2C_MEM_COMP_TYPE) != V_I2C_MEM_COMP_TYPE_DW_APB) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: 00:%02x.%x is not a DesignWare I2C controller\n", PciDevFn >> 3, PciDevFn & 0x7));
    return EFI_NOT_FOUND;
  }

  //
  // The bootloader set master mode and the bus timing. A controller in reset
  // or never initialized reads back without master mode.
  //
  Con = MmioRead32 ((UINTN)Base + R_I2C_MEM_CON);
  if ((Con & (B_I2C_MEM_MASTER_MODE | B_I2C_MEM_SLAVE_DISABLE)) != (B_I2C_MEM_MASTER_MODE | B_I2C_MEM_SLAVE_DISABLE)) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: I2C controller is not configured as master (IC_CON 0x%x)\n", Con));
    return EFI_NOT_FOUND;
  }

  //
  // IC_COMP_PARAM_1 bits 15:8 hold the RX FIFO depth minus one.
  //
  Param             = MmioRead32 ((UINTN)Base + R_I2C_MEM_COMP_PARAM);
  mDwI2cRxFifoDepth = ((Param >> 8) & 0xFF) + 1;
  mDwI2cBase        = (UINTN)Base;

  DEBUG ((DEBUG_INFO, "Cr50I2c: I2C controller 00:%02x.%x at 0x%lx\n", PciDevFn >> 3, PciDevFn & 0x7, Base));
  return EFI_SUCCESS;
}

/**
  Enable or disable the controller and wait until it reports the new state.

  @param[in] Enable  TRUE to enable the controller.

  @retval EFI_SUCCESS   The controller reached the requested state.
  @retval EFI_TIMEOUT   The controller did not reach the state in time.
**/
STATIC
EFI_STATUS
DwI2cSetEnable (
  IN BOOLEAN  Enable
  )
{
  UINT32  Waited;

  MmioWrite32 (mDwI2cBase + R_I2C_MEM_ENABLE, Enable ? 1 : 0);
  for (Waited = 0; Waited < DW_I2C_ENABLE_TIMEOUT_US; Waited += DW_I2C_POLL_INTERVAL_US) {
    if (((MmioRead32 (mDwI2cBase + R_I2C_MEM_ENABLE_STATUS) & B_I2C_MEM_EN) != 0) == Enable) {
      return EFI_SUCCESS;
    }

    MicroSecondDelay (DW_I2C_POLL_INTERVAL_US);
  }

  DEBUG ((DEBUG_ERROR, "Cr50I2c: I2C controller %a timed out\n", Enable ? "enable" : "disable"));
  return EFI_TIMEOUT;
}

/**
  Prepare the controller for a transfer to the given target.

  @param[in] Target  7-bit target address.

  @retval EFI_SUCCESS   The controller is enabled for the target.
  @retval EFI_TIMEOUT   The controller could not be re-enabled.
**/
STATIC
EFI_STATUS
DwI2cBegin (
  IN UINT8  Target
  )
{
  EFI_STATUS  Status;

  Status = DwI2cSetEnable (FALSE);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  MmioWrite32 (mDwI2cBase + R_I2C_MEM_TAR, Target & 0x7F);
  MmioRead32 (mDwI2cBase + R_I2C_MEM_CLR_INTR);
  MmioRead32 (mDwI2cBase + R_I2C_MEM_CLR_TX_ABRT);
  return DwI2cSetEnable (TRUE);
}

/**
  Wait for the transfer to end and disable the controller.

  @param[in] Status  Result of queuing the transfer.

  @retval EFI_SUCCESS       The target acknowledged the transfer.
  @retval EFI_DEVICE_ERROR  The transfer was aborted.
  @retval EFI_TIMEOUT       The transfer did not end in time.
**/
STATIC
EFI_STATUS
DwI2cEnd (
  IN EFI_STATUS  Status
  )
{
  UINT32  Raw;
  UINT32  Waited;

  if (!EFI_ERROR (Status)) {
    Status = EFI_TIMEOUT;
    for (Waited = 0; Waited < DW_I2C_XFER_TIMEOUT_US; Waited += DW_I2C_POLL_INTERVAL_US) {
      Raw = MmioRead32 (mDwI2cBase + R_I2C_MEM_RAW_INTR_STAT);
      if ((Raw & B_I2C_MEM_INTR_TX_ABRT) != 0) {
        Status = EFI_DEVICE_ERROR;
        break;
      }

      if ((Raw & B_I2C_MEM_INTR_STOP_DET) != 0) {
        Status = EFI_SUCCESS;
        break;
      }

      MicroSecondDelay (DW_I2C_POLL_INTERVAL_US);
    }
  }

  if (Status == EFI_DEVICE_ERROR) {
    DEBUG ((DEBUG_VERBOSE, "Cr50I2c: I2C transfer aborted, source 0x%x\n", MmioRead32 (mDwI2cBase + R_I2C_MEM_TX_ABRT_SOURCE)));
  }

  MmioRead32 (mDwI2cBase + R_I2C_MEM_CLR_TX_ABRT);
  MmioRead32 (mDwI2cBase + R_I2C_MEM_CLR_INTR);
  DwI2cSetEnable (FALSE);
  return Status;
}

/**
  Wait for room in the TX FIFO.

  @retval EFI_SUCCESS       The TX FIFO accepts another entry.
  @retval EFI_DEVICE_ERROR  The transfer was aborted.
  @retval EFI_TIMEOUT       The TX FIFO did not drain in time.
**/
STATIC
EFI_STATUS
DwI2cWaitTxFifo (
  VOID
  )
{
  UINT32  Waited;

  for (Waited = 0; Waited < DW_I2C_XFER_TIMEOUT_US; Waited += DW_I2C_POLL_INTERVAL_US) {
    if ((MmioRead32 (mDwI2cBase + R_I2C_MEM_RAW_INTR_STAT) & B_I2C_MEM_INTR_TX_ABRT) != 0) {
      return EFI_DEVICE_ERROR;
    }

    if ((MmioRead32 (mDwI2cBase + R_I2C_MEM_STATUS) & B_I2C_MEM_STATUS_TFNF) != 0) {
      return EFI_SUCCESS;
    }

    MicroSecondDelay (DW_I2C_POLL_INTERVAL_US);
  }

  return EFI_TIMEOUT;
}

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
  )
{
  EFI_STATUS  Status;
  UINTN       Index;
  UINT32      Command;

  ASSERT (Length > 0 && Length <= 1 + CR50_MAX_FIFO_CHUNK);

  Status = DwI2cBegin (Target);
  for (Index = 0; !EFI_ERROR (Status) && Index < Length; Index++) {
    Status = DwI2cWaitTxFifo ();
    if (!EFI_ERROR (Status)) {
      Command = Buffer[Index];
      if (Index == Length - 1) {
        Command |= B_I2C_MEM_CMD_STOP;
      }

      MmioWrite32 (mDwI2cBase + R_I2C_MEM_DATA_CMD, Command);
    }
  }

  return DwI2cEnd (Status);
}

/**
  Read bytes from an I2C target in one transaction ending with STOP.

  Read commands are queued no further ahead of the received data than the RX
  FIFO can hold, so the FIFO never overflows.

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
  )
{
  EFI_STATUS  Status;
  UINTN       Queued;
  UINTN       Received;
  UINT32      Command;
  UINT32      Waited;
  UINT32      Status32;

  ASSERT (Length > 0);

  Status = DwI2cBegin (Target);
  if (EFI_ERROR (Status)) {
    return DwI2cEnd (Status);
  }

  Queued   = 0;
  Received = 0;
  Waited   = 0;
  while (Received < Length) {
    if ((MmioRead32 (mDwI2cBase + R_I2C_MEM_RAW_INTR_STAT) & B_I2C_MEM_INTR_TX_ABRT) != 0) {
      Status = EFI_DEVICE_ERROR;
      break;
    }

    Status32 = MmioRead32 (mDwI2cBase + R_I2C_MEM_STATUS);
    if ((Status32 & B_I2C_MEM_STATUS_RFNE) != 0) {
      Buffer[Received++] = (UINT8)MmioRead32 (mDwI2cBase + R_I2C_MEM_DATA_CMD);
      Waited             = 0;
      continue;
    }

    if ((Queued < Length) && (Queued - Received < mDwI2cRxFifoDepth) &&
        ((Status32 & B_I2C_MEM_STATUS_TFNF) != 0))
    {
      Command = B_I2C_MEM_CMD_READ;
      if (Queued == Length - 1) {
        Command |= B_I2C_MEM_CMD_STOP;
      }

      MmioWrite32 (mDwI2cBase + R_I2C_MEM_DATA_CMD, Command);
      Queued++;
      continue;
    }

    if (Waited >= DW_I2C_XFER_TIMEOUT_US) {
      Status = EFI_TIMEOUT;
      break;
    }

    MicroSecondDelay (DW_I2C_POLL_INTERVAL_US);
    Waited += DW_I2C_POLL_INTERVAL_US;
  }

  return DwI2cEnd (Status);
}
