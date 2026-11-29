/** @file
  TPM 2.0 device instance for the Google Cr50 TPM on an Intel LPSS I2C bus.

  Registers with Tpm2DeviceLibRouter as the discrete TPM 2.0 instance, so
  Tcg2Dxe drives the TPM through it when the board's TPM sits on I2C instead
  of the memory-mapped TIS/PTP interface.

  The Cr50 exposes the TPM PC Client FIFO interface (TCG PC Client Platform TPM
  Profile, TIS) through a compact I2C register map: an I2C write of a single
  register address byte selects the register to read, a write of the address
  followed by data writes it. The map and the 4-byte access size of the status
  register are those of common/i2cp_tpm.c in the Chromium EC Cr50 firmware
  (BSD-3-Clause). The FIFO command sequence follows SecurityPkg's Tpm2Tis.c.

  All waits are bounded. A transport failure marks the TPM unusable for the
  rest of the boot, so later requests fail immediately and Tcg2Dxe treats the
  TPM as absent instead of stalling the boot.

  Copyright (c) 2026, codgician. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>
#include <IndustryStandard/Tpm20.h>
#include <IndustryStandard/TpmTis.h>
#include <Guid/TpmInstance.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/PcdLib.h>
#include <Library/TimerLib.h>
#include <Library/Tpm2DeviceLib.h>

#include "Cr50I2c.h"

//
// Cr50 I2C register addresses (locality 0)
//
#define CR50_REG_ACCESS     0x00
#define CR50_REG_STS        0x01
#define CR50_REG_DATA_FIFO  0x05
#define CR50_REG_DID_VID    0x06

#define CR50_GOOGLE_VENDOR_ID  0x1AE0

#define CR50_I2C_ATTEMPTS        3
#define CR50_I2C_RETRY_DELAY_US  100
#define CR50_POLL_INTERVAL_US    1000

//
// Upper bound for the TPM to execute a command, as for memory-mapped TPMs.
//
#define CR50_TIMEOUT_EXECUTE  (90000 * 1000)

STATIC BOOLEAN     mCr50Initialized;
STATIC EFI_STATUS  mCr50InitStatus;
STATIC BOOLEAN     mCr50Failed;

/**
  Track elapsed time across polls with a free-running performance counter.
**/
typedef struct {
  UINT64    Previous;
  UINT64    ElapsedNs;
} CR50_STOPWATCH;

/**
  Start measuring elapsed time.

  @param[out] Stopwatch  The stopwatch to start.
**/
STATIC
VOID
StopwatchStart (
  OUT CR50_STOPWATCH  *Stopwatch
  )
{
  Stopwatch->Previous  = GetPerformanceCounter ();
  Stopwatch->ElapsedNs = 0;
}

/**
  Return the microseconds elapsed since StopwatchStart().

  The counter is sampled at every call and only the delta since the previous
  call is accumulated, so a counter wrapping between polls is handled.

  @param[in, out] Stopwatch  The stopwatch started by StopwatchStart().

  @return Microseconds elapsed since StopwatchStart().
**/
STATIC
UINT64
StopwatchElapsedUs (
  IN OUT CR50_STOPWATCH  *Stopwatch
  )
{
  UINT64  Now;
  UINT64  Start;
  UINT64  End;
  UINT64  Delta;

  Now = GetPerformanceCounter ();
  GetPerformanceCounterProperties (&Start, &End);
  if (End >= Start) {
    Delta = (Now >= Stopwatch->Previous) ? Now - Stopwatch->Previous : (End - Stopwatch->Previous) + (Now - Start) + 1;
  } else {
    Delta = (Now <= Stopwatch->Previous) ? Stopwatch->Previous - Now : (Stopwatch->Previous - End) + (Start - Now) + 1;
  }

  Stopwatch->Previous   = Now;
  Stopwatch->ElapsedNs += GetTimeInNanoSecond (Delta);
  return DivU64x32 (Stopwatch->ElapsedNs, 1000);
}

/**
  Perform an I2C write, retrying when the TPM does not acknowledge, which
  happens while it wakes from sleep.

  @param[in] Buffer  Bytes to write.
  @param[in] Length  Number of bytes to write.

  @retval EFI_SUCCESS  The TPM acknowledged the transfer.
  @retval Others       The transfer failed on every attempt.
**/
STATIC
EFI_STATUS
Cr50I2cWrite (
  IN CONST UINT8  *Buffer,
  IN UINTN        Length
  )
{
  EFI_STATUS  Status;
  UINTN       Attempt;

  Status = EFI_DEVICE_ERROR;
  for (Attempt = 0; Attempt < CR50_I2C_ATTEMPTS; Attempt++) {
    Status = DwI2cWrite (FixedPcdGet8 (PcdTpmI2cAddress), Buffer, Length);
    if (!EFI_ERROR (Status)) {
      break;
    }

    MicroSecondDelay (CR50_I2C_RETRY_DELAY_US);
  }

  return Status;
}

/**
  Perform an I2C read, retrying when the TPM does not acknowledge.

  @param[out] Buffer  Receives the bytes read.
  @param[in]  Length  Number of bytes to read.

  @retval EFI_SUCCESS  The bytes were read.
  @retval Others       The transfer failed on every attempt.
**/
STATIC
EFI_STATUS
Cr50I2cRead (
  OUT UINT8  *Buffer,
  IN  UINTN  Length
  )
{
  EFI_STATUS  Status;
  UINTN       Attempt;

  Status = EFI_DEVICE_ERROR;
  for (Attempt = 0; Attempt < CR50_I2C_ATTEMPTS; Attempt++) {
    Status = DwI2cRead (FixedPcdGet8 (PcdTpmI2cAddress), Buffer, Length);
    if (!EFI_ERROR (Status)) {
      break;
    }

    MicroSecondDelay (CR50_I2C_RETRY_DELAY_US);
  }

  return Status;
}

/**
  Read a Cr50 register.

  @param[in]  Register  Cr50 I2C register address.
  @param[out] Buffer    Receives the register contents.
  @param[in]  Length    Number of bytes to read.

  @retval EFI_SUCCESS       The register was read.
  @retval EFI_DEVICE_ERROR  The transfer failed; the TPM is marked unusable.
**/
STATIC
EFI_STATUS
Cr50ReadRegister (
  IN  UINT8  Register,
  OUT UINT8  *Buffer,
  IN  UINTN  Length
  )
{
  EFI_STATUS  Status;

  Cr50ReadyClear ();
  Status = Cr50I2cWrite (&Register, 1);
  if (!EFI_ERROR (Status)) {
    //
    // The TPM prepares the register contents after the address write and
    // signals when they can be read.
    //
    Status = Cr50ReadyWait ();
    if (!EFI_ERROR (Status)) {
      Status = Cr50I2cRead (Buffer, Length);
    }
  }

  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: reading register 0x%x failed - %r\n", Register, Status));
    mCr50Failed = TRUE;
    return EFI_DEVICE_ERROR;
  }

  return EFI_SUCCESS;
}

/**
  Write a Cr50 register.

  @param[in] Register  Cr50 I2C register address.
  @param[in] Buffer    Data to write.
  @param[in] Length    Number of bytes, at most CR50_MAX_FIFO_CHUNK.

  @retval EFI_SUCCESS       The register was written.
  @retval EFI_DEVICE_ERROR  The transfer failed; the TPM is marked unusable.
**/
STATIC
EFI_STATUS
Cr50WriteRegister (
  IN UINT8        Register,
  IN CONST UINT8  *Buffer,
  IN UINTN        Length
  )
{
  EFI_STATUS  Status;
  UINT8       Transfer[1 + CR50_MAX_FIFO_CHUNK];

  ASSERT (Length <= CR50_MAX_FIFO_CHUNK);

  Transfer[0] = Register;
  CopyMem (&Transfer[1], Buffer, Length);

  Cr50ReadyClear ();
  Status = Cr50I2cWrite (Transfer, 1 + Length);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: writing register 0x%x failed - %r\n", Register, Status));
    mCr50Failed = TRUE;
    return EFI_DEVICE_ERROR;
  }

  if (EFI_ERROR (Cr50ReadyWait ())) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: no ready signal after writing register 0x%x\n", Register));
    mCr50Failed = TRUE;
    return EFI_DEVICE_ERROR;
  }

  return EFI_SUCCESS;
}

/**
  Read the status register. The Cr50 only supports 4-byte status accesses.

  @param[out] Status      TPM_STS bits 7:0.
  @param[out] BurstCount  TPM_STS burstCount.

  @retval EFI_SUCCESS       The status register was read.
  @retval EFI_DEVICE_ERROR  The transfer failed; the TPM is marked unusable.
**/
STATIC
EFI_STATUS
Cr50ReadStatus (
  OUT UINT8   *Status,
  OUT UINT16  *BurstCount OPTIONAL
  )
{
  EFI_STATUS  Result;
  UINT8       Sts[4];

  Result = Cr50ReadRegister (CR50_REG_STS, Sts, sizeof (Sts));
  if (EFI_ERROR (Result)) {
    return Result;
  }

  *Status = Sts[0];
  if (BurstCount != NULL) {
    *BurstCount = (UINT16)(Sts[1] | (Sts[2] << 8));
  }

  return EFI_SUCCESS;
}

/**
  Write the status register. The Cr50 only supports 4-byte status accesses.

  @param[in] Value  TPM_STS value.

  @retval EFI_SUCCESS       The status register was written.
  @retval EFI_DEVICE_ERROR  The transfer failed; the TPM is marked unusable.
**/
STATIC
EFI_STATUS
Cr50WriteStatus (
  IN UINT32  Value
  )
{
  UINT8  Sts[4];

  Sts[0] = (UINT8)Value;
  Sts[1] = (UINT8)(Value >> 8);
  Sts[2] = (UINT8)(Value >> 16);
  Sts[3] = (UINT8)(Value >> 24);
  return Cr50WriteRegister (CR50_REG_STS, Sts, sizeof (Sts));
}

/**
  Wait until the status register has the given bits set and cleared and,
  if requested, reports a usable burst count.

  @param[in]  BitSet      Status bits that must be set.
  @param[in]  BitClear    Status bits that must be clear.
  @param[in]  TimeoutUs   Maximum time to wait.
  @param[out] BurstCount  If not NULL, wait for a non-zero burst count and
                          return it.

  @retval EFI_SUCCESS       The status matched.
  @retval EFI_TIMEOUT       The status did not match in time.
  @retval EFI_DEVICE_ERROR  The status could not be read.
**/
STATIC
EFI_STATUS
Cr50WaitStatus (
  IN  UINT8   BitSet,
  IN  UINT8   BitClear,
  IN  UINT64  TimeoutUs,
  OUT UINT16  *BurstCount OPTIONAL
  )
{
  EFI_STATUS      Status;
  CR50_STOPWATCH  Stopwatch;
  UINT8           Sts;
  UINT16          Burst;

  StopwatchStart (&Stopwatch);
  do {
    Status = Cr50ReadStatus (&Sts, &Burst);
    if (EFI_ERROR (Status)) {
      return Status;
    }

    if (((Sts & BitSet) == BitSet) && ((Sts & BitClear) == 0) &&
        ((BurstCount == NULL) || (Burst != 0)))
    {
      if (BurstCount != NULL) {
        *BurstCount = Burst;
      }

      return EFI_SUCCESS;
    }

    MicroSecondDelay (CR50_POLL_INTERVAL_US);
  } while (StopwatchElapsedUs (&Stopwatch) < TimeoutUs);

  return EFI_TIMEOUT;
}

/**
  Bring up the I2C controller and verify a Google TPM answers.

  @retval EFI_SUCCESS    A Google TPM answered.
  @retval EFI_NOT_FOUND  The controller, the ready GPE or the TPM is unusable.
**/
STATIC
EFI_STATUS
Cr50Init (
  VOID
  )
{
  EFI_STATUS  Status;
  UINT8       DidVid[4];

  if (FixedPcdGet8 (PcdTpmI2cPciDevFn) == MAX_UINT8) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: TPM I2C controller not configured\n"));
    return EFI_NOT_FOUND;
  }

  Status = DwI2cInit (FixedPcdGet8 (PcdTpmI2cPciDevFn));
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = Cr50ReadyInit (FixedPcdGet32 (PcdTpmI2cReadyGpe));
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = Cr50ReadRegister (CR50_REG_DID_VID, DidVid, sizeof (DidVid));
  if (EFI_ERROR (Status)) {
    return EFI_NOT_FOUND;
  }

  if ((DidVid[0] | (DidVid[1] << 8)) != CR50_GOOGLE_VENDOR_ID) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: unexpected TPM vendor in DID_VID %02x%02x%02x%02x\n", DidVid[3], DidVid[2], DidVid[1], DidVid[0]));
    return EFI_NOT_FOUND;
  }

  DEBUG ((DEBUG_INFO, "Cr50I2c: Google TPM, device ID 0x%04x\n", DidVid[2] | (DidVid[3] << 8)));
  return EFI_SUCCESS;
}

/**
  Abort the current command by returning the TPM to the ready state.
**/
STATIC
VOID
Cr50AbortCommand (
  VOID
  )
{
  if (!mCr50Failed) {
    Cr50WriteStatus (TIS_PC_STS_READY);
  }
}

/**
  Send a command to the TPM and receive its response.

  @param[in]      InputParameterBlockSize   Size of the command.
  @param[in]      InputParameterBlock       The command.
  @param[in, out] OutputParameterBlockSize  Size of the response buffer on
                                            input, size of the response on
                                            output.
  @param[in]      OutputParameterBlock      The response buffer.

  @retval EFI_SUCCESS           The response was received.
  @retval EFI_BUFFER_TOO_SMALL  The response buffer is too small.
  @retval EFI_DEVICE_ERROR      The TPM did not complete the command.
**/
STATIC
EFI_STATUS
EFIAPI
Cr50SubmitCommand (
  IN UINT32      InputParameterBlockSize,
  IN UINT8       *InputParameterBlock,
  IN OUT UINT32  *OutputParameterBlockSize,
  IN UINT8       *OutputParameterBlock
  )
{
  EFI_STATUS      Status;
  UINT16          BurstCount;
  UINT32          Index;
  UINT32          Chunk;
  UINT32          ResponseSize;
  UINT8           Sts;
  CR50_STOPWATCH  Stopwatch;
  UINT8           FirstBurst[CR50_MAX_FIFO_CHUNK + 1];

  if (mCr50Failed || !mCr50Initialized || EFI_ERROR (mCr50InitStatus)) {
    return EFI_DEVICE_ERROR;
  }

  if ((InputParameterBlockSize == 0) || (*OutputParameterBlockSize < sizeof (TPM2_RESPONSE_HEADER))) {
    return EFI_INVALID_PARAMETER;
  }

  //
  // Move the TPM to the ready state, repeating commandReady until the TPM
  // reports it: the first write may only abort a pending command.
  //
  StopwatchStart (&Stopwatch);
  for ( ; ;) {
    Status = Cr50WriteStatus (TIS_PC_STS_READY);
    if (!EFI_ERROR (Status)) {
      Status = Cr50ReadStatus (&Sts, NULL);
    }

    if (EFI_ERROR (Status) || ((Sts & TIS_PC_STS_READY) != 0)) {
      break;
    }

    if (StopwatchElapsedUs (&Stopwatch) >= TIS_TIMEOUT_B) {
      Status = EFI_TIMEOUT;
      break;
    }

    MicroSecondDelay (CR50_POLL_INTERVAL_US);
  }

  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: TPM not ready for a command - %r\n", Status));
    goto Exit;
  }

  //
  // Send the command, at most one burst per FIFO write.
  //
  for (Index = 0; Index < InputParameterBlockSize; Index += Chunk) {
    Status = Cr50WaitStatus (
               (UINT8)(TIS_PC_VALID | ((Index > 0) ? TIS_PC_STS_EXPECT : 0)),
               0,
               TIS_TIMEOUT_D,
               &BurstCount
               );
    if (EFI_ERROR (Status)) {
      goto Exit;
    }

    Chunk  = MIN (MIN (BurstCount, CR50_MAX_FIFO_CHUNK), InputParameterBlockSize - Index);
    Status = Cr50WriteRegister (CR50_REG_DATA_FIFO, InputParameterBlock + Index, Chunk);
    if (EFI_ERROR (Status)) {
      goto Exit;
    }
  }

  Status = Cr50WaitStatus (TIS_PC_VALID, TIS_PC_STS_EXPECT, TIS_TIMEOUT_C, NULL);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: TPM still expects command data - %r\n", Status));
    goto Exit;
  }

  //
  // Execute the command and wait for the response.
  //
  Status = Cr50WriteStatus (TIS_PC_STS_GO);
  if (!EFI_ERROR (Status)) {
    Status = Cr50WaitStatus ((UINT8)(TIS_PC_VALID | TIS_PC_STS_DATA), 0, CR50_TIMEOUT_EXECUTE, &BurstCount);
  }

  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: no TPM response - %r\n", Status));
    goto Exit;
  }

  //
  // The TPM hands out one burst per FIFO read and discards bytes the host
  // does not read, so read whole bursts. The first one holds the header.
  //
  if ((BurstCount < sizeof (TPM2_RESPONSE_HEADER)) || (BurstCount > sizeof (FirstBurst))) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: unexpected response burst count %u\n", BurstCount));
    Status = EFI_DEVICE_ERROR;
    goto Exit;
  }

  Status = Cr50ReadRegister (CR50_REG_DATA_FIFO, FirstBurst, BurstCount);
  if (EFI_ERROR (Status)) {
    goto Exit;
  }

  ResponseSize = SwapBytes32 (ReadUnaligned32 ((UINT32 *)(FirstBurst + sizeof (UINT16))));
  if (ResponseSize < BurstCount) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: response size %u is shorter than its first burst\n", ResponseSize));
    Status = EFI_DEVICE_ERROR;
    goto Exit;
  }

  if (ResponseSize > *OutputParameterBlockSize) {
    Status = EFI_BUFFER_TOO_SMALL;
    goto Exit;
  }

  CopyMem (OutputParameterBlock, FirstBurst, BurstCount);

  for (Index = BurstCount; Index < ResponseSize; Index += Chunk) {
    Status = Cr50WaitStatus ((UINT8)(TIS_PC_VALID | TIS_PC_STS_DATA), 0, TIS_TIMEOUT_D, &BurstCount);
    if (EFI_ERROR (Status)) {
      goto Exit;
    }

    Chunk = MIN (BurstCount, ResponseSize - Index);
    if (Chunk > CR50_MAX_FIFO_CHUNK + 1) {
      Status = EFI_DEVICE_ERROR;
      goto Exit;
    }

    Status = Cr50ReadRegister (CR50_REG_DATA_FIFO, OutputParameterBlock + Index, Chunk);
    if (EFI_ERROR (Status)) {
      goto Exit;
    }
  }

  Status = Cr50ReadStatus (&Sts, NULL);
  if (!EFI_ERROR (Status) && ((Sts & TIS_PC_STS_DATA) != 0)) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: TPM has more response data than announced\n"));
    Status = EFI_DEVICE_ERROR;
  }

  if (!EFI_ERROR (Status)) {
    *OutputParameterBlockSize = ResponseSize;
  }

Exit:
  //
  // Return the TPM to the idle state; this also aborts a failed command.
  //
  Cr50AbortCommand ();
  if (EFI_ERROR (Status) && (Status != EFI_BUFFER_TOO_SMALL)) {
    //
    // A TPM that stopped responding is not used again during this boot.
    //
    mCr50Failed = TRUE;
    return EFI_DEVICE_ERROR;
  }

  return Status;
}

/**
  Initialize the transport on first use and request locality 0.

  @retval EFI_SUCCESS    Locality 0 is active.
  @retval EFI_NOT_FOUND  The TPM is not present or not usable.
**/
STATIC
EFI_STATUS
EFIAPI
Cr50RequestUseTpm (
  VOID
  )
{
  EFI_STATUS      Status;
  UINT8           Access;
  CR50_STOPWATCH  Stopwatch;

  if (!mCr50Initialized) {
    mCr50InitStatus  = Cr50Init ();
    mCr50Initialized = TRUE;
  }

  if (EFI_ERROR (mCr50InitStatus) || mCr50Failed) {
    return EFI_NOT_FOUND;
  }

  Status = Cr50ReadRegister (CR50_REG_ACCESS, &Access, sizeof (Access));
  if (!EFI_ERROR (Status) && ((Access & (TIS_PC_VALID | TIS_PC_ACC_ACTIVE)) != (TIS_PC_VALID | TIS_PC_ACC_ACTIVE))) {
    Access = TIS_PC_ACC_RQUUSE;
    Status = Cr50WriteRegister (CR50_REG_ACCESS, &Access, sizeof (Access));
    StopwatchStart (&Stopwatch);
    while (!EFI_ERROR (Status)) {
      Status = Cr50ReadRegister (CR50_REG_ACCESS, &Access, sizeof (Access));
      if (EFI_ERROR (Status) ||
          ((Access & (TIS_PC_VALID | TIS_PC_ACC_ACTIVE)) == (TIS_PC_VALID | TIS_PC_ACC_ACTIVE)))
      {
        break;
      }

      if (StopwatchElapsedUs (&Stopwatch) >= TIS_TIMEOUT_A) {
        Status = EFI_TIMEOUT;
        break;
      }

      MicroSecondDelay (CR50_POLL_INTERVAL_US);
    }
  }

  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "Cr50I2c: requesting locality 0 failed - %r\n", Status));
    mCr50Failed = TRUE;
    return EFI_NOT_FOUND;
  }

  return EFI_SUCCESS;
}

STATIC TPM2_DEVICE_INTERFACE  mCr50I2cTpm2Device = {
  TPM_DEVICE_INTERFACE_TPM20_DTPM,
  Cr50SubmitCommand,
  Cr50RequestUseTpm,
};

/**
  Register the Cr50 I2C transport as the discrete TPM 2.0 instance.

  No hardware is accessed here; the transport is brought up by the first
  Tpm2RequestUseTpm() call.

  @param[in] ImageHandle  The firmware allocated handle for the image.
  @param[in] SystemTable  A pointer to the EFI System Table.

  @retval EFI_SUCCESS  The instance is registered, or the platform selected
                       another TPM instance.
**/
EFI_STATUS
EFIAPI
Tpm2InstanceLibCr50I2cConstructor (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;

  Status = Tpm2RegisterTpm2DeviceLib (&mCr50I2cTpm2Device);
  if ((Status == EFI_SUCCESS) || (Status == EFI_UNSUPPORTED)) {
    return EFI_SUCCESS;
  }

  return Status;
}
