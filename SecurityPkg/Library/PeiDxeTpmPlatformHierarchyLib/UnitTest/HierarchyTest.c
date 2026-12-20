/** @file
  Hierarchy protection boundary tests with synthetic entropy only.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "HostRows.h"
#include <string.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/Tpm2CommandLib.h>
#include <Library/Tpm2DeviceLib.h>
#include <Library/TpmPlatformHierarchyLib.h>

EFI_STATUS EFIAPI GetAuthSize (UINT16 *AuthSize);
extern UINT16 mAuthSize;
BOOLEAN mRandomize;
CONST CHAR8 *gEfiCallerBaseName = "HierarchyTest";

STATIC EFI_STATUS mCapabilityStatus;
STATIC EFI_STATUS mChangeStatus;
STATIC EFI_STATUS mRequestStatus;
STATIC EFI_STATUS mControlStatus;
STATIC UINT32 mContextHash;
STATIC UINTN mMalformedCapability;
STATIC UINTN mRngCalls;
STATIC UINTN mFailRngCall;
STATIC UINTN mChanges;
STATIC UINTN mRequests;
STATIC UINTN mControls;
STATIC VOID *mSeed;
STATIC BOOLEAN mSeedErased;
STATIC BOOLEAN mAuthErased;
STATIC TPM2B_AUTH mSubmitted;

VOID *EFIAPI __real_ZeroMem (VOID *Buffer, UINTN Length);
VOID *EFIAPI
__wrap_ZeroMem (VOID *Buffer, UINTN Length)
{
  VOID *Result = __real_ZeroMem (Buffer, Length);
  if ((Buffer == mSeed) && (Length == 16)) {
    assert_memory_equal (Buffer, (UINT8[16]){0}, 16);
    mSeedErased = TRUE;
  }
  if (Length == sizeof (TPM2B_AUTH)) {
    assert_memory_equal (Buffer, (TPM2B_AUTH[1]){{0}}, Length);
    mAuthErased = TRUE;
  }
  return Result;
}

BOOLEAN EFIAPI
GetRandomNumber128 (UINT64 *Rand)
{
  UINTN Index;
  mSeed = Rand;
  mSeedErased = FALSE;
  mRngCalls++;
  if (mRngCalls == mFailRngCall) {
    // A provider can fail after modifying only part of its output.
    ((UINT8 *)Rand)[0] = 0xee;
    return FALSE;
  }
  for (Index = 0; Index < 16; Index++) {
    ((UINT8 *)Rand)[Index] = (UINT8)(mRngCalls * 16 + Index);
  }
  return TRUE;
}

EFI_STATUS EFIAPI
Tpm2GetCapability (TPM_CAP Capability, UINT32 Property, UINT32 PropertyCount,
                  TPMI_YES_NO *MoreData, TPMS_CAPABILITY_DATA *Data)
{
  assert_int_equal (Capability, TPM_CAP_TPM_PROPERTIES);
  assert_int_equal (Property, TPM_PT_CONTEXT_HASH);
  assert_int_equal (PropertyCount, 1);
  if (EFI_ERROR (mCapabilityStatus)) {
    return mCapabilityStatus;
  }
  memset (Data, 0, sizeof (*Data));
  *MoreData = NO;
  Data->capability = SwapBytes32 (Capability);
  Data->data.tpmProperties.count = SwapBytes32 (1);
  Data->data.tpmProperties.tpmProperty[0].property = SwapBytes32 (Property);
  Data->data.tpmProperties.tpmProperty[0].value = SwapBytes32 (mContextHash);
  if (mMalformedCapability == 1) {
    Data->data.tpmProperties.tpmProperty[0].value = SwapBytes32 (0x10000 | mContextHash);
  } else if (mMalformedCapability == 2) {
    Data->data.tpmProperties.count = 0;
  } else if (mMalformedCapability == 3) {
    Data->data.tpmProperties.count = SwapBytes32 (2);
  } else if (mMalformedCapability == 4) {
    Data->data.tpmProperties.tpmProperty[0].property = SwapBytes32 (Property + 1);
  }
  return EFI_SUCCESS;
}

EFI_STATUS EFIAPI
Tpm2HierarchyChangeAuth (TPMI_RH_HIERARCHY_AUTH Handle,
                        TPMS_AUTH_COMMAND *Session, TPM2B_AUTH *Auth)
{
  assert_int_equal (Handle, TPM_RH_PLATFORM);
  assert_null (Session);
  mAuthErased = FALSE;
  mChanges++;
  memcpy (&mSubmitted, Auth, sizeof (*Auth));
  return mChangeStatus;
}

EFI_STATUS EFIAPI
Tpm2RequestUseTpm (VOID)
{
  mRequests++;
  assert_int_equal (mRequests, 1);
  return mRequestStatus;
}

EFI_STATUS EFIAPI
Tpm2HierarchyControl (TPMI_RH_HIERARCHY Handle, TPMS_AUTH_COMMAND *Session,
                     TPMI_RH_HIERARCHY Hierarchy, TPMI_YES_NO State)
{
  assert_int_equal (Handle, TPM_RH_PLATFORM);
  assert_null (Session);
  assert_int_equal (Hierarchy, TPM_RH_PLATFORM);
  assert_int_equal (State, NO);
  mControls++;
  assert_int_equal (mControls, 1);
  return mControlStatus;
}

STATIC int
Reset (void **State)
{
  mAuthSize = 0;
  mRandomize = TRUE;
  mCapabilityStatus = mChangeStatus = mRequestStatus = mControlStatus = EFI_SUCCESS;
  mContextHash = TPM_ALG_SHA256;
  mMalformedCapability = 0;
  mRngCalls = mFailRngCall = mChanges = mRequests = mControls = 0;
  mSeed = NULL;
  mSeedErased = mAuthErased = FALSE;
  memset (&mSubmitted, 0, sizeof (mSubmitted));
  return 0;
}

typedef struct {
  BOOLEAN       Disable;         ///< PcdRandomizePlatformHierarchy is FALSE.
  UINT16        ContextHash;     ///< 0: SHA-256.
  UINTN         Malformed;
  EFI_STATUS    Capability;
  UINTN         FailRngCall;
  EFI_STATUS    Change;
  EFI_STATUS    Request;
  EFI_STATUS    Control;
  EFI_STATUS    Expect;
  UINT16        AuthSize;        ///< The new platformAuth's size; 0: none sent.
} HIERARCHY_ROW;

STATIC CONST HIERARCHY_ROW  mRows[] = {
  // platformAuth is as long as the context-integrity digest, all of it RNG output.
  { .ContextHash = TPM_ALG_SHA1,    .AuthSize = 20 },
  { .ContextHash = TPM_ALG_SHA256,  .AuthSize = 32 },
  { .ContextHash = TPM_ALG_SHA384,  .AuthSize = 48 },
  { .ContextHash = TPM_ALG_SHA512,  .AuthSize = 64 },
  { .ContextHash = TPM_ALG_SM3_256, .AuthSize = 32 },
  // No new authorization without a validated capability...
  { .Capability = EFI_DEVICE_ERROR, .Expect = EFI_DEVICE_ERROR },
  { .Capability = EFI_TIMEOUT,      .Expect = EFI_TIMEOUT      },
  { .Malformed = 1,                 .Expect = EFI_DEVICE_ERROR },
  { .Malformed = 2,                 .Expect = EFI_DEVICE_ERROR },
  { .Malformed = 3,                 .Expect = EFI_DEVICE_ERROR },
  { .Malformed = 4,                 .Expect = EFI_DEVICE_ERROR },
  { .ContextHash = TPM_ALG_NULL,    .Expect = EFI_UNSUPPORTED  },
  // ...or with entropy from a failed RNG call, even after partial output.
  { .FailRngCall = 1,               .Expect = EFI_NOT_READY    },
  { .FailRngCall = 2,               .Expect = EFI_NOT_READY    },
  // The TPM's refusal is returned.
  { .Change = EFI_ACCESS_DENIED,    .Expect = EFI_ACCESS_DENIED, .AuthSize = 32 },
  // Without randomization the hierarchy is disabled, and failures returned.
  { .Disable = TRUE },
  { .Disable = TRUE, .Control = EFI_DEVICE_ERROR, .Expect = EFI_DEVICE_ERROR },
  { .Disable = TRUE, .Request = EFI_NOT_FOUND,    .Expect = EFI_NOT_FOUND    },
};

STATIC VOID
Configure (void **State)
{
  CONST HIERARCHY_ROW *Row = *State;
  UINTN               Byte;

  mRandomize           = !Row->Disable;
  mContextHash         = (Row->ContextHash != 0) ? Row->ContextHash : TPM_ALG_SHA256;
  mMalformedCapability = Row->Malformed;
  mCapabilityStatus    = Row->Capability;
  mFailRngCall         = Row->FailRngCall;
  mChangeStatus        = Row->Change;
  mRequestStatus       = Row->Request;
  mControlStatus       = Row->Control;
  assert_int_equal (ConfigureTpmPlatformHierarchy (), Row->Expect);
  assert_int_equal (mChanges, Row->AuthSize != 0);
  assert_int_equal (mSubmitted.size, Row->AuthSize);
  for (Byte = 0; Byte < Row->AuthSize; Byte++) {
    assert_int_equal (mSubmitted.buffer[Byte], Byte + 16);
  }

  if (Row->Disable) {
    assert_int_equal (mRngCalls, 0);
    assert_int_equal (mControls, !EFI_ERROR (Row->Request));
    return;
  }

  // No RNG before the size is known; every authorization copy and seed erased.
  assert_int_equal (mRngCalls != 0, Row->AuthSize != 0 || Row->FailRngCall != 0);
  assert_true (mAuthErased);
  assert_int_equal (mSeedErased, mRngCalls != 0);
  assert_int_equal (mControls, 0);
}

/** Only a validated context-hash answer is cached. **/
STATIC VOID
CapabilityRetry (void **State)
{
  UINT16 Size;

  mCapabilityStatus = EFI_DEVICE_ERROR;
  assert_int_equal (GetAuthSize (&Size), EFI_DEVICE_ERROR);
  mCapabilityStatus = EFI_SUCCESS;
  assert_int_equal (GetAuthSize (&Size), EFI_SUCCESS);
  assert_int_equal (Size, 32);
}

int main (void)
{
  STATIC HOST_TESTS Tests;

  HOST_ROWS (&Tests, Configure, Reset, mRows);
  HOST_TEST (&Tests, CapabilityRetry, Reset);
  return HOST_RUN (&Tests);
}
