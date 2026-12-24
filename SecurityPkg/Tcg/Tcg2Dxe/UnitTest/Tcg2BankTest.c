/** @file
  Tcg2Dxe with the real HashLib router, Tpm2CommandLib and DxeTpm2MeasureBootLib
  against a fake TPM that, like a real one, rejects a PCR_Extend naming a hash
  it does not implement. Constant PCDs are in CMakeLists.txt.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <setjmp.h>
#include <cmocka.h>

static UINT32  mHashMask, mHashBitmap;
#define _PCD_GET_MODE_32_PcdTpm2HashMask                  mHashMask
#define _PCD_SET_MODE_32_S_PcdTpm2HashMask(V)             (mHashMask = (V), RETURN_SUCCESS)
#define _PCD_GET_MODE_32_PcdTcg2HashAlgorithmBitmap       mHashBitmap
#define _PCD_SET_MODE_32_S_PcdTcg2HashAlgorithmBitmap(V)  (mHashBitmap = (V), RETURN_SUCCESS)
#define _PCD_GET_MODE_PTR_PcdTpmInstanceGuid              (&gEfiTpmDeviceInstanceTpm20DtpmGuid)
#define _PCD_SET_MODE_32_S_PcdTpm2AcpiTableLaml(V)        RETURN_SUCCESS
#define _PCD_SET_MODE_64_S_PcdTpm2AcpiTableLasa(V)        RETURN_SUCCESS

#include <Protocol/Tpm2Transport.h>
#include "../Tcg2Dxe.c"
#include "../MeasureBootPeCoff.c"
#include "../../../Library/HashLibBaseCryptoRouter/HashLibBaseCryptoRouterDxe.c"
#include "../../../Library/HashLibBaseCryptoRouter/HashLibBaseCryptoRouterCommon.c"
#include "../../../Library/Tpm2CommandLib/Tpm2Capability.c"
#include "../../../Library/Tpm2CommandLib/Tpm2Integrity.c"
#include "../../../Library/Tpm2CommandLib/Tpm2Help.c"
#include "../../../Library/DxeTpm2MeasureBootLib/DxeTpm2MeasureBootLib.c"

EFI_GUID  gEdkiiTpm2TransportProtocolGuid, gEfiTpmDeviceInstanceNoneGuid = { 1 }, gEfiTpmDeviceInstanceTpm12Guid = { 2 };
EFI_GUID  gEfiTpmDeviceInstanceTpm20DtpmGuid = { 3 }, gEfiEventExitBootServicesGuid, gEfiGlobalVariableGuid;
EFI_GUID  gEfiImageSecurityDatabaseGuid, gEfiTcg2FinalEventsTableGuid, gEfiTcg2ProtocolGuid;
EFI_GUID  gEventExitBootServicesFailedGuid, gTcgEvent2EntryHobGuid, gTcgEventEntryHobGuid;
EFI_BOOT_SERVICES  *gBS;

VOID * EFIAPI GetHobList (VOID) { return NULL; }
VOID * EFIAPI GetFirstGuidHob (CONST EFI_GUID *Guid) { return NULL; }
VOID * EFIAPI GetNextGuidHob (CONST EFI_GUID *Guid, CONST VOID *Start) { return NULL; }
BOOLEAN EFIAPI ReportProgressCodeEnabled (VOID) { return FALSE; }
BOOLEAN EFIAPI ReportErrorCodeEnabled (VOID) { return FALSE; }
BOOLEAN EFIAPI ReportDebugCodeEnabled (VOID) { return FALSE; }
UINTN EFIAPI GetDevicePathSize (CONST EFI_DEVICE_PATH_PROTOCOL *Path) { return sizeof (*Path); }
EFI_STATUS EFIAPI EfiCreateEventReadyToBootEx (EFI_TPL T, EFI_EVENT_NOTIFY N, VOID *C, EFI_EVENT *E) { return EFI_SUCCESS; }
EFI_EVENT EFIAPI EfiCreateProtocolNotifyEvent (EFI_GUID *G, EFI_TPL T, EFI_EVENT_NOTIFY N, VOID *C, VOID **R) { return &mHashMask; }
EFI_STATUS EFIAPI Tpm2RequestUseTpm (VOID) { return EFI_SUCCESS; }
// Reached only by paths these tests do not take.
UINT32 EFIAPI Tcg2PhysicalPresenceLibSubmitRequestToPreOSFunction (UINT32 R, UINT32 P) { fail (); }
UINT32 EFIAPI Tcg2PhysicalPresenceLibReturnOperationResponseToOsFunction (UINT32 *O, UINT32 *R) { fail (); }
EFI_STATUS EFIAPI Tpm2NvExtend (TPMI_RH_NV_AUTH A, TPMI_RH_NV_INDEX I, TPMS_AUTH_COMMAND *S, TPM2B_MAX_BUFFER *D) { fail (); }

// Fake TPM: implements the TA's hashes, has mActiveAlgs allocated (HASH_ALG_* masks).
static UINT32  mTpmAlgs = HASH_ALG_SHA1 | HASH_ALG_SHA256 | HASH_ALG_SHA384, mActiveAlgs, mExtendMask, mRevokes, mBroken;

static UINT8 *Put (UINT8 *P, UINT32 V, UINTN Size) { while (Size-- > 0) { *P++ = (UINT8)(V >> (8 * Size)); } return P; }

EFI_STATUS EFIAPI
Tpm2SubmitCommand (UINT32 InSize, UINT8 *In, UINT32 *OutSize, UINT8 *Out)
{
  static CONST TPM_ALG_ID  Algs[] = { TPM_ALG_SHA1, TPM_ALG_SHA256, TPM_ALG_SHA384, TPM_ALG_SHA512 };
  UINT32                   Cc, Rc, Count, Mask, Index;
  UINT8                    *P, *Q;

  Cc = SwapBytes32 (ReadUnaligned32 ((UINT32 *)(In + 6)));
  Rc = TPM_RC_SUCCESS;
  P  = Out + sizeof (TPM2_RESPONSE_HEADER);
  if ((Cc == TPM_CC_GetCapability) && (In[13] == TPM_CAP_PCRS)) {
    P = Put (Put (Put (P, 0, 1), TPM_CAP_PCRS, 4), (UINT32)__builtin_popcount (mTpmAlgs), 4);
    for (Index = 0; Index < ARRAY_SIZE (Algs); Index++) {
      if ((mTpmAlgs & GetHashMaskFromAlgo (Algs[Index])) != 0) {
        Mask = (mActiveAlgs & GetHashMaskFromAlgo (Algs[Index])) != 0 ? 0xFFFFFF : 0;
        P    = Put (Put (Put (P, Algs[Index], 2), 3, 1), Mask, 3);
      }
    }
  } else if (Cc == TPM_CC_GetCapability) {   // a TPM property: answer 0x1000
    P = Put (Put (Put (Put (Put (P, 0, 1), TPM_CAP_TPM_PROPERTIES, 4), 1, 4), SwapBytes32 (ReadUnaligned32 ((UINT32 *)(In + 14))), 4), 0x1000, 4);
  } else if (Cc == TPM_CC_PCR_Extend) {
    Q     = In + 14;
    Q    += 4 + SwapBytes32 (ReadUnaligned32 ((UINT32 *)Q));
    Count = SwapBytes32 (ReadUnaligned32 ((UINT32 *)Q));
    Q    += 4;
    for (Mask = 0, Index = 0; Index < Count && Rc == TPM_RC_SUCCESS; Index++) {
      Mask |= GetHashMaskFromAlgo (SwapBytes16 (ReadUnaligned16 ((UINT16 *)Q)));
      Rc    = (mTpmAlgs & Mask) != Mask ? TPM_RC_HASH : TPM_RC_SUCCESS;
      Q    += 2 + GetHashSizeFromAlgo (SwapBytes16 (ReadUnaligned16 ((UINT16 *)Q)));
    }

    Rc          = mBroken ? TPM_RC_FAILURE : Rc;
    mExtendMask = (Rc == TPM_RC_SUCCESS) ? Mask : mExtendMask;
  }

  Put (Put (Put (Out, TPM_ST_NO_SESSIONS, 2), (UINT32)(P - Out), 4), Rc, 4);
  *OutSize = (UINT32)(P - Out);
  return EFI_SUCCESS;
}

static VOID EFIAPI FakeRevoke (EDKII_TPM2_TRANSPORT_PROTOCOL *This, CONST CHAR8 *Reason) { mRevokes++; }
static EDKII_TPM2_TRANSPORT_PROTOCOL  mTransport = { NULL, FakeRevoke, NULL };

// Fake hash instances: the digest is all zero, named by the algorithm.
#define FAKE_INIT(Alg)  static EFI_STATUS EFIAPI Init##Alg (HASH_HANDLE *H) { *H = TPM_ALG_##Alg; return EFI_SUCCESS; }
FAKE_INIT (SHA1) FAKE_INIT (SHA256) FAKE_INIT (SHA384) FAKE_INIT (SHA512)
static EFI_STATUS EFIAPI FakeUpdate (HASH_HANDLE H, VOID *Data, UINTN Size) { return EFI_SUCCESS; }
static EFI_STATUS EFIAPI FakeFinal (HASH_HANDLE H, TPML_DIGEST_VALUES *D) {
  ZeroMem (D, sizeof (*D)); D->count = 1; D->digests[0].hashAlg = (TPMI_ALG_HASH)H; return EFI_SUCCESS;
}

static HASH_INTERFACE  mInstances[] = {
  { HASH_ALGORITHM_SHA1_GUID,   InitSHA1,   FakeUpdate, FakeFinal },
  { HASH_ALGORITHM_SHA256_GUID, InitSHA256, FakeUpdate, FakeFinal },
  { HASH_ALGORITHM_SHA384_GUID, InitSHA384, FakeUpdate, FakeFinal },
  { HASH_ALGORITHM_SHA512_GUID, InitSHA512, FakeUpdate, FakeFinal },
};

// Boot services: the event log pages, the transport and no-ops.
static UINT8  mPages[4][EFI_PAGE_SIZE];
static UINTN  mPagesUsed;
static EFI_STATUS EFIAPI FakeAllocatePages (EFI_ALLOCATE_TYPE T, EFI_MEMORY_TYPE M, UINTN Pages, EFI_PHYSICAL_ADDRESS *Address) {
  assert_true (Pages == 1 && mPagesUsed < ARRAY_SIZE (mPages)); *Address = (UINTN)mPages[mPagesUsed++]; return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI FakeLocateProtocol (EFI_GUID *Guid, VOID *Registration, VOID **Interface) {
  *Interface = &mTransport; return Guid == &gEdkiiTpm2TransportProtocolGuid ? EFI_SUCCESS : EFI_NOT_FOUND;
}
static EFI_STATUS EFIAPI FakeCreateEventEx (UINT32 T, EFI_TPL P, EFI_EVENT_NOTIFY N, CONST VOID *C, CONST EFI_GUID *G, EFI_EVENT *E) { return EFI_SUCCESS; }
static EFI_STATUS EFIAPI FakeInstallTable (EFI_GUID *Guid, VOID *Table) { return EFI_SUCCESS; }
static EFI_STATUS EFIAPI FakeInstallProtocols (EFI_HANDLE *Handle, ...) { return EFI_SUCCESS; }
static EFI_TPL EFIAPI FakeRaiseTpl (EFI_TPL Tpl) { return TPL_APPLICATION; }
static VOID EFIAPI FakeRestoreTpl (EFI_TPL Tpl) {}
static EFI_BOOT_SERVICES  mBootServices = {
  .AllocatePages = FakeAllocatePages, .LocateProtocol = FakeLocateProtocol, .RaiseTPL = FakeRaiseTpl,
  .RestoreTPL    = FakeRestoreTpl, .CreateEventEx = FakeCreateEventEx, .InstallConfigurationTable = FakeInstallTable,
  .InstallMultipleProtocolInterfaces = FakeInstallProtocols,
};

static TCG_DXE_DATA  mInitialData;

// Run Tcg2Dxe.s entry point with the hash instances in Linked (bit N: mInstances[N]).
static VOID
Boot (UINT32 ActiveAlgs, UINT32 Linked)
{
  UINTN  Index;

  mTcgDxeData         = mInitialData;
  mActiveAlgs         = ActiveAlgs;
  mHashMask           = 0x1F;          // the DEC default
  mHashInterfaceCount = mPagesUsed = mRevokes = mExtendMask = 0;
  mBroken             = FALSE;
  HashLibBaseCryptoRouterDxeConstructor (NULL, NULL);
  for (Index = 0; Index < ARRAY_SIZE (mInstances); Index++) {
    if ((Linked & (1u << Index)) != 0) {
      RegisterHashInterfaceLib (&mInstances[Index]);
    }
  }

  assert_int_equal (DriverEntry (NULL, NULL), EFI_SUCCESS);
}

static EFI_STATUS
Measure (VOID)
{
  struct { EFI_TCG2_EVENT Event; UINT8 Data[4]; } Event = {
    { sizeof (Event), { sizeof (EFI_TCG2_EVENT_HEADER), EFI_TCG2_EVENT_HEADER_VERSION, 0, EV_POST_CODE } }
  };
  return Tcg2HashLogExtendEvent (&mTcg2Protocol, 0, (UINTN)&Event, sizeof (Event), &Event.Event);
}

static VOID
ShaOneInactive (VOID **State)
{
  Boot (HASH_ALG_SHA256 | HASH_ALG_SHA384, 0x7);
  assert_int_equal (Measure (), EFI_SUCCESS);
  assert_int_equal (mExtendMask, HASH_ALG_SHA256 | HASH_ALG_SHA384);
}

// Step 1b: SHA-512 linked, the TA lacks it.
static VOID
LinkedHashTpmLacks (VOID **State)
{
  Boot (HASH_ALG_SHA256, 0xF);
  assert_int_equal (Measure (), EFI_SUCCESS);
  assert_int_equal (mExtendMask, HASH_ALG_SHA256);
}

static VOID
ActiveBankWithoutInstance (VOID **State)
{
  Boot (HASH_ALG_SHA256 | HASH_ALG_SHA384, 0x3);
  assert_false (mTcgDxeData.BsCap.TPMPresentFlag);
  assert_int_equal (mTcgDxeData.BsCap.ActivePcrBanks, 0);
  assert_int_equal (mRevokes, 1);
  assert_int_equal (Measure (), EFI_DEVICE_ERROR);
  assert_int_equal (mExtendMask, 0);
}

static VOID
FailedExtendLoadsImage (VOID **State)
{
  MEASURE_BOOT_PROTOCOLS    Protocols = { &mTcg2Protocol, NULL };
  EFI_DEVICE_PATH_PROTOCOL  End       = { END_DEVICE_PATH_TYPE, END_ENTIRE_DEVICE_PATH_SUBTYPE, { 4, 0 } };
  static UINT8              Image[64 * 1024], Bad[4096];
  FILE                      *File;
  UINTN                     Size;

  File = fopen (TEST_IMAGE, "rb");
  assert_non_null (File);
  Size = fread (Image, 1, sizeof (Image), File);
  fclose (File);

  Boot (HASH_ALG_SHA256, 0x7);
  mBroken = TRUE;
  assert_int_equal (Tcg2MeasurePeImage (&Protocols, (UINTN)Bad, sizeof (Bad), 0, EFI_IMAGE_SUBSYSTEM_EFI_APPLICATION, &End), EFI_UNSUPPORTED);
  assert_int_equal (mRevokes, 0);
  assert_int_equal (Tcg2MeasurePeImage (&Protocols, (UINTN)Image, Size, 0, EFI_IMAGE_SUBSYSTEM_EFI_APPLICATION, &End), EFI_SUCCESS);
  assert_false (mTcgDxeData.BsCap.TPMPresentFlag);
  assert_int_equal (mTcgDxeData.BsCap.ActivePcrBanks, 0);
  assert_int_equal (Tcg2MeasurePeImage (&Protocols, (UINTN)Image, Size, 0, EFI_IMAGE_SUBSYSTEM_EFI_APPLICATION, &End), EFI_SUCCESS);
  assert_int_equal (mRevokes, 1);
}

int
main (VOID)
{
  const struct CMUnitTest  Tests[] = {
    cmocka_unit_test (ShaOneInactive),
    cmocka_unit_test (LinkedHashTpmLacks),
    cmocka_unit_test (ActiveBankWithoutInstance),
    cmocka_unit_test (FailedExtendLoadsImage),
  };

  gBS          = &mBootServices;
  mInitialData = mTcgDxeData;
  return cmocka_run_group_tests (Tests, NULL, NULL);
}
