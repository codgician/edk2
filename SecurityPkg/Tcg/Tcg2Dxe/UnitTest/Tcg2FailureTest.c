#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include "TestAdapter.h"

typedef enum {
  ExtendError, HashError, LogFull, LogTruncated, FinalLogFull, MeasurementFaults
} MEASUREMENT_FAULT;

// What each fault returns to the caller, and revokes with.
static const EFI_STATUS FaultStatus[MeasurementFaults] = {
  [ExtendError] = EFI_DEVICE_ERROR, [HashError] = EFI_OUT_OF_RESOURCES, [LogFull] = EFI_VOLUME_FULL,
  [LogTruncated] = EFI_VOLUME_FULL, [FinalLogFull] = EFI_VOLUME_FULL
};

// The production capability before DriverEntry fills it in.
static EFI_TCG2_BOOT_SERVICE_CAPABILITY InitialCap;

/** Inject one measurement fault, measure, and return the caller's status. **/
static EFI_STATUS
MeasureWithFault (
  MEASUREMENT_FAULT Fault
  )
{
  switch (Fault) {
    case ExtendError:
      InjectStatus = EFI_DEVICE_ERROR;
      return Measure (EFI_TCG2_EXTEND_ONLY, EV_EFI_BOOT_SERVICES_APPLICATION);
    case HashError:
      InjectStatus = EFI_OUT_OF_RESOURCES;
      return Measure (EFI_TCG2_EXTEND_ONLY, EV_EFI_BOOT_SERVICES_APPLICATION);
    case LogFull:
      mTcgDxeData.EventLogAreaStruct[1].Laml = 0;
      return Measure (0, EV_EFI_BOOT_SERVICES_APPLICATION);
    case LogTruncated:
      mTcgDxeData.EventLogAreaStruct[1].EventLogTruncated = TRUE;
      return Measure (0, EV_NO_ACTION);
    default:
      mTcgDxeData.GetEventLogCalled[1]            = TRUE;
      mTcgDxeData.FinalEventsTable[1]             = &FinalTable;
      mTcgDxeData.FinalEventLogAreaStruct[1].Laml = 0;
      return Measure (0, EV_EFI_BOOT_SERVICES_APPLICATION);
  }
}

/** A revoked TPM gets no more I/O: the Submit and Shutdown stubs abort. **/
static void
AssertNoTpmIo (
  void
  )
{
  UINT8 Command[10] = { 0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x7c };
  UINT8 Response[64];
  UINTN Hashes  = HashCalls;
  UINTN Queries = PcrQueries;

  InjectStatus = EFI_SUCCESS;
  assert_int_equal (Measure (0, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_DEVICE_ERROR);
  assert_int_equal (Measure (PE_COFF_IMAGE, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_DEVICE_ERROR);
  assert_int_equal (Tcg2SubmitCommand (&mTcg2Protocol, sizeof (Command), Command, sizeof (Response), Response),
                    EFI_DEVICE_ERROR);
  ShutdownTpmOnReset (EfiResetCold, EFI_SUCCESS, 0, NULL);
  OnExitBootServices (NULL, NULL);
  OnExitBootServicesFailed (NULL, NULL);
  assert_int_equal (HashCalls, Hashes);
  assert_int_equal (PcrQueries, Queries);
}

// Every measurement fault revokes once; the TPM then reads absent.
static void
MeasurementFaultsRevoke (
  void **State
  )
{
  for (MEASUREMENT_FAULT Fault = 0; Fault < MeasurementFaults; ++Fault) {
    ResetFixture ();
    // Tcg2Dxe reports its own revocation without the platform's signal.
    RevokedNotify = NULL;
    assert_int_equal (MeasureWithFault (Fault), FaultStatus[Fault]);
    assert_int_equal (RevokeCalls, 1);
    assert_int_equal (RevokedWith, FaultStatus[Fault]);
    AssertDecision ("TPM Tcg2Dxe:", "continuing");
    AssertAbsent (EFI_SUCCESS);
    AssertNoTpmIo ();
    assert_int_equal (RevokeCalls, 1);
  }
}

// A PE image that fails validation is malformed, not a TPM fault: the caller
// gets EFI_UNSUPPORTED to deny it, and the TPM stays present.
static void
MalformedPeImageNotRevoked (
  void **State
  )
{
  ResetFixture ();
  InjectStatus = EFI_UNSUPPORTED;
  assert_int_equal (Measure (PE_COFF_IMAGE, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_UNSUPPORTED);
  assert_int_equal (RevokeCalls, 0);
  // No fault, so no revocation decision.
  assert_int_equal (SerialLength, 0);
  assert_true (mTcgDxeData.BsCap.TPMPresentFlag);
  assert_int_equal (mTcgDxeData.BsCap.ActivePcrBanks, EFI_TCG2_BOOT_HASH_ALG_SHA256);
  InjectStatus = EFI_SUCCESS;
  assert_int_equal (Measure (0, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_SUCCESS);
  assert_int_equal (RevokeCalls, 0);
}

typedef struct {
  BOOLEAN          PeiError;
  EFI_STATUS       Manufacture, MaxSize, Capability;
  UINTN            BadSelection;
  BOOLEAN          NoBanks;
  UINTN            FailPage;
  EFI_STATUS       Table;
  BOOLEAN          FailPublish;
  EFI_EVENT_NOTIFY FailNotify;
  // The status revoked with, and GetEventLog's TCG 2 status afterwards.
  EFI_STATUS       Revoked, Log;
} SETUP_FAULT;

static const SETUP_FAULT SetupFaults[] = {
  { .PeiError = TRUE, .Revoked = EFI_DEVICE_ERROR, .Log = EFI_INVALID_PARAMETER },
  { .Manufacture = EFI_DEVICE_ERROR, .Revoked = EFI_DEVICE_ERROR, .Log = EFI_INVALID_PARAMETER },
  { .MaxSize = EFI_DEVICE_ERROR, .Revoked = EFI_DEVICE_ERROR, .Log = EFI_INVALID_PARAMETER },
  { .Capability = EFI_DEVICE_ERROR, .Revoked = EFI_DEVICE_ERROR, .Log = EFI_INVALID_PARAMETER },
  // An unknown algorithm, then a bank with only part of PCRs 0-7 allocated.
  { .BadSelection = 1, .Revoked = EFI_COMPROMISED_DATA, .Log = EFI_INVALID_PARAMETER },
  { .BadSelection = 2, .Revoked = EFI_COMPROMISED_DATA, .Log = EFI_INVALID_PARAMETER },
  { .NoBanks = TRUE, .Revoked = EFI_NOT_FOUND, .Log = EFI_INVALID_PARAMETER },
  { .FailPage = 1, .Revoked = EFI_OUT_OF_RESOURCES, .Log = EFI_SUCCESS },
  { .FailPage = 2, .Revoked = EFI_OUT_OF_RESOURCES, .Log = EFI_SUCCESS },
  { .Table = EFI_OUT_OF_RESOURCES, .Revoked = EFI_OUT_OF_RESOURCES, .Log = EFI_SUCCESS },
  { .FailPublish = TRUE, .Revoked = EFI_OUT_OF_RESOURCES, .Log = EFI_SUCCESS },
  { .FailNotify = OnReadyToBoot, .Revoked = EFI_OUT_OF_RESOURCES, .Log = EFI_SUCCESS },
  { .FailNotify = OnExitBootServices, .Revoked = EFI_OUT_OF_RESOURCES, .Log = EFI_SUCCESS },
  { .FailNotify = OnExitBootServicesFailed, .Revoked = EFI_OUT_OF_RESOURCES, .Log = EFI_SUCCESS },
  { .FailNotify = MeasureSecureBootPolicy, .Revoked = EFI_OUT_OF_RESOURCES, .Log = EFI_SUCCESS },
  { .FailNotify = OnResetNotificationInstall, .Revoked = EFI_OUT_OF_RESOURCES, .Log = EFI_SUCCESS },
  { .FailNotify = Tcg2OnRevoked, .Revoked = EFI_OUT_OF_RESOURCES, .Log = EFI_SUCCESS },
};

// Every setup fault after detection revokes once and publishes an absent TPM.
static void
SetupFaultsRevoke (
  void **State
  )
{
  for (UINTN Index = 0; Index < ARRAY_SIZE (SetupFaults); ++Index) {
    CONST SETUP_FAULT *Row = &SetupFaults[Index];

    ResetFixture ();
    mTcgDxeData.BsCap = InitialCap;
    RevokedNotify     = NULL;
    AllowInit         = TRUE;
    PeiError          = Row->PeiError;
    ManufactureStatus = Row->Manufacture;
    MaxSizeStatus     = Row->MaxSize;
    CapabilityStatus  = Row->Capability;
    BadSelection      = Row->BadSelection;
    ActualBanks       = Row->NoBanks ? 0 : ActualBanks;
    FailPage          = Row->FailPage;
    TableStatus       = Row->Table;
    FailPublish       = Row->FailPublish;
    FailNotify        = Row->FailNotify;
    gEfiTpmDeviceInstanceTpm20DtpmGuid.Data1 = 1;
    assert_int_equal (DriverEntry (NULL, NULL), EFI_SUCCESS);
    assert_int_equal (RevokeCalls, 1);
    assert_int_equal (RevokedWith, Row->Revoked);
    AssertDecision ("TPM Tcg2Dxe:", "continuing");
    assert_int_equal (ProtocolPublished, !FailPublish);
    // The listener is recorded only if it registered, before the failure.
    assert_ptr_equal (RevokedNotify, FailPublish ? Tcg2OnRevoked : NULL);
    AllowInit = FALSE;
    AssertAbsent (Row->Log);
    AssertNoTpmIo ();
    assert_int_equal (HashCalls, 0);
    assert_int_equal (RevokeCalls, 1);
  }
}

// A healthy start listens for revocation by other modules.
static void
ExternalRevocationReportsAbsent (
  void **State
  )
{
  EFI_TCG2_BOOT_SERVICE_CAPABILITY Cap = { .Size = sizeof (Cap) };

  ResetFixture ();
  RevokedNotify = NULL;
  AllowInit = TRUE;
  gEfiTpmDeviceInstanceTpm20DtpmGuid.Data1 = 1;
  assert_int_equal (DriverEntry (NULL, NULL), EFI_SUCCESS);
  AllowInit = FALSE;
  assert_int_equal (RevokeCalls, 0);
  assert_true (ProtocolPublished);
  assert_int_equal (Tcg2GetCapability (&mTcg2Protocol, &Cap), EFI_SUCCESS);
  assert_true (Cap.TPMPresentFlag);
  assert_int_equal (Cap.ActivePcrBanks, ActualBanks);
  // Registered in the revoked event group, at TPL_NOTIFY.
  assert_ptr_equal (RevokedNotify, Tcg2OnRevoked);
  assert_int_equal (RevokedTpl, TPL_NOTIFY);
  RevokedNotify (NULL, NULL);
  AssertAbsent (EFI_SUCCESS);
  AssertNoTpmIo ();
  assert_int_equal (RevokeCalls, 0);
}

// A refused revocation stops at every site and never reports the TPM absent.
static void
RevokeRefusedStops (
  void **State
  )
{
  static const EFI_STATUS Refusals[] = { EFI_NOT_FOUND, EFI_UNSUPPORTED, EFI_DEVICE_ERROR };

  for (UINTN Refusal = 0; Refusal < ARRAY_SIZE (Refusals); ++Refusal) {
    for (UINTN Site = 0; Site < 2; ++Site) {
      ResetFixture ();
      RevokeMissing = Refusals[Refusal] == EFI_NOT_FOUND;
      RevokeStatus  = Refusals[Refusal];
      ExpectStop    = TRUE;
      if (setjmp (Stop) == 0) {
        if (Site == 0) {
          MeasureWithFault (ExtendError);
        } else {
          AllowInit = TRUE;
          CapabilityStatus = EFI_DEVICE_ERROR;
          gEfiTpmDeviceInstanceTpm20DtpmGuid.Data1 = 1;
          DriverEntry (NULL, NULL);
        }
        fail_msg ("Refused revocation released control");
      }
      assert_int_equal (RevokeCalls, RevokeMissing ? 0 : 1);
      assert_true (mTcgDxeData.BsCap.TPMPresentFlag);
      AssertDecision ("TPM Tcg2Dxe:", "stopping");
    }
  }
}

static void
InitAbsence (
  void **State
  )
{
  ResetFixture ();
  AllowInit                                = TRUE;
  RequestStatus                            = EFI_NOT_FOUND;
  gEfiTpmDeviceInstanceTpm20DtpmGuid.Data1 = 1;
  assert_int_equal (DriverEntry (NULL, NULL), EFI_NOT_FOUND);
  assert_int_equal (RevokeCalls, 0);
  assert_false (ProtocolPublished);
}

static void
HeaderOverflow (
  void **State
  )
{
  EFI_TCG2_EVENT    Event;
  EFI_TCG2_PROTOCOL This;
  ResetFixture ();
  ZeroMem (&Event, sizeof(Event));
  Event.Size                 = sizeof(Event);
  Event.Header.HeaderSize    = MAX_UINT32;
  Event.Header.HeaderVersion = EFI_TCG2_EVENT_HEADER_VERSION;
  Event.Header.EventType     = EV_EFI_ACTION;
  assert_int_equal (Tcg2HashLogExtendEvent (&This, EFI_TCG2_EXTEND_ONLY, (UINTN)&Event, sizeof(Event), &Event), EFI_INVALID_PARAMETER);
  assert_int_equal (HashCalls, 0);
  assert_int_equal (RevokeCalls, 0);
}

static void
ConsoleDecisionVisible (
  void **State
  )
{
  EFI_SYSTEM_TABLE Table = { 0 };
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL Output = { 0 };

  ResetFixture ();
  Table.ConOut = &Output;
  gST = &Table;
  assert_true (EFI_ERROR (MeasureWithFault (ExtendError)));
  assert_string_equal (ConsoleOutput, SerialOutput);
  assert_int_not_equal (ConsoleOutput[0], 0);
  gST = NULL;
}

static void
FinalMeasurementSerialOnly (
  void **State
  )
{
  EFI_SYSTEM_TABLE Table = { 0 };
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL Output = { 0 };

  // Once ExitBootServices is called, whether or not it succeeds, a failed
  // final measurement still revokes and reports, but console output would
  // allocate pool and change the OS's memory map.
  for (UINTN Exit = 0; Exit < 2; ++Exit) {
    ResetFixture ();
    Table.ConOut = &Output;
    gST = &Table;
    InjectStatus = EFI_DEVICE_ERROR;
    (Exit == 0 ? OnExitBootServices : OnExitBootServicesFailed) (NULL, NULL);
    assert_int_equal (RevokeCalls, 1);
    AssertAbsent (EFI_SUCCESS);
    AssertDecision ("TPM Tcg2Dxe:", "continuing");
    assert_string_equal (ConsoleOutput, "");
    gST = NULL;
  }
}

int
main (
  void
  )
{
  const struct CMUnitTest Tests[] = {
    cmocka_unit_test (MeasurementFaultsRevoke), cmocka_unit_test (MalformedPeImageNotRevoked),
    cmocka_unit_test (SetupFaultsRevoke),
    cmocka_unit_test (ExternalRevocationReportsAbsent), cmocka_unit_test (RevokeRefusedStops),
    cmocka_unit_test (InitAbsence), cmocka_unit_test (HeaderOverflow),
    cmocka_unit_test (ConsoleDecisionVisible), cmocka_unit_test (FinalMeasurementSerialOnly)
  };
  InitialCap = mTcgDxeData.BsCap;
  return cmocka_run_group_tests (Tests, NULL, NULL);
}
