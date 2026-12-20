#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include "TestAdapter.h"

static void
ExtendError (
  void **State
  )
{
  ResetFixture ();
  InjectStatus = EFI_DEVICE_ERROR;
  assert_int_equal (Measure (EFI_TCG2_EXTEND_ONLY, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_DEVICE_ERROR);
  assert_int_equal (CapCalls, 8);
  assert_true (mTcgDxeData.BsCap.TPMPresentFlag);
  InjectStatus = EFI_SUCCESS;
  assert_int_equal (Measure (EFI_TCG2_EXTEND_ONLY, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_DEVICE_ERROR);
  assert_int_equal (CapCalls, 8);
  assert_int_equal (HashCalls, 1);
}
static void
HashError (
  void **State
  )
{
  ResetFixture ();
  InjectStatus = EFI_OUT_OF_RESOURCES;
  assert_int_equal (Measure (EFI_TCG2_EXTEND_ONLY, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_OUT_OF_RESOURCES);
  assert_int_equal (CapCalls, 8);
  assert_true (mTcgDxeData.BsCap.TPMPresentFlag);
}
static void
PeError (
  void **State
  )
{
  ResetFixture ();
  InjectStatus = EFI_UNSUPPORTED;
  assert_int_equal (Measure (PE_COFF_IMAGE, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_UNSUPPORTED);
  assert_int_equal (CapCalls, 8);
}
static void
LogFull (
  void **State
  )
{
  ResetFixture ();
  mTcgDxeData.EventLogAreaStruct[1].Laml = 0;
  assert_int_equal (Measure (0, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_VOLUME_FULL);
  assert_int_equal (CapCalls, 8);
}
static void
LogTruncated (
  void **State
  )
{
  ResetFixture ();
  mTcgDxeData.EventLogAreaStruct[1].EventLogTruncated = TRUE;
  assert_int_equal (Measure (0, EV_NO_ACTION), EFI_VOLUME_FULL);
  assert_int_equal (CapCalls, 8);
}
static void
FinalFull (
  void **State
  )
{
  ResetFixture ();
  mTcgDxeData.GetEventLogCalled[1]            = TRUE;
  mTcgDxeData.FinalEventsTable[1]             = &FinalTable;
  mTcgDxeData.FinalEventLogAreaStruct[1].Laml = 0;
  assert_int_equal (Measure (0, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_VOLUME_FULL);
  assert_int_equal (CapCalls, 8);
}
static void
CapFailure (
  void **State
  )
{
  ResetFixture ();
  InjectStatus = EFI_DEVICE_ERROR;
  FailCap      = 3;
  ExpectStop   = TRUE;
  if (setjmp (Stop) == 0) {
    Measure (EFI_TCG2_EXTEND_ONLY, EV_EFI_BOOT_SERVICES_APPLICATION);
    fail_msg ("Unproven PCR cap returned to caller");
  }
  assert_int_equal (CapCalls, 3);
  assert_int_equal (RevokeCalls, 1);
}

// A platform that cannot revoke (any error) keeps the stop at every site.
static void
RevokeRefusedStops (
  void **State
  )
{
  static const EFI_STATUS Refusals[] = { EFI_UNSUPPORTED, EFI_DEVICE_ERROR, EFI_NOT_FOUND };

  for (UINTN Refusal = 0; Refusal < ARRAY_SIZE (Refusals); ++Refusal) {
    for (UINTN Site = 0; Site < 2; ++Site) {
      ResetFixture ();
      RevokeStatus = Refusals[Refusal];
      InjectStatus = EFI_DEVICE_ERROR;
      if (Site == 0) {
        CapabilityStatus = EFI_DEVICE_ERROR;
      } else {
        FailCap = 5;
      }
      ExpectStop = TRUE;
      if (setjmp (Stop) == 0) {
        Measure (EFI_TCG2_EXTEND_ONLY, EV_EFI_BOOT_SERVICES_APPLICATION);
        fail_msg ("Refused revocation released control");
      }
      assert_int_equal (RevokeCalls, 1);
      assert_false (mTcgDxeData.Revoked);
    }
  }
}

// After a revocation Tcg2Dxe continues capped-degraded and submits nothing.
static void
RevokedCapFailures (
  void **State
  )
{
  EFI_TCG2_BOOT_SERVICE_CAPABILITY Cap;
  UINT8                            Command[10] = { 0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x7c };
  UINT8                            Response[64];
  UINTN                            Caps, Queries;

  for (UINTN Site = 0; Site < 4; ++Site) {
    ResetFixture ();
    RevokeStatus = EFI_SUCCESS;
    InjectStatus = EFI_DEVICE_ERROR;
    mTcgDxeData.BsCap.MaxCommandSize  = sizeof (Command);
    mTcgDxeData.BsCap.MaxResponseSize = sizeof (Response);
    if (Site == 0) {
      CapabilityStatus = EFI_DEVICE_ERROR;
    } else if (Site == 1) {
      BadSelection = 1;
    } else if (Site == 2) {
      ActualBanks = 0;
    } else {
      FailCap = 3;
    }
    assert_int_equal (Measure (EFI_TCG2_EXTEND_ONLY, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_DEVICE_ERROR);
    assert_int_equal (RevokeCalls, 1);
    assert_true (mTcgDxeData.Revoked);
    assert_false (mTcgDxeData.PcrsCapped);
    Caps    = CapCalls;
    Queries = PcrQueries;

    InjectStatus = EFI_SUCCESS;
    assert_int_equal (Measure (0, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_DEVICE_ERROR);
    assert_int_equal (Measure (PE_COFF_IMAGE, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_DEVICE_ERROR);
    for (UINTN Pcr = 0; Pcr < 8; ++Pcr) {
      // A cap request gets nothing more from the TPM, and no claimed cap.
      struct {
        UINT32 Size;
        EFI_TCG2_EVENT_HEADER Header;
        UINT32 Data;
      } Separator = {
        sizeof (Separator), { sizeof (EFI_TCG2_EVENT_HEADER), EFI_TCG2_EVENT_HEADER_VERSION, Pcr, EV_SEPARATOR }, 1
      };
      assert_int_equal (Tcg2HashLogExtendEvent (&mTcg2Protocol, EFI_TCG2_EXTEND_ONLY, (UINTN)&Separator.Data, 4,
                                                (EFI_TCG2_EVENT *)&Separator), EFI_DEVICE_ERROR);
    }
    // The Tpm2SubmitCommand and Tpm2Shutdown stubs abort if reached.
    assert_int_equal (Tcg2SubmitCommand (&mTcg2Protocol, sizeof (Command), Command, sizeof (Response), Response),
                      EFI_DEVICE_ERROR);
    ShutdownTpmOnReset (EfiResetCold, EFI_SUCCESS, 0, NULL);
    OnExitBootServices (NULL, NULL);
    OnExitBootServicesFailed (NULL, NULL);
    assert_int_equal (HashCalls, 1);
    assert_int_equal (CapCalls, Caps);
    assert_int_equal (PcrQueries, Queries);
    assert_int_equal (RevokeCalls, 1);
    assert_non_null (strstr (SerialOutput, "measurement failed, TPM revoked, continuing"));
    assert_null (strstr (SerialOutput, "PCRs 0-7 capped"));

    // Still present: consumers must not take the TPM-absent success path.
    ZeroMem (&Cap, sizeof (Cap));
    Cap.Size = sizeof (Cap);
    assert_int_equal (Tcg2GetCapability (&mTcg2Protocol, &Cap), EFI_SUCCESS);
    assert_true (Cap.TPMPresentFlag);
  }
}

// Discovery that fails for good during setup revokes and publishes the
// capped-degraded service instead of stopping.
static void
InitRevoked (
  void **State
  )
{
  ResetFixture ();
  AllowInit = TRUE;
  FailPage = 0;
  CapabilityStatus = EFI_DEVICE_ERROR;
  RevokeStatus = EFI_SUCCESS;
  gEfiTpmDeviceInstanceTpm20DtpmGuid.Data1 = 1;
  assert_int_equal (DriverEntry (NULL, NULL), EFI_SUCCESS);
  assert_int_equal (RevokeCalls, 1);
  assert_int_equal (PcrQueries, 2);
  assert_int_equal (CapCalls, 0);
  assert_true (ProtocolPublished);
  assert_true (mTcgDxeData.BsCap.TPMPresentFlag);
  assert_non_null (strstr (SerialOutput, "setup failed, TPM revoked for this boot, degraded service, continuing"));
  assert_null (strstr (SerialOutput, "capped"));
  assert_int_equal (Measure (0, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_DEVICE_ERROR);
  OnExitBootServices (NULL, NULL);
  assert_int_equal (HashCalls, 0);
  assert_int_equal (PcrQueries, 2);
  assert_int_equal (RevokeCalls, 1);

  // Unpublished as well: still no claimed cap.
  ResetFixture ();
  AllowInit = TRUE;
  FailPage = 0;
  FailPublish = TRUE;
  CapabilityStatus = EFI_DEVICE_ERROR;
  RevokeStatus = EFI_SUCCESS;
  assert_int_equal (DriverEntry (NULL, NULL), EFI_SUCCESS);
  assert_false (ProtocolPublished);
  assert_non_null (strstr (SerialOutput, "degraded protocol unavailable, TPM revoked for this boot, continuing"));
  assert_null (strstr (SerialOutput, "capped"));
}
static void
AllBanks (
  void **State
  )
{
  ResetFixture ();
  ActualBanks  = 0x1f;
  InjectStatus = EFI_DEVICE_ERROR;
  Measure (EFI_TCG2_EXTEND_ONLY, EV_EFI_BOOT_SERVICES_APPLICATION);
  assert_int_equal (CapCalls, 8);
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
}
static void
ExplicitSeparator (
  void **State
  )
{
  struct {
    UINT32 Size;
    EFI_TCG2_EVENT_HEADER Header;
    UINT8 Data[4];
  }
  Event;
  ResetFixture ();
  ZeroMem (&Event, sizeof(Event));
  Event.Size                 = sizeof(UINT32) + sizeof(Event.Header) + sizeof(Event.Data);
  Event.Header.HeaderSize    = sizeof(Event.Header);
  Event.Header.HeaderVersion = EFI_TCG2_EVENT_HEADER_VERSION;
  Event.Header.EventType     = EV_SEPARATOR;
  Event.Data[0]              = 1;
  for (UINTN Pcr = 0; Pcr < 8; ++Pcr) {
    Event.Header.PCRIndex = Pcr;
    assert_int_equal (Tcg2HashLogExtendEvent (&mTcg2Protocol, EFI_TCG2_EXTEND_ONLY, (UINTN)Event.Data, 4, (EFI_TCG2_EVENT *)&Event), EFI_SUCCESS);
  }
  assert_int_equal (CapCalls, 8);
  assert_int_equal (HashCalls, 0);
  EFI_TCG2_BOOT_SERVICE_CAPABILITY Cap = {
    .Size = sizeof(Cap)
  };
  assert_int_equal (Tcg2GetCapability (&mTcg2Protocol, &Cap), EFI_SUCCESS);
  assert_true (Cap.TPMPresentFlag);
  assert_int_equal (Measure (0, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_SUCCESS);
  assert_int_equal (HashCalls, 1);
  assert_int_equal (CapCalls, 8);
}
static void
BankFailures (
  void **State
  )
{
  for (UINTN Kind = 0; Kind < 4; ++Kind) {
    ResetFixture ();
    if (Kind == 0){
      CapabilityStatus = EFI_DEVICE_ERROR;
    }
    else if (Kind == 3){
      ActualBanks = 0;
    }
    else{
      BadSelection = Kind;
    }
    InjectStatus = EFI_DEVICE_ERROR;
    ExpectStop   = TRUE;
    if (setjmp (Stop) == 0) {
      Measure (EFI_TCG2_EXTEND_ONLY, EV_EFI_ACTION);
      fail_msg ("Unprovable bank selection released control");
    }
    assert_int_equal (CapCalls, 0);
    assert_int_equal (RevokeCalls, 1);
  }
}
static void
InitLogFailure (
  void **State
  )
{
  ResetFixture ();
  AllowInit                                = TRUE;
  gEfiTpmDeviceInstanceTpm20DtpmGuid.Data1 = 1;
  assert_int_equal (DriverEntry (NULL, NULL), EFI_SUCCESS);
  assert_int_equal (CapCalls, 8);
  assert_true (ProtocolPublished);
  assert_true (mTcgDxeData.BsCap.TPMPresentFlag);
  assert_int_equal (Measure (0, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_DEVICE_ERROR);
  assert_int_equal (HashCalls, 0);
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
  assert_int_equal (CapCalls, 0);
}

static void
InitSetupFailures (
  void **State
  )
{
  for (UINTN Failure = 1; Failure <= 8; ++Failure) {
    ResetFixture ();
    AllowInit = TRUE;
    FailPage = 0;
    FailEvent = Failure;
    if (Failure == 7) {
      TableStatus = EFI_OUT_OF_RESOURCES;
    } else if (Failure == 8) {
      FailPage = 2;
    }
    gEfiTpmDeviceInstanceTpm20DtpmGuid.Data1 = 1;
    assert_int_equal (DriverEntry (NULL, NULL), EFI_SUCCESS);
    assert_int_equal (CapCalls, 8);
    assert_true (ProtocolPublished);
    assert_true (mTcgDxeData.BsCap.TPMPresentFlag);
    assert_int_equal (Measure (0, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_DEVICE_ERROR);
    OnExitBootServices (NULL, NULL);
    OnExitBootServicesFailed (NULL, NULL);
    assert_int_equal (HashCalls, 0);
  }
}

static void
InitDiscoveryRecovery (
  void **State
  )
{
  for (UINTN Failure = 0; Failure < 2; ++Failure) {
    ResetFixture ();
    AllowInit = TRUE;
    RawFailures = 1 - Failure;
    PeiError = Failure == 1;
    gEfiTpmDeviceInstanceTpm20DtpmGuid.Data1 = 1;
    assert_int_equal (DriverEntry (NULL, NULL), EFI_SUCCESS);
    assert_int_equal (CapCalls, 8);
    assert_true (ProtocolPublished);
    assert_int_equal (mTcgDxeData.BsCap.ActivePcrBanks, ActualBanks);
    assert_int_equal (mTcgDxeData.BsCap.NumberOfPCRBanks, 2);
    assert_int_equal (mTcgDxeData.BsCap.SupportedEventLogs, 0);
    assert_int_equal (HashCalls, 0);
    // A proven cap is reported as one.
    assert_non_null (strstr (SerialOutput, "setup failed, PCRs 0-7 capped, capped-degraded service, continuing"));
    assert_null (strstr (SerialOutput, "revoked"));
  }
}

static void
DegradedLogTruth (
  void **State
  )
{
  EFI_PHYSICAL_ADDRESS Location;
  EFI_PHYSICAL_ADDRESS Last;
  BOOLEAN Truncated;
  ResetFixture ();
  AllowInit = TRUE;
  gEfiTpmDeviceInstanceTpm20DtpmGuid.Data1 = 1;
  assert_int_equal (DriverEntry (NULL, NULL), EFI_SUCCESS);
  assert_true (EFI_ERROR (Tcg2GetEventLog (&mTcg2Protocol, EFI_TCG2_EVENT_LOG_FORMAT_TCG_2,
                                           &Location, &Last, &Truncated)));
}
static void
InitUnknownBank (
  void **State
  )
{
  ResetFixture ();
  AllowInit                                = TRUE;
  ExpectStop                               = TRUE;
  BadSelection                             = 1;
  gEfiTpmDeviceInstanceTpm20DtpmGuid.Data1 = 1;
  if (setjmp (Stop) == 0) {
    DriverEntry (NULL, NULL);
    fail_msg ("Unknown active bank released control");
  }
  assert_int_equal (RevokeCalls, 1);
  assert_int_equal (PageCalls, 0);
  assert_int_equal (CapCalls, 0);
  assert_int_equal (HashCalls, 0);
  assert_true (mTcgDxeData.BsCap.TPMPresentFlag);
}

static void
InitMetadataFailure (
  void **State
  )
{
  for (UINTN Failure = 0; Failure < 2; ++Failure) {
    ResetFixture ();
    AllowInit = TRUE;
    FailPage = 0;
    if (Failure == 0) {
      ManufactureStatus = EFI_DEVICE_ERROR;
    } else {
      MaxSizeStatus = EFI_DEVICE_ERROR;
    }
    gEfiTpmDeviceInstanceTpm20DtpmGuid.Data1 = 1;
    assert_int_equal (DriverEntry (NULL, NULL), EFI_SUCCESS);
    assert_int_equal (CapCalls, 8);
    assert_true (ProtocolPublished);
    assert_int_equal (Measure (0, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_DEVICE_ERROR);
  }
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
  InjectStatus = EFI_DEVICE_ERROR;
  assert_int_equal (Measure (EFI_TCG2_EXTEND_ONLY, EV_EFI_BOOT_SERVICES_APPLICATION), EFI_DEVICE_ERROR);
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

  // ExitBootServices has terminated the map: a failed final measurement
  // still caps and reports, but console output would allocate pool.
  ResetFixture ();
  Table.ConOut = &Output;
  gST = &Table;
  InjectStatus = EFI_DEVICE_ERROR;
  OnExitBootServices (NULL, NULL);
  assert_int_equal (CapCalls, 8);
  assert_int_not_equal (SerialOutput[0], 0);
  assert_string_equal (ConsoleOutput, "");
  gST = NULL;
}

static void
ProtocolPublicationUnavailable (
  void **State
  )
{
  ResetFixture ();
  AllowInit = TRUE;
  FailPage = 0;
  FailPublish = TRUE;
  gEfiTpmDeviceInstanceTpm20DtpmGuid.Data1 = 1;
  assert_int_equal (DriverEntry (NULL, NULL), EFI_SUCCESS);
  assert_int_equal (CapCalls, 8);
  assert_false (ProtocolPublished);
  assert_true (mTcgDxeData.BsCap.TPMPresentFlag);
}

int
main (
  void
  )
{
  const struct CMUnitTest Tests[] = {
    cmocka_unit_test (ExtendError), cmocka_unit_test (HashError), cmocka_unit_test (PeError),
    cmocka_unit_test (LogFull), cmocka_unit_test (LogTruncated), cmocka_unit_test (FinalFull),
    cmocka_unit_test (CapFailure), cmocka_unit_test (RevokeRefusedStops),
    cmocka_unit_test (RevokedCapFailures), cmocka_unit_test (InitRevoked),
    cmocka_unit_test (AllBanks),
    cmocka_unit_test (HeaderOverflow), cmocka_unit_test (ExplicitSeparator),
    cmocka_unit_test (BankFailures), cmocka_unit_test (InitLogFailure),
    cmocka_unit_test (InitAbsence), cmocka_unit_test (InitUnknownBank),
    cmocka_unit_test (InitSetupFailures), cmocka_unit_test (InitDiscoveryRecovery),
    cmocka_unit_test (DegradedLogTruth),
    cmocka_unit_test (InitMetadataFailure), cmocka_unit_test (ConsoleDecisionVisible),
    cmocka_unit_test (FinalMeasurementSerialOnly), cmocka_unit_test (ProtocolPublicationUnavailable)
  };
  return cmocka_run_group_tests (Tests, NULL, NULL);
}
