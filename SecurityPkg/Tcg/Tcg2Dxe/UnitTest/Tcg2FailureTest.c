#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include "TestAdapter.h"

typedef enum {
  ExtendError, HashError, PeError, LogFull, LogTruncated, FinalLogFull, MeasurementFaults
} MEASUREMENT_FAULT;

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
    case PeError:
      InjectStatus = EFI_UNSUPPORTED;
      return Measure (PE_COFF_IMAGE, EV_EFI_BOOT_SERVICES_APPLICATION);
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
    assert_true (EFI_ERROR (MeasureWithFault (Fault)));
    assert_int_equal (RevokeCalls, 1);
    AssertAbsent ();
    AssertNoTpmIo ();
    assert_int_equal (RevokeCalls, 1);
  }
}

// Every setup fault after detection revokes once and publishes an absent TPM.
static void
SetupFaultsRevoke (
  void **State
  )
{
  for (UINTN Fault = 0; Fault < 15; ++Fault) {
    ResetFixture ();
    RevokedNotify = NULL;
    AllowInit = TRUE;
    switch (Fault) {
      case 0: PeiError = TRUE; break;
      case 1: ManufactureStatus = EFI_DEVICE_ERROR; break;
      case 2: MaxSizeStatus = EFI_DEVICE_ERROR; break;
      case 3: CapabilityStatus = EFI_DEVICE_ERROR; break;
      case 4: BadSelection = 1; break;
      case 5: ActualBanks = 0; break;
      case 6: FailPage = 1; break;
      case 7: FailPage = 2; break;
      case 8: TableStatus = EFI_OUT_OF_RESOURCES; break;
      case 9: FailPublish = TRUE; break;
      default: FailEvent = Fault - 9; break;
    }
    gEfiTpmDeviceInstanceTpm20DtpmGuid.Data1 = 1;
    assert_int_equal (DriverEntry (NULL, NULL), EFI_SUCCESS);
    assert_int_equal (RevokeCalls, 1);
    assert_int_equal (ProtocolPublished, !FailPublish);
    AllowInit = FALSE;
    AssertAbsent ();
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
  assert_ptr_equal (RevokedNotify, Tcg2OnRevoked);
  RevokedNotify (NULL, NULL);
  AssertAbsent ();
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
      assert_non_null (strstr (SerialOutput, "TPM revocation unavailable, stopping"));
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

  // ExitBootServices has terminated the map: a failed final measurement
  // still revokes and reports, but console output would allocate pool.
  ResetFixture ();
  Table.ConOut = &Output;
  gST = &Table;
  InjectStatus = EFI_DEVICE_ERROR;
  OnExitBootServices (NULL, NULL);
  assert_int_equal (RevokeCalls, 1);
  AssertAbsent ();
  assert_int_not_equal (SerialOutput[0], 0);
  assert_string_equal (ConsoleOutput, "");
  gST = NULL;
}

int
main (
  void
  )
{
  const struct CMUnitTest Tests[] = {
    cmocka_unit_test (MeasurementFaultsRevoke), cmocka_unit_test (SetupFaultsRevoke),
    cmocka_unit_test (ExternalRevocationReportsAbsent), cmocka_unit_test (RevokeRefusedStops),
    cmocka_unit_test (InitAbsence), cmocka_unit_test (HeaderOverflow),
    cmocka_unit_test (ConsoleDecisionVisible), cmocka_unit_test (FinalMeasurementSerialOnly)
  };
  return cmocka_run_group_tests (Tests, NULL, NULL);
}
