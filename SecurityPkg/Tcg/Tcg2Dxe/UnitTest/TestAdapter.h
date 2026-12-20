#include <assert.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
#include "../Tcg2Dxe.c"
#include "../MeasureBootPeCoff.c"

EFI_GUID                           gTcgEventEntryHobGuid;
EFI_GUID                           gTcgEvent2EntryHobGuid;
EFI_GUID                           gEfiGlobalVariableGuid;
EFI_GUID                           gEfiImageSecurityDatabaseGuid;
EFI_BOOT_SERVICES *                gBS;
static EFI_BOOT_SERVICES           BootServices;
static EFI_STATUS                  InjectStatus;
static UINT32                      ActualBanks;
static UINTN                       HashCalls, ExtendCalls;
static jmp_buf                     Stop;
static BOOLEAN                     ExpectStop;
static UINT8                       Log[4096], FinalLog[4096];
static EFI_TCG2_FINAL_EVENTS_TABLE FinalTable;
static BOOLEAN                     AllowInit;
static EFI_STATUS                  RequestStatus, CapabilityStatus;
static UINTN                       BadSelection;
static UINTN                       PageCalls;
static UINTN                       FailPage;
// The listener whose registration fails, selected by callback.
static EFI_EVENT_NOTIFY            FailNotify;
static BOOLEAN                     ProtocolPublished, FailPublish, PeiError;
static EFI_STATUS                  TableStatus;
static EFI_STATUS                  ManufactureStatus, MaxSizeStatus;
static CHAR8                       ConsoleOutput[4096];
static UINT8                       InitLog[4096], InitFinalLog[4096];
static CHAR8                       SerialOutput[4096];
static UINTN                       SerialLength;
static EFI_STATUS                  RevokeStatus, RevokedWith;
static UINTN                       RevokeCalls, PcrQueries;
static BOOLEAN                     RevokeMissing;
// Tcg2Dxe's listener in the revoked event group, recorded only once its
// registration succeeds, with the TPL it was registered at.
static EFI_EVENT_NOTIFY            RevokedNotify;
static EFI_TPL                     RevokedTpl;
EFI_GUID gEdkiiTpm2RevokeProtocolGuid, gEdkiiTpm2RevokedEventGroupGuid;
EFI_SYSTEM_TABLE                   *gST;
EFI_GUID gEfiPcAnsiGuid, gEfiVT100Guid, gEfiVT100PlusGuid, gEfiVTUTF8Guid;
EFI_GUID gEfiUartDevicePathGuid, gEfiSasDevicePathGuid, gEfiDebugPortProtocolGuid;
EFI_GUID gEfiVirtualDiskGuid, gEfiVirtualCdGuid, gEfiPersistentVirtualDiskGuid, gEfiPersistentVirtualCdGuid;

UINTN EFIAPI
SerialPortWrite (
  UINT8 *Buffer,
  UINTN Size
  )
{
  assert (Size < sizeof (SerialOutput) - SerialLength);
  CopyMem (SerialOutput + SerialLength, Buffer, Size);
  SerialLength += Size;
  SerialOutput[SerialLength] = 0;
  return Size;
}

UINTN EFIAPI
Print (
  CONST CHAR16 *Format,
  ...
  )
{
  VA_LIST Marker;
  CONST CHAR8 *Line;
  assert (gST != NULL && gST->ConOut != NULL);
  VA_START (Marker, Format);
  Line = VA_ARG (Marker, CONST CHAR8 *);
  VA_END (Marker);
  assert (AsciiStrLen (ConsoleOutput) + AsciiStrLen (Line) < sizeof (ConsoleOutput));
  strcat (ConsoleOutput, Line);
  return AsciiStrLen (Line);
}

static EFI_STATUS EFIAPI
InstallProtocols (
  EFI_HANDLE *Handle,
  ...
  )
{
  assert (AllowInit);
  if (FailPublish) {
    return EFI_OUT_OF_RESOURCES;
  }
  ProtocolPublished = TRUE;
  return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI
InstallTable (
  EFI_GUID *Guid,
  VOID *Table
  )
{
  assert (AllowInit);
  assert (Guid == &gEfiTcg2FinalEventsTableGuid);
  return TableStatus;
}

static EFI_STATUS
CreateInitEvent (
  EFI_TPL Tpl,
  EFI_EVENT_NOTIFY Notify,
  CONST EFI_GUID *Group,
  EFI_EVENT *Event
  )
{
  assert (AllowInit);
  if (Notify == FailNotify) {
    return EFI_OUT_OF_RESOURCES;
  }
  if (Group == &gEdkiiTpm2RevokedEventGroupGuid) {
    RevokedNotify = Notify;
    RevokedTpl    = Tpl;
  }
  *Event = (EFI_EVENT)(UINTN)1;
  return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI
CreateEventEx (
  UINT32 Type,
  EFI_TPL Tpl,
  EFI_EVENT_NOTIFY Notify,
  CONST VOID *Context,
  CONST EFI_GUID *Group,
  EFI_EVENT *Event
  )
{
  assert (Type == EVT_NOTIFY_SIGNAL);
  return CreateInitEvent (Tpl, Notify, Group, Event);
}
static EFI_STATUS EFIAPI
AllocatePagesFail (
  EFI_ALLOCATE_TYPE Type,
  EFI_MEMORY_TYPE Memory,
  UINTN Pages,
  EFI_PHYSICAL_ADDRESS *Address
  )
{
  assert (AllowInit);
  if (++PageCalls == FailPage) {
    return EFI_OUT_OF_RESOURCES;
  }
  assert (PageCalls <= 2);
  *Address = (UINTN)(PageCalls == 1 ? InitLog : InitFinalLog);
  return EFI_SUCCESS;
}

static EFI_TPL EFIAPI
Raise (EFI_TPL Tpl) { return TPL_APPLICATION; }
static VOID EFIAPI
Restore (
  EFI_TPL Tpl
  )
{
}
VOID EFIAPI
CpuDeadLoop (
  VOID
  )
{
  assert (ExpectStop);
  longjmp (Stop, 1);
}
// The platform revokes and, on success, signals the revoked event group.
static EFI_STATUS EFIAPI
RevokeForBoot (
  CONST CHAR8 *Reason,
  EFI_STATUS Status
  )
{
  assert (Reason != NULL && EFI_ERROR (Status));
  ++RevokeCalls;
  RevokedWith = Status;
  if (!EFI_ERROR (RevokeStatus) && (RevokedNotify != NULL)) {
    RevokedNotify (NULL, NULL);
  }
  return RevokeStatus;
}
static EDKII_TPM2_REVOKE_PROTOCOL RevokeProtocol = { RevokeForBoot };
static EFI_STATUS EFIAPI
LocateRevoke (
  EFI_GUID *Guid,
  VOID *Registration,
  VOID **Interface
  )
{
  assert (Guid == &gEdkiiTpm2RevokeProtocolGuid);
  if (RevokeMissing) {
    return EFI_NOT_FOUND;
  }
  *Interface = &RevokeProtocol;
  return EFI_SUCCESS;
}
/**
  Both bank readings are empty. A TCG 2 log that setup had enabled reads as
  empty; one it never reached is an unsupported format (EFI_INVALID_PARAMETER).
**/
static VOID
AssertAbsent (
  EFI_STATUS LogStatus
  )
{
  EFI_TCG2_BOOT_SERVICE_CAPABILITY Cap = { .Size = sizeof (Cap) };
  UINT32                           Banks = MAX_UINT32;
  EFI_PHYSICAL_ADDRESS             Location = 1, Last = 1;
  BOOLEAN                          Truncated = TRUE;

  assert (Tcg2GetCapability (&mTcg2Protocol, &Cap) == EFI_SUCCESS);
  assert (!Cap.TPMPresentFlag);
  assert (Cap.ActivePcrBanks == 0);
  assert (Tcg2GetActivePCRBanks (&mTcg2Protocol, &Banks) == EFI_SUCCESS);
  assert (Banks == 0);
  assert (Tcg2GetEventLog (&mTcg2Protocol, EFI_TCG2_EVENT_LOG_FORMAT_TCG_2, &Location, &Last, &Truncated) == LogStatus);
  if (LogStatus == EFI_SUCCESS) {
    assert (Location == 0 && Last == 0 && !Truncated);
  }
}
/**
  The serial output since the fixture reset, which is the operation under
  test's, holds exactly one decision ("stopping" or "continuing") from
  Source. It has Outcome and is the last line, printed once the outcome was
  known; an earlier, contradictory decision fails.
**/
static VOID
AssertDecision (
  CONST CHAR8 *Source,
  CONST CHAR8 *Outcome
  )
{
  CHAR8       *Line;
  CHAR8       *Next;
  CONST CHAR8 *Decision;
  UINTN       Decisions;

  assert (SerialLength >= 2 && strcmp (SerialOutput + SerialLength - 2, "\r\n") == 0);
  Decision  = NULL;
  Decisions = 0;
  for (Line = SerialOutput; *Line != '\0'; Line = Next + 2) {
    Next = strstr (Line, "\r\n");
    *Next = '\0';
    if ((strncmp (Line, Source, strlen (Source)) == 0) &&
        ((strstr (Line, "stopping") != NULL) || (strstr (Line, "continuing") != NULL)))
    {
      Decision = Line;
      ++Decisions;
    }
    *Next = '\r';
    if (Next + 2 == SerialOutput + SerialLength) {
      assert (Decision == Line);
    }
  }
  assert (Decisions == 1);
  assert (strstr (Decision, Outcome) != NULL && strstr (Decision, Outcome) < strstr (Decision, "\r\n"));
}
EFI_STATUS EFIAPI
Tpm2GetCapabilityPcrs (
  TPML_PCR_SELECTION *Pcrs
  )
{
  static const TPMI_ALG_HASH Algs[] = { TPM_ALG_SHA1, TPM_ALG_SHA256, TPM_ALG_SHA384, TPM_ALG_SHA512, TPM_ALG_SM3_256 };
  ++PcrQueries;
  if (EFI_ERROR (CapabilityStatus)){
    return CapabilityStatus;
  }
  ZeroMem (Pcrs, sizeof(*Pcrs));
  for (UINTN I = 0; I < 5; ++I) {
    if ((ActualBanks & GetHashMaskFromAlgo (Algs[I])) != 0) {
      TPMS_PCR_SELECTION *Selection = &Pcrs->pcrSelections[Pcrs->count++];
      Selection->hash         = Algs[I];
      Selection->sizeofSelect = 3;
      Selection->pcrSelect[0] = 0xff;
    }
  }
  if (BadSelection == 1){
    Pcrs->pcrSelections[0].hash = 0xffff;
  }
  if (BadSelection == 2){
    Pcrs->pcrSelections[0].pcrSelect[0] = 0x7f;
  }
  return EFI_SUCCESS;
}
EFI_STATUS EFIAPI
HashAndExtend (
  TPMI_DH_PCR Pcr,
  VOID *Data,
  UINTN Size,
  TPML_DIGEST_VALUES *Digests
  )
{
  ++HashCalls;
  ZeroMem (Digests, sizeof(*Digests));
  Digests->count              = 1;
  Digests->digests[0].hashAlg = TPM_ALG_SHA256;
  return InjectStatus;
}
#ifndef TCG2_CONSUMER_TEST
RETURN_STATUS EFIAPI
PeCoffLoaderGetImageInfo (
  PE_COFF_LOADER_IMAGE_CONTEXT *Context
  )
{
  assert (InjectStatus == EFI_UNSUPPORTED);
  ++HashCalls;
  return InjectStatus;
}
#endif
// The consumer tests hash real images and count PCR extends.
EFI_STATUS EFIAPI
HashStart (
  HASH_HANDLE *Handle
  )
{
#ifdef TCG2_CONSUMER_TEST
  ++HashCalls;
  *Handle = 0;
  return InjectStatus;
#else
  abort ();
#endif
}
EFI_STATUS EFIAPI
HashUpdate (
  HASH_HANDLE Handle,
  VOID *Data,
  UINTN Size
  )
{
#ifdef TCG2_CONSUMER_TEST
  return EFI_SUCCESS;
#else
  abort ();
#endif
}
EFI_STATUS EFIAPI
HashCompleteAndExtend (
  HASH_HANDLE Handle,
  TPMI_DH_PCR Pcr,
  VOID *Data,
  UINTN Size,
  TPML_DIGEST_VALUES *Digests
  )
{
#ifdef TCG2_CONSUMER_TEST
  ++ExtendCalls;
  ZeroMem (Digests, sizeof (*Digests));
  Digests->count              = 1;
  Digests->digests[0].hashAlg = TPM_ALG_SHA256;
  return EFI_SUCCESS;
#else
  abort ();
#endif
}
EFI_STATUS EFIAPI
ReportStatusCode (EFI_STATUS_CODE_TYPE Type, EFI_STATUS_CODE_VALUE Value) { return EFI_SUCCESS; }

static VOID
ResetFixture (
  VOID
  )
{
  ZeroMem (&mTcgDxeData, sizeof(mTcgDxeData));
  mTcgDxeData.BsCap.TPMPresentFlag            = TRUE;
  mTcgDxeData.BsCap.Size                      = sizeof(mTcgDxeData.BsCap);
  mTcgDxeData.BsCap.ActivePcrBanks            = EFI_TCG2_BOOT_HASH_ALG_SHA256;
  mTcgDxeData.BsCap.SupportedEventLogs        = EFI_TCG2_EVENT_LOG_FORMAT_TCG_2;
  mTcgDxeData.EventLogAreaStruct[1].Lasa      = (UINTN)Log;
  mTcgDxeData.EventLogAreaStruct[1].Laml      = sizeof(Log);
  mTcgDxeData.FinalEventLogAreaStruct[1].Lasa = (UINTN)FinalLog;
  mTcgDxeData.FinalEventLogAreaStruct[1].Laml = sizeof(FinalLog);
  ActualBanks                                 = EFI_TCG2_BOOT_HASH_ALG_SHA256 | EFI_TCG2_BOOT_HASH_ALG_SHA384;
  InjectStatus                                = EFI_SUCCESS;
  HashCalls = ExtendCalls                     = 0;
  ExpectStop                                  = FALSE;
  AllowInit                                   = FALSE;
  RequestStatus                               = CapabilityStatus = EFI_SUCCESS;
  BadSelection                                = 0;
  PageCalls                                   = 0;
  ZeroMem (&BootServices, sizeof (BootServices));
  FailPage = 0;
  FailNotify = NULL;
  ProtocolPublished = FailPublish = PeiError = FALSE;
  TableStatus = EFI_SUCCESS;
  ManufactureStatus = MaxSizeStatus = EFI_SUCCESS;
  ConsoleOutput[0] = 0;
  mTcg2ConsoleClosed = FALSE;
  // Sky1: the fTPM can always be revoked.
  RevokeStatus = EFI_SUCCESS;
  RevokeMissing = FALSE;
  RevokedNotify = Tcg2OnRevoked;
  RevokedTpl = TPL_NOTIFY;
  RevokedWith = EFI_SUCCESS;
  RevokeCalls = PcrQueries = 0;
  SerialLength = 0;
  SerialOutput[0] = 0;
  gST = NULL;
  BootServices.InstallMultipleProtocolInterfaces = InstallProtocols;
  BootServices.InstallConfigurationTable = InstallTable;
  BootServices.CreateEventEx = CreateEventEx;
  BootServices.LocateProtocol = LocateRevoke;
  BootServices.AllocatePages                  = AllocatePagesFail;
  BootServices.RaiseTPL                       = Raise;
  BootServices.RestoreTPL                     = Restore;
  gBS                                         = &BootServices;
}
static EFI_STATUS
Measure (
  UINT64 Flags,
  UINT32 EventType
  )
{
  struct {
    UINT32 Size;
    EFI_TCG2_EVENT_HEADER Header;
    UINT8 Data[4];
  }
  Event;
  EFI_TCG2_PROTOCOL This;
  ZeroMem (&Event, sizeof(Event));
  Event.Size                 = sizeof(Event);
  Event.Header.HeaderSize    = sizeof(Event.Header);
  Event.Header.HeaderVersion = EFI_TCG2_EVENT_HEADER_VERSION;
  Event.Header.PCRIndex      = 4;
  Event.Header.EventType     = EventType;
  return Tcg2HashLogExtendEvent (&This, Flags, (UINTN)Event.Data, sizeof(Event.Data), (EFI_TCG2_EVENT *)&Event);
}
BOOLEAN EFIAPI
ReportProgressCodeEnabled (VOID) { return FALSE; }
BOOLEAN EFIAPI
ReportErrorCodeEnabled (VOID) { return FALSE; }
BOOLEAN EFIAPI
ReportDebugCodeEnabled (VOID) { return FALSE; }
EFI_STATUS EFIAPI
Tpm2SubmitCommand (UINT32 A, UINT8 *B, UINT32 *C, UINT8 *D) { abort (); }
UINT32 EFIAPI
Tcg2PhysicalPresenceLibSubmitRequestToPreOSFunction (UINT32 A, UINT32 B) { abort (); }
UINT32 EFIAPI
Tcg2PhysicalPresenceLibReturnOperationResponseToOsFunction (UINT32 *A, UINT32 *B) { abort (); }
EFI_GUID gEfiMpServiceProtocolGuid, gEfiVariableWriteArchProtocolGuid, gEfiResetNotificationProtocolGuid;
EFI_GUID gEfiTcg2ProtocolGuid, gEfiTcg2FinalEventsTableGuid, gTpmErrorHobGuid;
EFI_GUID gTpm2StartupLocalityHobGuid, gTcg800155PlatformIdEventHobGuid;
EFI_GUID gEfiTpmDeviceInstanceNoneGuid, gEfiTpmDeviceInstanceTpm12Guid, gEfiTpmDeviceInstanceTpm20DtpmGuid;
EFI_GUID gEfiEventExitBootServicesGuid, gEventExitBootServicesFailedGuid;
VOID *EFIAPI
GetHobList (VOID) { assert (AllowInit); return &FinalTable; }
VOID *EFIAPI
GetNextGuidHob (CONST EFI_GUID *Guid, CONST VOID *Hob) { assert (AllowInit); return NULL; }
VOID *EFIAPI
GetFirstGuidHob (CONST EFI_GUID *Guid) { assert (AllowInit); return PeiError && Guid == &gTpmErrorHobGuid ? &FinalTable : NULL; }
EFI_STATUS EFIAPI
GetVariable2 (CONST CHAR16 *Name, CONST EFI_GUID *Guid, VOID **Value, UINTN *Size) { abort (); }
BOOLEAN EFIAPI
PerformanceMeasurementEnabled (VOID) { return FALSE; }
RETURN_STATUS EFIAPI
StartPerformanceMeasurementEx (CONST VOID *H, CONST CHAR8 *T, CONST CHAR8 *M, UINT64 S, UINT32 I) { abort (); }
RETURN_STATUS EFIAPI
EndPerformanceMeasurementEx (CONST VOID *H, CONST CHAR8 *T, CONST CHAR8 *M, UINT64 S, UINT32 I) { abort (); }
EFI_STATUS EFIAPI
Tpm2Shutdown (TPM_SU Type) { abort (); }
EFI_STATUS EFIAPI
Tpm2RequestUseTpm (VOID) { assert (AllowInit); return RequestStatus; }
EFI_STATUS EFIAPI
Tpm2GetCapabilityManufactureID (
  UINT32 *Id
  )
{
  assert (AllowInit);
  *Id = 0;
  return ManufactureStatus;
}
EFI_STATUS EFIAPI
Tpm2GetCapabilityFirmwareVersion (
  UINT32 *A,
  UINT32 *B
  )
{
  assert (AllowInit);
  *A = *B = 0;
  return EFI_SUCCESS;
}
EFI_STATUS EFIAPI
Tpm2GetCapabilityMaxCommandResponseSize (
  UINT32 *A,
  UINT32 *B
  )
{
  assert (AllowInit);
  *A = *B = 4096;
  return MaxSizeStatus;
}
EFI_EVENT EFIAPI
EfiCreateProtocolNotifyEvent (
  EFI_GUID *Guid,
  EFI_TPL Tpl,
  EFI_EVENT_NOTIFY Notify,
  VOID *Context,
  VOID **Registration
  )
{
  EFI_EVENT Event;
  return EFI_ERROR (CreateInitEvent (Tpl, Notify, NULL, &Event)) ? NULL : Event;
}
EFI_STATUS EFIAPI
EfiCreateEventReadyToBootEx (EFI_TPL Tpl, EFI_EVENT_NOTIFY Notify, VOID *Context, EFI_EVENT *Event) { return CreateInitEvent (Tpl, Notify, NULL, Event); }
