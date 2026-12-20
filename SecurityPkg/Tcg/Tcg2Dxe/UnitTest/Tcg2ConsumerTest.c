/** @file
  Exercise measured-boot load authorization through the real Security2 chain.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <cmocka.h>
#define TCG2_CONSUMER_TEST
#include "TestAdapter.h"
#include <DxeSecurityManagementLib.c>
#include <Protocol/FirmwareVolumeBlock.h>
#include <Guid/MeasuredFvHob.h>

STATIC BOOLEAN  FailEventAllocation;
STATIC BOOLEAN  FailPathAllocation;
STATIC BOOLEAN  GptDevice;
STATIC BOOLEAN  CcDevice;
STATIC UINTN    DiskReads;
STATIC UINTN    VerificationCalls;
STATIC UINTN    CcCalls;
STATIC EFI_STATUS VerificationStatus;
STATIC UINTN FvFailure;
STATIC EFI_FIRMWARE_VOLUME_BLOCK_PROTOCOL Fvb;
STATIC MEASURED_HOB_DATA MeasuredFv;

STATIC EFI_STATUS EFIAPI
FvAddressFailure (
  CONST EFI_FIRMWARE_VOLUME_BLOCK_PROTOCOL *This,
  EFI_PHYSICAL_ADDRESS *Address
  )
{
  assert_ptr_equal (This, &Fvb);
  return EFI_DEVICE_ERROR;
}

STATIC VOID *
ConsumerAllocateZeroPool (
  UINTN Size
  )
{
  if (FailEventAllocation) {
    FailEventAllocation = FALSE;
    return NULL;
  }

  return AllocateZeroPool (Size);
}

STATIC EFI_DEVICE_PATH_PROTOCOL *
ConsumerDuplicateDevicePath (
  CONST EFI_DEVICE_PATH_PROTOCOL *Path
  )
{
  if (FailPathAllocation) {
    FailPathAllocation = FALSE;
    return NULL;
  }

  return DuplicateDevicePath (Path);
}

#define AllocateZeroPool ConsumerAllocateZeroPool
#define DuplicateDevicePath ConsumerDuplicateDevicePath
#include <DxeTpm2MeasureBootLib.c>
#undef AllocateZeroPool
#undef DuplicateDevicePath

EFI_GUID gEfiCcMeasurementProtocolGuid;
EFI_GUID gEfiBlockIoProtocolGuid;
EFI_GUID gEfiDiskIoProtocolGuid;
EFI_GUID gEfiFirmwareVolumeBlockProtocolGuid;
EFI_GUID gMeasuredFvHobGuid;

STATIC union {
  UINT64 Alignment;
  UINT8  Bytes[0x1000];
} Loader, Kernel;

STATIC struct {
  FILEPATH_DEVICE_PATH File;
  CHAR16               Name[32];
  EFI_DEVICE_PATH_PROTOCOL End;
} ImagePath;

STATIC struct {
  HARDDRIVE_DEVICE_PATH Disk;
  EFI_DEVICE_PATH_PROTOCOL End;
} GptPath;

STATIC EFI_BLOCK_IO_MEDIA Media;
STATIC EFI_BLOCK_IO_PROTOCOL BlockIo;
STATIC EFI_DISK_IO_PROTOCOL DiskIo;
STATIC EFI_CC_MEASUREMENT_PROTOCOL CcProtocol;

STATIC EFI_STATUS EFIAPI
CcCapability (
  EFI_CC_MEASUREMENT_PROTOCOL *This,
  EFI_CC_BOOT_SERVICE_CAPABILITY *Capability
  )
{
  Capability->CcType.Type = 1;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
CcMap (
  EFI_CC_MEASUREMENT_PROTOCOL *This,
  UINT32 Pcr,
  EFI_CC_MR_INDEX *Mr
  )
{
  assert_int_equal (Pcr, 4);
  *Mr = 1;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
CcMeasure (
  EFI_CC_MEASUREMENT_PROTOCOL *This,
  UINT64 Flags,
  EFI_PHYSICAL_ADDRESS Address,
  UINT64 Size,
  EFI_CC_EVENT *Event
  )
{
  assert_int_equal (Flags, PE_COFF_IMAGE);
  ++CcCalls;
  return InjectStatus;
}

STATIC EFI_STATUS EFIAPI
LocateMeasureProtocol (
  EFI_GUID *Guid,
  VOID *Registration,
  VOID **Interface
  )
{
  assert_null (Registration);
  if (Guid == &gEdkiiTpm2RevokeProtocolGuid) {
    return LocateRevoke (Guid, Registration, Interface);
  }

  if (Guid == &gEfiTcg2ProtocolGuid) {
    *Interface = (AllowInit && !ProtocolPublished) ? NULL : &mTcg2Protocol;
    return (*Interface == NULL) ? EFI_NOT_FOUND : EFI_SUCCESS;
  }

  assert_ptr_equal (Guid, &gEfiCcMeasurementProtocolGuid);
  if (CcDevice) {
    *Interface = &CcProtocol;
    return EFI_SUCCESS;
  }

  return EFI_NOT_FOUND;
}

STATIC EFI_STATUS EFIAPI
LocateImageDevice (
  EFI_GUID *Guid,
  EFI_DEVICE_PATH_PROTOCOL **Path,
  EFI_HANDLE *Handle
  )
{
  assert_non_null (*Path);
  if ((Guid == &gEfiBlockIoProtocolGuid) || (Guid == &gEfiDiskIoProtocolGuid)) {
    if (GptDevice) {
      *Handle = &BlockIo;
      return EFI_SUCCESS;
    }

    return EFI_NOT_FOUND;
  }

  assert_ptr_equal (Guid, &gEfiFirmwareVolumeBlockProtocolGuid);
  if (FvFailure != 0) {
    *Handle = &Fvb;
    return EFI_SUCCESS;
  }
  return EFI_NOT_FOUND;
}

STATIC EFI_STATUS EFIAPI
ImageHandleProtocol (
  EFI_HANDLE Handle,
  EFI_GUID *Guid,
  VOID **Interface
  )
{
  if (FvFailure != 0) {
    assert_ptr_equal (Guid, &gEfiFirmwareVolumeBlockProtocolGuid);
    if (FvFailure == 1) {
      return EFI_DEVICE_ERROR;
    }
    *Interface = &Fvb;
    return EFI_SUCCESS;
  }
  assert_true (GptDevice);
  assert_ptr_equal (Handle, &BlockIo);
  if (Guid == &gEfiBlockIoProtocolGuid) {
    *Interface = &BlockIo;
  } else {
    assert_ptr_equal (Guid, &gEfiDiskIoProtocolGuid);
    *Interface = &DiskIo;
  }

  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
ReadGptFailure (
  EFI_DISK_IO_PROTOCOL *This,
  UINT32 MediaId,
  UINT64 Offset,
  UINTN Size,
  VOID *Buffer
  )
{
  assert_ptr_equal (This, &DiskIo);
  ++DiskReads;
  return EFI_DEVICE_ERROR;
}

STATIC EFI_STATUS EFIAPI
VerifyImage (
  UINT32 AuthenticationStatus,
  CONST EFI_DEVICE_PATH_PROTOCOL *File,
  VOID *Buffer,
  UINTN Size,
  BOOLEAN BootPolicy
  )
{
  ++VerificationCalls;
  return VerificationStatus;
}

/** Valid PE32+ applications, with loader- and unified-kernel-like sections. **/
STATIC VOID
MakeImage (
  UINT8 *Buffer,
  BOOLEAN IsKernel
  )
{
  EFI_IMAGE_DOS_HEADER *Dos;
  EFI_IMAGE_NT_HEADERS64 *Nt;
  EFI_IMAGE_SECTION_HEADER *Section;
  UINTN Index;
  CONST CHAR8 *Names[] = { ".text", ".linux", ".cmdline" };

  ZeroMem (Buffer, sizeof (Loader.Bytes));
  Dos = (VOID *)Buffer;
  Dos->e_magic = EFI_IMAGE_DOS_SIGNATURE;
  Dos->e_lfanew = 0x80;
  Nt = (VOID *)(Buffer + Dos->e_lfanew);
  Nt->Signature = EFI_IMAGE_NT_SIGNATURE;
  Nt->FileHeader.Machine = IMAGE_FILE_MACHINE_ARM64;
  Nt->FileHeader.NumberOfSections = IsKernel ? 3 : 1;
  Nt->FileHeader.SizeOfOptionalHeader = sizeof (Nt->OptionalHeader);
  Nt->FileHeader.Characteristics = EFI_IMAGE_FILE_EXECUTABLE_IMAGE;
  Nt->OptionalHeader.Magic = EFI_IMAGE_NT_OPTIONAL_HDR64_MAGIC;
  Nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
  Nt->OptionalHeader.BaseOfCode = 0x1000;
  Nt->OptionalHeader.ImageBase = 0x400000;
  Nt->OptionalHeader.SectionAlignment = 0x1000;
  Nt->OptionalHeader.FileAlignment = 0x200;
  Nt->OptionalHeader.SizeOfImage = 0x5000;
  Nt->OptionalHeader.SizeOfHeaders = 0x400;
  Nt->OptionalHeader.Subsystem = EFI_IMAGE_SUBSYSTEM_EFI_APPLICATION;
  Nt->OptionalHeader.NumberOfRvaAndSizes = EFI_IMAGE_NUMBER_OF_DIRECTORY_ENTRIES;
  Section = (VOID *)(Nt + 1);
  for (Index = 0; Index < Nt->FileHeader.NumberOfSections; ++Index) {
    CopyMem (Section[Index].Name, Names[Index], AsciiStrLen (Names[Index]));
    Section[Index].Misc.VirtualSize = 0x200;
    Section[Index].VirtualAddress = (UINT32)(0x1000 * (Index + 1));
    Section[Index].SizeOfRawData = 0x200;
    Section[Index].PointerToRawData = (UINT32)(0x400 + Index * 0x200);
    Section[Index].Characteristics = EFI_IMAGE_SCN_CNT_CODE | EFI_IMAGE_SCN_MEM_EXECUTE | EFI_IMAGE_SCN_MEM_READ;
    Buffer[Section[Index].PointerToRawData] = IsKernel ? 0x4b : 0x4c;
  }
}

STATIC VOID
ResetConsumer (
  VOID
  )
{
  ResetFixture ();
  FailEventAllocation = FailPathAllocation = GptDevice = CcDevice = FALSE;
  FvFailure = 0;
  ZeroMem (&Fvb, sizeof (Fvb));
  Fvb.GetPhysicalAddress = FvAddressFailure;
  DiskReads = VerificationCalls = CcCalls = 0;
  VerificationStatus = EFI_SUCCESS;
  mTcg2MeasureGptTableFlag = FALSE;
  mTcg2MeasureGptCount = 0;
  mTcg2CacheMeasuredHandle = NULL;
  mTcg2MeasuredHobData = NULL;
  ZeroMem (&ImagePath, sizeof (ImagePath));
  ImagePath.File.Header.Type = MEDIA_DEVICE_PATH;
  ImagePath.File.Header.SubType = MEDIA_FILEPATH_DP;
  SetDevicePathNodeLength (&ImagePath.File.Header, sizeof (ImagePath) - sizeof (ImagePath.End));
  SetDevicePathEndNode (&ImagePath.End);
  ZeroMem (&GptPath, sizeof (GptPath));
  GptPath.Disk.Header.Type = MEDIA_DEVICE_PATH;
  GptPath.Disk.Header.SubType = MEDIA_HARDDRIVE_DP;
  SetDevicePathNodeLength (&GptPath.Disk.Header, sizeof (GptPath.Disk));
  GptPath.Disk.MBRType = MBR_TYPE_EFI_PARTITION_TABLE_HEADER;
  GptPath.Disk.SignatureType = SIGNATURE_TYPE_GUID;
  SetDevicePathEndNode (&GptPath.End);
  ZeroMem (&Media, sizeof (Media));
  Media.BlockSize = 512;
  Media.LastBlock = 4095;
  BlockIo.Media = &Media;
  DiskIo.ReadDisk = ReadGptFailure;
  CcProtocol.GetCapability = CcCapability;
  CcProtocol.MapPcrToMrIndex = CcMap;
  CcProtocol.HashLogExtendEvent = CcMeasure;
  BootServices.LocateProtocol = LocateMeasureProtocol;
  BootServices.LocateDevicePath = LocateImageDevice;
  BootServices.HandleProtocol = ImageHandleProtocol;
  MakeImage (Loader.Bytes, FALSE);
  MakeImage (Kernel.Bytes, TRUE);
  if (mSecurity2Table != NULL) {
    FreePool (mSecurity2Table);
  }

  mSecurity2Table = NULL;
  mNumberOfSecurity2Handler = mMaxNumberOfSecurity2Handler = mCurrentAuthOperation2 = 0;
  assert_int_equal (RegisterSecurity2Handler (VerifyImage, EFI_AUTH_OPERATION_VERIFY_IMAGE), EFI_SUCCESS);
  AllowInit = TRUE;
  assert_int_equal (DxeTpm2MeasureBootLibConstructor (NULL, NULL), EFI_SUCCESS);
  AllowInit = FALSE;
}

STATIC EFI_STATUS
Authorize (
  UINT8 *Image
  )
{
  return ExecuteSecurity2Handlers (
           EFI_AUTH_OPERATION_VERIFY_IMAGE | EFI_AUTH_OPERATION_MEASURE_IMAGE,
           0,
           GptDevice ? &GptPath.Disk.Header : &ImagePath.File.Header,
           Image,
           sizeof (Loader.Bytes),
           FALSE
           );
}
/** Image authorization printed no recovery decision. **/
STATIC VOID
AssertNoImageDecision (
  VOID
  )
{
  assert_null (strstr (SerialOutput, "TPM ImageMeasure:"));
}

/** Later images load unmeasured, without another revocation or decision. **/
STATIC VOID
AssertLaterImagesUnmeasured (
  VOID
  )
{
  UINTN Hashes = HashCalls;
  UINTN Output = SerialLength;

  AssertAbsent (EFI_SUCCESS);
  assert_int_equal (Authorize (Kernel.Bytes), EFI_SUCCESS);
  assert_int_equal (Authorize (Loader.Bytes), EFI_SUCCESS);
  assert_int_equal (HashCalls, Hashes);
  assert_int_equal (RevokeCalls, 1);
  assert_int_equal (SerialLength, Output);
}

STATIC VOID
FirstFailureAllowsLoaderAndKernel (
  VOID **State
  )
{
  ResetConsumer ();
  InjectStatus = EFI_DEVICE_ERROR;
  assert_int_equal (Authorize (Loader.Bytes), EFI_SUCCESS);
  assert_int_equal (HashCalls, 1);
  assert_int_equal (RevokeCalls, 1);
  AssertDecision ("TPM ImageMeasure:", "continuing");
  AssertLaterImagesUnmeasured ();
  assert_int_equal (VerificationCalls, 3);
}

STATIC VOID
DirectErrorsRemainHonest (
  VOID **State
  )
{
  MEASURE_BOOT_PROTOCOLS Protocols;

  ResetConsumer ();
  assert_int_equal (GetMeasureBootProtocols (&Protocols), EFI_SUCCESS);
  InjectStatus = EFI_OUT_OF_RESOURCES;
  assert_int_equal (Tcg2MeasurePeImage (&Protocols, (UINTN)Loader.Bytes, sizeof (Loader.Bytes), 0,
                    EFI_IMAGE_SUBSYSTEM_EFI_APPLICATION, &ImagePath.File.Header), EFI_OUT_OF_RESOURCES);
  assert_int_equal (Tcg2MeasurePeImage (&Protocols, (UINTN)Kernel.Bytes, sizeof (Kernel.Bytes), 0,
                    EFI_IMAGE_SUBSYSTEM_EFI_APPLICATION, &ImagePath.File.Header), EFI_DEVICE_ERROR);
  assert_int_equal (RevokeCalls, 1);
}

STATIC VOID
LogFullErrorRemainsHonest (
  VOID **State
  )
{
  MEASURE_BOOT_PROTOCOLS Protocols;

  ResetConsumer ();
  CcDevice = TRUE;
  InjectStatus = EFI_VOLUME_FULL;
  assert_int_equal (GetMeasureBootProtocols (&Protocols), EFI_SUCCESS);
  /* CC retains its historical log-full policy; TPM must not claim success. */
  assert_int_equal (Tcg2MeasurePeImage (&Protocols, (UINTN)Loader.Bytes, sizeof (Loader.Bytes), 0,
                    EFI_IMAGE_SUBSYSTEM_EFI_APPLICATION, &ImagePath.File.Header), EFI_SUCCESS);
  Protocols.CcProtocol = NULL;
  Protocols.Tcg2Protocol = &mTcg2Protocol;
  mTcgDxeData.EventLogAreaStruct[1].EventLogTruncated = TRUE;
  assert_int_equal (Tcg2MeasurePeImage (&Protocols, (UINTN)Loader.Bytes, sizeof (Loader.Bytes), 0,
                    EFI_IMAGE_SUBSYSTEM_EFI_APPLICATION, &ImagePath.File.Header), EFI_VOLUME_FULL);
}

/** A TCG2 service that fails a measurement but still reports the TPM present. **/
STATIC EFI_STATUS EFIAPI
FailWithoutRevoking (
  EFI_TCG2_PROTOCOL *This,
  UINT64 Flags,
  EFI_PHYSICAL_ADDRESS Address,
  UINT64 Size,
  EFI_TCG2_EVENT *Event
  )
{
  return EFI_DEVICE_ERROR;
}

typedef enum {
  EventAllocation, PathAllocation, GptRead, FvLookup, FvAddress, ForeignTcg2, PreparationFaults
} PREPARATION_FAULT;

STATIC VOID
InjectPreparationFault (
  PREPARATION_FAULT Fault
  )
{
  switch (Fault) {
    case EventAllocation: FailEventAllocation = TRUE; break;
    case PathAllocation: FailPathAllocation = TRUE; break;
    case GptRead: GptDevice = TRUE; break;
    case FvLookup: FvFailure = 1; mTcg2MeasuredHobData = &MeasuredFv; break;
    case FvAddress: FvFailure = 2; mTcg2MeasuredHobData = &MeasuredFv; break;
    default: mTcg2Protocol.HashLogExtendEvent = FailWithoutRevoking; break;
  }
}

// A failure that Tcg2Dxe did not see is revoked by image authorization,
// which the platform reports to Tcg2Dxe: later images load unmeasured.
STATIC VOID
PreparationFailuresRevoke (
  VOID **State
  )
{
  EFI_TCG2_HASH_LOG_EXTEND_EVENT Original = mTcg2Protocol.HashLogExtendEvent;

  for (PREPARATION_FAULT Fault = 0; Fault < PreparationFaults; ++Fault) {
    ResetConsumer ();
    InjectPreparationFault (Fault);
    assert_int_equal (Authorize (Loader.Bytes), EFI_SUCCESS);
    AssertDecision ("TPM ImageMeasure:", "continuing");
    mTcg2Protocol.HashLogExtendEvent = Original;
    FvFailure = 0;
    GptDevice = FALSE;
    assert_int_equal (RevokeCalls, 1);
    assert_int_equal (HashCalls, 0);
    AssertLaterImagesUnmeasured ();
    if (Fault == GptRead) {
      assert_true (DiskReads > 0);
      assert_false (mTcg2MeasureGptTableFlag);
    }
  }
}

STATIC VOID
LogInitializationFailureAllowsImages (
  VOID **State
  )
{
  ResetConsumer ();
  AllowInit = TRUE;
  FailPage = 1;
  gEfiTpmDeviceInstanceTpm20DtpmGuid.Data1 = 1;
  assert_int_equal (DriverEntry (NULL, NULL), EFI_SUCCESS);
  AllowInit = FALSE;
  assert_int_equal (RevokeCalls, 1);
  AssertDecision ("TPM Tcg2Dxe:", "continuing");
  AssertLaterImagesUnmeasured ();
  assert_int_equal (HashCalls, 0);
}

STATIC VOID
AbsentTpmAllowsImagesWithoutRevocation (
  VOID **State
  )
{
  ResetConsumer ();
  mTcgDxeData.BsCap.TPMPresentFlag = FALSE;
  assert_int_equal (Authorize (Loader.Bytes), EFI_SUCCESS);
  assert_int_equal (Authorize (Kernel.Bytes), EFI_SUCCESS);
  assert_int_equal (RevokeCalls, 0);
  assert_int_equal (HashCalls, 0);
  AssertNoImageDecision ();
}

// Without a revocable TPM, a failed measurement never authorizes an image.
STATIC VOID
RefusedRevocationStopsAuthorization (
  VOID **State
  )
{
  // Tcg2Dxe stops on its own failures; see Tcg2FailureTest.
  for (UINTN Row = 0; Row < 2; ++Row) {
    ResetConsumer ();
    RevokeMissing       = Row == 0;
    RevokeStatus        = EFI_UNSUPPORTED;
    FailEventAllocation = TRUE;

    ExpectStop = TRUE;
    if (setjmp (Stop) == 0) {
      Authorize (Loader.Bytes);
      fail_msg ("Image authorization returned without a revoked TPM");
    }

    assert_int_equal (RevokeCalls, RevokeMissing ? 0 : 1);
    assert_true (mTcgDxeData.BsCap.TPMPresentFlag);
    AssertDecision ("TPM ImageMeasure:", "stopping");
  }
}

STATIC VOID
SignatureErrorStillDenies (
  VOID **State
  )
{
  UINTN Output;

  ResetConsumer ();
  InjectStatus = EFI_DEVICE_ERROR;
  assert_int_equal (Authorize (Loader.Bytes), EFI_SUCCESS);
  Output = SerialLength;
  VerificationStatus = EFI_SECURITY_VIOLATION;
  assert_int_equal (Authorize (Kernel.Bytes), EFI_SECURITY_VIOLATION);
  VerificationStatus = EFI_ACCESS_DENIED;
  assert_int_equal (Authorize (Kernel.Bytes), EFI_ACCESS_DENIED);
  assert_int_equal (VerificationCalls, 3);
  assert_int_equal (RevokeCalls, 1);
  // Denied by verification: measurement never ran, so no decision.
  assert_int_equal (SerialLength, Output);
}

// A malformed image is not a measurement failure: it cannot buy its load
// with a revocation.
STATIC VOID
MalformedImageDeniedWithoutRevocation (
  VOID **State
  )
{
  ResetConsumer ();
  ZeroMem (Kernel.Bytes, sizeof (Kernel.Bytes));
  assert_true (EFI_ERROR (Authorize (Kernel.Bytes)));
  assert_int_equal (RevokeCalls, 0);
  assert_true (mTcgDxeData.BsCap.TPMPresentFlag);
  AssertNoImageDecision ();
}

/**
  Give the image a certificate table that the PE/COFF loader accepts but
  that, with the image's sections, extends past the end of the file.
**/
STATIC VOID
MakeCertificateOverrun (
  UINT8 *Image
  )
{
  EFI_IMAGE_NT_HEADERS64 *Nt = (VOID *)(Image + 0x80);

  Nt->OptionalHeader.DataDirectory[EFI_IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = 0;
  Nt->OptionalHeader.DataDirectory[EFI_IMAGE_DIRECTORY_ENTRY_SECURITY].Size           = sizeof (Loader.Bytes) - 0x400;
}

// An image that loads but fails measurement validation is denied, as
// upstream does, before the PCR extend and without a revocation.
STATIC VOID
MalformedMeasurementDeniedWithoutRevocation (
  VOID **State
  )
{
  PE_COFF_LOADER_IMAGE_CONTEXT Context = { .Handle = Loader.Bytes, .ImageRead = DxeTpm2MeasureBootLibImageRead };

  ResetConsumer ();
  MakeCertificateOverrun (Loader.Bytes);
  mTcg2ImageSize = sizeof (Loader.Bytes);
  assert_int_equal (PeCoffLoaderGetImageInfo (&Context), RETURN_SUCCESS);
  assert_int_equal (Authorize (Loader.Bytes), EFI_UNSUPPORTED);
  assert_int_equal (HashCalls, 1);
  assert_int_equal (ExtendCalls, 0);
  assert_int_equal (RevokeCalls, 0);
  assert_true (mTcgDxeData.BsCap.TPMPresentFlag);
  assert_int_equal (mTcgDxeData.BsCap.ActivePcrBanks, EFI_TCG2_BOOT_HASH_ALG_SHA256);
  assert_int_equal (VerificationCalls, 1);
  AssertNoImageDecision ();
}

// A healthy measurement extends and logs the image, with no decision.
STATIC VOID
ImageMeasured (
  VOID **State
  )
{
  ResetConsumer ();
  assert_int_equal (Authorize (Loader.Bytes), EFI_SUCCESS);
  assert_int_equal (ExtendCalls, 1);
  assert_int_equal (RevokeCalls, 0);
  assert_true (mTcgDxeData.BsCap.TPMPresentFlag);
  assert_true (mTcgDxeData.EventLogAreaStruct[1].EventLogSize > 0);
  AssertNoImageDecision ();
}

STATIC VOID
CcFailurePolicyUnchanged (
  VOID **State
  )
{
  ResetConsumer ();
  CcDevice = TRUE;
  InjectStatus = EFI_DEVICE_ERROR;
  assert_int_equal (Authorize (Loader.Bytes), EFI_DEVICE_ERROR);
  assert_int_equal (CcCalls, 1);
  InjectStatus = EFI_VOLUME_FULL;
  assert_int_equal (Authorize (Kernel.Bytes), EFI_SUCCESS);
  assert_int_equal (CcCalls, 2);
  assert_int_equal (RevokeCalls, 0);
}

int
main (
  void
  )
{
  const struct CMUnitTest Tests[] = {
    cmocka_unit_test (FirstFailureAllowsLoaderAndKernel),
    cmocka_unit_test (DirectErrorsRemainHonest),
    cmocka_unit_test (LogFullErrorRemainsHonest),
    cmocka_unit_test (PreparationFailuresRevoke),
    cmocka_unit_test (LogInitializationFailureAllowsImages),
    cmocka_unit_test (AbsentTpmAllowsImagesWithoutRevocation),
    cmocka_unit_test (RefusedRevocationStopsAuthorization),
    cmocka_unit_test (SignatureErrorStillDenies),
    cmocka_unit_test (MalformedImageDeniedWithoutRevocation),
    cmocka_unit_test (MalformedMeasurementDeniedWithoutRevocation),
    cmocka_unit_test (ImageMeasured),
    cmocka_unit_test (CcFailurePolicyUnchanged)
  };
  return cmocka_run_group_tests (Tests, NULL, NULL);
}
