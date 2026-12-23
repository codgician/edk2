# Tcg2Dxe, the HashLib router, Tpm2CommandLib and DxeTpm2MeasureBootLib
# against a fake TPM, with RELEASE semantics (no ASSERT).
set(TCG2_PCDS 8_PcdTpm2AcpiTableRev=4 32_PcdTcgLogAreaMinLen=4096 32_PcdTcg2FinalLogAreaLen=4096
  8_PcdTpmPlatformClass=0 32_PcdTcgPfpMeasurementRevision=0 32_PcdTcg2NumberOfPCRBanks=0
  32_PcdStatusCodeSubClassTpmDevice=0 BOOL_PcdFirmwareDebuggerInitialized=0 8_PcdEnableSpdmDeviceAuthentication=0)
list(TRANSFORM TCG2_PCDS PREPEND _PCD_GET_MODE_)
sky1_host_test(tcg2_pcr_banks
  SOURCES Tcg2BankTest.c
    ${EDK_ROOT}/SecurityPkg/Library/DxeTpm2MeasureBootLib/DxeTpm2MeasureBootLibSanitization.c
    ${EDK_ROOT}/MdePkg/Library/BaseSafeIntLib/SafeIntLib.c ${EDK_ROOT}/MdePkg/Library/BaseSafeIntLib/SafeIntLib64.c
    ${EDK_ROOT}/MdePkg/Library/BasePeCoffLib/BasePeCoff.c ${EDK_ROOT}/MdePkg/Library/BasePeCoffLib/PeCoffLoaderEx.c
  INCLUDES ${EDK_ROOT}/SecurityPkg/Library/DxeTpm2MeasureBootLib
  DEFINES MDEPKG_NDEBUG ${TCG2_PCDS}
    TEST_IMAGE="${PLAT_ROOT}/Platform/CIX/Sky1/Sky1ABL/HelloWorld.efi")
