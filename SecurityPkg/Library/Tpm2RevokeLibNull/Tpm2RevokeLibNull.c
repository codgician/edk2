/** @file
  Platforms without a revocable TPM keep the fail-closed stop.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Library/Tpm2RevokeLib.h>

/**
  @retval EFI_UNSUPPORTED  This platform cannot revoke its TPM.
**/
EFI_STATUS
EFIAPI
Tpm2RevokeForBoot (
  IN CONST CHAR8  *Reason,
  IN EFI_STATUS   Status
  )
{
  return EFI_UNSUPPORTED;
}
