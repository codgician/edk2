/** @file
  Revoke the TPM for the rest of this boot when PCR protection cannot be
  proven, instead of stopping the boot.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef TPM2_REVOKE_LIB_H_
#define TPM2_REVOKE_LIB_H_

#include <Uefi.h>

/**
  Make the TPM unusable, by firmware and by the OS, for the rest of this
  boot. One-way and idempotent.

  @param[in] Reason  Why PCR protection is unproven, for diagnostics.
  @param[in] Status  The failure that left it unproven.

  @retval EFI_SUCCESS  No later TPM command is served in this boot: no
                       secret sealed to PCRs can be released.
  @retval Others       Revocation is unavailable or unproven; the caller
                       must keep its fail-closed behaviour.
**/
EFI_STATUS
EFIAPI
Tpm2RevokeForBoot (
  IN CONST CHAR8  *Reason,
  IN EFI_STATUS   Status
  );

#endif
