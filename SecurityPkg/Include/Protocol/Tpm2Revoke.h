/** @file
  Revoke the TPM for the rest of this boot instead of stopping the boot when a
  TPM or measurement fault leaves its PCRs unproven. A platform without this
  protocol cannot revoke its TPM: callers keep the fail-closed stop.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef TPM2_REVOKE_H_
#define TPM2_REVOKE_H_

#include <Uefi.h>

#define EDKII_TPM2_REVOKE_PROTOCOL_GUID \
  { 0x43e20ab7, 0x8e19, 0x45e0, { 0xba, 0xc1, 0x64, 0xd8, 0x02, 0x36, 0x19, 0xb1 } }

///
/// Signaled once, by the first successful revocation, if that is made before
/// ExitBootServices starts, so that Tcg2Dxe reports the TPM absent whichever
/// module revoked it. Repeated requests and revocations once ExitBootServices
/// has started do not signal it; Tcg2Dxe records its own revocations directly.
///
#define EDKII_TPM2_REVOKED_EVENT_GROUP_GUID \
  { 0xc746884a, 0xca2f, 0x4aeb, { 0x9c, 0x2f, 0x4a, 0x74, 0x5e, 0x65, 0x5a, 0x8a } }

/**
  Make the TPM unusable, by firmware and by the OS, for the rest of this
  boot. One-way and idempotent. When this call signals the revoked event
  group and Tcg2 is listening: called below TPL_NOTIFY, Tcg2 reports the TPM
  absent before this returns; at TPL_NOTIFY or above, its listener runs once
  the TPL drops below TPL_NOTIFY. Repeated requests, and requests once
  ExitBootServices has started, send no signal.

  @param[in] Reason  Why PCR protection is unproven, for diagnostics.
  @param[in] Status  The failure that left it unproven.

  @retval EFI_SUCCESS  No later TPM command is served in this boot: no
                       secret sealed to PCRs can be released.
  @retval Others       Revocation is unproven; the caller must stop.
**/
typedef
EFI_STATUS
(EFIAPI *EDKII_TPM2_REVOKE_FOR_BOOT)(
  IN CONST CHAR8  *Reason,
  IN EFI_STATUS   Status
  );

typedef struct {
  EDKII_TPM2_REVOKE_FOR_BOOT    RevokeForBoot;
} EDKII_TPM2_REVOKE_PROTOCOL;

extern EFI_GUID  gEdkiiTpm2RevokeProtocolGuid;
extern EFI_GUID  gEdkiiTpm2RevokedEventGroupGuid;

#endif
