/** @file
  A TPM 2.0 transport that firmware can withdraw for the rest of the boot.

  Its producer alone decides whether the TPM is usable. A consumer that finds
  the PCRs unproven calls Revoke and continues as if no TPM were present.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef EDKII_TPM2_TRANSPORT_H_
#define EDKII_TPM2_TRANSPORT_H_

typedef struct _EDKII_TPM2_TRANSPORT_PROTOCOL EDKII_TPM2_TRANSPORT_PROTOCOL;

/**
  Run one TPM command, as Tpm2SubmitCommand() in Tpm2DeviceLib.

  @retval EFI_SUCCESS           Output holds a TPM response, whatever its code.
  @retval EFI_BUFFER_TOO_SMALL  OutputSize holds the size the response needs.
  @retval EFI_DEVICE_ERROR      The TPM is not usable, or no longer.
**/
typedef
EFI_STATUS
(EFIAPI *EDKII_TPM2_SUBMIT)(
  IN     EDKII_TPM2_TRANSPORT_PROTOCOL  *This,
  IN     UINT32                         InputSize,
  IN     UINT8                          *Input,
  IN OUT UINT32                         *OutputSize,
  OUT    UINT8                          *Output
  );

/**
  Refuse every later TPM command in this boot, from firmware and from the OS,
  so that no secret sealed to a PCR can be released. One-way; the first Reason
  is kept. Callable up to and including ExitBootServices notifications.

  @param[in] Reason  Static string.
**/
typedef
VOID
(EFIAPI *EDKII_TPM2_REVOKE)(
  IN EDKII_TPM2_TRANSPORT_PROTOCOL  *This,
  IN CONST CHAR8                    *Reason
  );

struct _EDKII_TPM2_TRANSPORT_PROTOCOL {
  EDKII_TPM2_SUBMIT    Submit;
  EDKII_TPM2_REVOKE    Revoke;
  CONST CHAR8          *Failure;  ///< NULL while the TPM is usable, else why not.
};

extern EFI_GUID  gEdkiiTpm2TransportProtocolGuid;

#endif
