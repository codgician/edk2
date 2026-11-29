/** @file
  Hand the bootloader's TPM 2.0 event log over to Tcg2Dxe.

  The bootloader measured itself and the payload before the payload started
  and recorded these measurements in a TCG PC Client crypto-agile event log.
  Each event of that log is published as a gTcgEvent2EntryHobGuid HOB, the
  same hand-off Tcg2Pei uses, so that Tcg2Dxe copies the events into the log
  it exposes without extending the PCRs again.

  The approach follows Dasharo's import of coreboot's TPM log
  (https://github.com/Dasharo/edk2/pull/139, BSD-2-Clause-Patent).

  Copyright (c) 2026, codgician. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include "UefiPayloadEntry.h"

#include <IndustryStandard/UefiTcgPlatform.h>
#include <Guid/TcgEventHob.h>

//
// Fixed part of TCG_PCR_EVENT2 preceding the digests:
// PCRIndex, EventType and TPML_DIGEST_VALUES.count.
//
#define TCG_PCR_EVENT2_FIXED_SIZE  (sizeof (TCG_PCRINDEX) + sizeof (TCG_EVENTTYPE) + sizeof (UINT32))

/**
  Validate the Spec ID event at the start of a crypto-agile event log.

  @param[in]  Log            Start of the event log.
  @param[in]  LogSize        Size of the event log area.
  @param[out] Algorithms     Digest algorithms listed by the Spec ID event.
  @param[out] AlgorithmCount Number of entries in Algorithms.
  @param[out] EventsOffset   Offset of the first event following the Spec ID event.

  @retval TRUE   The log starts with a valid "Spec ID Event03" event.
  @retval FALSE  The log is empty or malformed.
**/
STATIC
BOOLEAN
ParseSpecIdEvent (
  IN  CONST UINT8                            *Log,
  IN  UINT32                                 LogSize,
  OUT CONST TCG_EfiSpecIdEventAlgorithmSize  **Algorithms,
  OUT UINT32                                 *AlgorithmCount,
  OUT UINT32                                 *EventsOffset
  )
{
  CONST TCG_PCR_EVENT_HDR         *Header;
  CONST TCG_EfiSpecIDEventStruct  *SpecId;
  UINT32                          SpecIdSize;
  UINT32                          Count;

  if (LogSize < sizeof (TCG_PCR_EVENT_HDR) + sizeof (TCG_EfiSpecIDEventStruct) + sizeof (UINT32)) {
    return FALSE;
  }

  Header     = (CONST TCG_PCR_EVENT_HDR *)Log;
  SpecIdSize = ReadUnaligned32 (&Header->EventSize);
  if ((ReadUnaligned32 (&Header->PCRIndex) != 0) ||
      (ReadUnaligned32 (&Header->EventType) != EV_NO_ACTION) ||
      (SpecIdSize < sizeof (TCG_EfiSpecIDEventStruct) + sizeof (UINT32)) ||
      (SpecIdSize > LogSize - sizeof (TCG_PCR_EVENT_HDR)))
  {
    return FALSE;
  }

  SpecId = (CONST TCG_EfiSpecIDEventStruct *)(Header + 1);
  if ((CompareMem (SpecId->signature, TCG_EfiSpecIDEventStruct_SIGNATURE_03, sizeof (SpecId->signature)) != 0) ||
      (SpecId->specVersionMajor != TCG_EfiSpecIDEventStruct_SPEC_VERSION_MAJOR_TPM2))
  {
    return FALSE;
  }

  Count = ReadUnaligned32 ((CONST UINT32 *)(SpecId + 1));
  if ((Count == 0) ||
      (Count > (SpecIdSize - sizeof (TCG_EfiSpecIDEventStruct) - sizeof (UINT32)) / sizeof (TCG_EfiSpecIdEventAlgorithmSize)))
  {
    return FALSE;
  }

  *Algorithms     = (CONST TCG_EfiSpecIdEventAlgorithmSize *)((CONST UINT8 *)(SpecId + 1) + sizeof (UINT32));
  *AlgorithmCount = Count;
  *EventsOffset   = sizeof (TCG_PCR_EVENT_HDR) + SpecIdSize;
  return TRUE;
}

/**
  Determine the size of the event at the given offset.

  @param[in]  Log            Start of the event log.
  @param[in]  LogSize        Size of the event log area.
  @param[in]  Offset         Offset of the event.
  @param[in]  Algorithms     Digest algorithms listed by the Spec ID event.
  @param[in]  AlgorithmCount Number of entries in Algorithms.
  @param[out] EventSize      Size of the complete TCG_PCR_EVENT2 at Offset.

  @retval RETURN_SUCCESS        The event is well-formed.
  @retval RETURN_END_OF_MEDIA   No further event follows.
  @retval RETURN_COMPROMISED_DATA  The event is malformed.
**/
STATIC
RETURN_STATUS
GetEventSize (
  IN  CONST UINT8                            *Log,
  IN  UINT32                                 LogSize,
  IN  UINT32                                 Offset,
  IN  CONST TCG_EfiSpecIdEventAlgorithmSize  *Algorithms,
  IN  UINT32                                 AlgorithmCount,
  OUT UINT32                                 *EventSize
  )
{
  UINT32  DigestCount;
  UINT32  DigestIndex;
  UINT32  AlgorithmIndex;
  UINT16  AlgorithmId;
  UINT32  Position;
  UINT32  DataSize;

  if (LogSize - Offset < TCG_PCR_EVENT2_FIXED_SIZE) {
    return RETURN_END_OF_MEDIA;
  }

  //
  // The unused remainder of the log area is zero-filled. Every TCG_PCR_EVENT2
  // carries one digest per algorithm of the Spec ID event.
  //
  DigestCount = ReadUnaligned32 ((CONST UINT32 *)(Log + Offset + sizeof (TCG_PCRINDEX) + sizeof (TCG_EVENTTYPE)));
  if (DigestCount == 0) {
    return RETURN_END_OF_MEDIA;
  }

  if (DigestCount != AlgorithmCount) {
    return RETURN_COMPROMISED_DATA;
  }

  Position = Offset + TCG_PCR_EVENT2_FIXED_SIZE;
  for (DigestIndex = 0; DigestIndex < DigestCount; DigestIndex++) {
    if (LogSize - Position < sizeof (UINT16)) {
      return RETURN_COMPROMISED_DATA;
    }

    AlgorithmId = ReadUnaligned16 ((CONST UINT16 *)(Log + Position));
    Position   += sizeof (UINT16);
    for (AlgorithmIndex = 0; AlgorithmIndex < AlgorithmCount; AlgorithmIndex++) {
      if (ReadUnaligned16 (&Algorithms[AlgorithmIndex].algorithmId) == AlgorithmId) {
        break;
      }
    }

    if (AlgorithmIndex == AlgorithmCount) {
      return RETURN_COMPROMISED_DATA;
    }

    DataSize = ReadUnaligned16 (&Algorithms[AlgorithmIndex].digestSize);
    if (LogSize - Position < DataSize) {
      return RETURN_COMPROMISED_DATA;
    }

    Position += DataSize;
  }

  if (LogSize - Position < sizeof (UINT32)) {
    return RETURN_COMPROMISED_DATA;
  }

  DataSize  = ReadUnaligned32 ((CONST UINT32 *)(Log + Position));
  Position += sizeof (UINT32);
  if (LogSize - Position < DataSize) {
    return RETURN_COMPROMISED_DATA;
  }

  *EventSize = Position + DataSize - Offset;
  return RETURN_SUCCESS;
}

/**
  Walk the events following the Spec ID event and optionally publish them.

  @param[in]  Log            Start of the event log.
  @param[in]  LogSize        Size of the event log area.
  @param[in]  EventsOffset   Offset of the first event.
  @param[in]  Algorithms     Digest algorithms listed by the Spec ID event.
  @param[in]  AlgorithmCount Number of entries in Algorithms.
  @param[in]  Publish        Build a gTcgEvent2EntryHobGuid HOB for each event.
  @param[out] EventCount     Number of events in the log.

  @retval RETURN_SUCCESS            All events are well-formed.
  @retval RETURN_COMPROMISED_DATA   An event is malformed.
**/
STATIC
RETURN_STATUS
WalkEvents (
  IN  CONST UINT8                            *Log,
  IN  UINT32                                 LogSize,
  IN  UINT32                                 EventsOffset,
  IN  CONST TCG_EfiSpecIdEventAlgorithmSize  *Algorithms,
  IN  UINT32                                 AlgorithmCount,
  IN  BOOLEAN                                Publish,
  OUT UINT32                                 *EventCount
  )
{
  RETURN_STATUS  Status;
  UINT32         Offset;
  UINT32         EventSize;

  *EventCount = 0;
  for (Offset = EventsOffset; ; Offset += EventSize) {
    Status = GetEventSize (Log, LogSize, Offset, Algorithms, AlgorithmCount, &EventSize);
    if (Status == RETURN_END_OF_MEDIA) {
      return RETURN_SUCCESS;
    }

    if (RETURN_ERROR (Status)) {
      return Status;
    }

    //
    // BuildGuidDataHob() accepts at most 0xFFF8 bytes including the HOB header.
    //
    if (EventSize > 0xFFF8 - sizeof (EFI_HOB_GUID_TYPE)) {
      return RETURN_COMPROMISED_DATA;
    }

    if (Publish) {
      BuildGuidDataHob (&gTcgEvent2EntryHobGuid, (VOID *)(Log + Offset), EventSize);
    }

    (*EventCount)++;
  }
}

/**
  Publish the bootloader's TPM 2.0 event log entries as HOBs for Tcg2Dxe.

  The bootloader's Spec ID event is not published: Tcg2Dxe writes its own,
  listing the PCR banks it measures. The payload must be built to measure the
  banks the bootloader measured for the log to stay consistent.

  Nothing is published if the log is malformed, so that a partially imported
  log never claims to describe the PCRs.
**/
VOID
BuildTpm2EventLogHobs (
  VOID
  )
{
  RETURN_STATUS                          Status;
  VOID                                   *Log;
  UINT32                                 LogSize;
  CONST TCG_EfiSpecIdEventAlgorithmSize  *Algorithms;
  UINT32                                 AlgorithmCount;
  UINT32                                 EventsOffset;
  UINT32                                 EventCount;

  Status = ParseTpm2EventLog (&Log, &LogSize);
  if (RETURN_ERROR (Status)) {
    return;
  }

  if (!ParseSpecIdEvent (Log, LogSize, &Algorithms, &AlgorithmCount, &EventsOffset)) {
    DEBUG ((DEBUG_INFO, "Bootloader TPM 2.0 event log at %p is empty\n", Log));
    return;
  }

  Status = WalkEvents (Log, LogSize, EventsOffset, Algorithms, AlgorithmCount, FALSE, &EventCount);
  if (RETURN_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "Bootloader TPM 2.0 event log at %p is malformed, not importing it\n", Log));
    return;
  }

  WalkEvents (Log, LogSize, EventsOffset, Algorithms, AlgorithmCount, TRUE, &EventCount);
  DEBUG ((DEBUG_INFO, "Imported %u events from the bootloader TPM 2.0 event log\n", EventCount));
}
