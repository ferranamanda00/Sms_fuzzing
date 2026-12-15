---
name: 3gpp-message-implementation
description: Use when adding or changing a 3GPP-specified message or procedure in this SS7/SIGTRAN repository, especially when normative details span multiple specifications or protocol layers.
---

# Implementing a 3GPP Message in This Repository

Use this skill to take a protocol message from its normative specification through evidence-based analysis, a saved implementation plan, and a layered repository change. Keep standards research focused on the clauses needed for the target message.

## Workflow

### 1. Establish scope and repository reality

1. Identify the exact operation/message name, direction, peer roles, protocol release if known, and requested deliverable (research, plan, implementation, or all).
2. Read repository instructions and inspect the current source, public APIs, build manifests, tests, and integration harness relevant to the message. Search with `rg`; do not infer file paths from README diagrams or prior plans without checking the current tree. Trace the actual callers and data path from application entry through encoder and send API to the receive path before assigning files.
3. Trace the actual wire path and assign ownership to layers before designing code. Use the repository's existing layering:

   `application → MAP/operation codec → TCAP → SCCP → M3UA → SCTP`

   SGsAP uses SCTP directly. Each layer owns its own protocol state and only consumes/emits its immediate interface. Applications own business behavior; they must not construct or parse lower-layer headers.

   Preserve the repository's agreed transport conventions: PPID follows the protocol (M3UA = 3, SGsAP = 0); SCTP stream 0 is for control and stream 1 for data. Do not add PPID/stream columns to a route database when these values are fixed by protocol. Local and remote SCTP endpoints belong to connection/route configuration. The current M3UA role is a client toward the STP; do not add a server role for newly initiated associations unless requested.

   If the operation, interface boundary, direction, or peer role cannot be inferred from the request and current code, ask only for the missing fact before implementing. Do not turn an ambiguous “packet” request into a guessed operation or a speculative implementation.

### 2. Acquire the normative material

1. Search for the relevant 3GPP/ETSI deliverables and download PDFs from official ETSI or 3GPP sources. Record exact TS number, version, release, URL, and retrieval date in the plan.
2. Honor an explicit user release/profile first. Otherwise prefer the release used by the core specification and peer profile; if neither is known, use the official current version in the same release family as the core spec. Do not mix releases silently. Record conflicts and check for changed behavior.
3. Save source PDFs under `documentation/PDF/`. Convert each with the general repository tool:

   ```powershell
   python tools/pdf_to_markdown.py documentation/PDF/<specification>.pdf
   ```

   This creates Markdown under `documentation/MD/` for PDFs in the PDF folder. Confirm the tool reports validation passed and the output exists. If download is explicitly disallowed, honor that: use existing local artifacts with verifiable official provenance/version or targeted official online material without saving a PDF. If the official source is unavailable, do not present an unofficial copy as normative; report the gap. If conversion fails, fix the dependency/tool or stop standards-dependent implementation; never treat failed conversion as success.
4. Follow each normative cross-reference that supplies a field encoding, procedure, error, timer, or role needed by the target message. Continue through references until every implementation-critical field and transition has a source or is explicitly marked unresolved. Do not download unrelated bibliography entries.

### 3. Extract and analyze only relevant sections

1. Do not read a large converted specification in full. Locate operation names, ASN.1 types, clause numbers, table titles, errors, and cross-references with `rg` or a short script. Print bounded context around matches with `Select-Object`, `sed`, or a script.
2. Inspect the exact clauses and tables for operation code, argument/result schema, mandatory/optional fields, lengths, encoding, direction, peer roles, dialogue/application context, response correlation, errors, timers, and version compatibility. For each encoding reference, record the referenced clause and confirm where that encoding is actually defined.
3. Trace each encoding or procedure reference to its source specification and repeat targeted extraction there. Cross-check the original PDF page when Markdown conversion is ambiguous, especially tables, ASN.1 optionality, bit fields, and BER examples.
4. Keep protocol layers distinct. For example, a radio-interface `Facility`/ROSE component in TS 24.080 is not automatically the MAP component encoded inside TCAP over SCCP. State which interface each specification describes.
5. Separate confirmed normative facts from implementation choices and peer-profile questions. Never guess DCS values, OIDs, addressing, timers, or role assumptions when the standard/profile does not determine them.
6. Do not implement a standards-dependent field or transition with a guessed default. An unresolved required rule stays unsupported/deferred until an authoritative source or peer profile supplies it. Existing source or tests alone count only as evidence of current repo behavior, not proof of standards conformance. A user-supplied capture/vector or verified peer capture can support a narrowly scoped fixture/interoperability check; label that claim accordingly and do not generalize it into normative behavior.

### 4. Write and save the plan

1. Produce an implementation-oriented summary with source clauses/pages, message direction and role, fields and constraints, encoding steps, operation/error codes, transaction behavior, and unresolved interoperability details.
2. Inspect actual repository files and APIs, then map proposed changes to concrete existing files or clearly marked new files. Include codecs, state ownership, build manifests, application entry points, documentation, and requested verification.
3. Ensure `documentation/plans/` exists. Save every discussed/agreed implementation plan there using a descriptive lowercase filename. Follow [`plan-template.md`](plan-template.md), update `documentation/plans/README.md`, then verify the plan and index links resolve.
4. If the user asked only for research or a plan, finish with the saved plan and findings. If the user asked to implement, continue after the plan is concrete; do not stop for redundant approval when the request already authorizes implementation. Incorporate plan feedback before coding.
5. Every plan that reaches completion must include a concrete local end-to-end test and a packet-capture recipe that can verify its transport flow. Name the peers, interface, ports/filter, command to run the test, expected success evidence, and command to inspect the capture. Keep this test proposal in the saved plan and suggest it in the final response, even when implementation has only codec-level verification so far; clearly distinguish what was executed from what remains for the user to run.

### 5. Implement with layer boundaries

1. Implement each protocol unit in its owning layer: message arguments and operation codes in the relevant MAP module; dialogue, transaction IDs, and Invoke IDs in TCAP; addresses and SCCP messages in SCCP; ASP/control/DATA routing in M3UA; association, bind, PPID, stream, and SCTP events in SCTP.
2. M3UA DATA handling passes routing labels and user bytes upward without inspecting SCCP, TCAP, MAP, BSSAP, or RANAP. M3UA control procedures stay in the shared M3UA session. SCTP does not decide M3UA responses.
3. Keep application code focused on business input/output and use the stack's public APIs. Do not duplicate protocol behavior in applications or combine multiple layers into an application packet constructor.
4. Avoid unrelated refactors. Preserve existing user changes. Add or run tests/builds only when the user requests verification or repository instructions require it; describe exactly what was and was not verified.
5. For local integration tests, use `127.0.0.1` endpoints and synthetic database rows/schema if route lookup needs a database; do not make external production endpoints a prerequisite. Give a runnable capture procedure for every completed plan: start `sudo tcpdump` on `lo` with `-nn -s 0 -U`, a filter for the test's protocol/ports, and a PCAPNG output under `tests/captures/`; run the integration command in another terminal; stop capture cleanly; then give a command to inspect the saved packets. State what the capture proves at the transport layer and which application/peer assertions prove decoded protocol content. Never imply a packet capture was produced unless the command actually ran and the file was checked.
6. Update the saved plan with implementation status, actual file changes, verification results, and remaining peer interoperability checks. Keep the central plan index current. Commit only when explicitly requested, and stage only the task's files so pre-existing changes are not included.
7. Long-running client connections toward a lab peer that starts listening at the same time may race (`connect: Connection refused` on WSL/slow start). Prefer the `--retry-connect` flag of the SS7 apps (30 attempts x 200 ms) or start the listener first and sleep, instead of editing per-case sleeps into the harness.

### 6. Service-layer (primitives) work

When the task is to expose stack codecs as services to external modules (an
"external module" = a separate application such as a USSD Center, SM message
center or paging center), apply the architecture recorded in
[`documentation/plans/ss7_service_primitives_architecture.md`](../../documentation/plans/ss7_service_primitives_architecture.md)
and the per-service transaction documents under `documentation/MD/`:

1. **Direction of dependencies (hexagonal).** The stack is the domain:
   SCTP → M3UA → SCCP → TCAP → MAP codecs. An external service user depends
   only on ports, in this order of preference: registered C callbacks (ports
   in), request/response helper calls (ports out), pluggable stores/caches
   (secondary ports). Applications never construct or parse TCAP bytes and
   never touch lower layers.

   ```text
   service core (ports/adapters)   ← new code lands here: src/service/*
        |  MAP/TR-level primitives
   tcap.c (dialogue, OTID/DTID, invoke ID)  → sccp.c → m3ua_session.c → sctp
   ```

2. **Primitive naming.** `<SERVICE>_request(ctx, params)` for outgoing
   operations, `<SERVICE>_indication` callback with a decoded struct and a
   `dialog_ctx` for incoming ones, `<SERVICE>_response(ctx, params)` and
   `<SERVICE>_error_indication` to finish. Data crosses as already-decoded
   structs (`map_mo_fsm_t`, `map_ussd_arg_t`, `sri_sm_result_t`,
   `sms_tpdu_t`); digits arrive as strings via TBCD helpers. Never leak TLV
   buffers as the primary interface.

3. **TCAP transactional invariants** (implemented in `tcap.c`; read
   `build_tcap_continue_invoke`, `build_tcap_continue_result`,
   `parse_tcap_continue`, `parse_tcap_end` before touching dialogs):
   - Outgoing `Begin` = our OTID; the matching `End` must carry DTID == that
     OTID. Key dialogs by that uint32, both directions.
   - Menu/multi-phase dialogs ride `Continue` (0x65): our message carries a
     fresh OTID plus DTID = the peer's transaction id. Continue does not need
     a dialogue portion in this repository's profile.
   - Inside components, `Invoke` carries invokeID/opcode as plain `02` TLVs,
     but `ReturnResultLast` wraps the opcode in a `0x30 SEQUENCE`; parsers
     must accept both layouts (this was proven necessary by round-trip
     testing, not invented).
   - While waiting for one transaction's result, filter events by DTID and
     ignore interleaved dialogues: two dialogs on one association is the
     normal case, not an error (proven live in the USSD-center demo).

4. **Transaction cache model.** Canonical dialog state = in-process hash
   (`map_dialog` plan) keyed by transaction id; adapters may swap it for
   Redis (`HSET` + TTL) only for multi-worker/HA deployments; durable state
   (SMS queue, paging history, USSD audit) belongs in SQLite adapters.
   Never make Redis or any external daemon a build/runtime dependency.

5. **Identity and correlation conventions.** USSD identifies the user by
   MSISDN (USSD-Arg `[0]` or SCCP cgPA GT) and allows one dialog per MSISDN
   (busy = MAP user error 72). SMS MT routing uses the `networkNode-Number`
   from the `sendRoutingInfoForSM` result as the serving-node GT, never the
   HLR GT. Paging responses arrive on the same leg used to page (SCCP Class
   2 connection or SGsAP association).

6. **Reference implementation to copy from.** `src/app/ussd_center.c` +
   `tests/integration_peer.c` mode `ussd-center` demonstrate the full pattern:
   service endpoint on the stack APIs, TCAP Continue dialog, DTID filtering,
   and a random-MSISDN/random-order/scenario-asserting test peer. Reuse its
   marker (`*_OK`) style: peer prints a distinct uppercase marker per stage,
   the app prints `RESULT=` or `SERVICE_NAME_...` lines, and the final proof
   is a consistency assertion across two legs (e.g. the saldo of a USSD
   answer equals the saldo of the SMS later delivered for the same MSISDN).

## Normative-verification and debugging lessons (paging, 2026-10-18)

Generalized from the paging-service increment. These harden the workflow rules
above; read them before coding any fixture from memory.

1. **Inspect the standard, always, even for "well-known" messages.** Every
   first-fixture code built from memory in the paging work was wrong:
   - 2G: there is no BSSMAP "Paging Response" and `0x06` was a guess — the
     radio response rides in **COMPLETE LAYER 3 INFORMATION = 0x57**
     (TS 48.008 3.1.10 + table 3.2.2.1).
   - 3G: `id-InitialUE-Message` is **19**, not 22; `id-LAI` = **15**,
     `id-NAS-PDU` = **16** (TS 25.413 RANAP-Constants).
   - 4G: SGsAP-SERVICE-REQUEST is **0x06** (the guessed `0x0D` is
     ALERT-REQUEST); SERVICE-REQUEST carries **no LAI, no TMSI, no MME
     name** (29.118 table 8.17.1), and the IEIs `0x0B`/`0x30` were wrong —
     MME name = `0x09`, NAS container = `0x16` per table 9.3.1.
   Rule: verify every message type, procedure code and IE identifier against
   the tables of the acquired spec before writing the constant. Cite the
   table in a comment. Converted MDs often render bit fields as spaced
   binary strings ("0000 0110"), so `rg`/`grep` for those forms, and locate
   the "RANAP-Constants"-style `INTEGER ::=` value tables for procedure ids.
2. **A builder↔decoder round trip proves consistency, not conformance.** Both
   ends share the same mistake, so wrong codes pass perfectly. The only
   defense is the spec-checked fixture, plus peer captures when available.
3. **When a cross-end codec mismatch appears, hexdump at both ends.** Print
   the exact bytes queued for send at the sender and the received bytes at
   the receiver, then compare. The paging CC bug was found in one run this
   way: the fake peer built the CC with the CR's *destination* reference
   (a 0xFFFFFFFF sentinel) instead of the CR's *source* local reference —
   the CC's destination local reference is the originator's SLR. Do not
   theorize from parsed float/int fields.
4. **Stale objects cause silent protocol truncation.** The Makefile's
   `%.o: %.c` rule has no header dependencies; after editing a header,
   un-rebuilt objects kept the old struct layout and looked like a flaky
   SRI `-13` timeout. Always `make clean` after header changes, and always
   rebuild both test binaries before re-testing a "fix" (one fix looked
   failed only because the peer binary was stale).
5. **ETSI PDF acquisition recipe** (official source, no landing-page):
   tree `https://www.etsi.org/deliver/etsi_ts/<grp>/<spec>/<ver>_60/<file>.pdf`
   where `<grp>` is the *hundreds band* of the TS number
   (`125413 → 125400_125499`, `123272 → 123200_123299`), the version dir is
   from the spec's listing page (`grep` for `[0-9]{2}\.[0-9]{2}\.[0-9]{2}_60`),
   and the file is `ts_<num>v<M><mm><rr>r?00p` unspaced, e.g.
   `ts_125413v190000p.pdf`. Plain `curl` returns 403; a browser User-Agent
   string is required. Verify `file` says PDF and record version + URL +
   retrieval date in the plan's Normative-sources table.
6. **Conversion tool quirks.** MarkItDown output commonly lacks the final
   newline; the repo tool now appends it instead of reporting a false
   truncation problem. `markitdown[pdf]` is unavailable system-wide on this
   host (PEP 668): use a venv (`python3 -m venv /tmp/opencode-venv-markitdown`)
   and run the tool with that interpreter.
7. **Never `pkill -f <tool-name>` from inside a tool session**: the pattern
   matches the shell's own command line and kills the session. Track the
   listener PID (`$!`) and `kill $PID`.

## PCAP and Wire Capture Analysis Methodology

Use this systematic approach whenever reverse-engineering real-network traffic, validating wire conformance, or debugging protocol mismatches against real operator captures:

### 1. Proactively Requesting PCAP Snippets from the User
When wire behavior, field presence, opcode pairing, or vendor-specific options are ambiguous, underspecified, or conflicting between 3GPP standards and the live network:
- **DO NOT GUESS.** Telecom operators and HLR/VLR vendors frequently employ specific dialects, optional parameters, or proprietary encapsulation not obvious from abstract ASN.1 alone.
- **Explicitly request PCAP excerpts from the user:** Ask for both:
  1. The **dissected packet tree** (from Wireshark/tshark) showing the decoded layers (SCTP → M3UA → SCCP → TCAP → MAP).
  2. The **raw hex bytes** (Packet Bytes / hex dump) corresponding to the exact frame(s) of interest.
- Formulate the request clearly, specifying which leg of the dialogue is needed (e.g., initial `Begin`, intermediate `Continue` menu prompt, subscriber answer `Continue`, or terminal `End`).

### 2. Dissecting User-Provided Hex and Tree Chunks
When the user provides packet snippets:
1. **Outer-to-Inner Layer Mapping:**
   - **M3UA:** Extract Message Class (e.g. 0x01 Transfer), Message Type (0x01 Data), Protocol Data parameters (OPC, DPC, SI, NI, MP, SLS).
   - **SCCP:** Verify message type (e.g., 0x09 UDT). Decode Called and Calling Party Addresses (AI, Routing Indicator, Global Title indicator, SSN, translation type, numbering plan, nature of address, BCD digits).
   - **TCAP:** Identify the Package Type:
     - `0x62` = `Begin` (OTID)
     - `0x65` = `Continue` (OTID + DTID)
     - `0x64` = `End` (DTID)
     - `0x67` = `Abort` (DTID + P-Abort/User-Abort)
2. **Dialogue Portion & Application Context (Tag `0x6B`):**
   - Inspect whether tag `0x6B` is present before the Component Portion (`0x6C`).
   - Traverse the ASN.1 structure:
     `0x6B` (dialoguePortion) → `0x28` (EXTERNAL) → `0xA0` (single-ASN1-type) →
     - In `Begin`: `0x60` (`AARQ-apdu`) → Application Context Name OID (tag `0x06`).
     - In `Continue`: `0x61` (`AARE-apdu`) → `0x06` (OID) + `0xA2` (`result: accepted(0)`) + `0xA3` (`result-source-diagnostic: dialogue-service-user(0)`).
3. **MAP-OpenInfo and Subscriber Identity Extraction:**
   - Inside `AARQ-apdu` (`0x60`), search for `user-information` (tag `0xBE`):
     `0xBE` → `0x28` (EXTERNAL, OID `map-DialogueAS` `0.4.0.0.1.1.1.1`) → `0xA0` (single-ASN1-type) → `0xA0` (`map-open` / `MAP-OpenInfo`).
   - Tags inside `MAP-OpenInfo`:
     - Tag `0x80` (`destinationReference`): carries the subscriber **IMSI** (E.212, nature/NPI byte `0x96` followed by packed BCD nibbles).
     - Tag `0x81` (`originationReference`): carries the **VLR GT** or HLR address (E.164, nature/NPI byte `0x91` followed by packed BCD nibbles).
   - **Key Finding:** In real network USSD, the subscriber's MSISDN is often absent from both SCCP CgPA and the MAP arguments. The IMSI in `MAP-OpenInfo` is the primary, authoritative subscriber identifier.
4. **MAP Component Portion (Tag `0x6C`):**
   - Check component tag: `0xA1` (`Invoke`), `0xA2` (`ReturnResultLast`), `0xA3` (`ReturnError`), `0xA4` (`Reject`).
   - Extract `invokeID` (tag `0x02`), `opCode` (tag `0x02` localValue or wrapped in `0x30 SEQUENCE`), and argument/result SEQUENCE (`0x30`).
   - Parse GSM 03.38 Data Coding Scheme (`0x04 0x01 0x0F` for 7-bit default alphabet, language unspecified) and unpack the packed 7-bit septets from the octet string.

---

## Real-World Multi-Step USSD Dialogue Wire Conformance (2026-10-23)

Derived from live network packet analysis of parental control / mobile menu dialogues:

### 1. The Authoritative 4-Message Sequence
A complete interactive USSD menu transaction (e.g. `*55#` -> prompt for child number -> answer -> confirmation) spans four distinct wire messages across two correlated transactions:

```text
Subscriber / HLR                                        USSD Center / Service Node
       |                                                            |
       |  1. TCAP Begin (OTID=X)                                    |
       |     DialoguePortion: AARQ (networkUnstructuredSsContext-v2)|
       |       user-information: MAP-OpenInfo (IMSI, VLR GT)        |
       |     Component: Invoke (InvokeID=1, Opcode=59)              |
       |       processUnstructuredSS-Request ("*55#")               |
       | ---------------------------------------------------------> |
       |                                                            |
       |  2. TCAP Continue (OTID=Y, DTID=X)                         |
       |     DialoguePortion: AARE (accepted, echoed AC OID)        |
       |     Component: Invoke (InvokeID=33, Opcode=60)             |
       |       unstructuredSS-Request ("Introduzca el numero...")   |
       | <--------------------------------------------------------- |
       |                                                            |
       |  3. TCAP Continue (OTID=X, DTID=Y)                         |
       |     Component: ReturnResultLast (InvokeID=33, Opcode=60)   |
       |       unstructuredSS-Request (child MSISDN digits)         |
       | ---------------------------------------------------------> |
       |                                                            |
       |  4. TCAP End (DTID=X)                                      |
       |     Component: ReturnResultLast (InvokeID=1, Opcode=59)    |
       |       processUnstructuredSS-Request ("Solicitud en proc...")|
       | <--------------------------------------------------------- |
```

### 2. Critical Opcode Pairing Rules
- **Phase 1 (Subscriber Initiated):** Opcode **59** (`processUnstructuredSS-Request`).
- **Phase 2 (Menu Prompt & Answer):** Opcode **60** (`unstructuredSS-Request`).
  - Msg 2 is an **Invoke of Opcode 60** initiated by the network to request additional unstructured data from the mobile station.
  - Msg 3 is the **ReturnResultLast of Opcode 60** returning the subscriber's input.
- **Phase 3 (Dialogue Termination):** Opcode **59** (`processUnstructuredSS-Request`).
  - Msg 4 is the **ReturnResultLast of Opcode 59**, which closes the initial `processUnstructuredSS-Request` invocation started in Msg 1.
- **Gotcha:** Never use Opcode 59 for the menu Invoke in Msg 2. Real network HLRs will reject it or terminate the dialogue. Only use Op 60 for the intermediate menu request/result, and finish with Op 59 to close the outer transaction.

### 3. Subscriber Authorization by IMSI
- Real-world networks route USSD via STP/HLR where SCCP CgPA is the HLR/VLR GT.
- Authorizations in the database must key on `guardian_imsi` (extracted from `MAP-OpenInfo`), mapping to `guardian_msisdn` for subsequent SMS notifications.
- The C service layer must parse the `MAP-OpenInfo` BCD fields in `parse_tcap_begin` and pass `imsi` to the authorization lookup.
- **Gotcha on Call Sites:** When modifying authorization signatures (e.g. adding `guardian_imsi`), inspect and update all call sites across the application, including pre-flight smoke checks in `main()` that test DB connectivity before attaching to the network.

### 4. Wire Addressing & Routing Rules (M3UA Routing Labels & SCCP Addresses)
Derived from live HLR ↔ Service Node network interconnection:

#### A. M3UA Routing Labels (OPC / DPC)
- **Inbound (HLR → Service Node):**
  - **OPC:** HLR SPC (the originating network entity).
  - **DPC:** Service Node SPC (`paging_app_socket.opc`, e.g., 2049).
- **Outbound (Service Node → HLR, Continue/End replies):**
  - **OPC:** Service Node SPC (`paging_app_socket.opc`, e.g., 2049).
  - **DPC:** Serving STP SPC (`paging_app_stp.opc`, e.g., 2079).
- **Critical Rule:** Never hardcode point codes in application or peer code (e.g. `2059` or `2014`). All SPCs must be dynamically loaded from the database (`paging_app_socket` and `paging_app_stp`).

#### B. SCCP Addressing (CdPA / CgPA)
- **Inbound (HLR → Service Node):**
  - **Called Party Address (CdPA):** Service Node GT (`paging_app_socket.gt`, e.g., `5354990018`), **SSN = 8** (gsmSCF / USSD-GW).
  - **Calling Party Address (CgPA):** HLR GT (`paging_app_gtroute` role='HLR', e.g., `5354990003`), **SSN = 6** (HLR per 3GPP TS 23.003 §8).
  - **Crucial Gotcha:** The subscriber's MSISDN must **NEVER** be used as the SCCP Calling Party Address (CgPA). The originator is the network HLR. The subscriber's MSISDN belongs in the MAP argument `msisdn` field (TS 29.002 §17.6.4), and subscriber IMSI in `MAP-OpenInfo`.
- **Outbound (Service Node → HLR):**
  - **Called Party Address (CdPA):** HLR GT (echo of incoming CgPA, or fallback `paging_app_gtroute` role='HLR'), **SSN = 6** (HLR SSN).
  - **Calling Party Address (CgPA):** Service Node GT (`paging_app_socket.gt`), **SSN = 8** (gsmSCF / USSD-GW).
  - **Crucial Gotcha:** Outgoing USSD replies must **NOT** use `g_cfg.ssn` (=8) as the destination SSN. The destination is the HLR, so destination SSN must be 6 (or dynamically loaded from `gt_routes` where role='HLR').
- **Standard GT Encoding (ITU-T Q.713 / 3GPP TS 23.003):**
  - Routing Indicator: `0x00` (Route on GT).
  - Global Title Indicator: `0x04` (Translation Type, Numbering Plan, Encoding Scheme, Nature of Address).
  - Translation Type (TT): `0x00`.
  - Numbering Plan (NP): `0x01` (ISDN / Telephony, E.164).
  - Nature of Address Indicator (NAI): `0x04` (International number).
  - Address Indicator (AI): `0x12` (Route on GT, SSN present).

#### C. Unconditional DB Signalling Identity Loading
- Signalling identity (`socket_row_t` from `paging_app_socket` and `gt_route_t` from `paging_app_gtroute`) must be initialized **unconditionally at startup** in service applications (`parental_center`, `ussd_center`).
- Never bury database identity loading inside conditional blocks (e.g. only when paging ports `--pg-port` are configured); the main USSD/SMS endpoints require the DB identity as their authoritative source.

---

## Continuous Skill Evolution (Self-Update Mandate)

**MANDATORY META-INSTRUCTION FOR AGENTS:**
Whenever you discover, reverse-engineer, debug, or implement:
1. A new 3GPP/ETSI protocol message or service layer flow (e.g. USSD, SMS MT/MO, SRI, Paging, SGsAP, LCS/Location).
2. Wire-level quirks, vendor deviations, or real-world capture insights (e.g. tag sequences, opcode pairing, optional field quirks).
3. Useful debugging recipes, hexdump correlation tricks, or test harness hardening:

**YOU MUST IMMEDIATELY UPDATE THIS SKILL FILE (`SKILL.md`).**
Do not allow hard-won operational intelligence to be lost across conversation boundaries. Document the pattern, the rationale, and the concrete byte/spec evidence directly into this skill file.

## Required deliverable shape

When the user asks for end-to-end implementation, report:

1. Official specifications acquired, versions/releases, and repository PDF/Markdown paths.
2. Protocol facts needed by the implementation, with clause/table/page references and any unresolved profile facts.
3. The saved plan path under `documentation/plans/`.
4. Actual files changed, organized by layer, and a concise description of the resulting message flow.
5. Verification performed and its outcome, or state that verification was not requested/performed. Also provide the suggested end-to-end tcpdump test commands and expected observable evidence, even if the capture itself was not run.

Use [`plan-template.md`](plan-template.md) for the durable plan format. Keep all plans for future messages in `documentation/plans/`, not only in chat or beside the converted specifications.
