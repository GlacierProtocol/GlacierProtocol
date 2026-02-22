# Glacier v2 Proposal: Distributed Multisig Signing with PSBT

## Status
Draft proposal for review.

## Motivation
Current Glacier spending ceremonies are often executed with multiple signing keys in the same physical location and time window. While operationally simpler, this introduces a concentration risk during spend events.

Glacier v2 proposes a distributed signing process where each signer operates independently (different location and/or time), using PSBT as the signing artifact.

## Security Goals
- Avoid co-location of signing keys during spend.
- Keep private keys permanently site-bound.
- Require independent review by each signer.
- Preserve offline signing and verifiable transaction intent.

## Threat Model Improvements vs. Co-Located Ceremony
- **Single-site compromise:** attacker cannot obtain threshold signatures.
- **Physical coercion at one site:** does not grant spending capability.
- **Supply-chain/tampering at one signer host:** reduced blast radius due to independent signer validation.
- **Operational mistakes:** independent signer checks reduce correlated errors.

## Protocol Overview

### Roles
- **Coordinator (online, watch-only):** tracks UTXOs, constructs PSBTs, aggregates signatures, broadcasts finalized tx.
- **Signer_i (offline/air-gapped):** validates transaction intent and signs only with local key material.

### Key Material & Wallet Policy
- Use descriptor-based multisig policy (e.g., `wsh(sortedmulti(k,...))`).
- Store only xpub-level policy on coordinator (watch-only).
- Private keys remain on signer media/devices and never leave site.

### Signing Artifact
- Use PSBT (BIP174) for construction, transfer, partial signatures, and finalization.
- Transfer medium can be QR / removable media / one-way transfer workflow, according to threat model.

## Ceremony (Spend)
1. **Intent definition:** destination(s), amount(s), fee policy, change policy.
2. **Coordinator creates unsigned PSBT** from watch-only wallet + policy.
3. **Signer A (Location A):**
   - imports PSBT,
   - verifies outputs/amount/fee/change,
   - signs,
   - exports partially signed PSBT.
4. **Signer B (Location B, separate time/location):** repeats verification and signs.
5. Continue until threshold `m` signatures reached.
6. Coordinator finalizes PSBT and broadcasts transaction.
7. Archive signed PSBT + txid + checklist logs.

## Mandatory Signer Verification Checklist
Each signer MUST independently verify before signing:
- Destination address(es) exactly match approved intent.
- Spend amount and fee are within policy limits.
- Change output belongs to approved wallet descriptor.
- No unexpected outputs, scripts, or locktime anomalies.
- Input set is reasonable and consistent with wallet state.

If any check fails, signer rejects and records reason.

## Operational Controls
- Geographic separation for at least `m` keys in `m-of-n`.
- Optional cooling-off delay between signatures (e.g., >=24h for large spends).
- Distinct hardware/software stacks per signer where practical.
- Signed runbook/checklist retention and periodic recovery drills.

## Recommended Policy Baseline
- Move from tightly coupled ceremonies to distributed `2-of-3` (or `3-of-5` for higher resilience).
- Keep one backup signer in escrowed physical storage.
- Define explicit fee ceilings and out-of-band approval rules for destination changes.

## Backward-Compatible Migration Path
1. Document existing key inventory and quorum policy.
2. Create descriptor-based watch-only coordinator from existing public data.
3. Validate receive/deposit path under descriptor workflow.
4. Dry-run spend with test funds using distributed PSBT signing.
5. Promote to production after successful drills.

## Suggested Script/Tooling Direction
Future Glacier tooling can add:
- PSBT creation templates from spend intents.
- Canonical signer verification prompt/checklist.
- Deterministic export of ceremony logs.
- Optional policy engine for fee/change constraints.

## Non-Goals (for this proposal)
- Immediate replacement of all existing Glacier scripts.
- Introducing online signing.
- Altering Bitcoin consensus/security assumptions.

## Open Questions
- Preferred canonical transfer medium between signers (QR vs. encrypted removable media).
- Standardized policy file format for independent signer validation.
- Compatibility matrix across Bitcoin Core versions and hardware signers.

## Acceptance Criteria for v2 Adoption
A Glacier v2 spend is considered compliant when:
- Threshold signatures were produced at independent signer locations or time windows,
- each signer completed checklist verification,
- coordinator remained watch-only,
- PSBT audit trail is archived.
