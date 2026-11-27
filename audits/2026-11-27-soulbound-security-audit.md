# Security Audit: SBA-Auth v1.1, 2026-11-27

Security audit of v1.1 (`main` at `f044dc3`) by Soulbound Security's
security team. It follows the engineering reviews of 2026-10-11 and
2026-10-13 and the security team's audit of v1.0 on 2026-10-16, whose
fixes shipped as v1.1. Like that audit it was conducted against the
repository as a standalone artifact, without platform context or other
repositories, so that its findings stand for any adopter of this code.

Scope: the enrollment contract, both middleware modes, the client
helpers, the environment template, the example, SPEC.md, USE_CASES.md,
SECURITY.md and README.md. Method: a read of the code, the documents
and the history, cut into eight sections (the paths that carry
authority over an adopter's guarded actions, identity and access,
secrets and signing, inputs and boundaries, data and privacy, build and
deploy, resilience, and the record). Each section was read by one
reviewer; what the reviewers reported was merged by root cause and
graded on one fixed rubric of impact by reachability, with the grade
computed from the rubric and not chosen. The one High was then read
again by a second reviewer who was not shown the first reviewer's
reasoning or grade, and who placed it at the same point on the rubric.

Nothing was executed and no finding was exploited: every item is a
reading of the code, to be confirmed. The demo (`example/demo.ts`),
which carries the acceptance matrix, was not read in this audit, so no
control was confirmed by a test.

The audit report is reproduced in full as
[`2026-11-27-soulbound-security-audit.pdf`](2026-11-27-soulbound-security-audit.pdf).

Five findings: one High, one Medium, three Low. None is an
authentication bypass under the configuration the documents describe.
The High needs a deployment to pass a non-finite number for a timing
setting, which the type permits and nothing rejects; the Medium is in
the default configuration and narrow; two of the Low are about what the
reference material teaches an adopter, and one is about what the
enrollment record attests. Severity below is the audit's.

**Status.** This entry records the audit as delivered, against the
revision it read. The changes made in response, and the result of
re-running the audit against them, are recorded here in the revision
that makes them.

---

## Findings and dispositions

| ID | Finding | Severity | Disposition |
| --- | --- | --- | --- |
| H-1 | `assertConfig` does not validate `requestMaxAgeMs`, `sessionWindowMs` or `rpcTimeoutMs` (`server/sba-auth.ts`). A `NaN` or infinite value, which the `number` type permits and which `Number()` of an unset variable produces, removes the request age bound and single-use, and removes the session ceiling. The process starts and serves normally, so nothing signals the weaker gate | High | Open at this revision |
| M-1 | Request-mode nonce expiry is measured at a later clock reading than the age check (`sbaRequestAuth`, `NonceCache.consume`). An envelope dated at the edge of the 60 second future allowance can be accepted a second time at the end of its life, inside one process, with no restart. Default configuration; the band is as wide as the difference in lookup latency between the two presentations | Medium | Open at this revision |
| L-1 | The shipped `summarize` in `example/server.ts` and the README integration snippet are not injective over what a handler executes: several distinct bodies present the signer with one text. The body hash still binds the bytes. The loss is realised when an adopter's handler acts on a field the summary does not distinguish | Low (example) | Open at this revision |
| L-2 | `USE_CASES.md` and `README.md` state request mode is single-use without the per-process qualifier that SPEC.md section 9 and the code carry, and the configuration table has no row for replica topology or nonce storage | Low (document) | Open at this revision |
| L-3 | The enrollment authority's approval covers the candidate and the terms hash and not the commitment (`contracts/SoulboundAuthToken.sol`), so an approved candidate records any commitment, permanently. No access is gained: the allowlist still decides | Low | Open at this revision. Not addressed in this round |

## Audited and found to hold

The audit names 75 properties its reviewers set out to break and could
not, each with what was checked and why it holds. They are listed in
the report. Among them:

- Action binding in request mode: method, the full original URL, the
  body hash and the summary are each enforced, and a body without a
  captured raw body is denied.
- The local derivation check is required and unconditional, and a
  zero, malformed or absent identity never reaches the allowlist.
- Allowlist membership is the final gate and an empty list denies.
- A compromised RPC or registry alone grants nothing and cannot vouch
  for a foreign key.
- Every denial from the gate is the same response, and every error path
  fails closed.
- The server holds nothing that can sign, stores no credential and logs
  nothing.
- Session and request age bounds hold under the default configuration,
  and the nonce cache never evicts a live nonce.
- Domain binding and mode separation: the three signing contexts cannot
  be confused.
- The contract has no fund surface, no reentrancy path and no
  malleability issue; identities derive from the caller and cannot be
  moved or removed; a non-authority approval is rejected.
- The five environment values fail closed at startup, and a wrong chain
  id, registry or salt denies instead of weakening the gate.

## Verdict

One High, one Medium, three Low across eight sections. The core gate
holds: signer recovery, live registry checks, local identity derivation
and the allowlist all fail closed. What needs work is at the edge of
it: the timing settings are trusted as given, and one clock reading is
taken too early.
