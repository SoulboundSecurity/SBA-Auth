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
It is the report as it stands after the fixes: no finding open, and the
record of each finding closed, with what the reviewer saw at the fixed
revision.

Five findings: one High, one Medium, three Low. None is an
authentication bypass under the configuration the documents describe.
The High needs a deployment to pass a non-finite number for a timing
setting, which the type permits and nothing rejects; the Medium is in
the default configuration and narrow; two of the Low are about what the
reference material teaches an adopter, and one is about what the
enrollment record attests. Severity below is the audit's.

**Status.** All five findings are fixed, and each was closed when the
audit was re-run against its fix. No finding is open. The changes are
in revisions `1295464`, `dc5a25a` and `5e5207c`; what changed and what
the re-runs found are recorded below.

---

## Findings and dispositions

| ID | Finding | Severity | Disposition |
| --- | --- | --- | --- |
| H-1 | `assertConfig` does not validate `requestMaxAgeMs`, `sessionWindowMs` or `rpcTimeoutMs` (`server/sba-auth.ts`). A `NaN` or infinite value, which the `number` type permits and which `Number()` of an unset variable produces, removes the request age bound and single-use, and removes the session ceiling. The process starts and serves normally, so nothing signals the weaker gate | High | Fixed in `1295464`. Closed on re-run; guarded by a test |
| M-1 | Request-mode nonce expiry is measured at a later clock reading than the age check (`sbaRequestAuth`, `NonceCache.consume`). An envelope dated at the edge of the 60 second future allowance can be accepted a second time at the end of its life, inside one process, with no restart. Default configuration; the band is as wide as the difference in lookup latency between the two presentations | Medium | Fixed in `1295464`. Closed on re-run; guarded by a test |
| L-1 | The shipped `summarize` in `example/server.ts` and the README integration snippet are not injective over what a handler executes: several distinct bodies present the signer with one text. The body hash still binds the bytes. The loss is realised when an adopter's handler acts on a field the summary does not distinguish | Low (example) | Fixed in `1295464` and `dc5a25a`. Open on the first re-run, closed on the second; the example is guarded by a test, the two document snippets are not |
| L-2 | `USE_CASES.md` and `README.md` state request mode is single-use without the per-process qualifier that SPEC.md section 9 and the code carry, and the configuration table has no row for replica topology or nonce storage | Low (document) | Fixed in `1295464`, with three comments brought into line in `dc5a25a`. Closed on re-run |
| L-3 | The enrollment authority's approval covers the candidate and the terms hash and not the commitment (`contracts/SoulboundAuthToken.sol`), so an approved candidate records any commitment, permanently. No access is gained: the allowlist still decides | Low | Fixed in `5e5207c`. Closed on re-run; guarded by a test |

## Fixed in the revisions that follow the audit

Verified by strict typecheck and by the end-to-end matrix, which grows
from 48 to 71 checks. Each code change landed with checks that failed
against the audited revision, 15 in all.

- **H-1:** `assertConfig` refuses a time setting that is not a finite
  positive number. `sessionWindowMs`, `requestMaxAgeMs` and
  `rpcTimeoutMs` are each absent, meaning the default, or a real
  duration; anything else stops construction in both modes.
- **M-1:** request mode reads the clock once, after verification,
  re-applies the age bound on that reading, and keeps the nonce live
  until one millisecond past `issuedAt` plus `requestMaxAgeMs`. An
  envelope accepted once is refused for the rest of its life in that
  process, whatever the identity lookup takes. Consumption stays after
  verification. The check drives an edge-dated envelope under a
  controlled clock at three lookup latencies; against the audited
  revision the same envelope was accepted a second time.
- **L-1:** the example decodes a body once into a typed action and
  throws on any shape it does not know, which denies; the summary and
  the handler both read the decoded action. The README integration
  snippet and the example in the header of `server/sba-env.ts` show the
  same pattern. The first fix changed two of those three places and
  missed the header; the re-run kept the finding open until it was
  done.
- **L-2:** USE_CASES.md and README.md say single-use within the process
  that verified it, the configuration table has a replica topology row,
  and the comments in the client helper and the middleware header say
  the same.

- **L-3:** the enrollment approval covers the commitment. The signed
  type is `EnrollmentApproval(address candidate,bytes32
  commitment,bytes32 eulaHash)`, and the commitment passed to
  `mintIdentity` is the one checked against the signature, so under
  approval-gated enrollment the value recorded is the one the authority
  approved. This changes the approval's signed format: an approval in
  the earlier form does not verify against a registry deployed from
  this revision. A registry already deployed keeps the bytecode it has
  and the gap. Approval-gated enrollment had no check in the matrix and
  has six now.

Hardening done alongside. These are not findings of this audit and the
re-run did not read them:

- A function allowlist authorizes only by returning exactly `true`. It
  was judged by truthiness, so a function returning a Promise, a string
  or an object admitted every enrolled identity.
- `.env.example` ships every value empty. It carried a filled-in purpose
  and salt, so a copy with only the blanks filled in started, sharing
  one audience with every other such copy.
- The condition on the RPC guarantee is stated; see the correction
  below.

## Result of re-running the audit

The audit was re-run three times, each time reading the reported findings
against the fixed revision and the closure condition the audit gave for
each. A re-run reads what was reported. It raises no new finding and is
not a fresh audit.

| Revision | Read | Result |
| --- | --- | --- |
| `1295464` | All five findings | H-1, M-1 and L-2 closed. L-1 open: one of its three reported places was unchanged. L-3 open: the contract is unchanged |
| `dc5a25a` | L-1 | Closed. L-3 stands as reported |
| `5e5207c` | L-3 | Closed |

Each closure names the line that stops the reported path. The reviewers
read the new checks in `example/demo.ts` and did not run them; the
matrix runs in CI on every push and passes 71 of 71. Four closures are
guarded by a test that would fail if the fix were reverted. L-2 is a
document finding and has none, and nothing fails if the README snippet
or the loader's header example reverts. Of the six enrollment checks,
two guard L-3 on their own (the earlier form is refused; the approved
commitment mints and is recorded); the two substitution checks would
also pass against the earlier contract, where a new-form approval never
verified.

Left over, noted by the re-runs. None changed a verdict; none is decided
yet:

- `rpcTimeoutMs` is read from the configuration object on every
  request, while the other two time settings are captured at
  construction. A configuration object changed after construction
  bypasses the new check for that one setting.
- Session mode reads expiry and revocation before the identity lookup,
  so a session can be accepted up to `rpcTimeoutMs` after its
  `validUntil`, and a revocation made during a lookup does not stop
  that request.
- The time settings have no upper bound. A very large finite window
  still constructs.
- The clock is not monotonic. A backward step while the nonce cache is
  at capacity is the one remaining way an expired nonce could be gone
  while its envelope is inside its life again.
- A registry entry does not record whether it was minted under an
  enrollment authority, and the controller can set the authority to
  zero. Someone reading the roster must check the
  `EnrollmentAuthorityChanged` history to know whether a given
  commitment was attested.
- The approval binds a commitment to a candidate and does not make
  commitments unique. An authority that signs the same commitment for
  two addresses records it twice.
- A registry deployed before `5e5207c` keeps the earlier bytecode and
  the gap L-3 describes. Nothing in this repository reaches it.

## Corrected in this log

One property in the list below was stated more broadly than the code
supports. "A compromised RPC or registry alone grants nothing" holds
when the allowlist is a fixed set of identity values, which is the form
the environment loader produces and the only form the documents
describe. An identity value is derived from public inputs, so a lying
node can return the right value for any address; it cannot add that
value to a set it does not control. The `allowlist` option also accepts
a function, and a function that admits by enrollment alone makes the
node the sole witness that a signer ever enrolled. No shipped example
does this. SPEC.md section 5 and the `allowlist` field now state the
condition, and the bullet below carries it.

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
  for a foreign key, given an allowlist that is a fixed set of identity
  values (see the correction above).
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
and the allowlist all fail closed. What needed work was at the edge of
it: the timing settings were trusted as given, and one clock reading
was taken too early.

After the fixes: no finding open across eight sections. The time
settings are validated at construction, age and single-use are judged
on one clock reading, the reference material teaches the summary
pattern the specification describes, and under approval-gated
enrollment the commitment on record is the one the authority approved.
A re-run reads what was reported and raises nothing new; the next
reading that owes nothing to this list is the next audit.
