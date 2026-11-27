# Security Policy

## Review history

Findings from reviews of this repository, and the changes shipped in
response, are recorded in [`audits/`](audits/). The implementation carries a
pre-publication adversarial review by engineering
([2026-10-11](audits/2026-10-11-internal-adversarial-review.md)), a
follow-up hardening against the zero-semantics vulnerability class
([2026-10-13](audits/2026-10-13-zero-semantics-hardening.md)), and a
security team review, conducted blind to platform context
([2026-10-16](audits/2026-10-16-soulbound-security-audit.md),
[report PDF](audits/2026-10-16-soulbound-security-audit.pdf)) whose
13 findings were all reproduced on the review's harness and are
dispositioned there, and an audit of v1.1 run on sbs-engage, Soulbound
Security's productized review harness (2026-11-27:
[`sba-auth_review.pdf`](audits/sba-auth_review.pdf),
[`sba-auth_review.md`](audits/sba-auth_review.md)) whose five
findings are recorded there: all five fixed, and each closed when
the audit was re-run against its fix. External reviews are welcome
and will be recorded in the same log.

The 2026-11-27 audit's findings and the revisions that fixed them:

| ID | Finding | Severity | Fixed in |
| --- | --- | --- | --- |
| H-1 | Time settings were accepted unvalidated: a `NaN` or infinite value removed the request age bound, single-use and the session ceiling | High | `1295464` |
| M-1 | The nonce's expiry was measured from a later clock reading than the age check, so one edge-dated envelope could be accepted twice | Medium | `1295464` |
| L-1 | The example and documented `summaryOf` were not injective over what a handler executes | Low | `1295464`, `dc5a25a` |
| L-2 | "Single-use" was stated without the per-process qualifier, and no topology guidance was given | Low | `1295464`, `dc5a25a` |
| L-3 | The enrollment authority's approval did not cover the commitment | Low | `5e5207c` |

The audit and its three retests were sbs-engage runs, all on
2026-11-27:

| sbs-engage run | Revision | Read | Result |
| --- | --- | --- | --- |
| Audit | `f044dc3` | The whole repository, in eight sections | Five findings: one High, one Medium, three Low |
| Retest 1 | `1295464` | All five findings | H-1, M-1 and L-2 closed; L-1 and L-3 open |
| Retest 2 | `dc5a25a` | L-1 | Closed |
| Retest 3 | `5e5207c` | L-3 | Closed. Nothing open |

`sba-auth_review.pdf` and `sba-auth_review.md` are the harness's report
and record after the last of these, under the filenames it gives them:
nothing open, with the record of each closure.

## How we review

- Two stages: engineering reviews adversarially before publication;
  the security team reviews after it, blind to platform context, so its
  findings hold for any adopter of this code. That second stage is the
  "security team review" wherever this repository uses the term.
- From 2026-11-27 the second stage is run on sbs-engage, Soulbound
  Security's productized review harness, which runs on Claude Mythos
  under Anthropic's CVP approval. One read-only reviewing session per
  section, findings merged by root cause, severity computed from a
  fixed rubric, the most severe re-read by a second session that is not
  shown the first's reasoning, and a re-run against each fix. The
  security team runs it, reads every finding and makes the fixes. Its
  report and its Markdown record are published under the names it gives
  them, `<name>_review.pdf` and `<name>_review.md`, so that every
  repository it is run on carries the same artifacts.
- Every finding is recorded with a severity and the reasoning behind
  it, including the ones we decline, and including the ones that show
  our own earlier statements were wrong. Corrections are made in place
  with a dated note; nothing is quietly edited out of the record.
- Fixes ship in the open and the entry that motivated them says so.
- External reviewers are named and credited. Internal reviews are
  attributed to Soulbound Security, not to individuals.
- Reproducibility counts: where a reviewer supplies a harness, we re-run
  it before triage and record the result.

## Reporting

Report vulnerabilities to **security@soulboundsecurity.io**. Accepted
disclosures and the changes shipped in response are credited; see the
[sbf-protocol audits log](https://github.com/SoulboundSecurity/sbf-protocol/tree/master/audits)
for the house convention.

## Scope

In scope: the verification gauntlet (`server/sba-auth.ts`), envelope
construction (`client/sba-client.ts`), the enrollment registry
(`contracts/`), and any property SPEC.md claims.

Out of scope by design (SPEC.md section 6): a compromised signer
endpoint during an active window. The pattern concentrates all secrecy
into the signer key so that the signer is the only thing that must be
defended; deployments choose custody accordingly.

## Deployment responsibility

This repository publishes a pattern and a reference implementation.
Deployments own their enrollment policy, signer custody, allowlist
operations, and network posture (USE_CASES.md). Soulbound Security
supports commercial deployments under license; unsupported forks are
responsible for their own configuration, and modified deployments must
not carry the SBA-Auth name (README, Name use).
