# The NSA's six actions (December 2026)

In early December 2026 the NSA published a cybersecurity advisory, "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956), urging organizations to speed up the move to post-quantum cryptography. It sets out six actions in order.

**How far this has been checked:** the wording below comes from news reports and summaries of the advisory, not from the advisory itself, which could not be downloaded when this was written (`sources.md`). Read the advisory before quoting it or claiming compliance with it, in particular for the thresholds it sets for classical algorithms that stay in use for now. This skill doesn't depend on those thresholds: it flags every classical public-key algorithm whatever its size, because a quantum computer breaks every size.

## The six actions, and where this skill does each

| # | Action (as reported) | In this skill |
| --- | --- | --- |
| 1 | **Inventory** where cryptography is used (TLS, IPsec, SSH, PKI and certificates, code signing), the algorithms each uses, and the product, version and owner | Step 1: the scan covers code, config (TLS, SSH, IPsec, VPNs), keys, certificates, dependencies and runtimes. Things outside the repository are questions in `tls-and-infra.md`. Record owners in the report. |
| 2 | **Move TLS to 1.3** with an approved post-quantum or hybrid key exchange, and remove weaker options | Wave 1 of the plan: upgrades and config (`tls-and-infra.md`). The scanner flags TLS minimums below 1.3, group lists without the hybrid, and switches that turn it off. |
| 3 | **Stand up post-quantum certificate authorities** and roots of trust, or find out who runs them for you | `jwt-and-pki.md`, "A post-quantum private CA". A CA someone else runs is recorded as blocked, with what you're waiting for. |
| 4 | **Replace or reissue certificates, and re-sign** software, firmware and update packages | Wave 4: `jwt-and-pki.md` (certificates; code and firmware signing). Key generation and signing ceremonies are written up for a person. |
| 5 | **Update software and firmware** to enable post-quantum cryptography, then configure it so the classical-only option is no longer the default | Waves 1 and 2: the scan's "Runtimes and libraries" lists what to upgrade. After an upgrade, check what is actually negotiated (step 5), and remove settings that keep classical-only defaults. |
| 6 | **Triage systems that can't be upgraded**: isolate them, write a mitigation plan for each, and watch for weak cryptography still in use | `tls-and-infra.md`, "Systems that can't be upgraded yet", and the report's "Blocked on others" table, which has a mitigation column. |

## Showing progress against it

When someone asks for a report against the advisory, add a section to the report with one row per action: done, in progress (with the plan wave), blocked (on what), or not applicable (why). Don't mark an action done because the scan went quiet: say what was checked and how.
