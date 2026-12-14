# PolicyCheck

PolicyCheck — versioned on-chain web-content policy audits on GenLayer.

PolicyCheck audits web content against a versioned on-chain policy. The owner publishes immutable policy versions (numbered rules, [CRITICAL] rules, threshold, tolerance); anyone submits a URL pinned to an exact version; validators independently fetch the page and classify every rule PASS/FAIL/UNCLEAR with evidence quotes via gl.eq_principle.prompt_comparative (exact verdict, exact per-rule status, score tolerance 10). Score and verdict are computed deterministically by the contract, not chosen by the LLM: any critical FAIL is NON_COMPLIANT, COMPLIANT requires score >= 80 with zero FAIL/UNCLEAR, otherwise REVIEW.

## Deployment

- Network: GenLayer Studio (chain 61999)
- Contract: `0xEA997aEB5f0c1301803F30fd5850790bE6ADb298`
- Explorer: https://explorer-studio.genlayer.com/address/0xEA997aEB5f0c1301803F30fd5850790bE6ADb298
- Deploy transaction: `0xe5457a032d17036158fe410312c67cafced6fca69203310c902e89d0b901c2ec`

## Verified audits

- `audit_1`: COMPLIANT, score 100 — the GenLayer Equivalence Principle guide (6/6 PASS).
- `audit_2`: REVIEW, score 83 — a control audit of example.com (4 PASS, 2 UNCLEAR), so undecided rules block compliance.
