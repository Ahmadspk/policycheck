# PolicyCheck

Consensus-audited compliance of web content against a **versioned
policy**, as a GenLayer Intelligent Contract (Python).

Platforms, ad networks, docs teams, and moderation queues publish
policies and judge content against them with one internal reviewer
whose call cannot be checked. PolicyCheck makes that judgment
reproducible: the rules are published on-chain in immutable versions,
every audit is pinned to an exact version, validators independently
re-fetch the content and classify every rule, and the score and
verdict are computed deterministically by the contract — not chosen
by an LLM.

## How it works

1. **Publish policy** — the owner seeds policy v1 at deploy and can
   publish new versions with `update_policy` (owner only). Each
   version has numbered rules (some marked `[CRITICAL]`), a
   compliance threshold, and a score tolerance. Old versions stay
   stored and immutable.
2. **Submit audit** — anyone calls
   `submit_audit(url, note, policy_version, supersedes)`. The audit
   pins the exact policy version (`""` = current). `supersedes`
   optionally links a re-audit of fixed content to the judged audit
   it replaces, keeping the full compliance history.
3. **Run audit** — `run_audit(audit_id)` starts a consensus round via
   `gl.eq_principle.prompt_comparative`. Leader and validators each
   fetch the URL (`gl.nondet.web.render`) and classify **every** rule
   as `PASS`, `FAIL`, or `UNCLEAR` with a short evidence quote from
   the fetched page. Fetched content is treated as untrusted data:
   instructions inside the page are explicitly ignored.
4. **Deterministic verdict** — the contract derives score and verdict
   from the agreed rule results: `PASS = 1`, `UNCLEAR = 0.5`,
   `FAIL = 0`.
   - Any `[CRITICAL]` FAIL, or score more than 20 below threshold →
     `NON_COMPLIANT`
   - Score ≥ threshold with zero FAILs **and** zero UNCLEARs →
     `COMPLIANT` (content cannot be compliant while rules are
     undecided)
   - Anything else → `REVIEW`
5. **Permanent record** — pinned policy version, per-rule results
   with evidence, counts, critical-fail flag, score, verdict, and
   summary are stored on-chain.

## Equivalence rules (what validators must agree on)

- `verdict` — exact match
- `critical_fail` — exact match
- Every rule's `status` — exact match per `rule_id`
  (evidence wording may differ)
- `score` — within the policy's tolerance (v1: 10)

After agreement the contract recomputes score and verdict from the
rule results, so a stored verdict can never disagree with its own
evidence.

## Deployed instance (GenLayer Studio, chain 61999)

- Contract: `0xEA997aEB5f0c1301803F30fd5850790bE6ADb298`
- Explorer: https://explorer-studio.genlayer.com/address/0xEA997aEB5f0c1301803F30fd5850790bE6ADb298
- Owner (policy publisher): `0xFe56096daaAb23660813f84FfDB70A1288Aa579A`
- Policy v1: "Developer Documentation & Public Claims Policy" —
  6 rules (2 critical: no financial-return promises, no
  credential-sharing instructions), threshold 80, tolerance 10.

Live audits and transaction hashes are recorded in
`SUBMISSION-PACKAGE.md`, `deployment.json`, `test-results.json`, and
`test-results-2.json`.

## Interface

Write:
- `update_policy(name, rules, rule_count, pass_threshold, score_tolerance)` — owner only, returns new version
- `submit_audit(url, note, policy_version, supersedes)` — returns audit id
- `run_audit(audit_id)` — consensus audit, returns the judged record

View:
- `get_current_policy()`, `get_policy(version)`
- `get_audit(audit_id)`, `list_audit_ids()`
- `get_stats()` — totals per verdict, current policy version, owner

## Reproduce

```bash
npm install        # genlayer-js
node deploy.mjs    # deploy + seed policy v1 (Studio test GEN)
node test-flow.mjs # submit + run audit_1 (real docs URL)
node extra-audit.mjs # control audit_2 (placeholder page)
```

Scripts read the deployer key from a local file outside this repo;
no keys are committed. Studio test GEN only — no real funds.

## Design notes / limits

- Content is truncated to 9,000 characters for the judging prompt;
  evidence quotes are capped at 240 characters.
- `UNCLEAR` is a first-class outcome: when the fetched page lacks
  evidence, validators must say so instead of guessing, and an
  undecided rule blocks a `COMPLIANT` verdict.
- One policy per contract instance keeps versioning and pinning
  unambiguous; deploy one instance per policy owner/domain
  (moderation, ad compliance, docs, platform rules).
