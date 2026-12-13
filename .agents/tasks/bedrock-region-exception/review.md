# Review: bedrock region exception
Verdict: APPROVED.
- lib/scp-engine.ts: with a non-empty allowlist, `bedrock:InvokeModel*` is added to the NotAction list of DenyOutsideApprovedRegions. A new Deny, DenyBedrockInvokeOutsideApprovedRegions, re-denies it when the region is unapproved AND the principal is not allowlisted. Both operators must be true to deny, so allowlisted principals are exempt in any region and everyone else stays restricted. With an empty allowlist the NotAction list is unchanged and the new statement is absent.
- GetInferenceProfile is excluded, with a documented reason. That fits "only if actually needed".
- DenyBedrockUnauthorized still blocks non-allowlisted principals in approved regions. The truth table comments match the logic.
- Tests cover the exception present, absent, narrow actions, other actions still region-denied, the property test, the CDK assertion, and size with a realistic allowlist.
- Coder notes record a build pass and 235 tests passing, plus a cdk diff limited to the SCP. README.md and AGENT.md are updated.
- cdk.json: the bedrockAllowedPrincipals edit is pre-existing uncommitted work from the earlier deploy steps, not made by this change.
- Size: the allowlist now appears in 3 statements, so the limit is reached with fewer principals. Synthesis still fails loudly if the policy exceeds 5120 characters, and the realistic allowlist is well under the limit.
No blockers.
