# coder-notes: bedrock region exception (uncommitted)

No review.json existed; implemented from scratch.

## Verification
- `npm run build`: pass.
- `npm test`: 20 suites, 235 tests pass.
- `npx cdk diff OrgSecurityControlsStack`: only the DenyServices SCP content changes
  (`bedrock:InvokeModel*` appended to DenyOutsideApprovedRegions NotAction + new statement
  DenyBedrockInvokeOutsideApprovedRegions). No Watchdog asset change appeared this run.
  Policy size with the real cdk.json allowlist is well under 5120 (unit test added).

## Resulting statements (allowlist non-empty)
1. DenyOutsideApprovedRegions: Deny NotAction [iam,sts,organizations,cloudfront,route53,support,budgets :*, bedrock:InvokeModel*], StringNotEquals aws:RequestedRegion approvedRegions.
2. DenyBedrockInvokeOutsideApprovedRegions: Deny Action bedrock:InvokeModel*, StringNotEquals aws:RequestedRegion approvedRegions AND ArnNotLike aws:PrincipalArn allowlist (all conditions must be true to deny).
Empty allowlist: statement 2 absent and NotAction unchanged (previous behaviour).

## Truth table (region-restriction outcome; DenyBedrockUnauthorized still applies separately)
| action | principal | region | region-denied |
|---|---|---|---|
| bedrock:InvokeModel* | allowlisted | any | no |
| bedrock:InvokeModel* | not allowlisted | unapproved | yes (stmt 2) |
| bedrock:InvokeModel* | not allowlisted | approved | no (but DenyBedrockUnauthorized denies) |
| any other non-global action (incl. bedrock:GetInferenceProfile, Converse-unrelated control plane) | any | unapproved | yes (stmt 1) |
| empty allowlist, any action | any | unapproved | yes (as before) |

## GetInferenceProfile: NOT included
AWS docs (cross-region inference IAM) require only bedrock:InvokeModel* on the inference-profile and foundation-model ARNs in all spanned regions. Converse/ConverseStream are authorised by InvokeModel/InvokeModelWithResponseStream. GetInferenceProfile is a control-plane call in the caller's own region and is not part of the routing of an invocation, so it stays region-restricted. Note global.* profiles use aws:RequestedRegion "unspecified"; this exception covers them too.

## Files
lib/scp-engine.ts, test/scp-engine.test.ts, scp-engine.property.test.ts, scp-engine.cdk.test.ts, README.md, AGENT.md. scp-size property test unchanged (accepts either outcome; still passes). Makefile and cdk.json untouched by me.
