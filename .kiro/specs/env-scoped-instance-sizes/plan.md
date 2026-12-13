# Implementation Plan: Environment-Scoped Instance-Size SCPs

> Status: **planned, not started.** This splits the single org-root `DenyServices`
> SCP so that dev and prod accounts can allow different EC2 instance types and RDS
> instance classes, while all other guardrails stay uniform across the org.

## Overview

Today `lib/scp-engine.ts` builds one monolithic `DenyServices` policy and attaches
it to the organization root (`organizationRootId`). It mixes **universal** controls
(region, CloudTrail tampering, root usage, IAM user creation, SageMaker, Bedrock)
with **environment-specific** controls (RDS classes — Statement 2; EC2 types —
Statement 3).

This plan extracts the two size statements into per-OU policies so a **Dev OU** and
a **Prod OU** can carry different allow-lists, while the universal controls remain a
single baseline policy on the root.

## Design decisions

- **OU-based, not tag-based.** SCPs cannot read an account's tags; targeting is always
  an explicit attachment to root/OU/account. Dev and prod must therefore live in
  separate OUs. If tags are used, they only drive *which OU* an account is placed in
  (via account factory / automation), not SCP evaluation.
- **Denies union across the hierarchy.** An account is restricted by baseline denies ∪
  its OU's denies. Therefore the EC2/RDS size statements must be removed from the
  baseline entirely — if both baseline and OU restricted instance types, accounts
  would be limited to the *intersection* of the two allow-lists (over-restrictive).
- **Three policies, unique names.** Org policy names must be unique:
  `DenyServicesBaseline` (root), `DevInstanceSizes` (Dev OU), `ProdInstanceSizes`
  (Prod OU). AWS allows up to 5 SCPs per entity, so root-baseline + one OU policy is fine.
- **Keep the 5120-char validation per policy.** Splitting also makes each policy smaller,
  easing the limit.
- **`FullAWSAccess` stays attached.** These remain deny-list policies.

## Prerequisites (operational, outside this repo)

- Dev and Prod OUs exist under the org root; their IDs (`ou-xxxx-...`) are known.
- Member accounts are placed in the correct OU (manually or via account factory).
- SCPs already enabled on the root (existing documented prerequisite).

## Tasks

- [ ] 1. Configuration surface
  - [ ] 1.1 Replace flat instance-size config with per-environment lists in `cdk.json`
    - Replace `allowedEc2Types` / `allowedRdsClasses` with an `instanceSizes` map:
      `{ "dev": { "ec2": [...], "rds": [...] }, "prod": { "ec2": [...], "rds": [...] } }`
    - Keep universal context keys (`approvedRegions`, `bedrockAllowedPrincipals`,
      `watchdogScheduleHour`) unchanged.
  - [ ] 1.2 Add OU targets to environment config
    - Add `DEV_OU_ID` and `PROD_OU_ID` to `.env.sample` and `.env`, alongside
      `ORGANIZATION_ROOT_ID`. (Or as `cdk.json` context if treated as shared config.)

- [ ] 2. Refactor `lib/scp-engine.ts`
  - [ ] 2.1 Split policy builders
    - Extract `buildBaselinePolicy(props)` containing the universal statements only:
      `DenyOutsideApprovedRegions`, `DenyCloudTrailTampering`, `DenyRootUserActions`,
      `DenyIamUserCreation`, `DenySageMaker`, `DenyBedrockUnauthorized`.
    - Add `buildInstanceSizePolicy(allowedEc2Types, allowedRdsClasses)` containing only
      `DenyUnapprovedRdsClasses` + `DenyUnapprovedEc2Types`.
    - **Remove the EC2/RDS statements from the baseline** (critical — see design note on union).
    - Each builder keeps its own `> 5120` char check and non-empty validation where relevant.
  - [ ] 2.2 Emit multiple `CfnPolicy` resources
    - `ScpEngine` creates three policies: baseline → `organizationRootId`;
      `DevInstanceSizes` → `devOuId`; `ProdInstanceSizes` → `prodOuId`.
    - Guard against missing OU IDs with a clear synthesis-time error.

- [ ] 3. Update prop interfaces (`lib/types.ts`)
  - [ ] 3.1 Extend `ScpEngineProps`
    - Add `devOuId`, `prodOuId`, and per-env allow-lists
      (`devEc2Types`, `devRdsClasses`, `prodEc2Types`, `prodRdsClasses`),
      replacing the flat `allowedEc2Types` / `allowedRdsClasses`.

- [ ] 4. Wire config into the stack (`lib/org-security-controls-stack.ts`)
  - [ ] 4.1 Read new context + env values
    - Read `instanceSizes` from context and `DEV_OU_ID` / `PROD_OU_ID` from `process.env`.
    - Pass them into `ScpEngine`.

- [ ] 5. Tests
  - [ ] 5.1 Update `test/scp-engine.test.ts` / `scp-engine.cdk.test.ts`
    - Assert three `CfnPolicy` resources with the correct `targetIds` and unique names.
    - Assert baseline no longer contains EC2/RDS statements, and each OU policy contains
      exactly those two with its own allow-list.
  - [ ] 5.2 Update property tests
    - `scp-engine.property.test.ts`: cover both builders.
    - `scp-size.property.test.ts`: assert each of the three policies independently stays
      under 5120 chars.

- [ ] 6. Docs
  - [ ] 6.1 Update `README.md` and `AGENT.md`
    - Document the per-environment config shape, the OU-ID prerequisites, and the
      "denies union → size restriction lives only at OU level" rule.

## Out of scope / future options

- Tag-driven OU placement automation (account factory / Control Tower).
- A third tier (e.g. `sandbox`) — the builder is already generic enough to add more OUs.
- ABAC via `aws:PrincipalTag` — explicitly rejected for instance sizing (fragile; IAM-level).
