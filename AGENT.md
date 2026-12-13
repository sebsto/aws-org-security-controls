# AGENT.md

Guidance for AI agents working in this repository.

## What this project is

An AWS CDK (TypeScript) app that secures an entire AWS Organization from the
**management account**. It deploys three things:

1. **Preventive controls** — a `DenyServices` Service Control Policy attached to the org root.
2. **Real-time alerts** — EventBridge rules in every region that invoke a Notifier Lambda, which emails via SES.
3. **Automated cost control** — a weekly Watchdog Lambda that assumes into member accounts and stops idle resources.

Read `README.md` for the full product description and deploy instructions.

## Architecture (where things run)

The app synthesizes into two kinds of stacks (see `bin/app.ts`):

- **`OrgSecurityControlsStack`** — global singleton, deployed once in the SES region.
  Contains the SCP, the organization CloudTrail, and the Watchdog Lambda + weekly schedule.
- **`OrgSecurityNotifier-<region>`** — regional, deployed once per region in `notifierRegions`.
  Contains the 18 EventBridge rules + the Notifier Lambda. Each regional stack
  `addDependency(globalStack)` so the trail exists before the rules.

Why the split: CloudTrail delivers each event to the default EventBridge bus **in
the region where the activity happened**, so the rules + Notifier must exist in
every region. All Notifier Lambdas send mail through a single `SES_REGION`, so SES
identities are verified only once.

## Layout

```
bin/app.ts                 CDK entry point: wires global stack + per-region notifier stacks
bin/bootstrap-all-regions.sh   One-off cdk bootstrap across all notifier regions
lib/
  org-security-controls-stack.ts  Global stack
  regional-notifier-stack.ts      Regional stack
  scp-engine.ts            buildDenyServicesPolicy() + ScpEngine construct
  org-trail.ts             Organization CloudTrail + S3 log bucket
  eventbridge-rules.ts     The 18 security event rules
  types.ts                 Construct prop interfaces
lambda/
  notifier/   handler.ts, formatters.ts, types.ts  (EventBridge -> SES email)
  watchdog/   handler.ts, report.ts, types.ts, actions/  (cross-account cost sweep)
    actions/  compute.ts, database.ts, network.ts, logs.ts, reporting.ts
test/         Jest unit tests + fast-check property tests + smoke-test.sh
cdk.json      Policy/config parameters under "context"
.env          Account-specific values (NOT committed)
```

## Configuration — two sources, do not mix them up

- **`cdk.json` `context`** (committed, shared policy): `approvedRegions`,
  `allowedRdsClasses`, `allowedEc2Types`, `bedrockAllowedPrincipals`, `watchdogScheduleHour`.
  Read in stacks via `this.node.tryGetContext(...)`.
- **`.env`** (not committed, per-account): `CDK_DEFAULT_ACCOUNT`, `CDK_DEFAULT_REGION`,
  `SES_REGION`, `ORGANIZATION_ID`, `ORGANIZATION_ROOT_ID`, `RECIPIENT_EMAIL`, `SENDER_EMAIL`.
  Loaded via `dotenv` and read through `process.env`.
- **`notifierRegions`** is defined in `bin/app.ts` (default list) and can be overridden
  with `-c notifierRegions='["us-east-1","eu-west-1"]'`.

## Commands

Use the `Makefile` (`AWS_PROFILE` defaults to `seb`; override with `make <target> AWS_PROFILE=...`):

- `make build` / `npm run build` — compile TypeScript (`tsc`)
- `make test` / `npm test` — full Jest suite (unit + property tests)
- `npx jest test/scp-engine.test.ts` — run a single test file
- `make synth` — `cdk synth --all`
- `make diff` — `cdk diff --all`
- `make deploy` / `npm run deploy` — `cdk deploy --all --concurrency 10 --require-approval never`
- `make bootstrap` — one-off CDK bootstrap of every notifier region
- `make login` — refresh AWS SSO session for the profile
- `make destroy` — tear down all stacks (note: the trail S3 bucket is `RETAIN`)

Always run `npm run build` and `npm test` after changing TypeScript. There is no
linter configured; TypeScript is in `strict` mode.

## Conventions and constraints

- **SCP size limit**: `buildDenyServicesPolicy` throws at synth time if the policy
  exceeds 5120 chars, and `approvedRegions` must be non-empty. `test/scp-size.property.test.ts`
  guards this — keep deny statements lean when editing `scp-engine.ts`.
- **SCP statements**: 8 deny statements (unapproved regions, RDS classes, EC2 types,
  CloudTrail tampering, root usage, IAM user creation, SageMaker, Bedrock). The CloudTrail
  and Bedrock statements take optional conditions (`breakGlassRoleArn`, `bedrockAllowedPrincipals`).
  When `bedrockAllowedPrincipals` is non-empty a 9th statement,
  `DenyBedrockInvokeOutsideApprovedRegions`, is added: `bedrock:InvokeModel*` is moved out of
  `DenyOutsideApprovedRegions` (via its `NotAction`) and re-denied outside approved regions for
  principals NOT in the allowlist. This lets allowlisted principals use cross-region inference
  profiles. Do not widen it (e.g. `bedrock:*`); an empty allowlist means no exception.
- **EventBridge rules**: adding/removing a rule in `eventbridge-rules.ts` means updating
  the count referenced in README/comments ("18 rules") and `test/eventbridge-rules.test.ts`.
  New event types also need a matching formatter in `lambda/notifier/formatters.ts`.
- **Lambda runtime**: both Lambdas are `NodejsFunction` (Node.js 20.x), bundled with
  `minify: true, sourceMap: true`. Explicit log groups with 30-day retention.
- **Watchdog**: assumes `OrganizationAccountAccessRole` in each member account via STS
  (session fixed at 3600s — `validateSessionDuration` rejects longer), skips the management
  account, and only scans regions in `APPROVED_REGIONS`. 15-minute timeout. Note:
  `processRegion` in `lambda/watchdog/handler.ts` currently delegates to the
  `actions/` modules — check how handler and actions connect before changing behavior.
- **SES is region-pinned**: the Notifier's `SESClient` uses `process.env.SES_REGION`,
  not the Lambda's own region. Keep this when touching mail code.

## Testing style

- Unit tests use `aws-cdk-lib/assertions` (`Template.fromStack`) for infrastructure
  and direct function calls for Lambda logic.
- Property-based tests use `fast-check` (files named `*.property.test.ts`).
- `test/smoke-test.sh` is a live post-deploy check, not part of `npm test`.
- Add/adjust tests for any behavior change; prefer property tests for pure functions
  (policy building, report compilation, filtering).

## Safety notes for agents

- This repo operates on a real AWS Organization from the management account. `deploy`,
  `destroy`, and SCP changes have org-wide blast radius — do not run them without the
  user's explicit request.
- Never commit `.env` or echo secret values. `.env` holds account IDs and emails.
- SCP edits can lock principals out of actions org-wide. Confirm intent before changing
  deny statements, and remember the `breakGlassRoleArn` escape hatch exists for CloudTrail.
- `cdk.out/` is build output — do not edit by hand.
