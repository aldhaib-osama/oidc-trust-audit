# oidc-trust-audit

An offline checker for GitHub Actions OIDC trust policies on AWS IAM roles.

When a workflow assumes an AWS role through GitHub's OIDC provider, the role's
trust policy decides which workflows are allowed in. A trust policy that is too
wide hands that decision to anyone who can get a token. This tool reads exported
role trust policies and lists the conditions that are missing or too broad.

Educational prototype by Dahoba. Initial code was AI-assisted. It is not a
production policy analyser and it has not been used against a live AWS account.

## What it checks

For every Allow statement that grants `sts:AssumeRoleWithWebIdentity` to the
GitHub provider (`token.actions.githubusercontent.com`):

| Check | Severity | Meaning |
| --- | --- | --- |
| `wildcard-principal` | critical | Principal is `*` |
| `no-sub-condition` | critical | No `:sub` condition, so any repository can assume the role |
| `sub-wildcard-all` | critical | `:sub` is `*` or `repo:*` |
| `sub-org-wide` | high | `:sub` is `repo:<org>/*`, covering every repository in the organisation |
| `missing-aud` | high | No `:aud` condition |
| `sub-any-branch` | medium | `:sub` is `repo:<org>/<repo>:*`, covering every branch and tag |
| `sub-pull-request` | medium | `:sub` is `:pull_request` or `:pull_request_target` |

Statements that trust a non-GitHub identity provider are skipped and listed at
the end of the report.

## Input format

A JSON file with one entry per role. Two shapes are accepted.

Exported from `aws iam get-role`:

```json
{"Role": {"RoleName": "deploy-app", "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": []}}}
```

Written by hand:

```json
[{"role_name": "deploy-app", "trust_policy": {"Version": "2012-10-17", "Statement": []}}]
```

Both shapes can be mixed in a list. `sample-trust-policies.json` in this
repository has four example roles: one that passes, one org-wide trust, one with
no `:sub` condition, and one EKS role that is skipped.

## Usage

```
python3 oidc_trust_audit.py sample-trust-policies.json
```

Output on the sample file:

```
oidc-trust-audit: 4 role(s) read, 2 finding(s)
  critical 1 | high 1 | medium 0 | low 0

CRITICAL deploy-no-sub     no-sub-condition  Web identity trust for the GitHub provider has no :sub condition, ...
HIGH     deploy-org-wide   sub-org-wide      The :sub condition covers a whole organisation (repo:<org>/*), ...
         evidence: repo:acme/*
```

Options:

```
--json                 print findings as JSON (roles_read, findings, summary, skipped)
--fail-on {low,medium,high,critical,never}
                       exit 1 when a finding at or above this severity exists
                       (default: high, so it can gate a pipeline step)
```

Exit codes: `0` clean or below the threshold, `1` findings at or above the
threshold, `2` the input file could not be read or parsed.

## How to collect the input

Export the roles you care about and keep the trust policy:

```
aws iam get-role --role-name deploy-app --query 'Role.{RoleName:RoleName,AssumeRolePolicyDocument:AssumeRolePolicyDocument}' > policies.json
```

`[TO FILL: how you would collect trust policies across many roles or accounts
(aws iam list-roles loop, Config, Terraform state) and where you keep the export]`

## Limits

- It reads a subset of IAM policy language. It does not evaluate `NotAction`,
  `NotPrincipal`, permission boundaries, SCPs, or policy variables.
- It does not call AWS. The input is a JSON export, and the export can be stale.
- A clean report means the trust policy is narrow in the ways listed above. It
  does not mean the role's permissions are safe.
- Severities are judgement calls for triage, not findings from an audit.

## Tests

```
python3 -m unittest -v test_oidc_trust_audit
```

The tests build trust policies in memory and check each rule, the input shapes,
the sorting, and the exit codes. `[VERIFY: test count and local run result]`

CI runs the same tests on every push (`.github/workflows/tests.yml`).
`[VERIFY: CI run status]`

## Related

- `iam-policy-diff` compares two versions of a permissions policy.
- `terraform-module-pinning` checks module version pins in Terraform.
- `ci-workflow-audit` checks workflow files for common CI risks.
