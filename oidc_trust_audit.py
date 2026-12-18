#!/usr/bin/env python3
"""Audit GitHub Actions OIDC trust policies on AWS IAM roles, offline.

Reads role trust policies from JSON (exported from `aws iam get-role`, or written
by hand) and flags federated trust that is broader than the workflow needs.

Standard library only. This is an educational prototype, not a complete policy
analyser: it reads a subset of IAM policy language and reports what it sees.
"""

import argparse
import json
import sys

GITHUB_HOST = "token.actions.githubusercontent.com"
WEB_IDENTITY_ACTION = "sts:AssumeRoleWithWebIdentity"

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

CHECKS = {
    "wildcard-principal": (
        "critical",
        'Trust allows Principal "*" with sts:AssumeRoleWithWebIdentity. '
        "Any web identity token from any provider in scope can try to assume the role.",
    ),
    "no-sub-condition": (
        "critical",
        "Web identity trust for the GitHub provider has no :sub condition, so any "
        "workflow in any repository that can request a token for this audience can assume the role.",
    ),
    "sub-wildcard-all": (
        "critical",
        "The :sub condition is a bare wildcard, which matches every repository.",
    ),
    "sub-org-wide": (
        "high",
        "The :sub condition covers a whole organisation (repo:<org>/*), so any "
        "repository in that organisation, including new ones, can assume the role.",
    ),
    "missing-aud": (
        "high",
        "No :aud condition. The role accepts whatever audiences the identity "
        "provider is configured to issue.",
    ),
    "sub-any-branch": (
        "medium",
        "The :sub condition matches any branch or tag in the repository "
        "(repo:<org>/<repo>:*), so a push to any branch can assume the role.",
    ),
    "sub-pull-request": (
        "medium",
        "The :sub condition matches pull_request, which can be triggered by code "
        "from a fork in some workflow setups.",
    ),
}


def as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def load_entries(path):
    """Return [(role_name, trust_document), ...] from an exported JSON file."""
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if isinstance(data, dict) and "Entries" in data:
        data = data["Entries"]
    elif isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise ValueError("expected a JSON object or a list of objects")
    entries = []
    for item in data:
        role = item.get("Role", item)
        name = role.get("RoleName") or role.get("role_name") or item.get("role_name") or "(unnamed)"
        document = (
            role.get("AssumeRolePolicyDocument")
            or role.get("trust_policy")
            or item.get("trust_policy")
        )
        if not isinstance(document, dict):
            raise ValueError("entry %r has no trust policy document" % (name,))
        entries.append((name, document))
    return entries


def statements_of(document):
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    return [s for s in statements if isinstance(s, dict)]


def actions_of(statement):
    actions = [str(a).lower() for a in as_list(statement.get("Action"))]
    return actions


def allows_web_identity(statement):
    for action in actions_of(statement):
        if action in ("*", "sts:*", WEB_IDENTITY_ACTION.lower()):
            return True
    return False


def federated_principals(statement):
    principal = statement.get("Principal")
    if isinstance(principal, dict):
        return [str(p) for p in as_list(principal.get("Federated"))]
    return []


def condition_values(statement, suffix):
    """Collect values for every condition key ending in `suffix`, e.g. ':sub'."""
    values = []
    conditions = statement.get("Condition") or {}
    if not isinstance(conditions, dict):
        return values
    for operator, block in conditions.items():
        if not isinstance(block, dict):
            continue
        for key, raw in block.items():
            if str(key).endswith(suffix):
                values.extend(str(v) for v in as_list(raw))
    return values


def sub_findings(values):
    checks = []
    for value in values:
        if value in ("*", "repo:*"):
            checks.append("sub-wildcard-all")
            continue
        if value.startswith("repo:"):
            rest = value[len("repo:"):]
            if rest.endswith("/*") and rest.count("/") == 1:
                checks.append("sub-org-wide")
                continue
            if rest.endswith(":*") and rest.count("/") == 1:
                checks.append("sub-any-branch")
                continue
            if rest.endswith(":pull_request") or rest.endswith(":pull_request_target"):
                checks.append("sub-pull-request")
    return checks


def audit_entry(role_name, document):
    findings = []
    skipped = []
    for statement in statements_of(document):
        if statement.get("Effect", "Allow") != "Allow":
            continue
        if not allows_web_identity(statement):
            continue
        federated = federated_principals(statement)
        principal = statement.get("Principal")
        if principal == "*":
            findings.append(_finding(role_name, "wildcard-principal", None))
            continue
        if not any(GITHUB_HOST in p for p in federated):
            skipped.append(role_name)
            continue
        subs = condition_values(statement, ":sub")
        if not subs:
            findings.append(_finding(role_name, "no-sub-condition", None))
        for check in sub_findings(subs):
            findings.append(_finding(role_name, check, subs))
        if not condition_values(statement, ":aud"):
            findings.append(_finding(role_name, "missing-aud", None))
    return findings, skipped


def _finding(role_name, check, evidence):
    severity, message = CHECKS[check]
    finding = {
        "role": role_name,
        "check": check,
        "severity": severity,
        "message": message,
    }
    if evidence:
        finding["evidence"] = evidence
    return finding


def audit(entries):
    findings = []
    skipped = []
    for role_name, document in entries:
        role_findings, role_skipped = audit_entry(role_name, document)
        findings.extend(role_findings)
        skipped.extend(role_skipped)
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["role"], f["check"]))
    return findings, skipped


def summarize(findings):
    counts = {name: 0 for name in ("critical", "high", "medium", "low")}
    for finding in findings:
        counts[finding["severity"]] += 1
    return counts


def render_text(entries, findings, skipped):
    counts = summarize(findings)
    lines = [
        "oidc-trust-audit: %d role(s) read, %d finding(s)" % (len(entries), len(findings))
    ]
    lines.append(
        "  critical %d | high %d | medium %d | low %d"
        % (counts["critical"], counts["high"], counts["medium"], counts["low"])
    )
    if findings:
        lines.append("")
        for finding in findings:
            lines.append(
                "%-8s %-28s %-20s %s"
                % (finding["severity"].upper(), finding["role"], finding["check"], finding["message"])
            )
            if finding.get("evidence"):
                lines.append("         evidence: %s" % ", ".join(finding["evidence"]))
    if skipped:
        lines.append("")
        lines.append("skipped (web identity trust for a non-GitHub provider): %s" % ", ".join(sorted(set(skipped))))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit GitHub Actions OIDC trust policies on AWS IAM roles."
    )
    parser.add_argument("path", help="JSON file with role trust policies")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    parser.add_argument(
        "--fail-on",
        default="high",
        choices=["low", "medium", "high", "critical", "never"],
        help="exit 1 when a finding at or above this severity exists (default: high)",
    )
    args = parser.parse_args(argv)

    try:
        entries = load_entries(args.path)
    except (OSError, ValueError) as error:
        print("error: %s" % error, file=sys.stderr)
        return 2

    findings, skipped = audit(entries)
    if args.json:
        print(
            json.dumps(
                {
                    "roles_read": len(entries),
                    "findings": findings,
                    "summary": summarize(findings),
                    "skipped": sorted(set(skipped)),
                },
                indent=2,
            )
        )
    else:
        print(render_text(entries, findings, skipped))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[f["severity"]] >= threshold for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
