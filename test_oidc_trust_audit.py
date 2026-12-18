import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import oidc_trust_audit as audit


def statement(sub=None, aud="sts.amazonaws.com", principal=None, action="sts:AssumeRoleWithWebIdentity"):
    if principal is None:
        principal = {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}
    conditions = {}
    if sub is not None:
        conditions["StringLike"] = {"token.actions.githubusercontent.com:sub": sub}
    if aud is not None:
        conditions.setdefault("StringEquals", {})["token.actions.githubusercontent.com:aud"] = aud
    result = {"Effect": "Allow", "Action": action, "Principal": principal}
    if conditions:
        result["Condition"] = conditions
    return result


def document(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


class AuditChecks(unittest.TestCase):
    def run_one(self, *statements):
        findings, skipped = audit.audit([("deploy-role", document(*statements))])
        return [f["check"] for f in findings], skipped

    def test_tight_branch_pin_passes(self):
        checks, _ = self.run_one(statement("repo:acme/app:ref:refs/heads/main"))
        self.assertEqual(checks, [])

    def test_environment_pin_passes(self):
        checks, _ = self.run_one(statement("repo:acme/app:environment:production"))
        self.assertEqual(checks, [])

    def test_missing_sub_is_critical(self):
        findings, _ = audit.audit([("r", document(statement(None)))])
        self.assertEqual([f["check"] for f in findings], ["no-sub-condition"])
        self.assertEqual(findings[0]["severity"], "critical")

    def test_bare_wildcard_sub(self):
        checks, _ = self.run_one(statement("*"))
        self.assertIn("sub-wildcard-all", checks)

    def test_org_wide_sub(self):
        checks, _ = self.run_one(statement("repo:acme/*"))
        self.assertIn("sub-org-wide", checks)
        self.assertNotIn("sub-any-branch", checks)

    def test_any_branch_sub(self):
        checks, _ = self.run_one(statement("repo:acme/app:*"))
        self.assertIn("sub-any-branch", checks)

    def test_pull_request_sub(self):
        checks, _ = self.run_one(statement("repo:acme/app:pull_request"))
        self.assertIn("sub-pull-request", checks)

    def test_missing_audience(self):
        checks, _ = self.run_one(statement("repo:acme/app:ref:refs/heads/main", aud=None))
        self.assertEqual(checks, ["missing-aud"])

    def test_wildcard_principal(self):
        findings, _ = audit.audit([("r", document(statement("repo:acme/app:ref:refs/heads/main", principal="*")))])
        self.assertEqual([f["check"] for f in findings], ["wildcard-principal"])

    def test_deny_statement_ignored(self):
        deny = statement("repo:acme/app:ref:refs/heads/main")
        deny["Effect"] = "Deny"
        checks, _ = self.run_one(deny)
        self.assertEqual(checks, [])

    def test_non_web_identity_action_ignored(self):
        checks, _ = self.run_one(statement("repo:acme/app:ref:refs/heads/main", action="sts:AssumeRole"))
        self.assertEqual(checks, [])

    def test_other_provider_skipped(self):
        other = statement(
            "system:serviceaccount:default:app",
            principal={"Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE"},
        )
        checks, skipped = self.run_one(other)
        self.assertEqual(checks, [])
        self.assertEqual(skipped, ["deploy-role"])

    def test_string_equals_sub_also_read(self):
        st = statement("repo:acme/*")
        st["Condition"] = {"StringEquals": {"token.actions.githubusercontent.com:sub": "repo:acme/*"}}
        checks, _ = self.run_one(st)
        self.assertIn("sub-org-wide", checks)

    def test_multiple_values_each_checked(self):
        st = statement(["repo:acme/app:ref:refs/heads/main", "repo:acme/*"])
        checks, _ = self.run_one(st)
        self.assertIn("sub-org-wide", checks)

    def test_findings_sorted_by_severity(self):
        entries = [
            ("role-b", document(statement("repo:acme/app:*"))),
            ("role-a", document(statement(None))),
        ]
        findings, _ = audit.audit(entries)
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertEqual(findings[-1]["severity"], "medium")

    def test_summary_counts(self):
        findings, _ = audit.audit([("r", document(statement("repo:acme/*", aud=None)))])
        counts = audit.summarize(findings)
        self.assertEqual(counts["high"], 2)


class Loading(unittest.TestCase):
    def write(self, payload):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write(json.dumps(payload))
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_get_role_shape(self):
        path = self.write(
            {"Role": {"RoleName": "deploy", "AssumeRolePolicyDocument": document(statement("repo:acme/app:*"))}}
        )
        entries = audit.load_entries(path)
        self.assertEqual(entries[0][0], "deploy")

    def test_list_shape(self):
        path = self.write([{"role_name": "one", "trust_policy": document()}, {"role_name": "two", "trust_policy": document()}])
        self.assertEqual([name for name, _ in audit.load_entries(path)], ["one", "two"])

    def test_missing_document_raises(self):
        path = self.write([{"role_name": "one"}])
        with self.assertRaises(ValueError):
            audit.load_entries(path)


class CommandLine(unittest.TestCase):
    def setUp(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write(json.dumps([{"role_name": "deploy", "trust_policy": document(statement(None))}]))
        handle.close()
        self.path = handle.name
        self.addCleanup(os.unlink, self.path)

    def test_exit_one_on_high(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(audit.main([self.path]), 1)

    def test_fail_on_never(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(audit.main([self.path, "--fail-on", "never"]), 0)

    def test_json_output(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            audit.main([self.path, "--json", "--fail-on", "never"])
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["roles_read"], 1)
        self.assertEqual(payload["findings"][0]["check"], "no-sub-condition")

    def test_missing_file_exits_two(self):
        self.assertEqual(audit.main(["/nonexistent/policy.json"]), 2)


if __name__ == "__main__":
    unittest.main()
