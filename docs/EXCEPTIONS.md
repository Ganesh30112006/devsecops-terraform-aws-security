# Policy exceptions (waivers)

Sometimes a finding is an accepted, temporary risk: a benchmark needs a larger instance type for two weeks, or a legacy bucket is being migrated. Instead of weakening a policy for everyone, add a **time-limited exception** to `config/exceptions.json`:

```json
{
  "max_days": 90,
  "exceptions": [
    {
      "id": "EXC-2026-001",
      "policy_id": "POL-006",
      "resource": "aws_instance.app",
      "justification": "Load test needs c5.large until the benchmark report is submitted",
      "approved_by": "project-guide@college.edu",
      "expires": "2026-12-15"
    }
  ]
}
```

Rules enforced by the tool:

| Rule | Effect |
|---|---|
| Exactly one of `policy_id` (OPA, e.g. `POL-006`) or `check_id` (Checkov, e.g. `CKV_AWS_126`) | otherwise the entry is `INVALID` |
| `resource` is an exact address or a glob (`aws_s3_bucket.*`) | only matching resources are waived |
| `justification`, `approved_by` and `expires` are required | otherwise `INVALID` |
| `expires` must be at most `max_days` (90) ahead | otherwise `INVALID` |
| After `expires` the entry is `EXPIRED` | the finding blocks the gate again automatically |

Matching findings are shown as **WAIVED** (not hidden) in the report, the PR comment and the dashboard's Compliance tab, and they do not block deployment. Invalid and expired entries never waive anything and are listed under "Exceptions that no longer apply" so they get cleaned up.

Because `config/` is covered by `.github/CODEOWNERS`, every new exception is a reviewed pull request: there is an audit trail of who approved which risk, why, and until when.
