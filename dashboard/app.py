"""DevSecOps Security Dashboard (Streamlit).

    streamlit run dashboard/app.py

Reads the JSON reports produced by `python -m devsecops ...` (locally or
downloaded from GitHub Actions with scripts/fetch_ci_reports.py).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))
import data  # noqa: E402

# Okabe-Ito (colour-blind safe). Status colours are always paired with a text label.
PASS, FAIL, SKIP, WARN = "#009E73", "#D55E00", "#999999", "#E69F00"
SEVERITY_COLORS = {"CRITICAL": "#D55E00", "HIGH": "#E69F00", "MEDIUM": "#0072B2", "LOW": "#56B4E9", "UNRATED": "#999999"}
SEVERITIES = list(SEVERITY_COLORS)

st.set_page_config(page_title="DevSecOps Security Dashboard", page_icon="🛡️", layout="wide")


# --------------------------------------------------------------------------- data
@st.cache_data(show_spinner=False)
def _load(directory: str, _fingerprint: tuple) -> data.Reports:
    return data.load(Path(directory))


def badge(status: str | None) -> str:
    s = (status or "UNKNOWN").upper()
    color = {"APPROVED": "green", "PASS": "green", "IN_SYNC": "green", "SUCCEEDED": "green",
             "REJECTED": "red", "FAIL": "red", "DRIFT_DETECTED": "red", "FAILED": "red", "BLOCKED": "red",
             "PENDING_CHANGES": "orange", "ERROR": "orange", "NOT_APPLICABLE": "gray"}.get(s, "gray")
    icon = {"green": "✅", "red": "❌", "orange": "⚠️", "gray": "➖"}[color]
    return f":{color}-badge[{icon} {s}]"


def chart_layout(fig: go.Figure, height: int = 300) -> go.Figure:
    fig.update_layout(height=height, margin=dict(l=10, r=10, t=40, b=10), template="plotly_white",
                      legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0), font=dict(size=13))
    fig.update_xaxes(gridcolor="#eeeeee")
    fig.update_yaxes(gridcolor="#eeeeee")
    return fig


# --------------------------------------------------------------------------- sidebar
with st.sidebar:
    st.header("🛡️ DevSecOps")
    reports_dir = Path(st.text_input("Reports directory", str(data.default_reports_dir())))
    if st.button("Reload reports", width="stretch"):
        st.cache_data.clear()
    reports = _load(str(reports_dir), data.fingerprint(reports_dir))
    st.caption(f"{len(reports.scans)} scans · {len(reports.deployments)} deployments · {len(reports.drifts)} drift checks")
    if reports.unreadable:
        st.warning(f"Skipped {len(reports.unreadable)} unreadable report file(s).")

    st.divider()
    st.subheader("Run a scan")
    if data.tools_available():
        target = st.selectbox("Stack", data.scannable_environments())
        if st.button("Run offline scan", width="stretch", type="primary"):
            with st.spinner(f"Scanning {target}: Terraform plan, Checkov, secrets, OPA ..."):
                ok, log = data.run_scan(target, reports_dir)
            st.cache_data.clear()
            if ok:
                st.success("Scan finished. Reload to see the new results.")
            else:
                st.error("Scan failed; see the log.")
            with st.expander("Scan log"):
                st.code(log[-6000:])
    else:
        st.caption("Install Terraform, Conftest and Checkov (`python -m devsecops doctor`) to run scans from here.")

st.title("Infrastructure Security Dashboard")

if reports.empty:
    st.info(
        "No reports found in `" + str(reports_dir / "history") + "`.\n\n"
        "Generate real results first, for example:\n\n"
        "```\npython -m devsecops scan --env secure --offline\npython -m devsecops scan --env insecure --offline --no-fail\n```\n"
        "or download pipeline results with `python scripts/fetch_ci_reports.py`."
    )
    st.stop()

envs = reports.environments()
env = st.segmented_control("Environment", envs, default=envs[0]) or envs[0]
scan = reports.latest("scans", env)
deploy = reports.latest("deployments", env)
drift = reports.latest("drifts", env)

tabs = st.tabs(["Overview", "Checkov findings", "Policy-as-Code (OPA)", "Compliance", "Infrastructure",
                "Deployments", "Drift detection", "History"])

# --------------------------------------------------------------------------- overview
with tabs[0]:
    if not scan:
        st.info(f"No security scan for `{env}` yet.")
    else:
        g, s = scan["gate"], scan["summary"]
        src = scan.get("source") or {}
        st.markdown(f"### Security gate {badge(g['decision'])}")
        st.caption(f"Scan `{scan['run_id']}` · {scan['generated_at']} · source: {src.get('type')} "
                   f"({src.get('event')}) · commit `{(src.get('commit') or 'n/a')[:8]}` · plan mode: "
                   f"`{scan['terraform']['plan_mode']}`" + (f" · [pipeline run]({src['run_url']})" if src.get("run_url") else ""))

        sc = scan.get("score") or {}
        c = st.columns(6)
        c[0].metric("Security grade", sc.get("grade", "n/a"), help=sc.get("method", "severity-weighted pass rate"))
        c[1].metric("Security score", f"{sc['value']} / 100" if sc.get("value") is not None else "n/a")
        c[2].metric("Total checks", s["total_checks"])
        c[3].metric("Passed", s["passed_checks"])
        c[4].metric("Failed", s["failed_checks"])
        c[5].metric("Secrets found", s.get("secrets_found", "n/a"))
        if s.get("waived_checks"):
            st.warning(f"{s['waived_checks']} finding(s) are waived by active time-limited exceptions (see Compliance tab).")

        c = st.columns(4)
        c[0].markdown(f"**Deployment status**  \n{badge(deploy['status']) if deploy else '➖ no deployment recorded'}")
        c[0].caption(deploy["generated_at"] if deploy else "")
        c[1].markdown(f"**Drift status**  \n{badge(drift['status']) if drift else '➖ no drift check yet'}")
        c[1].caption(drift["generated_at"] if drift else "")
        steps = scan["terraform"]["steps"]
        c[2].markdown("**Terraform steps**  \n" + "  \n".join(
            f"{'✅' if v == 'success' else '❌' if v == 'failure' else '⏭'} {k}: {v}" for k, v in steps.items()))
        rc = scan["terraform"].get("resource_changes", {})
        c[3].markdown("**Planned changes**  \n" + "  \n".join(f"{k}: {v}" for k, v in rc.items()))

        if g["reasons"]:
            st.error("**Why the deployment is blocked**\n\n" + "\n".join(f"- {r}" for r in g["reasons"]))

        left, right = st.columns(2)
        ck = (scan.get("checkov") or {}).get("summary")
        op = (scan.get("opa") or {}).get("summary")
        with left:
            rows = []
            if ck:
                rows += [("Checkov", "Passed", ck["passed"]), ("Checkov", "Failed", ck["failed"]), ("Checkov", "Skipped", ck["skipped"])]
            if op:
                rows += [("OPA / Conftest", "Passed", op["passed"]), ("OPA / Conftest", "Failed", op["failed"])]
            if rows:
                df = pd.DataFrame(rows, columns=["tool", "result", "checks"])
                fig = px.bar(df, y="tool", x="checks", color="result", orientation="h", text="checks",
                             color_discrete_map={"Passed": PASS, "Failed": FAIL, "Skipped": SKIP},
                             title=f"{s['failed_checks']} of {s['total_checks']} checks failed")
                st.plotly_chart(chart_layout(fig, 260), width="stretch")
        with right:
            if ck:
                sev = ck["failed_by_severity"]
                df = pd.DataFrame({"severity": SEVERITIES, "failed": [sev.get(k, 0) for k in SEVERITIES]})
                fig = px.bar(df, x="severity", y="failed", text="failed", color="severity",
                             color_discrete_map=SEVERITY_COLORS,
                             title=f"Checkov failures by severity ({ck['failed']} total)")
                fig.update_layout(showlegend=False)
                st.plotly_chart(chart_layout(fig, 260), width="stretch")

        if scan.get("opa"):
            st.markdown("#### Mandatory security policies")
            pols = scan["opa"]["policies"]
            cols = st.columns(len(pols))
            for col, p in zip(cols, pols):
                col.markdown(f"**{p['policy_id']}**  \n{p['title']}  \n{badge(p['status'])}")
                col.caption(f"{p['resources_failed']} failed / {p['resources_evaluated']} evaluated")

# --------------------------------------------------------------------------- checkov
with tabs[1]:
    if not scan or not scan.get("checkov"):
        st.info("No Checkov results in the latest scan.")
    else:
        df = data.checkov_findings(scan)
        ck = scan["checkov"]["summary"]
        c = st.columns(5)
        c[0].metric("Total checks", ck["total"])
        c[1].metric("Passed", ck["passed"])
        c[2].metric("Failed", ck["failed"])
        c[3].metric("Skipped (justified)", ck["skipped"])
        c[4].metric("Resources scanned", ck["resource_count"])
        st.caption(f"Checkov {ck['checkov_version']}. Severity source: `checkov` = reported by the tool, "
                   "`project-map` = assigned in config/checkov_severity.json, `none` = unrated.")
        f1, f2, f3 = st.columns([1, 1, 2])
        status = f1.multiselect("Status", ["FAILED", "WAIVED", "SKIPPED", "PASSED"], default=["FAILED", "SKIPPED"] if ck["failed"] else ["PASSED", "SKIPPED"])
        sev = f2.multiselect("Severity", SEVERITIES, default=SEVERITIES)
        text = f3.text_input("Search check / resource")
        view = df[df["status"].isin(status) & df["severity"].isin(sev)]
        if text:
            mask = view.apply(lambda r: text.lower() in f"{r['check_id']} {r['check_name']} {r['resource']}".lower(), axis=1)
            view = view[mask]
        st.dataframe(
            view[["status", "severity", "check_id", "check_name", "resource", "file", "lines", "remediation",
                  "suppress_comment", "guideline", "severity_source"]],
            width="stretch", hide_index=True,
            column_config={"guideline": st.column_config.LinkColumn("guideline", display_text="docs"),
                           "suppress_comment": "skip justification"},
        )
        st.caption(f"{len(view)} of {len(df)} findings shown")

# --------------------------------------------------------------------------- opa
with tabs[2]:
    if not scan or not scan.get("opa"):
        st.info("No OPA/Conftest results in the latest scan (the plan may have failed).")
    else:
        op = scan["opa"]["summary"]
        c = st.columns(5)
        c[0].metric("Policies", op["policies_total"])
        c[1].metric("Policies passed", op["policies_passed"])
        c[2].metric("Policies failed", op["policies_failed"])
        c[3].metric("Resource evaluations", op["evaluations"])
        c[4].metric("Violations", op["violations"])

        pols = data.opa_policies(scan)
        long = pd.concat([
            pols.assign(result="Passed", resources=pols["resources_passed"]),
            pols.assign(result="Failed", resources=pols["resources_failed"]),
        ])
        long["policy"] = long["policy_id"] + " " + long["title"]
        fig = px.bar(long, y="policy", x="resources", color="result", orientation="h",
                     color_discrete_map={"Passed": PASS, "Failed": FAIL},
                     title=f"{op['policies_failed']} of {op['policies_total']} policies have non-compliant resources")
        fig.update_yaxes(categoryorder="category descending", title=None)
        st.plotly_chart(chart_layout(fig, 340), width="stretch")

        st.dataframe(pols[["policy_id", "title", "status", "severity", "enforcement", "resources_evaluated",
                           "resources_failed", "description", "remediation"]],
                     width="stretch", hide_index=True)

        st.markdown("#### Evaluation results (why each resource passed or failed)")
        res = data.opa_results(scan)
        f1, f2 = st.columns(2)
        stat = f1.multiselect("Result", ["FAIL", "WAIVED", "PASS"], default=["FAIL"] if op["failed"] else ["PASS"])
        pol = f2.multiselect("Policy", sorted(res["policy_id"].unique()), default=sorted(res["policy_id"].unique()))
        view = res[res["status"].isin(stat) & res["policy_id"].isin(pol)]
        st.dataframe(view[["status", "policy_id", "severity", "resource", "message", "remediation"]],
                     width="stretch", hide_index=True)
        if scan["opa"].get("warnings"):
            st.warning("\n".join(f"- {w['message']}" for w in scan["opa"]["warnings"]))
        with st.expander("Configured policy settings"):
            st.json(scan.get("settings", {}))

# --------------------------------------------------------------------------- compliance
with tabs[3]:
    comp = (scan or {}).get("compliance")
    if not comp:
        st.info("No compliance data in the latest scan (re-run the scan with this version).")
    else:
        st.caption(comp["disclaimer"] + " Mapping: config/compliance_map.json.")
        cols = st.columns(len(comp["frameworks"]))
        for col, fw in zip(cols, comp["frameworks"]):
            col.metric(fw["framework"], f"{fw['coverage']}%" if fw["coverage"] is not None else "n/a",
                       help=f"{fw['name']}: {fw['passed']} passed, {fw['failed']} failed, {fw['not_evaluated']} not evaluated")
        rows = [{"framework": fw["framework"], "result": k.title(), "controls": fw[k]}
                for fw in comp["frameworks"] for k in ("passed", "failed")]
        fig = px.bar(pd.DataFrame(rows), y="framework", x="controls", color="result", orientation="h",
                     color_discrete_map={"Passed": PASS, "Failed": FAIL},
                     title="Compliance controls satisfied by the automated checks")
        st.plotly_chart(chart_layout(fig, 240), width="stretch")
        pick = st.selectbox("Framework", [fw["name"] for fw in comp["frameworks"]])
        fw = next(f for f in comp["frameworks"] if f["name"] == pick)
        table = pd.DataFrame(fw["controls"])
        table["evidence"] = table["evidence"].str.join(", ")
        table["failing_checks"] = table["failing_checks"].str.join(", ")
        st.dataframe(table, width="stretch", hide_index=True)

    exc = (scan or {}).get("exceptions") or []
    st.markdown("#### Policy exceptions (waivers)")
    if not exc:
        st.caption("No exceptions configured in config/exceptions.json: every failure blocks deployment.")
    else:
        st.dataframe(pd.DataFrame(exc).astype(str), width="stretch", hide_index=True)

# --------------------------------------------------------------------------- infrastructure
with tabs[4]:
    inv, origin = data.inventory(scan, deploy)
    if inv.empty:
        st.info("No resource information yet.")
    else:
        st.caption(f"Source: {origin}")
        c = st.columns(3)
        c[0].metric("Resources", len(inv))
        c[1].metric("Resource types", inv["type"].nunique())
        c[2].metric("Regions", ", ".join(sorted(r for r in inv["region"].dropna().unique())) or "n/a")
        counts = inv.groupby("type").size().reset_index(name="count").sort_values("count")
        fig = px.bar(counts, y="type", x="count", orientation="h", text="count",
                     color_discrete_sequence=["#0072B2"], title="Resources by type")
        fig.update_yaxes(title=None)
        st.plotly_chart(chart_layout(fig, max(260, 22 * len(counts))), width="stretch")
        st.dataframe(inv, width="stretch", hide_index=True)
        if deploy and deploy.get("outputs"):
            with st.expander("Terraform outputs of the last deployment"):
                st.json(deploy["outputs"])

# --------------------------------------------------------------------------- deployments
with tabs[5]:
    df = data.deployment_history([d for d in reports.deployments if d["environment"] == env])
    if df.empty:
        st.info("No deployments recorded. Deployments are recorded by the pipeline's deploy job "
                "(after manual approval) and when the gate blocks a push to main.")
    else:
        c = st.columns(3)
        for col, stt in zip(c, ["SUCCEEDED", "BLOCKED", "FAILED"]):
            col.metric(stt.title(), int((df["status"] == stt).sum()))
        fig = px.scatter(df, x="time", y="status", color="status", symbol="status",
                         color_discrete_map={"SUCCEEDED": PASS, "BLOCKED": FAIL, "FAILED": WARN},
                         hover_data=["commit", "actor", "gate_decision"], title="Deployment timeline")
        fig.update_traces(marker=dict(size=12))
        st.plotly_chart(chart_layout(fig, 240), width="stretch")
        st.dataframe(df.sort_values("time", ascending=False), width="stretch", hide_index=True,
                     column_config={"run": st.column_config.LinkColumn("run", display_text="open")})
        ver = (deploy or {}).get("post_deploy_verification")
        if ver:
            st.markdown(f"#### Post-deploy verification of the live infrastructure {badge(ver['status'])}")
            st.caption(f"{ver['resources_checked']} deployed resources re-checked against the OPA policies right after apply.")
            st.dataframe(pd.DataFrame([{"policy": k, "status": v} for k, v in ver["policies"].items()]),
                         width="stretch", hide_index=True)
            if ver["violations"]:
                st.dataframe(pd.DataFrame(ver["violations"])[["policy_id", "resource", "message"]],
                             width="stretch", hide_index=True)

# --------------------------------------------------------------------------- drift
with tabs[6]:
    if not drift:
        st.info("No drift checks yet. Run `python -m devsecops drift --env secure` against deployed "
                "infrastructure, or wait for the scheduled drift-detection workflow.")
    else:
        s = drift["summary"]
        st.markdown(f"### Drift status {badge(drift['status'])}")
        st.caption(f"Check `{drift['run_id']}` · {drift['generated_at']} · trigger: {(drift.get('source') or {}).get('event')}")
        c = st.columns(5)
        c[0].metric("Managed resources", s["managed_resources"])
        c[1].metric("Drifted", s["drifted_resources"])
        c[2].metric("Deleted outside Terraform", s["deleted_outside_terraform"])
        c[3].metric("Security-relevant", s["security_relevant_drift"])
        c[4].metric("Live policy violations", s["policy_violations_in_aws"] if s["policy_violations_in_aws"] is not None else "n/a")
        for e in drift.get("errors", []):
            st.error(e)
        if drift["status"] == "DRIFT_DETECTED":
            st.error(f"🚨 {s['drifted_resources']} resource(s) were changed outside Terraform.")
        for d in drift["drifted_resources"]:
            with st.expander(f"{'🔐 ' if d['security_relevant'] else ''}{d['address']} — {d['drift_type']} ({d['severity']})",
                             expanded=d["security_relevant"]):
                if d["changed_attributes"]:
                    st.dataframe(pd.DataFrame(d["changed_attributes"]).astype(str), width="stretch", hide_index=True)
                st.markdown(f"**Recommended action:** {d['recommended_action']}")
        if drift["pending_changes"]:
            st.markdown("#### Changes Terraform would make to match the code (not applied)")
            st.dataframe(pd.DataFrame(drift["pending_changes"]), width="stretch", hide_index=True)
        posture = drift.get("actual_state_policy_evaluation") or {}
        viol = [r for r in posture.get("results", []) if r["status"] == "FAIL"]
        if viol:
            st.markdown("#### Policy violations in the live AWS infrastructure")
            st.dataframe(pd.DataFrame(viol)[["policy_id", "severity", "resource", "message", "remediation"]],
                         width="stretch", hide_index=True)
        st.caption(drift.get("note", ""))

        hist = data.drift_history([d for d in reports.drifts if d["environment"] == env])
        if len(hist) > 1:
            fig = px.line(hist, x="time", y=["drifted", "live_policy_violations"], markers=True,
                          color_discrete_sequence=["#D55E00", "#0072B2"], title="Drift detection history")
            fig.update_traces(line=dict(width=2))
            fig.update_layout(hovermode="x unified")
            st.plotly_chart(chart_layout(fig), width="stretch")
        st.dataframe(hist.sort_values("time", ascending=False), width="stretch", hide_index=True,
                     column_config={"run": st.column_config.LinkColumn("run", display_text="open")})

# --------------------------------------------------------------------------- history
with tabs[7]:
    hist = data.scan_history(reports.scans)
    scope = st.radio("Scans", ["This environment", "All environments"], horizontal=True)
    if scope == "This environment":
        hist = hist[hist["environment"] == env]
    if hist.empty:
        st.info("No scan history.")
    else:
        if hist["time"].nunique() > 1:
            if hist["score"].notna().any():
                fig = px.line(hist.sort_values("time"), x="time", y="score", markers=True, range_y=[0, 100],
                              color_discrete_sequence=["#0072B2"], title="Security score per scan")
                fig.update_traces(line=dict(width=2))
                st.plotly_chart(chart_layout(fig, 260), width="stretch")
            fig = px.line(hist.sort_values("time"), x="time", y=["passed", "failed"], markers=True,
                          color_discrete_map={"passed": PASS, "failed": FAIL},
                          title="Passed and failed checks per scan")
            fig.update_traces(line=dict(width=2))
            fig.update_layout(hovermode="x unified")
            st.plotly_chart(chart_layout(fig), width="stretch")
        c = st.columns(3)
        c[0].metric("Scans", len(hist))
        c[1].metric("Approved", int((hist["decision"] == "APPROVED").sum()))
        c[2].metric("Rejected", int((hist["decision"] == "REJECTED").sum()))
        st.dataframe(hist.sort_values("time", ascending=False), width="stretch", hide_index=True,
                     column_config={"run": st.column_config.LinkColumn("run", display_text="open")})
