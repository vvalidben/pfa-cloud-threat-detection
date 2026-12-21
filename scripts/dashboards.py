#!/usr/bin/env python3
"""Build, deploy and export the PFA SOC dashboards (Sprint 6) on the Wazuh dashboard
(OpenSearch Dashboards 2.19).

    python scripts/dashboards.py deploy   # validate fields -> build -> import (overwrite)
    python scripts/dashboards.py export   # export the deployed objects to config/dashboards/
    python scripts/dashboards.py check    # validate only (every referenced field exists)

Every visualization only uses fields that exist in the live index pattern AND are
aggregatable: `deploy`/`check` fetch the field list from the dashboard API first and
refuse to build a panel on a missing field ("use actual indexed fields").
Authentication: the indexer admin account from .env (saved objects need write access);
TLS verified against the deployment CA (scripts/siem.py).
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "config" / "dashboards"
EXPORT_FILE = OUT_DIR / "pfa-soc-dashboards.ndjson"

ALERTS, VULNS, MONITORING, STATS = ("wazuh-alerts-*", "wazuh-states-vulnerabilities-*",
                                    "wazuh-monitoring-*", "wazuh-statistics-*")
INDEX_PATTERNS = {ALERTS: "timestamp", VULNS: None, MONITORING: "timestamp", STATS: "timestamp"}

# Wazuh severity bands (rule.level): 3-6 low, 7-11 medium, 12+ high.
SEVERITY = [("rule.level < 7", "Low (3-6)"), ("rule.level >= 7 and rule.level < 12", "Medium (7-11)"),
            ("rule.level >= 12", "High (12+)")]
AUTH_OK = "rule.groups:authentication_success"
AUTH_FAIL = "rule.groups:(authentication_failed or authentication_failures or invalid_login) or rule.groups:pfa_ls11"


def load_siem():
    spec = importlib.util.spec_from_file_location("pfa_siem", ROOT / "scripts" / "siem.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Builder:
    """Collects saved objects; records every (index pattern, field) it references."""

    def __init__(self) -> None:
        self.objects: list[dict] = []
        self.used: set[tuple[str, str]] = set()

    # ------------------------------------------------------------------ primitives
    def _source(self, index: str, query: str) -> tuple[str, list[dict]]:
        src = {"query": {"query": query, "language": "kuery"}, "filter": [],
               "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}
        ref = [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": index}]
        return json.dumps(src), ref

    def vis(self, vid: str, title: str, vtype: str, params: dict, aggs: list[dict], index: str = ALERTS,
            query: str = "", description: str = "") -> str:
        for agg in aggs:
            field = agg.get("params", {}).get("field")
            if field:
                self.used.add((index, field))
        src, refs = self._source(index, query)
        self.objects.append({
            "id": vid, "type": "visualization", "references": refs,
            "attributes": {"title": title, "description": description, "version": 1, "uiStateJSON": "{}",
                           "visState": json.dumps({"title": title, "type": vtype, "params": params, "aggs": aggs}),
                           "kibanaSavedObjectMeta": {"searchSourceJSON": src}}})
        return vid

    def search(self, sid: str, title: str, query: str, columns: list[str], description: str = "") -> str:
        for c in columns:
            self.used.add((ALERTS, c))
        src, refs = self._source(ALERTS, query)
        self.objects.append({
            "id": sid, "type": "search", "references": refs,
            "attributes": {"title": title, "description": description, "columns": columns,
                           "sort": [["timestamp", "desc"]], "version": 1,
                           "kibanaSavedObjectMeta": {"searchSourceJSON": src}}})
        return sid

    def dashboard(self, did: str, title: str, description: str, panels: list[tuple], time_from: str = "now-24h") -> None:
        """panels: (object id, type, x, y, w, h) on a 48-column grid."""
        pjson, refs = [], []
        for i, (oid, otype, x, y, w, h) in enumerate(panels):
            pjson.append({"version": "2.19.7", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i)},
                          "panelIndex": str(i), "panelRefName": f"panel_{i}",
                          # header panels carry their own title: hide the redundant panel title
                          "embeddableConfig": {"hidePanelTitles": True} if oid.endswith("-h") else {}})
            refs.append({"name": f"panel_{i}", "type": otype, "id": oid})
        self.objects.append({
            "id": did, "type": "dashboard", "references": refs,
            "attributes": {"title": title, "description": description, "hits": 0, "version": 1,
                           "panelsJSON": json.dumps(pjson),
                           "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
                           "timeRestore": True, "timeFrom": time_from, "timeTo": "now",
                           "refreshInterval": {"pause": False, "value": 60000},
                           "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                               {"query": {"query": "", "language": "kuery"}, "filter": []})}}})

    # ------------------------------------------------------------------ visualization kinds
    @staticmethod
    def count(label: str = "Events") -> dict:
        return {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": label}}

    @staticmethod
    def terms(aid: str, field: str, schema: str, size: int = 10, label: str = "", other: bool = False) -> dict:
        return {"id": aid, "enabled": True, "type": "terms", "schema": schema,
                "params": {"field": field, "size": size, "order": "desc", "orderBy": "1", "otherBucket": other,
                           "otherBucketLabel": "Other", "missingBucket": False, "missingBucketLabel": "Missing",
                           "customLabel": label}}

    @staticmethod
    def filters(aid: str, schema: str, items: list[tuple[str, str]]) -> dict:
        return {"id": aid, "enabled": True, "type": "filters", "schema": schema,
                "params": {"filters": [{"input": {"query": q, "language": "kuery"}, "label": lab} for q, lab in items]}}

    @staticmethod
    def date_hist(aid: str = "2", field: str = "timestamp") -> dict:
        return {"id": aid, "enabled": True, "type": "date_histogram", "schema": "segment",
                "params": {"field": field, "useNormalizedOpenSearchInterval": True, "interval": "auto",
                           "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}, "customLabel": "Time (UTC)"}}

    def metric(self, vid: str, title: str, query: str, label: str, index: str = ALERTS, agg: dict | None = None) -> str:
        params = {"addTooltip": True, "addLegend": False, "type": "metric",
                  "metric": {"percentageMode": False, "useRanges": False, "colorSchema": "Green to Red",
                             "metricColorMode": "None", "colorsRange": [{"from": 0, "to": 10000}],
                             "labels": {"show": True}, "invertColors": False,
                             "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": 32}}}
        return self.vis(vid, title, "metric", params, [agg or self.count(label)], index, query)

    def pie(self, vid: str, title: str, query: str, bucket: dict, index: str = ALERTS) -> str:
        params = {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True,
                  "labels": {"show": False, "values": True, "last_level": True, "truncate": 100}}
        return self.vis(vid, title, "pie", params, [self.count(), bucket], index, query)

    def table(self, vid: str, title: str, query: str, buckets: list[dict], index: str = ALERTS,
              metrics: list[dict] | None = None, per_page: int = 10) -> str:
        params = {"perPage": per_page, "showPartialRows": False, "showMetricsAtAllLevels": False,
                  "showTotal": False, "totalFunc": "sum", "percentageCol": ""}
        return self.vis(vid, title, "table", params, (metrics or [self.count()]) + buckets, index, query)

    def timeline(self, vid: str, title: str, query: str, split: dict | None = None, index: str = ALERTS,
                 chart: str = "histogram", time_field: str = "timestamp", metric: dict | None = None) -> str:
        series = {"show": True, "type": chart, "mode": "stacked" if chart == "histogram" else "normal",
                  "data": {"label": "Events", "id": "1"}, "valueAxis": "ValueAxis-1",
                  "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": True, "interpolate": "linear"}
        params = {"type": chart, "grid": {"categoryLines": False},
                  "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True,
                                    "style": {}, "scale": {"type": "linear"},
                                    "labels": {"show": True, "filter": True, "truncate": 100}, "title": {}}],
                  "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left",
                                 "show": True, "style": {}, "scale": {"type": "linear", "mode": "normal"},
                                 "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                                 "title": {"text": "Events"}}],
                  "seriesParams": [series], "addTooltip": True, "addLegend": True, "legendPosition": "right",
                  "times": [], "addTimeMarker": False, "labels": {"show": False},
                  "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"}}
        aggs = [metric or self.count(), self.date_hist(field=time_field)]
        if split:
            split = dict(split, id="3", schema="group")
            aggs.append(split)
        return self.vis(vid, title, chart, params, aggs, index, query)

    def bars(self, vid: str, title: str, query: str, x: dict, split: dict | None = None, index: str = ALERTS) -> str:
        """Horizontal bars for 'top N' comparisons (optionally stacked by a second field)."""
        params = {"type": "histogram", "grid": {"categoryLines": False},
                  "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "left", "show": True,
                                    "style": {}, "scale": {"type": "linear"},
                                    "labels": {"show": True, "filter": False, "truncate": 60}, "title": {}}],
                  "valueAxes": [{"id": "ValueAxis-1", "name": "BottomAxis-1", "type": "value", "position": "bottom",
                                 "show": True, "style": {}, "scale": {"type": "linear", "mode": "normal"},
                                 "labels": {"show": True, "rotate": 0, "filter": True, "truncate": 100},
                                 "title": {"text": "Count"}}],
                  "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked",
                                    "data": {"label": "Count", "id": "1"}, "valueAxis": "ValueAxis-1"}],
                  "addTooltip": True, "addLegend": bool(split), "legendPosition": "right", "times": [],
                  "addTimeMarker": False, "labels": {"show": False}}
        aggs = [self.count(), dict(x, id="2", schema="segment")]
        if split:
            aggs.append(dict(split, id="3", schema="group"))
        return self.vis(vid, title, "horizontal_bar", params, aggs, index, query)

    def markdown(self, vid: str, title: str, text: str) -> str:
        self.objects.append({
            "id": vid, "type": "visualization", "references": [],
            "attributes": {"title": title, "description": "", "version": 1, "uiStateJSON": "{}",
                           "visState": json.dumps({"title": title, "type": "markdown", "aggs": [],
                                                   "params": {"fontSize": 11, "openLinksInNewTab": False, "markdown": text}}),
                           "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}})
        return vid

    def controls(self, vid: str, title: str, fields: list[tuple[str, str]], index: str = ALERTS) -> str:
        """Filter bar: one multi-select drop-down per field (identity, resource, agent...)."""
        controls, refs = [], []
        for i, (field, label) in enumerate(fields):
            self.used.add((index, field))
            controls.append({"id": str(i + 1), "fieldName": field, "label": label, "type": "list", "parent": "",
                             "options": {"type": "terms", "multiselect": True, "dynamicOptions": True,
                                         "size": 15, "order": "desc"},
                             "indexPatternRefName": f"control_{i}_index_pattern"})
            refs.append({"name": f"control_{i}_index_pattern", "type": "index-pattern", "id": index})
        self.objects.append({
            "id": vid, "type": "visualization", "references": refs,
            "attributes": {"title": title, "description": "", "version": 1, "uiStateJSON": "{}",
                           "visState": json.dumps({"title": title, "type": "input_control_vis", "aggs": [],
                                                   "params": {"controls": controls, "updateFiltersOnChange": True,
                                                              "useTimeFilter": True, "pinFilters": False}}),
                           "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}})
        return vid


def header(b: Builder, vid: str, title: str, purpose: str, sources: str) -> str:
    return b.markdown(vid, title, f"### {title}\n{purpose}\n\n**Sources:** {sources} · **Time:** UTC · "
                                  f"use the filter bar below and the time picker; click any value to drill down.")


def build() -> Builder:
    b = Builder()
    T, F = b.terms, b.filters
    sev = F("2", "segment", SEVERITY)

    # ----------------------------------------------------------------- saved searches
    searches = [
        ("pfa-s-high", "SOC - High and medium severity alerts", "rule.level >= 7",
         ["agent.name", "rule.level", "rule.id", "rule.description"]),
        ("pfa-s-authfail", "SOC - Authentication failures", AUTH_FAIL,
         ["agent.name", "data.srcip", "data.dstuser", "rule.description"]),
        ("pfa-s-priv", "SOC - Privileged commands (sudo, root commands)", "rule.groups:sudo or data.audit.key:root_cmd",
         ["agent.name", "data.srcuser", "data.dstuser", "data.command", "rule.description"]),
        ("pfa-s-k8sdenied", "SOC - Kubernetes API denied requests", "rule.groups:k8s_audit and rule.groups:access_denied",
         ["data.user.username", "data.verb", "data.objectRef.resource", "data.objectRef.namespace", "data.responseStatus.code"]),
        ("pfa-s-k8siam", "SOC - Kubernetes exec, RBAC and secret access",
         "rule.groups:(pod_exec or rbac_change or secret_access or admin_change)",
         ["data.user.username", "data.verb", "data.objectRef.resource", "data.objectRef.namespace", "data.objectRef.name"]),
        ("pfa-s-storage", "SOC - Storage denied requests and configuration changes",
         "rule.groups:minio_audit and rule.groups:(access_denied or config_change)",
         ["data.api.name", "data.api.bucket", "data.api.statusCode", "data.remotehost", "rule.description"]),
        ("pfa-s-cloudtrail", "SOC - CloudTrail IAM activity and errors (replay)",
         "rule.groups:aws_cloudtrail and (data.aws.eventSource:iam.amazonaws.com or data.aws.errorCode:*)",
         ["data.aws.eventName", "data.aws.eventSource", "data.aws.userIdentity.type", "data.aws.sourceIPAddress", "data.aws.errorCode"]),
        ("pfa-s-firewall", "SOC - Firewall blocks", "rule.id:100104",
         ["agent.name", "data.srcip", "data.dstip", "data.protocol", "data.dstport"]),
        ("pfa-s-falco", "SOC - Falco runtime events", "rule.groups:falco",
         ["data.priority", "data.rule", "data.output_fields.k8s.ns.name", "data.output_fields.container.name"]),
        ("pfa-s-health", "SOC - Agent and SIEM health events", "rule.id:(502 or 503 or 504 or 505 or 506 or 101210)",
         ["agent.name", "rule.id", "rule.description"]),
        ("pfa-s-triage", "SOC - Suspicious activity triage queue",
         f"rule.level >= 7 or rule.groups:(access_denied or pod_exec or secret_access or rbac_change or falco) or {AUTH_FAIL}",
         ["agent.name", "rule.level", "rule.description", "data.srcip", "data.user.username"]),
    ]
    for sid, title, query, cols in searches:
        b.search(sid, title, query, cols)

    # ----------------------------------------------------------------- 1. Cloud infrastructure
    p = []
    p.append((header(b, "pfa-v-cloud-h", "Cloud Infrastructure Overview",
                     "Private cloud (k3s control plane + Hyper-V lab VMs), the replayed AWS account and the vulnerability "
                     "posture of every node.", "agents, Kubernetes API audit (LS-06), CloudTrail replay (LS-15), "
                     "vulnerability scanner"), "visualization", 0, 0, 48, 5))
    p.append((b.controls("pfa-v-cloud-c", "Filters", [("agent.name", "Node / agent"), ("data.objectRef.namespace", "K8s namespace"),
                                                     ("data.aws.eventSource", "AWS service")]), "visualization", 0, 5, 48, 5))
    p += [(b.metric("pfa-v-cloud-m1", "Events", "", "Events"), "visualization", 0, 10, 12, 6),
          (b.metric("pfa-v-cloud-m2", "Monitored nodes", "", "Nodes",
                    agg={"id": "1", "enabled": True, "type": "cardinality", "schema": "metric",
                         "params": {"field": "agent.name", "customLabel": "Nodes reporting"}}), "visualization", 12, 10, 12, 6),
          (b.metric("pfa-v-cloud-m3", "K8s API audit events", "rule.groups:k8s_audit", "K8s API events"), "visualization", 24, 10, 12, 6),
          (b.metric("pfa-v-cloud-m4", "Critical + High vulnerabilities", "vulnerability.severity:(Critical or High)",
                    "Critical + High CVEs", index=VULNS), "visualization", 36, 10, 12, 6)]
    b.used.add((VULNS, "vulnerability.severity"))
    p += [(b.timeline("pfa-v-cloud-t", "Events over time by log source", "", T("3", "location", "group", 8, other=True)),
           "visualization", 0, 16, 32, 13),
          (b.pie("pfa-v-cloud-agents", "Events by node", "", T("2", "agent.name", "segment", 10)), "visualization", 32, 16, 16, 13),
          (b.table("pfa-v-cloud-k8s", "Kubernetes API activity (indexed audit events)", "rule.groups:k8s_audit",
                   [T("2", "data.user.username", "bucket", 10, "Identity"), T("3", "data.verb", "bucket", 5, "Verb"),
                    T("4", "data.objectRef.resource", "bucket", 10, "Resource")]), "visualization", 0, 29, 24, 13),
          (b.table("pfa-v-cloud-aws", "AWS API activity (CloudTrail replay, flaws.cloud)", "rule.groups:aws_cloudtrail",
                   [T("2", "data.aws.eventSource", "bucket", 8, "Service"), T("3", "data.aws.eventName", "bucket", 10, "API call")]),
           "visualization", 24, 29, 24, 13),
          (b.bars("pfa-v-cloud-vuln", "Vulnerabilities per node and severity", "", T("", "agent.name", "", 10),
                  T("", "vulnerability.severity", "", 5), index=VULNS), "visualization", 0, 42, 24, 13),
          (b.table("pfa-v-cloud-pkg", "Most vulnerable packages (Critical / High)", "vulnerability.severity:(Critical or High)",
                   [T("2", "package.name", "bucket", 10, "Package"), T("3", "vulnerability.severity", "bucket", 2, "Severity")],
                   index=VULNS), "visualization", 24, 42, 24, 13)]
    b.dashboard("pfa-d-cloud", "PFA SOC - 1. Cloud Infrastructure Overview",
                "Private cloud nodes, Kubernetes control plane, AWS (replay) and vulnerability posture.", p)

    # ----------------------------------------------------------------- 2. Security events
    p = [(header(b, "pfa-v-sec-h", "Security Events Overview", "Every indexed alert (rule level >= 3) across the platform, "
                 "by severity, rule, node and MITRE ATT&CK tactic.", "all agents and sources"), "visualization", 0, 0, 48, 5),
         (b.controls("pfa-v-sec-c", "Filters", [("agent.name", "Node / agent"), ("rule.groups", "Rule group"),
                                               ("rule.mitre.tactic", "ATT&CK tactic")]), "visualization", 0, 5, 48, 5),
         (b.metric("pfa-v-sec-m1", "Alerts", "", "Alerts"), "visualization", 0, 10, 12, 6),
         (b.metric("pfa-v-sec-m2", "Medium severity", "rule.level >= 7 and rule.level < 12", "Medium (7-11)"), "visualization", 12, 10, 12, 6),
         (b.metric("pfa-v-sec-m3", "High severity", "rule.level >= 12", "High (12+)"), "visualization", 24, 10, 12, 6),
         (b.metric("pfa-v-sec-m4", "Distinct rules", "", "Rules",
                   agg={"id": "1", "enabled": True, "type": "cardinality", "schema": "metric",
                        "params": {"field": "rule.id", "customLabel": "Distinct rules fired"}}), "visualization", 36, 10, 12, 6),
         (b.timeline("pfa-v-sec-t", "Alerts over time by severity", "", F("3", "group", SEVERITY)), "visualization", 0, 16, 32, 13),
         (b.pie("pfa-v-sec-sev", "Severity distribution", "", sev), "visualization", 32, 16, 16, 13),
         (b.table("pfa-v-sec-rules", "Top rules", "", [T("2", "rule.id", "bucket", 15, "Rule"),
                                                       T("3", "rule.description", "bucket", 1, "Description")]),
          "visualization", 0, 29, 28, 14),
         (b.pie("pfa-v-sec-mitre", "MITRE ATT&CK tactics", "rule.mitre.tactic:*", T("2", "rule.mitre.tactic", "segment", 10)),
          "visualization", 28, 29, 20, 14),
         (b.bars("pfa-v-sec-agents", "Alerts per node by severity", "", T("", "agent.name", "", 10),
                 F("", "group", SEVERITY)), "visualization", 0, 43, 24, 12),
         ("pfa-s-high", "search", 24, 43, 24, 12)]
    b.used.update({(ALERTS, "rule.level"), (ALERTS, "rule.groups")})
    b.dashboard("pfa-d-security", "PFA SOC - 2. Security Events Overview",
                "All alerts by severity, rule, node and ATT&CK tactic.", p)

    # ----------------------------------------------------------------- 3. IAM
    iam = "rule.groups:(iam or sudo) or rule.groups:aws_cloudtrail and data.aws.eventSource:iam.amazonaws.com"
    p = [(header(b, "pfa-v-iam-h", "IAM Monitoring", "Who does what with which privilege: Kubernetes identities and RBAC, "
                 "Linux privilege use, AWS IAM API calls (replay).", "K8s API audit (LS-06), auth.log / auditd (LS-01/02), "
                 "CloudTrail replay (LS-15)"), "visualization", 0, 0, 48, 5),
         (b.controls("pfa-v-iam-c", "Filters", [("data.user.username", "K8s identity"), ("data.dstuser", "Linux target user"),
                                               ("data.objectRef.resource", "K8s resource"), ("data.aws.userIdentity.type", "AWS identity type")]),
          "visualization", 0, 5, 48, 5),
         (b.metric("pfa-v-iam-m1", "IAM-relevant events", iam, "Events"), "visualization", 0, 10, 12, 6),
         (b.metric("pfa-v-iam-m2", "Denied API requests", "rule.groups:k8s_audit and rule.groups:access_denied or "
                   "rule.groups:aws_cloudtrail and data.aws.errorCode:*", "Denied"), "visualization", 12, 10, 12, 6),
         (b.metric("pfa-v-iam-m3", "RBAC / exec / secret events", "rule.groups:(rbac_change or pod_exec or secret_access)",
                   "K8s privilege events"), "visualization", 24, 10, 12, 6),
         (b.metric("pfa-v-iam-m4", "sudo executions", "rule.groups:sudo", "sudo"), "visualization", 36, 10, 12, 6),
         (b.timeline("pfa-v-iam-t", "IAM activity over time", iam, T("3", "rule.description", "group", 6, other=True)),
          "visualization", 0, 16, 48, 12),
         (b.table("pfa-v-iam-k8s", "Kubernetes identities and actions", "rule.groups:k8s_audit",
                  [T("2", "data.user.username", "bucket", 10, "Identity"), T("3", "data.verb", "bucket", 6, "Verb"),
                   T("4", "data.objectRef.resource", "bucket", 8, "Resource"), T("5", "data.responseStatus.code", "bucket", 4, "HTTP")]),
          "visualization", 0, 28, 28, 14),
         (b.table("pfa-v-iam-sudo", "Linux privilege use (sudo)", "rule.groups:sudo",
                  [T("2", "agent.name", "bucket", 5, "Node"), T("3", "data.srcuser", "bucket", 5, "User"),
                   T("4", "data.dstuser", "bucket", 3, "As")]), "visualization", 28, 28, 20, 14),
         (b.table("pfa-v-iam-aws", "AWS IAM API calls (replay)", "rule.groups:aws_cloudtrail and data.aws.eventSource:iam.amazonaws.com",
                  [T("2", "data.aws.eventName", "bucket", 10, "API call"), T("3", "data.aws.userIdentity.type", "bucket", 3, "Identity type")]),
          "visualization", 0, 42, 24, 12),
         ("pfa-s-k8siam", "search", 24, 42, 24, 12)]
    b.dashboard("pfa-d-iam", "PFA SOC - 3. IAM Monitoring", "Identities, privileges and IAM changes across K8s, Linux and AWS.", p)

    # ----------------------------------------------------------------- 4. Authentication
    p = [(header(b, "pfa-v-auth-h", "Authentication Monitoring", "Logins and sessions on every node, failed and refused "
                 "authentications (SSH, PAM, PostgreSQL).", "auth.log / PAM / sshd (LS-01), PostgreSQL (LS-11)"),
          "visualization", 0, 0, 48, 5),
         (b.controls("pfa-v-auth-c", "Filters", [("agent.name", "Node"), ("data.dstuser", "Account"), ("data.srcip", "Source IP")]),
          "visualization", 0, 5, 48, 5),
         (b.metric("pfa-v-auth-m1", "Successful authentications", AUTH_OK, "Success"), "visualization", 0, 10, 12, 6),
         (b.metric("pfa-v-auth-m2", "Failed / refused authentications", AUTH_FAIL, "Failed"), "visualization", 12, 10, 12, 6),
         (b.metric("pfa-v-auth-m3", "Source IPs", "data.srcip:*", "Sources",
                   agg={"id": "1", "enabled": True, "type": "cardinality", "schema": "metric",
                        "params": {"field": "data.srcip", "customLabel": "Distinct source IPs"}}), "visualization", 24, 10, 12, 6),
         (b.metric("pfa-v-auth-m4", "Sessions opened", "rule.description:\"PAM: Login session opened.\"", "Sessions"),
          "visualization", 36, 10, 12, 6),
         (b.timeline("pfa-v-auth-t", "Authentication outcome over time", f"{AUTH_OK} or {AUTH_FAIL}",
                     F("3", "group", [(AUTH_OK, "Success"), (AUTH_FAIL, "Failure / refused")])), "visualization", 0, 16, 32, 13),
         (b.pie("pfa-v-auth-users", "Authenticated accounts", AUTH_OK, T("2", "data.dstuser", "segment", 10)),
          "visualization", 32, 16, 16, 13),
         (b.table("pfa-v-auth-src", "Logins by source IP and account", f"{AUTH_OK} or {AUTH_FAIL}",
                  [T("2", "data.srcip", "bucket", 10, "Source IP"), T("3", "data.dstuser", "bucket", 5, "Account"),
                   T("4", "rule.description", "bucket", 3, "Event")]), "visualization", 0, 29, 24, 13),
         ("pfa-s-authfail", "search", 24, 29, 24, 13)]
    b.dashboard("pfa-d-auth", "PFA SOC - 4. Authentication Monitoring", "Logins, sessions, failed and refused authentications.", p)

    # ----------------------------------------------------------------- 5. Storage
    store = "rule.groups:minio_audit or rule.groups:aws_cloudtrail and data.aws.eventSource:s3.amazonaws.com or data.audit.key:*"
    p = [(header(b, "pfa-v-sto-h", "Storage Security Monitoring", "Object storage access (MinIO audit), S3 API calls "
                 "(CloudTrail replay) and audited reads of sensitive files.", "MinIO audit (LS-10), CloudTrail replay "
                 "(LS-15), auditd keys (LS-02)"), "visualization", 0, 0, 48, 5),
         (b.controls("pfa-v-sto-c", "Filters", [("data.api.bucket", "Bucket"), ("data.api.name", "S3 operation"),
                                               ("data.api.statusCode", "HTTP status"), ("data.audit.key", "Audit key")]),
          "visualization", 0, 5, 48, 5),
         (b.metric("pfa-v-sto-m1", "Object operations", "rule.groups:storage_access", "Operations"), "visualization", 0, 10, 12, 6),
         (b.metric("pfa-v-sto-m2", "Denied storage requests", "rule.groups:minio_audit and rule.groups:access_denied", "Denied"),
          "visualization", 12, 10, 12, 6),
         (b.metric("pfa-v-sto-m3", "Storage configuration changes", "rule.groups:minio_audit and rule.groups:config_change", "Changes"),
          "visualization", 24, 10, 12, 6),
         (b.metric("pfa-v-sto-m4", "Sensitive file reads (auditd)", "data.audit.key:*", "Audited reads"), "visualization", 36, 10, 12, 6),
         (b.timeline("pfa-v-sto-t", "Storage operations over time", "rule.groups:minio_audit",
                     T("3", "data.api.name", "group", 8, other=True)), "visualization", 0, 16, 32, 13),
         (b.pie("pfa-v-sto-status", "Storage responses (HTTP status)", "rule.groups:minio_audit", T("2", "data.api.statusCode", "segment", 6)),
          "visualization", 32, 16, 16, 13),
         (b.table("pfa-v-sto-buckets", "Buckets, operations and clients", "rule.groups:minio_audit",
                  [T("2", "data.api.bucket", "bucket", 10, "Bucket"), T("3", "data.api.name", "bucket", 6, "Operation"),
                   T("4", "data.remotehost", "bucket", 5, "Client")]), "visualization", 0, 29, 24, 13),
         (b.table("pfa-v-sto-s3", "S3 API calls (CloudTrail replay)", "rule.groups:aws_cloudtrail and data.aws.eventSource:s3.amazonaws.com",
                  [T("2", "data.aws.eventName", "bucket", 10, "API call"), T("3", "data.aws.sourceIPAddress", "bucket", 5, "Source")]),
          "visualization", 24, 29, 24, 13),
         (b.table("pfa-v-sto-audit", "Audited file access by key and program", "data.audit.key:*",
                  [T("2", "data.audit.key", "bucket", 8, "Audit key"), T("3", "data.audit.exe", "bucket", 6, "Program")]),
          "visualization", 0, 42, 24, 12),
         ("pfa-s-storage", "search", 24, 42, 24, 12)]
    b.used.add((ALERTS, "data.audit.key"))
    b.dashboard("pfa-d-storage", "PFA SOC - 5. Storage Security Monitoring", "Object storage access, S3 calls and sensitive file reads.",
                p + [], time_from="now-24h")
    del store

    # ----------------------------------------------------------------- 6. Network
    p = [(header(b, "pfa-v-net-h", "Network Activity Monitoring", "Lab segment traffic seen by Suricata on the mirrored "
                 "ports (flows, DNS, TLS, SSH, HTTP) and connections blocked by the guest firewalls.",
                 "Suricata EVE (LS-05), ufw (LS-19)"), "visualization", 0, 0, 48, 5),
         (b.controls("pfa-v-net-c", "Filters", [("data.src_ip", "Source IP"), ("data.dest_ip", "Destination IP"),
                                               ("data.dest_port", "Destination port"), ("data.event_type", "Event type")]),
          "visualization", 0, 5, 48, 5),
         (b.metric("pfa-v-net-m1", "Network events", "rule.groups:suricata", "Suricata events"), "visualization", 0, 10, 12, 6),
         (b.metric("pfa-v-net-m2", "Firewall blocks", "rule.id:100104", "ufw blocks"), "visualization", 12, 10, 12, 6),
         (b.metric("pfa-v-net-m3", "DNS queries", "data.event_type:dns", "DNS"), "visualization", 24, 10, 12, 6),
         (b.metric("pfa-v-net-m4", "Distinct destinations", "rule.groups:suricata", "Destinations",
                   agg={"id": "1", "enabled": True, "type": "cardinality", "schema": "metric",
                        "params": {"field": "data.dest_ip", "customLabel": "Distinct destination IPs"}}), "visualization", 36, 10, 12, 6),
         (b.timeline("pfa-v-net-t", "Network events over time by type", "rule.groups:suricata",
                     T("3", "data.event_type", "group", 8)), "visualization", 0, 16, 32, 13),
         (b.pie("pfa-v-net-proto", "Protocols", "rule.groups:suricata", T("2", "data.proto", "segment", 6)), "visualization", 32, 16, 16, 13),
         (b.table("pfa-v-net-talkers", "Top conversations", "rule.groups:suricata",
                  [T("2", "data.src_ip", "bucket", 10, "Source"), T("3", "data.dest_ip", "bucket", 5, "Destination"),
                   T("4", "data.dest_port", "bucket", 5, "Port")]), "visualization", 0, 29, 24, 13),
         (b.table("pfa-v-net-dns", "DNS names queried", "data.event_type:dns",
                  [T("2", "data.dns.rrname", "bucket", 15, "Name"), T("3", "data.src_ip", "bucket", 3, "Client")]),
          "visualization", 24, 29, 24, 13),
         (b.table("pfa-v-net-ufw", "Firewall blocks (source -> destination:port)", "rule.id:100104",
                  [T("2", "agent.name", "bucket", 5, "Node"), T("3", "data.srcip", "bucket", 8, "Source"),
                   T("4", "data.dstport", "bucket", 5, "Port"), T("5", "data.protocol", "bucket", 3, "Proto")]),
          "visualization", 0, 42, 24, 12),
         (b.bars("pfa-v-net-ports", "Top destination ports", "rule.groups:suricata", T("", "data.dest_port", "", 12),
                 T("", "data.proto", "", 3)), "visualization", 24, 42, 24, 12)]
    b.dashboard("pfa-d-network", "PFA SOC - 6. Network Activity Monitoring", "Suricata traffic and firewall blocks on the lab segment.", p)

    # ----------------------------------------------------------------- 7. Threat detection
    p = [(header(b, "pfa-v-thr-h", "Threat Detection Overview", "What needs an analyst: medium/high alerts, ATT&CK "
                 "techniques, container runtime threats (Falco), suspicious identity activity and exploitable "
                 "vulnerabilities.", "all detections, Falco (LS-07), vulnerability scanner"), "visualization", 0, 0, 48, 5),
         (b.controls("pfa-v-thr-c", "Filters", [("agent.name", "Node"), ("rule.mitre.tactic", "ATT&CK tactic"),
                                               ("data.priority", "Falco priority")]), "visualization", 0, 5, 48, 5),
         (b.metric("pfa-v-thr-m1", "Medium + high alerts", "rule.level >= 7", "Alerts >= 7"), "visualization", 0, 10, 12, 6),
         (b.metric("pfa-v-thr-m2", "Runtime (Falco) events", "rule.groups:falco", "Falco"), "visualization", 12, 10, 12, 6),
         (b.metric("pfa-v-thr-m3", "Suspicious identity events", "rule.groups:(access_denied or pod_exec or secret_access) or "
                   + AUTH_FAIL, "Identity"), "visualization", 24, 10, 12, 6),
         (b.metric("pfa-v-thr-m4", "Critical CVEs", "vulnerability.severity:Critical", "Critical CVEs", index=VULNS),
          "visualization", 36, 10, 12, 6),
         (b.timeline("pfa-v-thr-t", "Detections over time (level >= 5)", "rule.level >= 5",
                     T("3", "rule.description", "group", 6, other=True)), "visualization", 0, 16, 48, 12),
         (b.table("pfa-v-thr-mitre", "ATT&CK techniques observed", "rule.mitre.id:*",
                  [T("2", "rule.mitre.tactic", "bucket", 8, "Tactic"), T("3", "rule.mitre.id", "bucket", 10, "Technique ID"),
                   T("4", "rule.mitre.technique", "bucket", 1, "Technique")]), "visualization", 0, 28, 24, 13),
         (b.table("pfa-v-thr-falco", "Container runtime events (Falco)", "rule.groups:falco",
                  [T("2", "data.priority", "bucket", 5, "Priority"), T("3", "data.rule", "bucket", 10, "Falco rule"),
                   T("4", "data.output_fields.k8s.ns.name", "bucket", 5, "Namespace")]), "visualization", 24, 28, 24, 13),
         ("pfa-s-triage", "search", 0, 41, 32, 14),
         (b.pie("pfa-v-thr-vuln", "Vulnerability severity", "", T("2", "vulnerability.severity", "segment", 5), index=VULNS),
          "visualization", 32, 41, 16, 14)]
    b.dashboard("pfa-d-threat", "PFA SOC - 7. Threat Detection Overview", "Alerts needing an analyst, ATT&CK, runtime and CVEs.", p)

    # ----------------------------------------------------------------- 8. SIEM health
    p = [(header(b, "pfa-v-hlt-h", "SIEM Infrastructure Health", "Is the SIEM itself working: agent status, ingestion per "
                 "node and per source, freshness of every log source, manager/agent lifecycle events, remoted queue.",
                 "wazuh-monitoring, wazuh-statistics, alerts"), "visualization", 0, 0, 48, 5),
         (b.controls("pfa-v-hlt-c", "Filters", [("agent.name", "Node / agent"), ("location", "Log source")]), "visualization", 0, 5, 48, 5),
         (b.timeline("pfa-v-hlt-status", "Agent status over time (sampled every 15 min)", "",
                     T("3", "status", "group", 5), index=MONITORING), "visualization", 0, 10, 24, 12),
         (b.table("pfa-v-hlt-agents", "Agents: last status", "",
                  [T("2", "name", "bucket", 10, "Agent"), T("3", "status", "bucket", 1, "Status")],
                  index=MONITORING, metrics=[{"id": "1", "enabled": True, "type": "max", "schema": "metric",
                                              "params": {"field": "timestamp", "customLabel": "Last sample"}}]),
          "visualization", 24, 10, 24, 12),
         (b.timeline("pfa-v-hlt-ingest", "Ingestion rate per node (indexed alerts)", "", T("3", "agent.name", "group", 6),
                     chart="line"), "visualization", 0, 22, 32, 12),
         (b.table("pfa-v-hlt-fresh", "Source freshness: last event per log file", "",
                  [T("2", "location", "bucket", 20, "Log source")],
                  metrics=[{"id": "1", "enabled": True, "type": "max", "schema": "metric",
                            "params": {"field": "timestamp", "customLabel": "Last event (UTC)"}},
                           {"id": "5", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Events"}}]),
          "visualization", 32, 22, 16, 18),
         (b.timeline("pfa-v-hlt-remoted", "Manager remoted: events received from agents", "",
                     None, index=STATS, chart="line",
                     metric={"id": "1", "enabled": True, "type": "sum", "schema": "metric",
                             "params": {"field": "remoted.evt_count", "customLabel": "Events received"}}),
          "visualization", 0, 34, 32, 10),
         ("pfa-s-health", "search", 0, 44, 48, 10)]
    b.used.update({(MONITORING, "status"), (MONITORING, "name"), (MONITORING, "timestamp"),
                   (ALERTS, "location"), (ALERTS, "timestamp")})
    b.dashboard("pfa-d-health", "PFA SOC - 8. SIEM Infrastructure Health",
                "Agent status, ingestion rate, source freshness and SIEM lifecycle events.", p, time_from="now-7d")
    return b


def index_pattern_objects(siem, admin) -> tuple[list[dict], dict[str, dict]]:
    objs, fields_by_index = [], {}
    for index, time_field in INDEX_PATTERNS.items():
        status, body = siem.http("GET", f"{siem.DASHBOARD}/api/index_patterns/_fields_for_wildcard?pattern={index}"
                                        "&meta_fields=_source&meta_fields=_id&meta_fields=_index&meta_fields=_score", *admin)
        if status != 200:
            raise SystemExit(f"cannot read fields of {index}: HTTP {status} {str(body)[:200]}")
        fields = body["fields"]
        fields_by_index[index] = {f["name"]: f for f in fields}
        attrs = {"title": index, "fields": json.dumps(fields)}
        if time_field:
            attrs["timeFieldName"] = time_field
        objs.append({"id": index, "type": "index-pattern", "references": [], "attributes": attrs})
    return objs, fields_by_index


def validate(b: Builder, fields_by_index: dict[str, dict]) -> list[str]:
    problems = []
    for index, field in sorted(b.used):
        f = fields_by_index.get(index, {}).get(field)
        if not f:
            problems.append(f"{index}: field '{field}' does not exist (no indexed data)")
        elif not f.get("aggregatable") and field not in ("rule.description",):
            problems.append(f"{index}: field '{field}' is not aggregatable")
    return problems


def import_objects(siem, admin, objects: list[dict]) -> dict:
    boundary = uuid.uuid4().hex
    ndjson = "\n".join(json.dumps(o) for o in objects).encode()
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"pfa.ndjson\"\r\n"
            f"Content-Type: application/ndjson\r\n\r\n").encode() + ndjson + f"\r\n--{boundary}--\r\n".encode()
    conn = siem._NamedHTTPS("127.0.0.1", 8443, "wazuh.dashboard", 120)
    import base64  # noqa: PLC0415
    auth = base64.b64encode(f"{admin[0]}:{admin[1]}".encode()).decode()
    conn.request("POST", "/api/saved_objects/_import?overwrite=true", body=body,
                 headers={"Authorization": f"Basic {auth}", "osd-xsrf": "true",
                          "Content-Type": f"multipart/form-data; boundary={boundary}"})
    resp = conn.getresponse()
    result = json.loads(resp.read().decode())
    conn.close()
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["deploy", "export", "check"])
    args = ap.parse_args()
    siem = load_siem()
    env = siem.load_env()
    admin = ("admin", env["WAZUH_INDEXER_PASSWORD"])

    if args.cmd == "export":
        status, body = siem.http("POST", f"{siem.DASHBOARD}/api/saved_objects/_export", *admin,
                                 body={"type": ["dashboard", "visualization", "search", "index-pattern"],
                                       "includeReferencesDeep": True})
        if status != 200:
            print(f"export failed: HTTP {status} {str(body)[:300]}")
            return 1
        lines = [ln for ln in (body if isinstance(body, str) else json.dumps(body)).splitlines() if ln.strip()]
        objs = [json.loads(ln) for ln in lines]
        objs = [o for o in objs if o.get("id", "").startswith(("pfa-", "wazuh-"))]
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        EXPORT_FILE.write_text("\n".join(json.dumps(o, sort_keys=True) for o in sorted(objs, key=lambda o: (o["type"], o["id"])))
                               + "\n", encoding="utf-8", newline="\n")
        counts = {}
        for o in objs:
            counts[o["type"]] = counts.get(o["type"], 0) + 1
        print(f"exported {len(objs)} objects {counts} -> {EXPORT_FILE.relative_to(ROOT).as_posix()}")
        return 0

    patterns, fields_by_index = index_pattern_objects(siem, admin)
    b = build()
    problems = validate(b, fields_by_index)
    print(f"built {len(b.objects)} objects; {len(b.used)} field references checked against the live index patterns")
    if problems:
        print("REFUSED: fields without indexed data:\n  " + "\n  ".join(problems))
        return 1
    if args.cmd == "check":
        return 0
    result = import_objects(siem, admin, patterns + b.objects)
    print(f"import: success={result.get('success')} count={result.get('successCount')} errors={len(result.get('errors', []))}")
    for err in result.get("errors", [])[:10]:
        print("  ", err.get("type"), err.get("id"), err.get("error"))
    return 0 if result.get("success") else 1


if __name__ == "__main__":
    sys.exit(main())
