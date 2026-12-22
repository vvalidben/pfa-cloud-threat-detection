"""Sprint 10 attack-simulation campaign: the six scenarios as data.

Single source of truth for the plan (reports/attack-simulation-plan.md), the runner (simulate.py)
and the offline checks (test_campaign.py). `{m}` in a filter or name is the run marker
(pfa-dettest-atk-<hex>), which also keeps every event out of the false-positive corpus.

Test kinds: `positive` must raise one of `expect` (alerting detection rules); `benign` must be
processed (`proof`: the visibility rule its event reaches) and must raise NO alerting detection rule.
`events`: for a correlation, the rule of the underlying events that are counted.
`source`: how the event's own timestamp is read (docs: reports/detection-performance.md).
"""
from __future__ import annotations

K8S, WEB = {"term": {"agent.name": "vm-k3s"}}, {"term": {"agent.name": "vm-web"}}
PROBE = {"term": {"data.user.username": "system:serviceaccount:security:logging-probe"}}


def phrase(text: str) -> dict:
    return {"match_phrase": {"full_log": text}}


SCENARIOS: list[dict] = [
    {
        "id": "S1", "name": "Repeated failed SSH authentication", "detections": ["DET-01"],
        "objective": "Show that a password-guessing burst against a lab SSH server is detected once it crosses the threshold, and that a few isolated failures are not.",
        "attack": ["T1110.001"],
        "telemetry": ["LS-01: sshd in /var/log/auth.log on vm-web, shipped by the Wazuh agent"],
        "actor": "WSL Ubuntu (10.10.10.1) -> vm-web:22",
        "simulation": "ssh with BatchMode and a key the server does not accept, for user names that do not exist (sshd logs 'Invalid user'); no password is ever tried and no account exists",
        "false_positives": "An administrator mistyping a user name a few times (covered by the benign test); a misconfigured automation retrying with a wrong key (would cross the threshold: expected to alert).",
        "cleanup": ["Nothing is created: the user names do not exist. Verify that no account with the marker exists on vm-web."],
        "tests": [
            {"id": "S1-B1", "kind": "benign", "name": "3 failed logins from one source (below 8 in 120 s)", "proof": ["5710"],
             "filters": [WEB, phrase("{m}-b")], "source": "syslog"},
            {"id": "S1-P1", "kind": "positive", "name": "10 failed logins from one source in about 15 s", "expect": ["101010"], "events": ["5710"],
             "filters": [WEB, phrase("{m}-p")], "source": "syslog"},
        ],
    },
    {
        "id": "S2", "name": "IAM enumeration", "detections": ["DET-19"],
        "objective": "Show that a stolen low-privilege identity mapping what it can reach (secrets, roles, bindings, storage) is detected from the burst of refused calls.",
        "attack": ["T1087.004", "T1069.003", "T1613", "T1619"],
        "telemetry": ["LS-06: Kubernetes API audit log (vm-k3s)", "LS-10: MinIO audit log (vm-k3s)"],
        "actor": "WSL Ubuntu (10.10.10.1) with the token of ServiceAccount security/logging-probe and the shop-api MinIO key",
        "simulation": "12 GET calls on secrets, roles, rolebindings and serviceaccounts across shop/data/storage/ci (all refused by RBAC); 12 bucket listings with the workload key (refused by its MinIO policy)",
        "false_positives": "A controller or CI job with a wrong RBAC role retrying in a loop (refusals from one identity); a developer running kubectl with the wrong context.",
        "cleanup": ["Nothing is created. The ServiceAccount token was issued for 20 minutes and expires on its own."],
        "tests": [
            {"id": "S2-B1", "kind": "benign", "name": "3 allowed identity checks (SelfSubjectReview) by the same ServiceAccount", "proof": ["100111"],
             "filters": [K8S, PROBE, {"term": {"data.objectRef.resource": "selfsubjectreviews"}}], "source": "k8s"},
            {"id": "S2-P1", "kind": "positive", "name": "Kubernetes: 12 refused discovery calls by one ServiceAccount", "expect": ["101190"], "events": ["100112"],
             "filters": [K8S, PROBE], "source": "k8s"},
            {"id": "S2-P2", "kind": "positive", "name": "MinIO: 12 refused bucket listings by the workload key", "expect": ["101191"], "events": ["100141"],
             "filters": [K8S, {"term": {"data.userAgent": "{m}-enum"}}], "source": "minio"},
        ],
    },
    {
        "id": "S3", "name": "Unauthorized privilege modification", "detections": ["DET-07"],
        "objective": "Show that attempts to grant oneself more privileges (cluster-admin binding, sudo without rights) are detected, and that an approved administrator change is not.",
        "attack": ["T1098.006", "T1548.003"],
        "telemetry": ["LS-06: Kubernetes API audit log", "LS-01: sudo in /var/log/auth.log on vm-web"],
        "actor": "WSL Ubuntu: logging-probe token (Kubernetes); user pfa-probe over SSH (vm-web)",
        "simulation": "the ServiceAccount tries to create a ClusterRoleBinding to cluster-admin for itself (RBAC refuses it); pfa-probe, who is not in sudoers, runs sudo with a wrong password",
        "false_positives": "A user who forgot they are not a sudoer; a Helm chart run with a too-weak identity. Approved changes by the platform administrator are excluded (benign test).",
        "cleanup": ["Verify that no ClusterRoleBinding with the marker exists (the attempt was refused, the admin call was a server-side dry run)."],
        "tests": [
            {"id": "S3-B1", "kind": "benign", "name": "Approved administrator binds cluster-admin (server-side dry run)", "proof": ["100113"],
             "filters": [K8S, phrase("{m}-admin")], "source": "k8s"},
            {"id": "S3-B2", "kind": "benign", "name": "Administrator runs sudo", "proof": ["5402", "5403"],
             "filters": [WEB, phrase("{m}-ops")], "source": "syslog"},
            {"id": "S3-P1", "kind": "positive", "name": "ServiceAccount tries to bind cluster-admin to itself (403)", "expect": ["101071"],
             "filters": [K8S, PROBE, {"term": {"data.objectRef.resource": "clusterrolebindings"}}, {"term": {"data.verb": "create"}}], "source": "k8s"},
            {"id": "S3-P2", "kind": "positive", "name": "sudo by a user not in sudoers", "expect": ["101072"],
             "filters": [WEB, phrase("{m}-p3")], "source": "syslog"},
        ],
    },
    {
        "id": "S4", "name": "Cloud storage policy modification", "detections": ["DET-12"],
        "objective": "Show that making a bucket readable by anyone is detected (with the exposure proven by an anonymous read), as is a policy change attempted with a workload key.",
        "attack": ["T1530"],
        "telemetry": ["LS-10: MinIO audit log (vm-k3s)"],
        "actor": "WSL Ubuntu with the MinIO root credentials (stolen admin) and the shop-api workload key",
        "simulation": "a disposable bucket is created, given one test object and a public-read policy, read anonymously, then reverted and deleted; the workload key tries to replace the policy of shop-invoices (refused)",
        "false_positives": "A deliberate public bucket for static assets (shop-public-assets is the sanctioned one and stays excluded); policy reads and removals.",
        "cleanup": ["Policy deleted, object deleted, bucket deleted; verify the bucket no longer exists and anonymous reads fail."],
        "tests": [
            {"id": "S4-B1", "kind": "benign", "name": "Object written to a private bucket", "proof": ["100143"],
             "filters": [K8S, {"term": {"data.api.bucket": "{m}-b4"}}, {"term": {"data.api.name": "PutObject"}}], "source": "minio"},
            {"id": "S4-B2", "kind": "benign", "name": "Bucket policy removed (revert)", "proof": ["100142"],
             "filters": [K8S, {"term": {"data.api.bucket": "{m}-b4"}}, {"term": {"data.api.name": "DeleteBucketPolicy"}}], "source": "minio"},
            {"id": "S4-P1", "kind": "positive", "name": "Disposable bucket made public-read (anonymous read proven)", "expect": ["101120"],
             "filters": [K8S, {"term": {"data.api.bucket": "{m}-b4"}}, {"term": {"data.api.name": "PutBucketPolicy"}}], "source": "minio"},
            {"id": "S4-P2", "kind": "positive", "name": "Workload key tries to replace a bucket policy (403)", "expect": ["101121"],
             "filters": [K8S, {"term": {"data.userAgent": "{m}-p4"}}], "source": "minio"},
        ],
    },
    {
        "id": "S5", "name": "Suspicious process execution", "detections": ["DET-23", "DET-09"],
        "objective": "Show that typical post-exploitation commands on a lab host and an interactive shell inside a workload container are detected, and that routine administration is not.",
        "attack": ["T1059.004", "T1105", "T1046", "T1609"],
        "telemetry": ["LS-01: sudo log on vm-web", "LS-02: auditd root_cmd on vm-web", "LS-07: Falco on vm-k3s"],
        "actor": "WSL Ubuntu over SSH as ops (vm-web, vm-k3s); the commands run on the targets, like Atomic Red Team tests",
        "simulation": "a marked copy of /bin/true run from /tmp, nc -z against the host's own SSH port, a /dev/tcp redirection to a closed local port; an interactive shell in the shop-api container",
        "false_positives": "Installers that unpack and run helpers from /tmp; an administrator using nc for a connectivity check; kubectl exec for debugging (Falco cannot tell intent).",
        "cleanup": ["The /tmp binary is removed in the same command; verify it is gone. The container shell exits after one echo."],
        "tests": [
            {"id": "S5-B1", "kind": "benign", "name": "Administrator lists /tmp with sudo", "proof": ["5402", "5403"],
             "filters": [WEB, phrase("{m}-b5")], "source": "syslog"},
            {"id": "S5-P1", "kind": "positive", "name": "sudo: program run from /tmp", "expect": ["101231"],
             "filters": [WEB, phrase("COMMAND=/tmp/{m}")], "source": "syslog"},
            {"id": "S5-P2", "kind": "positive", "name": "auditd: root executed a binary from /tmp", "expect": ["101235"],
             "filters": [WEB, {"term": {"data.audit.exe": "/tmp/{m}"}}], "source": "auditd"},
            {"id": "S5-P3", "kind": "positive", "name": "sudo: nc -z (port scan)", "expect": ["101234"],
             "filters": [WEB, phrase("nc -z -w1 127.0.0.1 22")], "source": "syslog"},
            {"id": "S5-P4", "kind": "positive", "name": "auditd: root executed netcat", "expect": ["101236"],
             "filters": [WEB, {"prefix": {"data.audit.exe": "/usr/bin/nc"}}], "source": "auditd"},
            {"id": "S5-P5", "kind": "positive", "name": "sudo: /dev/tcp redirection", "expect": ["101230"],
             "filters": [WEB, phrase("echo {m} > /dev/tcp/")], "source": "syslog"},
            {"id": "S5-P6", "kind": "positive", "name": "Falco: interactive shell in a workload container", "expect": ["101092"],
             "filters": [K8S, phrase("echo {m}")], "source": "falco"},
        ],
    },
    {
        "id": "S6", "name": "Logging impairment (disposable)", "detections": ["DET-16", "DET-21"],
        "objective": "Show that tampering with log collection is detected: a disposable log-pipeline configuration is altered and deleted, audit and agent configuration is touched, the Wazuh agent is stopped for 5 s, and refused attempts on the real pipeline are caught.",
        "attack": ["T1685", "T1685.002", "T1685.004"],
        "telemetry": ["LS-06: Kubernetes API audit log", "LS-10: MinIO audit log", "LS-02: auditd on vm-web", "LS-01: sudo log on vm-web", "LS-12: Wazuh agent status (manager)"],
        "actor": "WSL Ubuntu: admin client certificate (stolen kubeconfig), logging-probe token, shop-api key; SSH as ops on vm-web",
        "simulation": "a DISPOSABLE ConfigMap shaped like a Fluent Bit configuration is created in monitoring (explicit flag), its output section removed, then deleted (the real Fluent Bit and Falco are never touched); the probe tries to delete Falco (dry run, refused); the workload key tries to switch the MinIO audit webhook off (refused); an audit-rules file is created and removed; the Wazuh agent on vm-web is stopped for 5 seconds",
        "false_positives": "Planned maintenance: Helm upgrades of the logging stack (excluded by the Terraform field manager, rule 101168), agent restarts during patching, audit rule updates by configuration management.",
        "cleanup": ["Disposable ConfigMap deleted (verify 404)", "Audit-rules file removed (verify absent)", "Wazuh agent restarted (verify active on vm-web and connected in the manager)"],
        "tests": [
            {"id": "S6-B1", "kind": "benign", "name": "Administrator checks the agent status", "proof": ["5402", "5403"],
             "filters": [WEB, phrase("systemctl status wazuh-agent")], "source": "syslog"},
            {"id": "S6-B2", "kind": "benign", "name": "Application Deployment annotated (not logging)", "proof": ["100116"],
             "filters": [K8S, phrase("{m}-b6")], "source": "k8s"},
            {"id": "S6-P1", "kind": "positive", "name": "Disposable log-pipeline ConfigMap altered (output removed)", "expect": ["101162"],
             "filters": [K8S, {"term": {"data.objectRef.name": "{m}-fluent-bit"}}, {"term": {"data.verb": "patch"}}], "source": "k8s"},
            {"id": "S6-P2", "kind": "positive", "name": "Disposable log-pipeline ConfigMap deleted", "expect": ["101162"],
             "filters": [K8S, {"term": {"data.objectRef.name": "{m}-fluent-bit"}}, {"term": {"data.verb": "delete"}}], "source": "k8s"},
            {"id": "S6-P3", "kind": "positive", "name": "ServiceAccount tries to delete the Falco DaemonSet (dry run, 403)", "expect": ["101163"],
             "filters": [K8S, PROBE, {"term": {"data.objectRef.name": "falco"}}], "source": "k8s"},
            {"id": "S6-P4", "kind": "positive", "name": "Workload key tries to switch the MinIO audit webhook off (403)", "expect": ["101166"],
             "filters": [K8S, {"term": {"data.userAgent": "{m}-p6"}}], "source": "minio"},
            {"id": "S6-P5", "kind": "positive", "name": "auditd: audit-rules directory written", "expect": ["101212"],
             "filters": [WEB, phrase("{m}.rules")], "source": "auditd"},
            {"id": "S6-P6", "kind": "positive", "name": "sudo: command aimed at the Wazuh agent service", "expect": ["101214"],
             "filters": [WEB, phrase("systemctl kill -s SIGCONT wazuh-agent")], "source": "syslog"},
            {"id": "S6-P7", "kind": "positive", "name": "Wazuh agent stopped on vm-web (5 s)", "expect": ["101210"],
             "filters": [phrase("vm-web")], "source": "agent_stop"},
        ],
    },
]


def fill(obj, marker: str):
    """Replace {m} in every string of a filter structure."""
    if isinstance(obj, str):
        return obj.replace("{m}", marker)
    if isinstance(obj, list):
        return [fill(x, marker) for x in obj]
    if isinstance(obj, dict):
        return {k: fill(v, marker) for k, v in obj.items()}
    return obj


def all_tests() -> list[tuple[dict, dict]]:
    return [(s, t) for s in SCENARIOS for t in s["tests"]]
