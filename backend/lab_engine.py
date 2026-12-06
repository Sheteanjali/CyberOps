# ============================================================
# File Name: lab_engine.py
# Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
# Description: CyberLab AI v7.1 curriculum learning engine with theory, practical,
# investigation and challenge labs, optional CyberBox, walkthroughs,
# evidence validation, performance-gated dynamic flags, scoring and reports.
#
# SAFETY: All exercises use fictional/in-memory training artifacts.
# No host shell, external scanning, malware execution, SQL attack,
# credential harvesting or public-system exploitation is performed.
# ============================================================
from __future__ import annotations
import hashlib
import hmac
import re
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Dict
from uuid import uuid4
ENGINE_VERSION = "8.0.0"
LAB_SESSION_TTL_SECONDS = 7200
LAB_SECRET = secrets.token_bytes(32)
LAB_SESSIONS: Dict[str, Dict[str, Any]] = {}
# Curriculum coverage shown inside the Fundamentals / Types labs.
# These are learning topics, not separate attack executors.
MODULE_TOPICS = {
    "phishing": [
        "Email phishing", "Spear phishing", "Whaling", "Smishing", "Vishing",
        "Clone phishing", "Business email compromise", "QR phishing", "OAuth consent phishing"
    ],
    "investigator": [
        "URL lexical analysis", "DNS records", "RDAP/domain age", "TLS certificates",
        "IP/hosting context", "Reputation correlation", "Evidence confidence", "Multi-source OSINT"
    ],
    "xss": [
        "Reflected XSS", "Stored XSS", "DOM-based XSS", "HTML context",
        "Attribute context", "Output encoding", "Sanitization", "Content Security Policy"
    ],
    "sqli": [
        "Authentication query risk", "String concatenation", "Numeric parameters",
        "Error indicators", "Parameterized queries", "Prepared statements", "ORM safety"
    ],
    "password": [
        "Password length", "Common patterns", "Passphrases", "Password reuse",
        "Entropy", "MFA", "Credential stuffing defense", "Password policy"
    ],
    "malware": [
        "Virus", "Worm", "Trojan", "Ransomware", "Spyware", "Adware",
        "Rootkit", "Keylogger", "Bot/Botnet", "Fileless malware"
    ],
    "virus": [
        "Virus propagation", "Worm propagation", "Patient zero", "Lateral spread",
        "Patch impact", "Segmentation", "Isolation", "Containment"
    ],
    "ransomware": [
        "Initial access indicators", "Encryption activity", "Ransom notes", "Endpoint isolation",
        "Evidence preservation", "Backup verification", "Scope assessment", "Recovery planning"
    ],
    "social": [
        "Pretexting", "Baiting", "Quid pro quo", "Tailgating", "Helpdesk impersonation",
        "Authority pressure", "Urgency", "MFA fatigue", "Executive fraud"
    ],
    "weak": [
        "Default credentials", "Password reuse", "Predictable passwords", "Shared accounts",
        "Lockout policy", "MFA", "Credential exposure", "Account hardening"
    ],
    "leakage": [
        "PII", "Credentials/secrets", "Public shares", "Email attachments",
        "Cloud permissions", "Log exposure", "Source-code secrets", "DLP", "Least privilege"
    ],
}
# module: (title, 10 labs, tools, evidence tags, expected hard verdict)
LEARNING_BASE = {'phishing': ['What is phishing?', 'How phishing works', 'Phishing lifecycle', 'Email phishing', 'Spear phishing', 'Whaling', 'Smishing', 'Vishing', 'Clone phishing', 'QR phishing', 'Business email compromise', 'OAuth consent phishing', 'Lookalike domains', 'Suspicious URLs', 'Sender address analysis', 'Reply-To mismatch', 'Urgency and fear', 'Fake login pages', 'Malicious attachments', 'Credential theft', 'MFA phishing', 'Email header basics', 'DNS/domain indicators', 'Defensive controls', 'Reporting phishing'], 'investigator': ['OSINT fundamentals', 'Passive investigation', 'URL anatomy', 'Hostname analysis', 'Subdomains', 'DNS records', 'MX records', 'SPF', 'DMARC', 'RDAP', 'Domain age', 'Registrar context', 'IP hosting', 'Reverse DNS', 'TLS identity', 'Certificate validity', 'Reputation evidence', 'Evidence confidence', 'Conflicting indicators', 'Source reliability', 'Correlation', 'Risk scoring', 'Explainable verdicts', 'Reporting', 'Case review'], 'xss': ['XSS fundamentals', 'Untrusted input', 'Reflected XSS', 'Stored XSS', 'DOM-based XSS', 'HTML context', 'Attribute context', 'JavaScript context', 'URL context', 'Sources', 'Sinks', 'Output encoding', 'HTML escaping', 'Sanitization', 'CSP', 'DOM safety', 'Template safety', 'Input validation limits', 'Cookie protection', 'Impact', 'Detection clues', 'Code review', 'Safe rendering', 'Defense in depth', 'Reporting'], 'sqli': ['SQLi fundamentals', 'SQL query basics', 'User-controlled input', 'String concatenation', 'Authentication query risk', 'Search parameter risk', 'Numeric parameters', 'Error clues', 'Query logs', 'Parameterized queries', 'Prepared statements', 'ORM safety', 'Stored procedures', 'Least privilege', 'Input validation', 'Escaping limitations', 'Database errors', 'Audit logging', 'Detection', 'Code review', 'Safe login design', 'Safe search design', 'Defense in depth', 'Remediation', 'Reporting'], 'password': ['Password fundamentals', 'Length', 'Uniqueness', 'Passphrases', 'Common passwords', 'Predictable patterns', 'Password reuse', 'Credential stuffing', 'Brute-force defense', 'Rate limiting', 'Lockout', 'MFA', 'Password managers', 'Entropy', 'Hashing concepts', 'Salting', 'Reset security', 'Recovery security', 'Default credentials', 'Shared accounts', 'Policy design', 'Monitoring', 'Compromised-password checks', 'User awareness', 'Hardening'], 'malware': ['Malware fundamentals', 'Virus', 'Worm', 'Trojan', 'Ransomware', 'Spyware', 'Adware', 'Rootkit', 'Keylogger', 'Botnet', 'Fileless malware', 'Static analysis', 'File hashes', 'Metadata', 'Strings', 'Persistence clues', 'Process clues', 'Network IOCs', 'Domains/IPs', 'Behavior indicators', 'Safe sample handling', 'IOC correlation', 'Triage', 'Containment', 'Reporting'], 'virus': ['Propagation fundamentals', 'Virus vs worm', 'Patient zero', 'Initial infection', 'Host spread', 'Lateral spread concept', 'Exposure', 'Unpatched systems', 'Segmentation', 'Isolation', 'Containment', 'Patch impact', 'Connection evidence', 'Timeline analysis', 'Node graphs', 'Scope', 'High-risk hosts', 'Critical assets', 'Detection', 'Alerting', 'Recovery', 'Post-incident review', 'Preventive controls', 'Defense in depth', 'Reporting'], 'ransomware': ['Ransomware fundamentals', 'Lifecycle', 'Initial access', 'Execution indicators', 'Mass file changes', 'Encryption indicators', 'Ransom notes', 'Process clues', 'Network clues', 'Endpoint isolation', 'Evidence preservation', 'Backup verification', 'Scope assessment', 'IOC correlation', 'Containment', 'Recovery planning', 'Restore testing', 'Credential reset', 'Monitoring', 'EDR alerts', 'Timeline analysis', 'Business impact', 'Prevention', 'Incident reporting', 'Lessons learned'], 'social': ['Social engineering fundamentals', 'Pretexting', 'Baiting', 'Quid pro quo', 'Tailgating', 'Impersonation', 'Helpdesk fraud', 'Vendor impersonation', 'Authority pressure', 'Urgency', 'Fear', 'Reward lure', 'MFA fatigue', 'Executive fraud', 'Identity verification', 'Out-of-band verification', 'Sensitive requests', 'Payment changes', 'Credential requests', 'Physical security', 'Reporting', 'Awareness', 'Escalation', 'Defensive controls', 'Case review'], 'weak': ['Credential risk', 'Default credentials', 'Short passwords', 'Predictable passwords', 'Password reuse', 'Shared accounts', 'Dormant accounts', 'Privilege', 'MFA', 'Lockout', 'Rate limiting', 'Password rotation', 'Compromised credentials', 'Service accounts', 'Secrets handling', 'Access review', 'Least privilege', 'Account inventory', 'Monitoring', 'Authentication logs', 'Reset controls', 'Joiner/mover/leaver', 'Hardening', 'Remediation', 'Reporting'], 'leakage': ['Data exposure fundamentals', 'PII', 'Credentials and secrets', 'Financial data', 'Source-code secrets', 'Public shares', 'Email attachments', 'Cloud permissions', 'Log exposure', 'Backups', 'Screenshots', 'Metadata', 'Classification', 'Least privilege', 'DLP', 'Access reviews', 'External sharing', 'Retention', 'Encryption', 'Redaction', 'Secret scanning', 'Incident triage', 'Containment', 'Notification', 'Reporting']}
LEARNING_LABELS = {'phishing': ('MARK SAFE', 'MARK AS RISK'), 'investigator': ('LOW RISK', 'HIGH RISK'), 'xss': ('SAFE OUTPUT', 'RISKY OUTPUT'), 'sqli': ('SAFE QUERY', 'RISKY QUERY'), 'password': ('STRONG', 'RISKY'), 'malware': ('BENIGN INDICATOR', 'SUSPICIOUS INDICATOR'), 'virus': ('CONTAINED', 'PROPAGATION RISK'), 'ransomware': ('NORMAL', 'RANSOMWARE RISK'), 'social': ('TRUST', 'VERIFY / RISK'), 'weak': ('HARDENED', 'WEAK / RISK'), 'leakage': ('SAFE TO SHARE', 'SENSITIVE / RISK')}
def learning_catalog(module: str) -> Dict[str, Any]:
    if module not in LAB_DATA: raise ValueError("Invalid module.")
    safe_label,risk_label=LEARNING_LABELS[module]; items=[]
    for i,topic in enumerate(LEARNING_BASE[module],1):
        risky=i%3!=1
        items.append({"id":f"{module}-learn-{i:02d}","number":i,"title":topic,"kind":"concept" if i<=8 else "ai_classification","choices":[safe_label,risk_label] if i>8 else [],"correct_choice":risk_label if risky else safe_label,"ai_explanation":f"{topic}: "+("the fictional evidence contains risk indicators that require verification." if risky else "the fictional evidence follows the safer defensive pattern."),"fictional":True})
    return {"module":module,"module_title":LAB_DATA[module][0],"learning_count":len(items),"items":items,"labels":{"safe":safe_label,"risk":risk_label},"completion_required":len(items),"ai_powered":True}
LAB_DATA = {
    "phishing": (
        "Phishing & Email Security",
        ["Phishing Fundamentals", "Phishing Types", "Email Header Analysis", "Suspicious URL Analysis",
         "Domain & DNS Investigation", "Identity and Reply-To Review", "Spear-Phishing Triage",
         "Multi-Indicator Phishing Case", "Lookalike Domain Challenge", "Advanced Phishing Investigation"],
        ["mail-header", "url-info", "dns"],
        ["reply-to-mismatch", "suspicious-login-url", "lookalike-domain"], "phishing"
    ),
    "investigator": (
        "AI / OSINT Investigation",
        ["OSINT Fundamentals", "URL Structure & Risk", "DNS Footprint", "Domain Registration Review",
         "TLS Certificate Review", "IP Hosting Context", "Reputation Correlation", "Multi-Source OSINT Case",
         "Conflicting Evidence Challenge", "Full AI / OSINT Investigation"],
        ["url-info", "dns", "rdap", "tls", "reputation"],
        ["young-domain", "tls-name-mismatch", "reputation-hit"], "high-risk"
    ),
    "xss": (
        "Cross-Site Scripting Defense",
        ["XSS Fundamentals", "XSS Types", "Reflected Output Context", "HTML Encoding Review",
         "Attribute Context", "Stored Comment Scenario", "DOM Sink Review", "CSP Investigation",
         "Multi-Context XSS Challenge", "Advanced XSS Defense"],
        ["source", "sink", "csp"],
        ["untrusted-input", "unsafe-output-context", "missing-encoding"], "xss-risk"
    ),
    "sqli": (
        "SQL Injection Defense",
        ["SQLi Fundamentals", "SQLi Types", "Unsafe Login Query", "Parameterized Login",
         "Search Query Review", "Error Evidence", "ORM Query Review", "Prepared Statement Audit",
         "Multi-Parameter SQLi Challenge", "Advanced SQLi Defense"],
        ["query", "logs", "controls"],
        ["string-concatenation", "untrusted-input", "no-parameterization"], "sqli-risk"
    ),
    "password": (
        "Password Security",
        ["Password Fundamentals", "Password Attack Concepts", "Length Audit", "Common Pattern Audit",
         "Passphrase Review", "Reuse Risk", "Entropy Comparison", "MFA Impact Investigation",
         "Enterprise Password Challenge", "Advanced Credential Defense"],
        ["policy", "entropy", "mfa"],
        ["short-password", "reused-password", "mfa-disabled"], "weak-policy"
    ),
    "malware": (
        "Malware Analysis & Triage",
        ["Malware Fundamentals", "Malware Types", "Hash Analysis", "Metadata Review", "Static Strings Analysis",
         "Suspicious File Triage", "Persistence & Process Clues", "Network IOC Correlation",
         "Malware Investigation Challenge", "Advanced Static Malware Triage"],
        ["hash", "metadata", "strings", "processes", "ioc"],
        ["suspicious-string", "persistence-clue", "ioc-correlation"], "suspicious"
    ),
    "virus": (
        "Propagation & Containment",
        ["Propagation Fundamentals", "Virus vs Worm", "Single Host Spread", "Isolation Exercise", "Patch Impact",
         "Segmented Network", "Propagation Timeline", "Exposure Mapping", "Rapid Spread Challenge",
         "Advanced Containment Strategy"],
        ["nodes", "timeline", "connections", "contain"],
        ["patient-zero", "lateral-spread", "unpatched-node"], "contain"
    ),
    "ransomware": (
        "Ransomware Response",
        ["Ransomware Fundamentals", "Ransomware Lifecycle", "Initial Alert", "Endpoint Isolation",
         "Backup Verification", "Evidence Preservation", "Scope Assessment", "IOC Correlation",
         "Multi-Host Ransomware Challenge", "Advanced Ransomware IR"],
        ["alerts", "timeline", "ioc", "backup", "contain"],
        ["mass-file-change", "ransom-note", "backup-check-required"], "isolate"
    ),
    "social": (
        "Social Engineering Defense",
        ["Social Engineering Fundamentals", "Attack Types", "Urgency Cue", "Authority Cue", "Reward Lure",
         "Helpdesk Impersonation", "Vendor Verification", "MFA Fatigue", "Executive Fraud Challenge",
         "Advanced Human-Layer Defense"],
        ["message", "identity", "timeline"],
        ["authority-cue", "urgency-cue", "verification-bypass"], "social-engineering"
    ),
    "weak": (
        "Weak Credential Defense",
        ["Credential Risk Fundamentals", "Common Weak Patterns", "Default Credential Risk", "Password Reuse",
         "Predictable Pattern", "Shared Account Risk", "Lockout Policy", "MFA Control",
         "Enterprise Credential Challenge", "Advanced Weak-Credential Defense"],
        ["accounts", "policy", "mfa", "lockout"],
        ["default-credential", "password-reuse", "mfa-disabled"], "harden"
    ),
    "leakage": (
        "Data Exposure Control",
        ["Data Exposure Fundamentals", "Sensitive Data Types", "Public Share", "PII Exposure", "Email Attachment",
         "Cloud Permission", "Log Data Exposure", "DLP Policy Review", "Sensitive Dataset Challenge",
         "Advanced Data Exposure Response"],
        ["classify", "shares", "dlp", "timeline"],
        ["sensitive-data", "public-sharing", "excessive-access"], "data-exposure"
    ),
}
# ============================================================
# LAB-SPECIFIC CYBERBOX METHODS
# Each execution lab uses methods relevant to its own topic.
# Theory labs do not attach CyberBox.
# ============================================================
LAB_TOOL_PLANS = {
    "phishing": [[], [], ["mail-header", "identity"], ["url-info", "dns"], ["dns", "url-info"], ["mail-header", "identity"], ["mail-header", "url-info", "identity"], ["mail-header", "url-info", "dns"], ["url-info", "dns", "mail-header"], ["mail-header", "url-info", "dns"]],
    "investigator": [[], [], ["url-info", "dns"], ["rdap", "dns"], ["tls", "url-info"], ["dns", "rdap"], ["reputation", "url-info"], ["url-info", "dns", "rdap", "tls"], ["reputation", "rdap", "tls"], ["url-info", "dns", "rdap", "tls", "reputation"]],
    "xss": [[], [], ["source", "sink"], ["source", "sink"], ["source", "sink"], ["source", "sink"], ["source", "sink", "csp"], ["csp", "sink"], ["source", "sink", "csp"], ["source", "sink", "csp"]],
    "sqli": [[], [], ["query", "controls"], ["query", "controls"], ["query", "logs"], ["logs", "query"], ["query", "controls"], ["controls", "query", "logs"], ["query", "logs", "controls"], ["query", "logs", "controls"]],
    "password": [[], [], ["policy", "entropy"], ["entropy", "policy"], ["entropy", "policy"], ["policy", "mfa"], ["entropy", "policy"], ["mfa", "policy"], ["policy", "entropy", "mfa"], ["policy", "entropy", "mfa"]],
    "malware": [[], [], ["hash", "metadata"], ["metadata", "hash"], ["strings", "hash"], ["hash", "metadata", "strings"], ["processes", "strings"], ["ioc", "processes"], ["hash", "strings", "processes", "ioc"], ["hash", "metadata", "strings", "processes", "ioc"]],
    "virus": [[], [], ["nodes", "timeline"], ["contain", "nodes"], ["nodes", "timeline"], ["connections", "contain"], ["timeline", "connections"], ["nodes", "connections"], ["nodes", "timeline", "connections", "contain"], ["nodes", "timeline", "connections", "contain"]],
    "ransomware": [[], [], ["alerts", "timeline"], ["contain", "alerts"], ["backup", "timeline"], ["timeline", "ioc"], ["alerts", "timeline", "contain"], ["ioc", "alerts"], ["alerts", "timeline", "ioc", "backup", "contain"], ["alerts", "timeline", "ioc", "backup", "contain"]],
    "social": [[], [], ["message", "identity"], ["message", "identity"], ["message", "identity"], ["identity", "timeline"], ["identity", "message"], ["message", "identity", "timeline"], ["message", "identity", "timeline"], ["message", "identity", "timeline"]],
    "weak": [[], [], ["accounts", "policy"], ["accounts", "policy"], ["policy", "accounts"], ["accounts", "policy"], ["lockout", "policy"], ["mfa", "policy"], ["accounts", "policy", "mfa", "lockout"], ["accounts", "policy", "mfa", "lockout"]],
    "leakage": [[], [], ["shares", "classify"], ["classify", "shares"], ["classify", "shares"], ["shares", "classify"], ["classify", "dlp"], ["dlp", "classify"], ["classify", "shares", "dlp", "timeline"], ["classify", "shares", "dlp", "timeline"]],
}
def lab_tools(module: str, number: int) -> list[str]:
    plans = LAB_TOOL_PLANS.get(module, [])
    if 1 <= number <= len(plans):
        return list(plans[number - 1])
    return list(LAB_DATA[module][2])
def lab_profile(n: int) -> Dict[str, Any]:
    """Separate Learn section followed by 10 hands-on labs per module."""
    if n <= 3:
        return {"lab_type":"practical","difficulty":"Easy","cyberbox_required":True,"flag_required":True,"walkthrough":True,"estimated_minutes":20+n*2}
    if n <= 7:
        return {"lab_type":"investigation","difficulty":"Moderate","cyberbox_required":True,"flag_required":True,"walkthrough":True,"estimated_minutes":30+n*2}
    return {"lab_type":"challenge","difficulty":"Hard","cyberbox_required":True,"flag_required":True,"walkthrough":True,"estimated_minutes":40+n*3}
def difficulty(n: int) -> str:
    return lab_profile(n)["difficulty"]
def xp(n: int) -> int:
    p = lab_profile(n)
    base = {"theory": 50, "practical": 100, "investigation": 160, "challenge": 250}[p["lab_type"]]
    return base + n * 10
def parse_lab_id(lab_id: str) -> Dict[str, Any]:
    m = re.fullmatch(r"([a-z]+)-(\d{1,2})", str(lab_id or "").strip().lower())
    if not m or m.group(1) not in LAB_DATA:
        raise ValueError("Invalid lab id.")
    module, n = m.group(1), int(m.group(2))
    if not 1 <= n <= 10:
        raise ValueError("Lab number must be 01-10.")
    d = LAB_DATA[module]
    profile = lab_profile(n)
    return {"lab_id": f"{module}-{n:02d}", "module": module, "number": n,
            "title": d[1][n - 1], "module_title": d[0], "xp": xp(n), **profile}
def target(module: str, n: int, salt: int) -> str:
    x = sum(map(ord, module))
    return f"10.{(x+n+salt)%180+20}.{(n*17+salt*3)%230+10}.{(n*31+salt*7)%230+10}"
def objectives_for_lab(lab: Dict[str, Any]) -> list[str]:
    t = lab["lab_type"]
    if t == "theory":
        return ["Read the learning material", "Review the worked example", "Complete the knowledge check"]
    x = ["Read the case briefing", "Attach the isolated CyberBox", "Investigate the required evidence",
         "Submit supported evidence indicators"]
    if t == "challenge":
        x += ["Submit the supported case verdict", "Recover and submit the performance-gated flag"]
    else:
        x.append("Generate the investigation report")
    return x
def walkthrough_for(lab: Dict[str, Any]) -> list[Dict[str, str]]:
    module = lab["module"]
    tools = LAB_DATA[module][2]
    if lab["lab_type"] == "theory":
        return [
            {"step": "1", "title": "Understand the topic", "instruction": f"Read the concepts for {lab['title']}."},
            {"step": "2", "title": "Review examples", "instruction": "Compare the defensive indicators and safe examples shown in the lesson."},
            {"step": "3", "title": "Knowledge check", "instruction": "Answer the lesson questions and review any incorrect answers."},
        ]
    steps = [
        {"step": "1", "title": "Start the lab", "instruction": "Read the mission briefing and understand the defensive objective."},
        {"step": "2", "title": "Attach CyberBox", "instruction": "Attach the isolated training workstation. No external target is used."},
        {"step": "3", "title": "Load case context", "instruction": "Run `briefing`, then `target`."},
    ]
    for i, cmd in enumerate(tools[:3], 4):
        steps.append({"step": str(i), "title": f"Investigate with {cmd}",
                      "instruction": f"Run `{cmd}` and record the evidence shown by the training case."})
    steps.append({"step": str(len(steps)+1), "title": "Correlate evidence",
                  "instruction": "Run `evidence` and submit only indicators you actually discovered."})
    if lab["flag_required"]:
        steps.append({"step": str(len(steps)+1), "title": "Complete the challenge",
                      "instruction": "After the required evidence and verdict are validated, read the unlocked final artifact and submit its flag."})
    else:
        steps.append({"step": str(len(steps)+1), "title": "Complete the lab",
                      "instruction": "Generate `report`. No flag is required for this learning lab."})
    return steps
def catalog() -> Dict[str, Any]:
    groups = {}
    for module, d in LAB_DATA.items():
        groups[module] = []
        for n in range(1, 11):
            lab = parse_lab_id(f"{module}-{n:02d}")
            groups[module].append({**lab, "objectives": objectives_for_lab(lab), "skills": lab_tools(module, n),
                                   "walkthrough_available": True, "topics": MODULE_TOPICS.get(module, []) if n <= 2 else []})
    return {
        "version": ENGINE_VERSION, "module_count": len(LAB_DATA), "labs_per_module": 10,
        "total_labs": len(LAB_DATA) * 10, "modules": groups,
        "learning_model": "Learn (20+ AI-powered items) -> 10 hands-on labs -> dynamic flag -> XP",
        "features": ["theory_labs", "optional_cyberbox", "walkthroughs", "evidence_graph",
                     "performance_gated_flags", "dynamic_flags", "scoring", "case_reports"],
        "safety": {"isolated_training": True, "fictional_targets": True,
                   "host_shell_execution": False, "external_network_actions": False},
    }
def get_lab_details(lab_id: str) -> Dict[str, Any]:
    lab = parse_lab_id(lab_id)
    return {**lab, "objectives": objectives_for_lab(lab), "walkthrough": walkthrough_for(lab),
            "topics": MODULE_TOPICS.get(lab["module"], []) if lab["number"] <= 2 else [],
            "commands": lab_tools(lab["module"], lab["number"]),
            "cyberbox": {"required": lab["cyberbox_required"], "attach_label": "Attach CyberBox"},
            "completion": {"flag_required": lab["flag_required"],
                           "method": "flag" if lab["flag_required"] else "objectives"}}
def _digest(sid: str, flag: str) -> str:
    return hmac.new(LAB_SECRET, f"{sid}|{flag}".encode(), hashlib.sha256).hexdigest()
def _flag(sid: str, lid: str) -> str:
    nonce = secrets.token_hex(12).upper()
    proof = hmac.new(LAB_SECRET, f"{sid}|{lid}|{nonce}".encode(), hashlib.sha256).hexdigest()[:12].upper()
    return f"FLAG{{{nonce}{proof}}}"
def cleanup_sessions() -> None:
    now = time.time()
    for sid in [k for k, v in LAB_SESSIONS.items() if now - v["created"] > LAB_SESSION_TTL_SECONDS]:
        LAB_SESSIONS.pop(sid, None)
def get_session(sid: str) -> Dict[str, Any]:
    cleanup_sessions()
    s = LAB_SESSIONS.get(str(sid or "").strip())
    if not s:
        raise ValueError("Session not found or expired.")
    return s
def _required(s: Dict[str, Any]) -> list[str]:
    if s["lab_type"] == "theory":
        return []
    tools = LAB_DATA[s["module"]][2]
    if s["lab_type"] == "practical":
        return tools[:2]
    if s["lab_type"] == "investigation":
        return tools[:min(3, len(tools))]
    return tools
def _needed_tags(s: Dict[str, Any]) -> int:
    if s["lab_type"] == "theory":
        return 0
    if s["lab_type"] == "practical":
        return min(2, len(_required(s)))
    if s["lab_type"] == "investigation":
        return min(2, len(_required(s)))
    return min(3, len(_required(s)))
def _performance_ready(s: Dict[str, Any]) -> bool:
    """Flag is unlocked only after actual challenge performance requirements pass."""
    if not s["flag_required"]:
        return False
    return (s["briefing"] and s["target_loaded"] and
            all(x in s["investigated"] for x in _required(s)) and
            len(s["submitted"]) >= _needed_tags(s) and s["verdict_ok"])
def _tasks(s: Dict[str, Any]) -> Dict[str, bool]:
    if s["lab_type"] == "theory":
        return {"learning": s["theory_read"], "example": s["example_reviewed"],
                "knowledge_check": s["knowledge_check"]}
    t = {"briefing": s["briefing"], "cyberbox": s["target_loaded"],
         "investigation": all(x in s["investigated"] for x in _required(s)),
         "evidence_submission": len(s["submitted"]) >= _needed_tags(s)}
    if s["flag_required"]:
        t["verdict"] = s["verdict_ok"]
        t["flag"] = s["completed"]
    else:
        t["report"] = s["report_generated"]
    return t
def _progress(s: Dict[str, Any]) -> int:
    t = _tasks(s)
    return round(100 * sum(t.values()) / max(1, len(t)))
def _public(s: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "session_id": s["session_id"], "lab_id": s["lab_id"], "module": s["module"],
        "module_title": s["module_title"], "title": s["title"], "difficulty": s["difficulty"],
        "lab_type": s["lab_type"], "estimated_minutes": s["estimated_minutes"], "xp": s["xp"],
        "cyberbox_required": s["cyberbox_required"], "flag_required": s["flag_required"],
        "show_attach_cyberbox": s["cyberbox_required"] and not s["target_loaded"],
        "show_flag_submission": s["flag_required"] and s["artifact_unlocked"],
        "target_ip": s["target_ip"] if s["cyberbox_required"] else None,
        "objectives": objectives_for_lab(s), "walkthrough": walkthrough_for(s),
        "tasks": _tasks(s), "progress_percent": _progress(s), "hints_used": s["hints"],
        "completed": s["completed"], "artifact_unlocked": s["artifact_unlocked"],
        "flag_revealed": s["flag_revealed"], "learning_mode": _learning_mode(s),
        "expires_in_seconds": max(0, int(LAB_SESSION_TTL_SECONDS - (time.time() - s["created"]))),
        "safety": {"isolated_training": True, "fictional_target": True,
                   "host_shell_execution": False, "external_network_actions": False},
    }
def start_session(lab_id: str) -> Dict[str, Any]:
    cleanup_sessions()
    lab = parse_lab_id(lab_id)
    sid = "LAB-" + uuid4().hex[:16].upper()
    salt = secrets.randbelow(1000)
    ip = target(lab["module"], lab["number"], salt)
    flag = _flag(sid, lab["lab_id"]) if lab["flag_required"] else ""
    token = hashlib.sha256(sid.encode()).hexdigest()
    artifact = f"case-{token[:8]}.log"
    final = f"final-{secrets.token_hex(5)}.txt" if lab["flag_required"] else ""
    s = {
        **lab, "session_id": sid, "target_ip": ip, "flag": flag,
        "flag_digest": _digest(sid, flag) if flag else "", "flag_revealed": False,
        "artifact": artifact, "final": final, "briefing": False, "target_loaded": False,
        "investigated": set(), "discovered": set(), "submitted": set(), "verdict_ok": False,
        "artifact_unlocked": False, "hints": 0, "wrong": 0, "answer_attempts": 0,
        "flag_attempts": 0, "completed": False, "report_generated": False,
        "theory_read": False, "example_reviewed": False, "knowledge_check": False,
        "created": time.time(), "started_at": datetime.now(timezone.utc).isoformat(),
    }
    s["files"] = {
        "briefing.txt": f"{s['title']}\nType: {s['lab_type']}\nDifficulty: {s['difficulty']}\nMission: complete the defensive learning objectives using only the isolated training environment.",
        "target.txt": f"Target: {ip}\nScope: isolated fictional training target",
        artifact: f"Case: {s['lab_id']}\nScenario: {s['title']}\nAnalyst token: {token[8:16]}\nINFO: Correlate independent evidence; unrelated training noise may exist.",
        "analyst_notes.txt": "Do not trust a single indicator. Correlate independent evidence.",
    }
    LAB_SESSIONS[sid] = s
    return _public(s)
def _unlock(s: Dict[str, Any]) -> bool:
    if not s["flag_required"]:
        return False
    if _performance_ready(s):
        s["artifact_unlocked"] = True
    return s["artifact_unlocked"]
def _command_explanation(cmd: str) -> str:
    explanations = {
        "briefing": "Read the mission briefing before investigating.",
        "target": "Attach/load the fictional target context in the isolated CyberBox.",
        "mail-header": "Review sender, Reply-To and message identity clues.",
        "url-info": "Review URL structure and hostname clues.", "dns": "Review simulated DNS evidence.",
        "rdap": "Review simulated registration context.", "tls": "Review simulated TLS identity evidence.",
        "reputation": "Review simulated reputation evidence.", "source": "Trace the untrusted input source.",
        "sink": "Review the output sink/context.", "csp": "Review CSP defensive controls.",
        "query": "Review safe mock query construction.", "logs": "Review fictional audit logs.",
        "controls": "Review defensive controls.", "policy": "Review policy evidence.",
        "entropy": "Review password entropy characteristics.", "mfa": "Review MFA state.",
        "hash": "Review the SHA-256 of the safe training artifact.",
        "metadata": "Review safe file metadata.", "strings": "Review safe static strings.",
        "processes": "Review fictional process artifacts.", "ioc": "Correlate training IOCs.",
        "nodes": "Review the virtual node graph.", "timeline": "Review the incident timeline.",
        "connections": "Review fictional connection evidence.", "contain": "Review containment state.",
        "alerts": "Review alert evidence.", "backup": "Review backup verification evidence.",
        "message": "Review human-layer message cues.", "identity": "Review identity-verification evidence.",
        "accounts": "Review account state.", "lockout": "Review lockout controls.",
        "classify": "Review data classification.", "shares": "Review sharing boundaries.",
        "dlp": "Review DLP evidence.", "evidence": "Show discovered evidence indicators.",
        "submit-evidence": "Submit an indicator you actually discovered.",
        "report": "Generate the current investigation report.", "hint": "Get progressive learning help.",
    }
    return explanations.get(cmd, "Use this safe CyberBox command to investigate the fictional case.")
def _module_action(s: Dict[str, Any], cmd: str) -> str | None:
    tools, tags = lab_tools(s["module"], s["number"]), LAB_DATA[s["module"]][3]
    if cmd not in tools:
        return None
    if not s["cyberbox_required"]:
        return "This is a theory lab. CyberBox is not required. Use `learn`."
    if not s["target_loaded"]:
        return "Attach the CyberBox first with `target`."
    s["investigated"].add(cmd)
    i = tools.index(cmd)
    tag = tags[i % len(tags)]
    s["discovered"].add(tag)
    return (f"[{cmd.upper()}]\n{_command_explanation(cmd)}\n\n"
            f"[+] Evidence discovered: {tag}\nEvidence recorded in the isolated case workspace.")
def _learning_mode(s: Dict[str, Any]) -> str:
    if s["lab_type"] == "theory":
        return "Learning"
    if s["difficulty"] == "Easy":
        return "Guided"
    if s["difficulty"] == "Moderate":
        return "Assisted"
    return "Analyst"
def _next_step(s: Dict[str, Any]) -> str:
    if s["lab_type"] == "theory":
        if not s["theory_read"]: return "learn"
        if not s["example_reviewed"]: return "example"
        if not s["knowledge_check"]: return "check"
        return "status"
    if not s["briefing"]: return "briefing"
    if not s["target_loaded"]: return "target"
    missing = [x for x in _required(s) if x not in s["investigated"]]
    if missing: return missing[0]
    if len(s["submitted"]) < _needed_tags(s): return "evidence"
    if s["flag_required"] and not s["verdict_ok"]: return "case"
    if not s["flag_required"] and not s["report_generated"]: return "report"
    return "report"
def _progressive_hint(s: Dict[str, Any]) -> str:
    s["hints"] += 1
    cmd = _next_step(s)
    level = ((s["hints"] - 1) % 3) + 1
    if level == 1:
        return f"Hint 1: Focus on the next incomplete objective."
    if level == 2:
        return f"Hint 2: {_command_explanation(cmd)}"
    return f"Hint 3: Try `{cmd}`."
def _report(s: Dict[str, Any]) -> str:
    sc = calculate_score(s)
    return (f"CYBERLAB AI CASE REPORT\nCase: {s['lab_id']} — {s['title']}\n"
            f"Type: {s['lab_type']}\nDifficulty: {s['difficulty']}\n"
            f"Evidence nodes: {', '.join(sorted(s['investigated'])) or 'none'}\n"
            f"Submitted indicators: {', '.join(sorted(s['submitted'])) or 'none'}\n"
            f"Progress: {_progress(s)}%\nScore: {sc['score']}/100")
def execute_command(session_id: str, command: str) -> Dict[str, Any]:
    s = get_session(session_id)
    raw = " ".join(str(command or "").strip().split())
    if not raw:
        return _response(s, "Enter a command. Type `help`.")
    p = raw.split()
    cmd, args = p[0].lower(), p[1:]
    mod = _module_action(s, cmd)
    if mod is not None:
        out = mod
    elif cmd == "help":
        if s["lab_type"] == "theory":
            out = "LEARNING LAB\nlearn    Read lesson\nexample  Review example\ncheck    Complete knowledge check\nwalkthrough Show steps\nstatus   Show progress"
        else:
            out = ("CYBERBOX\nbriefing  Read mission\ntarget    Attach isolated CyberBox\n"
                   + "\n".join(f"{x:<12} {_command_explanation(x)}" for x in lab_tools(s["module"], s["number"]))
                   + "\nevidence   Show evidence\nsubmit-evidence **\\<**tag>\ncase\nreport\nhint\nwalkthrough")
    elif cmd == "walkthrough":
        out = "\n\n".join(f"STEP {x['step']} — {x['title']}\n{x['instruction']}" for x in walkthrough_for(s))
    elif cmd == "learn":
        if s["lab_type"] != "theory": out = "Use `briefing` to start this practical lab."
        else:
            s["theory_read"] = True
            topics = MODULE_TOPICS.get(s["module"], [])
            topic_text = "\n".join(f"- {x}" for x in topics) if topics else "- Core defensive concepts"
            out = (f"LESSON: {s['title']}\n"
                   "Review the defensive concepts, terminology and indicators for this topic.\n\n"
                   f"TOPICS COVERED\n{topic_text}\n\n"
                   "✓ Learning material reviewed.")
    elif cmd == "example":
        if s["lab_type"] != "theory": out = "Examples are included in the practical walkthrough."
        elif not s["theory_read"]: out = "Read the lesson first with `learn`."
        else:
            s["example_reviewed"] = True
            out = "WORKED EXAMPLE\nA safe fictional example demonstrates how an analyst identifies the relevant defensive clues.\n\n✓ Example reviewed."
    elif cmd == "check":
        if s["lab_type"] != "theory": out = "Knowledge checks are handled by the practical objectives."
        elif not s["example_reviewed"]: out = "Review the worked example first with `example`."
        else:
            s["knowledge_check"] = True
            s["completed"] = True
            out = "✓ Knowledge check completed. Theory lab complete. No flag is required."
    elif cmd == "briefing":
        if not s["cyberbox_required"]: out = "This theory lab does not require CyberBox. Use `learn`."
        else:
            s["briefing"] = True
            out = s["files"]["briefing.txt"] + "\n\n✓ Briefing reviewed."
    elif cmd == "target":
        if not s["cyberbox_required"]: out = "CyberBox is not required for this theory lab."
        else:
            s["target_loaded"] = True
            out = s["files"]["target.txt"] + "\n\n✓ CyberBox attached to isolated training case."
    elif cmd == "status":
        out = f"Progress: {_progress(s)}%\nType: {s['lab_type']}\nFlag required: {s['flag_required']}\nNext: {_next_step(s)}"
    elif cmd in {"ls", "files"}:
        if not s["cyberbox_required"]: out = "No CyberBox files are needed in this theory lab."
        else:
            names = list(s["files"])
            if s["flag_required"]:
                names.append(s["final"] if s["artifact_unlocked"] else "[final-artifact-locked]")
            out = "\n".join(names)
    elif cmd == "cat":
        if not args: out = "Usage: cat **\\<**file>"
        elif s["flag_required"] and args[0] == s["final"] and s["artifact_unlocked"]:
            s["flag_revealed"] = True
            out = f"FINAL CHALLENGE ARTIFACT\nPerformance requirements satisfied.\nFlag: {s['flag']}"
        else: out = s["files"].get(args[0], "File unavailable or locked.")
    elif cmd == "head":
        c = s["files"].get(args[0], "") if args else ""
        out = "\n".join(c.splitlines()[:5]) if c else "File unavailable."
    elif cmd == "grep":
        if len(args) < 2: out = "Usage: grep **\\<**term> **\\<**file>"
        else:
            c = s["files"].get(args[1], "")
            hits = [x for x in c.splitlines() if args[0].lower() in x.lower()]
            out = "\n".join(hits) if hits else "No matching evidence."
    elif cmd == "find":
        q = args[0].lower() if args else ""
        hits = [x for x in s["files"] if q in x.lower()]
        out = "\n".join(hits) if hits else "No matching artifact."
    elif cmd == "evidence":
        out = (f"Discovered evidence ({len(s['discovered'])}/{_needed_tags(s)}):\n"
               + ("\n".join("[+] " + x for x in sorted(s["discovered"])) or "none")
               + "\n\nSubmit discovered indicators with: submit-evidence **\\<**indicator>")
    elif cmd == "submit-evidence":
        s["answer_attempts"] += 1
        tag = args[0].lower() if args else ""
        if tag in s["discovered"]:
            s["submitted"].add(tag)
            out = f"Evidence accepted: {tag}\nSubmitted: {len(s['submitted'])}/{_needed_tags(s)}"
        else:
            out = "Evidence rejected. Submit a tag you actually discovered."
    elif cmd == "verdict":
        if not s["flag_required"]:
            out = "A formal verdict is not required for this learning lab."
        else:
            s["answer_attempts"] += 1
            ans = "-".join(args).lower()
            s["verdict_ok"] = hmac.compare_digest(ans, LAB_DATA[s["module"]][4])
            out = "Verdict accepted." if s["verdict_ok"] else "Verdict not supported by the evidence."
    elif cmd == "case":
        out = f"{s['lab_id']} — {s['title']}\nType: {s['lab_type']}\nDifficulty: {s['difficulty']}\nExpected action: correlate the evidence before deciding."
    elif cmd == "report":
        if s["lab_type"] == "theory":
            out = "Theory labs use the knowledge-check completion path."
        else:
            enough = (s["briefing"] and s["target_loaded"] and
                      all(x in s["investigated"] for x in _required(s)) and
                      len(s["submitted"]) >= _needed_tags(s))
            if enough and not s["flag_required"]:
                s["report_generated"] = True
                s["completed"] = True
            out = _report(s)
            if enough and not s["flag_required"]:
                out += "\n\n✓ Practical lab complete. No flag is required."
    elif cmd == "hint":
        out = _progressive_hint(s)
    else:
        s["wrong"] += 1
        out = "Command unavailable in this isolated CyberBox."
    before = s["artifact_unlocked"]
    _unlock(s)
    if s["artifact_unlocked"] and not before:
        out += (f"\n\nCHALLENGE PERFORMANCE VALIDATED\nFinal artifact unlocked: {s['final']}\n"
                f"Read it with: cat {s['final']}\nThe flag is revealed only now because all required performance objectives passed.")
    return _response(s, out)
def _response(s: Dict[str, Any], out: str) -> Dict[str, Any]:
    return {"session_id": s["session_id"], "output": out, "tasks": _tasks(s),
            "progress_percent": _progress(s), "hints_used": s["hints"],
            "artifact_unlocked": s["artifact_unlocked"], "flag_revealed": s["flag_revealed"],
            "flag_required": s["flag_required"], "cyberbox_required": s["cyberbox_required"],
            "show_flag_submission": s["flag_required"] and s["artifact_unlocked"],
            "show_attach_cyberbox": s["cyberbox_required"] and not s["target_loaded"],
            "learning_mode": _learning_mode(s), "next_command": _next_step(s)}
def calculate_score(s: Dict[str, Any]) -> Dict[str, int]:
    coverage = _progress(s)
    hint = min(25, s["hints"] * 5)
    wrong = min(15, s["wrong"] * 2)
    attempts = min(15, max(0, s["answer_attempts"] - 3) * 2)
    elapsed = (time.time() - s["created"]) / 60
    time_penalty = min(10, max(0, int(elapsed - 20)) // 5)
    score = max(0, min(100, coverage - hint - wrong - attempts - time_penalty))
    return {"score": score, "coverage": coverage, "hint_penalty": hint,
            "wrong_command_penalty": wrong, "attempt_penalty": attempts, "time_penalty": time_penalty}
def validate_flag(session_id: str, flag: str) -> Dict[str, Any]:
    s = get_session(session_id)
    if not s["flag_required"]:
        return {"valid": False, "completed": s["completed"], "flag_required": False,
                "message": "This lab does not use a flag. Complete its learning objectives instead."}
    s["flag_attempts"] += 1
    valid = (s["flag_revealed"] and s["artifact_unlocked"] and _performance_ready(s) and
             hmac.compare_digest(_digest(s["session_id"], str(flag or "").strip()), s["flag_digest"]))
    if not valid:
        return {"valid": False, "completed": False, "attempts": s["flag_attempts"],
                "message": "Incorrect flag or challenge performance objectives are incomplete."}
    first = not s["completed"]
    s["completed"] = True
    sc = calculate_score(s)
    earned = max(10, round(s["xp"] * sc["score"] / 100)) if first else 0
    return {"valid": True, "completed": True, "first_completion": first, "awarded_xp": earned,
            "base_xp": s["xp"], "score": sc, "attempts": s["flag_attempts"],
            "message": "Flag accepted. Challenge completed after performance validation.", "report": _report(s)}
def session_status(session_id: str) -> Dict[str, Any]:
    return _public(get_session(session_id))
def public_session(session_id: str) -> Dict[str, Any]:
    return session_status(session_id)
# ============================================================
# CYBERLAB AI v9.0 — BACKEND-AUTHORITATIVE LEARNING
# ============================================================
LEARNING_SESSIONS = {}
LEARNING_SESSION_TTL_SECONDS = 7200
def _learning_cleanup():
    now=time.time()
    for sid in [k for k,v in LEARNING_SESSIONS.items() if now-v["created"]>LEARNING_SESSION_TTL_SECONDS]: LEARNING_SESSIONS.pop(sid,None)
def _learning_private_items(module: str):
    if module not in LAB_DATA: raise ValueError("Invalid module.")
    safe_label,risk_label=LEARNING_LABELS[module]
    topics=list(LEARNING_BASE[module])
    contexts={
      "phishing":[("Security notice from accounts@micros0ft-support.example asks you to verify immediately at https://microsoft-login-security.example",True,["Lookalike sender","Unrelated login domain","Urgency and account threat"]),("Expected internal newsletter links only to the organization's known portal and asks for no credentials.",False,["Expected sender context","Known portal","No credential request"]),("Invoice email has a Reply-To on an unrelated domain and asks to enable macros in an attachment.",True,["Reply-To mismatch","Unexpected attachment","Macro request"]),("QR code claims MFA expires today and asks you to scan and sign in again.",True,["QR hides destination","Urgency","Credential request"]),("A colleague shares a previously agreed document through the normal company file portal.",False,["Expected workflow","Known service","No unusual pressure"])],
      "investigator":[("A newly seen URL uses a shortened host and redirects toward a login-themed path. Passive evidence is incomplete.",True,["Obscured destination","Login lure","Needs DNS/RDAP/TLS correlation"]),("A known HTTPS domain resolves consistently and its certificate identity matches the hostname; no reputation report is available.",False,["Consistent DNS","Matching TLS identity","Missing TI is not automatically malicious"]),("RDAP shows a very recent registration while the page claims to be a long-established bank.",True,["Young domain","Brand-age inconsistency","Needs independent corroboration"]),("Threat intelligence is not configured for this case.",False,["Unavailable evidence is not a malicious verdict","Continue with other passive sources"]),("DNS, RDAP and TLS each point to identity inconsistencies around a credential page.",True,["Multiple independent indicators","Identity inconsistency","Credential target"])],
      "xss":[("User-controlled text is inserted into HTML without context-appropriate output encoding.",True,["Untrusted input","Unsafe output context"]),("User text is rendered as textContent and output encoding is applied for the context.",False,["Safe DOM sink","Context-aware handling"]),("A DOM sink assigns location data directly to innerHTML.",True,["DOM-controlled source","Dangerous HTML sink"]),("A restrictive CSP exists but unsafe inline rendering remains in application code.",True,["CSP is defense-in-depth","Unsafe sink still exists"]),("A comment is stored then displayed using encoded text output.",False,["Stored input","Encoded rendering"])],
      "sqli":[("A login query is built by concatenating raw username text into SQL.",True,["String concatenation","Untrusted input"]),("A query uses bound parameters and the driver keeps data separate from SQL syntax.",False,["Parameterized query","Code/data separation"]),("Verbose database errors are returned to users and reveal query structure.",True,["Information disclosure","Query structure exposed"]),("An ORM call uses parameter binding for the searched value.",False,["Bound value","No raw query concatenation"]),("A search endpoint constructs a dynamic WHERE clause from unchecked request text.",True,["Dynamic SQL","Unchecked input"])],
      "password":[("An account uses a long unique passphrase and MFA.",False,["Long unique secret","MFA"]),("The same password is reused across several services.",True,["Password reuse","Credential-stuffing exposure"]),("A default administrator password is still enabled.",True,["Default credential","Privileged account"]),("A password manager generates a unique high-entropy password for the account.",False,["Unique password","High entropy"]),("A predictable company-name-plus-year pattern is used by many users.",True,["Predictable pattern","Organization-wide reuse risk"])],
      "malware":[("Static strings and metadata show suspicious persistence names and an unexpected network IOC.",True,["Persistence clue","Network IOC"]),("A signed known utility has an expected hash and no suspicious static indicators in the training evidence.",False,["Expected hash","No correlated suspicious indicators"]),("A sample's hash matches a known malicious IOC in the case evidence.",True,["Hash IOC match"]),("One unusual string appears without any supporting process, metadata or IOC evidence.",False,["Single weak indicator","Needs correlation"]),("Process and static evidence independently point to the same suspicious behavior.",True,["Correlated static/dynamic clues"])],
      "virus":[("One infected node is connected to many unpatched peers with unrestricted lateral paths.",True,["Reachable peers","Missing patches","Propagation path"]),("The affected host is isolated and peers are patched and segmented.",False,["Isolation","Patching","Segmentation"]),("Timeline shows the same artifact appearing across several connected nodes.",True,["Multi-host spread","Timeline correlation"]),("A single quarantined artifact has no peer connections.",False,["Contained scope","No propagation evidence"]),("New connections appear immediately before matching alerts on neighboring hosts.",True,["Connection timeline","Neighbor alerts"])],
      "ransomware":[("Rapid file renames, ransom-note artifacts and backup access failures occur together.",True,["Mass file changes","Ransom note","Backup impact"]),("A test backup restore succeeds and no encryption indicators are present.",False,["Verified restore","No encryption evidence"]),("Multiple endpoints show matching encryption alerts in a short window.",True,["Multi-host alerts","Rapid scope growth"]),("An isolated false-positive alert has no file or process evidence.",False,["No corroboration","Isolated alert"]),("Suspicious process activity is followed by shadow-copy disruption and file encryption.",True,["Process clue","Recovery disruption","Encryption sequence"])],
      "social":[("A caller claims to be an executive and demands an urgent MFA code.",True,["Authority pressure","Urgency","MFA secret request"]),("A known coworker makes a normal request through the established workflow with no sensitive-data request.",False,["Expected channel","Normal request"]),("A vendor suddenly requests payment to a new bank account by email only.",True,["Payment change","Single-channel verification"]),("Helpdesk verifies identity using the approved out-of-band process before resetting access.",False,["Out-of-band verification","Approved workflow"]),("Repeated push notifications are followed by a message asking the user to approve one to stop them.",True,["MFA fatigue","Manipulation"])],
      "weak":[("A shared administrator account uses a short predictable password and no MFA.",True,["Shared privileged account","Weak password","No MFA"]),("Named accounts use unique passwords, MFA and lockout/rate controls.",False,["Individual accountability","MFA","Rate controls"]),("Dormant privileged accounts remain enabled.",True,["Dormant access","Privilege exposure"]),("Default credentials are disabled during deployment.",False,["Defaults removed"]),("Many failed logins are allowed indefinitely with no throttling.",True,["No rate limiting","Online guessing exposure"])],
      "leakage":[("A public share contains customer identifiers and access tokens.",True,["Public exposure","PII/secrets"]),("A redacted report is shared only with the approved internal group.",False,["Redaction","Restricted audience"]),("Application logs contain plaintext session secrets.",True,["Secrets in logs"]),("A cloud object is private and access is limited to the required service identity.",False,["Least privilege","Private object"]),("An external link grants anyone-with-link access to a sensitive dataset.",True,["External sharing","Sensitive data"])]}
    base=contexts[module]; out=[]
    for i,topic in enumerate(topics,1):
        context,risky,indicators=base[(i-1)%len(base)]
        # Vary the case wording while keeping the topic-specific lesson.
        scenario=f"{topic} — Case {i:02d}: {context}"
        expected=risk_label if risky else safe_label
        out.append({"id":f"{module}-learn-{i:02d}","number":i,"title":topic,"kind":"decision","scenario":scenario,"question":"Choose the safest defensive assessment for this evidence.","choices":[safe_label,risk_label],"expected":expected,"risk":"High" if risky else "Low","indicators":indicators,"explanation":f"{topic}: " + ("the evidence contains indicators that should be treated as risk and independently verified." if risky else "the evidence follows the safer pattern shown here; continue normal verification without inventing missing risk evidence.")})
    return out
def learning_catalog(module: str) -> Dict[str, Any]:
    items=_learning_private_items(module)
    public=[{k:v for k,v in x.items() if k not in {"expected","risk","indicators","explanation"}} for x in items]
    safe_label,risk_label=LEARNING_LABELS[module]
    return {"module":module,"module_title":LAB_DATA[module][0],"learning_count":len(public),"items":public,"labels":{"safe":safe_label,"risk":risk_label},"completion_required":len(public),"ai_powered":True,"answers_server_side":True}
def start_learning(module: str) -> Dict[str, Any]:
    _learning_cleanup(); items=_learning_private_items(module); sid="LEARN-"+uuid4().hex[:16].upper()
    LEARNING_SESSIONS[sid]={"session_id":sid,"module":module,"created":time.time(),"answered":{},"correct":0,"total":len(items)}
    return {"session_id":sid,"module":module,"total":len(items),"progress":0,"score":0,"completed":False,"item":learning_catalog(module)["items"][0]}
def answer_learning(session_id: str,item_id: str,choice: str) -> Dict[str, Any]:
    _learning_cleanup(); sess=LEARNING_SESSIONS.get(session_id)
    if not sess: raise ValueError("Learning session not found or expired.")
    items=_learning_private_items(sess["module"]); item=next((x for x in items if x["id"]==item_id),None)
    if not item: raise ValueError("Learning item not found.")
    if item_id in sess["answered"]: raise ValueError("This learning item was already answered.")
    correct=str(choice).strip().casefold()==str(item["expected"]).strip().casefold(); sess["answered"][item_id]=correct
    if correct: sess["correct"]+=1
    done=len(sess["answered"]); total=sess["total"]; completed=done>=total
    next_item=None
    if not completed:
        pub=learning_catalog(sess["module"])["items"]
        next_item=next((x for x in pub if x["id"] not in sess["answered"]),None)
    return {"correct":correct,"result":"Correct" if correct else "Incorrect","ai_coach":{"summary":"Good assessment." if correct else "Review the evidence again.","explanation":item["explanation"],"indicators":item["indicators"],"risk_level":item["risk"],"expected_choice":item["expected"]},"progress":round(done/total*100),"answered":done,"total":total,"score":round(sess["correct"]/done*100) if done else 0,"completed":completed,"next_item":next_item}
def learning_progress(session_id: str) -> Dict[str, Any]:
    _learning_cleanup(); sess=LEARNING_SESSIONS.get(session_id)
    if not sess: raise ValueError("Learning session not found or expired.")
    done=len(sess["answered"]); total=sess["total"]
    return {"session_id":session_id,"module":sess["module"],"answered":done,"total":total,"progress":round(done/total*100),"score":round(sess["correct"]/done*100) if done else 0,"completed":done>=total}
# All ten labs are hands-on. Labs 1-2 now receive real module-specific tool plans.
for _module,_plans in LAB_TOOL_PLANS.items():
    _fallback=list(LAB_DATA[_module][2])
    if not _plans[0]: _plans[0]=_fallback[:2] or _fallback
    if not _plans[1]: _plans[1]=(_fallback[1:3] or _fallback[:2] or _fallback)
# ============================================================
# File Name: lab_engine.py
# Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
# Version: 10.0.0
# Description: Dynamic Kali-style CyberBox labs with per-case command plans,
# realistic fictional network context, concise walkthrough hints and proper flow metadata.
# ============================================================
ENGINE_VERSION = "10.0.0"
# Every module has a different investigation vocabulary. Each lab selects a different
# slice/order, so learners do not receive one repeated command sequence.
V10_COMMAND_POOLS = {
    "phishing": ["mail", "headers", "auth-results", "extract-urls", "urlscan", "whois", "dig", "host", "nslookup", "tls-check", "ioc", "timeline"],
    "investigator": ["urlparse", "dig", "host", "nslookup", "whois", "rdap", "ipinfo", "reverse-dns", "tls-check", "cert", "reputation", "correlate"],
    "xss": ["open-app", "view-source", "inspect-input", "trace-source", "inspect-output", "show-sink", "encoding", "sanitize-review", "csp", "dom-map", "console-log", "remediation"],
    "sqli": ["open-app", "request", "parameter-map", "query-trace", "show-query", "db-log", "error-log", "prepared-review", "orm-review", "privilege-review", "audit", "remediation"],
    "password": ["account-audit", "policy", "length-check", "reuse-check", "entropy", "mfa", "lockout", "rate-limit", "hash-policy", "reset-review", "privilege-review", "auth-log"],
    "malware": ["ls", "file", "sha256sum", "stat", "strings", "exiftool", "pe-info", "yara-scan", "process-tree", "persistence", "ioc", "connections"],
    "virus": ["hosts", "ip-addr", "ip-route", "arp", "connections", "timeline", "patch-status", "segment-map", "patient-zero", "spread-map", "isolate", "containment-status"],
    "ransomware": ["alerts", "hosts", "process-tree", "file-events", "timeline", "connections", "ioc", "shadow-status", "backup-status", "scope", "isolate", "recovery-check"],
    "social": ["message", "identity", "channel-check", "timeline", "request-map", "pretext", "pressure-cues", "verify-route", "mfa-events", "payment-change", "escalation", "report-note"],
    "weak": ["accounts", "policy", "mfa", "lockout", "rate-limit", "auth-log", "default-check", "reuse-check", "service-accounts", "privilege-review", "dormant-check", "hardening"],
    "leakage": ["ls", "classify", "permissions", "shares", "public-links", "secret-scan", "log-review", "metadata", "cloud-acl", "dlp", "access-review", "containment"],
}
V10_CASE_FOCUS = {
    "phishing": ["sender identity", "authentication chain", "BEC payment lure", "QR destination", "lookalike domain", "attachment evidence", "OAuth lure", "spear-phishing correlation", "campaign IOC correlation", "SOC phishing incident"],
    "investigator": ["URL anatomy", "DNS footprint", "registration history", "TLS identity", "hosting context", "reverse DNS", "reputation evidence", "multi-source correlation", "conflicting evidence", "full passive investigation"],
    "xss": ["reflected output", "stored comment", "DOM source/sink", "HTML context", "attribute context", "template rendering", "DOM sink review", "CSP defense", "multi-context case", "secure rendering audit"],
    "sqli": ["login query", "search parameter", "numeric parameter", "error handling", "query logging", "ORM binding", "prepared statement", "least privilege", "multi-parameter case", "secure data-layer audit"],
    "password": ["length policy", "common patterns", "passphrase quality", "reuse exposure", "entropy", "MFA coverage", "lockout", "rate limiting", "privileged accounts", "enterprise credential posture"],
    "malware": ["file identity", "hash triage", "metadata", "strings", "PE/static clues", "YARA evidence", "persistence", "process artifacts", "network IOC correlation", "full static triage"],
    "virus": ["patient zero", "host inventory", "ARP exposure", "connection graph", "patch gaps", "segmentation", "timeline", "spread mapping", "rapid propagation", "containment strategy"],
    "ransomware": ["initial alert", "process activity", "file events", "timeline", "network scope", "IOC correlation", "shadow-copy impact", "backup readiness", "multi-host scope", "recovery readiness"],
    "social": ["urgency", "authority", "helpdesk pretext", "vendor identity", "payment change", "MFA fatigue", "out-of-band verification", "executive fraud", "multi-channel case", "human-layer incident"],
    "weak": ["default accounts", "password reuse", "MFA gaps", "lockout", "rate limiting", "authentication logs", "service accounts", "privileged accounts", "dormant access", "enterprise hardening"],
    "leakage": ["public share", "PII", "repository secret", "log exposure", "email attachment", "cloud ACL", "metadata", "DLP", "sensitive dataset", "full exposure response"],
}
def _v10_case_commands(module: str, number: int) -> list[str]:
    pool = V10_COMMAND_POOLS[module]
    # Difficulty increases command count; rotation makes every case use a different path.
    count = 5 if number <= 3 else 7 if number <= 7 else 9
    start = (number * 2 + sum(map(ord, module))) % len(pool)
    return [pool[(start + i) % len(pool)] for i in range(count)]
def lab_tools(module: str, number: int) -> list[str]:
    if module not in V10_COMMAND_POOLS:
        return []
    return _v10_case_commands(module, number)
def _required(s: Dict[str, Any]) -> list[str]:
    tools = lab_tools(s["module"], s["number"])
    if s["difficulty"] == "Easy": return tools[:3]
    if s["difficulty"] == "Moderate": return tools[:5]
    return tools[:7]
def _needed_tags(s: Dict[str, Any]) -> int:
    return 2 if s["difficulty"] == "Easy" else 3 if s["difficulty"] == "Moderate" else 4
def _v10_artifact_name(module: str, cmd: str) -> str:
    ext = ".log" if any(x in cmd for x in ["log","timeline","events","connections"]) else ".txt"
    return f"{module}-{cmd.replace('-', '_')}{ext}"
def _v10_output(s: Dict[str, Any], cmd: str) -> str:
    ip = s["target_ip"]
    focus = V10_CASE_FOCUS[s["module"]][s["number"]-1]
    host = f"case-{s['number']:02d}.{s['module']}.cyberlab.local"
    gw = ".".join(ip.split(".")[:3]) + ".1"
    outputs = {
        "ip-addr": f"2: eth0: <UP> mtu 1500\n    inet 10.13.{s['number']}.10/24 brd 10.13.{s['number']}.255 scope global eth0\nTarget segment: {ip}/32",
        "ip-route": f"default via {gw} dev eth0\n{ip}/32 dev cyber0 scope link",
        "host": f"{host} has address {ip}",
        "nslookup": f"Name: {host}\nAddress: {ip}\nServer: 10.13.0.53",
        "dig": f";; QUESTION SECTION:\n;{host}. IN A\n;; ANSWER SECTION:\n{host}. 300 IN A {ip}",
        "whois": f"Training RDAP/WHOIS context for {host}\nRegistry: CYBERLAB-TEST\nStatus: reserved-for-training\nCase focus: {focus}",
        "rdap": f"objectClassName: domain\nldhName: {host}\nstatus: active-training\nnetwork: {ip}/32",
        "ipinfo": f"IP: {ip}\nRange: RFC1918 isolated CyberLab\nRole: fictional case target\nNo external lookup performed.",
        "reverse-dns": f"{ip} -> {host}",
        "tls-check": f"TLS target: {host}:443\nCertificate: CN={host}\nVerification evidence: available in this fictional case",
        "cert": f"subject=CN={host}\nissuer=CN=CyberLab Training CA\nSAN=DNS:{host}",
        "ls": "\n".join(sorted(s.get("files", {}).keys())),
        "file": f"sample-{s['number']:02d}.bin: PE32 executable (GUI) Intel 80386, training artifact, never executed",
        "sha256sum": hashlib.sha256(f"{s['session_id']}:{s['lab_id']}:sample".encode()).hexdigest()+f"  sample-{s['number']:02d}.bin",
        "stat": f"File: sample-{s['number']:02d}.bin\nSize: {4096+s['number']*731} bytes\nMode: -rw-r--r--\nContext: isolated training evidence",
        "strings": "UpdaterService\nSoftware\\Microsoft\\Windows\\CurrentVersion\\Run\ntraining-c2.cyberlab.local\nUser-Agent: CaseAgent/1.0",
        "exiftool": f"File Name: sample-{s['number']:02d}.bin\nFile Type: EXE\nMachine Type: Intel 386 or later\nTraining Artifact: True",
        "hosts": f"10.13.{s['number']}.10 analyst-kali\n{ip} {host}\n{gw} cyberlab-gateway",
        "arp": f"? ({gw}) at 02:42:ac:11:00:01 [ether] on eth0\n? ({ip}) at 02:42:ac:11:{s['number']:02x}:20 [ether] on cyber0",
        "connections": f"ESTABLISHED 10.13.{s['number']}.10:49210 -> {ip}:443\nCASE-EVIDENCE only; no external connection performed.",
        "mail": f"From: security@training-notice.example\nTo: analyst@cyberlab.local\nSubject: Case {s['number']:02d} review required\nFocus: {focus}",
        "headers": f"Received: from mail-{s['number']:02d}.cyberlab.local ({ip})\nReply-To: review@identity-check.example\nMessage-ID: <{s['session_id'].lower()}@cyberlab.local>",
        "auth-results": "SPF: pass\nDKIM: pass\nDMARC: pass\nAnalyst note: authentication alone does not prove message safety.",
        "extract-urls": f"https://{host}/case/{s['number']:02d}/review",
        "urlscan": f"scheme=https\nhost={host}\nresolved_ip={ip}\npath=/case/{s['number']:02d}/review\nclassification=pending analyst correlation",
        "urlparse": f"scheme=https\nhost={host}\nport=443\npath=/investigate/{s['number']:02d}",
        "reputation": "Threat intelligence: no external submission performed\nExisting fictional case report: available\nConfidence: requires correlation",
        "correlate": f"Correlation workspace\nTarget: {ip}\nFocus: {focus}\nUse independent evidence before verdict.",
        "open-app": f"Training application attached: http://{ip}:8080/\nMode: isolated mock application",
        "request": f"GET /case/{s['number']:02d}?item=training HTTP/1.1\nHost: {host}",
        "parameter-map": "Parameters: item -> application handler -> data access layer\nNo public target is contacted.",
        "query-trace": "request.item -> validation -> repository.find(item) -> parameter binding review",
        "show-query": "SELECT id,name,status FROM training_items WHERE id = ?\nBound parameter: [case-value]",
        "db-log": "INFO prepared statement executed\nINFO parameter count=1\nINFO rows returned=1",
        "error-log": "No raw database error returned to client. Review server-side training log for details.",
        "prepared-review": "Prepared statement: enabled\nUser data separated from SQL syntax: yes",
        "orm-review": "ORM binding mode: parameterized\nRaw string concatenation: not required for this safe case",
        "view-source": "<div id=output></div>\n<script>/* training source map available */</script>",
        "inspect-input": "Input source: request parameter 'message'\nTrust: untrusted\nRequired control: context-aware handling",
        "trace-source": "request.message -> controller -> template context -> output sink",
        "inspect-output": "Output context: HTML text node\nEncoding review required",
        "show-sink": "Sink: textContent in safe path / innerHTML in review path\nDetermine which path the case uses.",
        "encoding": "HTML text encoding: enabled on primary path\nAttribute-context handling: inspect separately",
        "sanitize-review": "Sanitizer profile: allowlist training profile\nDangerous event attributes: removed",
        "csp": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'",
        "account-audit": "Accounts reviewed: 12\nPrivileged: 2\nMFA coverage: case-dependent\nUse the remaining controls to determine posture.",
        "policy": "Minimum length: 14\nPassword reuse: prohibited\nMFA: required for privileged roles\nLockout/rate controls: enabled in baseline",
        "mfa": "MFA inventory loaded for fictional accounts. Review gaps against case objective.",
        "lockout": "Threshold: 8 failed attempts\nObservation window: 15 minutes\nTraining policy only.",
        "rate-limit": "Authentication throttle: enabled\nBurst: 5\nSustained: 20/hour per fictional identity",
        "auth-log": f"2026-09-24T05:{10+s['number']:02d}:00Z login-review source={ip} result=case-evidence",
        "alerts": f"ALERT R-{s['number']:02d}: suspicious file activity on {host}\nSeverity: training-case\nTarget: {ip}",
        "process-tree": "explorer.exe\n  └─ training_updater.exe\n      └─ case_worker.exe\nStatic/fictional process evidence only.",
        "file-events": "Burst of rename/write events detected in training telemetry\nNo real files are modified.",
        "timeline": f"05:10 alert\n05:12 evidence observed\n05:15 analyst review started\nTarget {ip}",
        "backup-status": "Latest protected backup: verified\nRestore test: available\nIsolation must be considered before recovery.",
        "shadow-status": "Shadow-copy telemetry: training evidence present\nNo host command is executed.",
        "scope": f"Affected fictional target: {ip}\nRelated hosts: 2\nConfidence: medium until IOC correlation completes",
        "isolate": f"SIMULATED containment applied to {ip}\nNetwork action is not executed outside CyberLab.",
        "message": f"Case message loaded. Claimed identity: training-user-{s['number']:02d}\nFocus: {focus}",
        "identity": "Independent directory record loaded. Compare claimed identity with approved contact route.",
        "channel-check": "Original channel: untrusted request\nApproved verification channel: internal directory callback",
        "permissions": "Owner: training-service\nGroup: cyberlab-analysts\nPublic: case-dependent; inspect sharing evidence",
        "shares": f"Resource: case-{s['number']:02d}\nScope: training tenant\nExternal-link evidence: available for review",
        "public-links": "Public-link inventory loaded. Validate whether sensitive classification permits this scope.",
        "secret-scan": "Training scan complete: candidate token pattern found in fictional artifact. Validate context before reporting.",
        "classify": f"Dataset: case-{s['number']:02d}\nClassification candidates: Internal / Confidential / Restricted",
        "dlp": "DLP policy: Restricted data -> external sharing blocked\nReview event log for enforcement result.",
    }
    return outputs.get(cmd, f"[{cmd.upper()}]\nCase: {s['lab_id']}\nTarget: {ip}\nFocus: {focus}\nTraining evidence generated dynamically for this session.")
def _module_action(s: Dict[str, Any], cmd: str) -> str | None:
    tools = lab_tools(s["module"], s["number"])
    if cmd not in tools: return None
    if not s["target_loaded"]: return "CyberLab network is not attached. Run `target` first."
    s["investigated"].add(cmd)
    # Stable per-command evidence ID, different per session/lab.
    eid = "EV-" + hashlib.sha256(f"{s['session_id']}|{cmd}".encode()).hexdigest()[:6].upper()
    s["discovered"].add(eid.lower())
    return f"$ {cmd}\n{_v10_output(s, cmd)}\n\n[+] Evidence ID: {eid}\n[+] Added to case notebook."
def walkthrough_for(lab: Dict[str, Any]) -> list[Dict[str, str]]:
    module, n = lab["module"], lab["number"]
    cmds = lab_tools(module, n)
    focus = V10_CASE_FOCUS[module][n-1]
    # Walkthrough intentionally gives direction, not the answer.
    hints = [
        {"step":"1","title":"Orient yourself","instruction":f"Read the briefing, note the case focus ({focus}), then attach the isolated CyberLab target. Hint: the target IP is shown after attachment."},
        {"step":"2","title":"Map the case","instruction":f"Start with `{cmds[0]}` and `{cmds[1]}`. Compare their outputs instead of trusting a single indicator."},
        {"step":"3","title":"Deepen the investigation","instruction":f"Use the case-specific tools shown by `help`. A useful next direction is `{cmds[2]}`; decide which additional tool best validates it."},
        {"step":"4","title":"Build evidence","instruction":"Run `evidence`. Submit only Evidence IDs you actually discovered with `submit-evidence <id>`."},
        {"step":"5","title":"Conclude","instruction":"Use `case` and your collected evidence to choose the supported verdict. Hard labs intentionally do not reveal the full command order."},
        {"step":"6","title":"Finish","instruction":"When performance requirements pass, inspect the unlocked final artifact and submit the dynamic flag."},
    ]
    return hints
# Preserve original session creator and enrich each session with Kali/network context.
_v10_original_start_session = start_session
def start_session(lab_id: str) -> Dict[str, Any]:
    public = _v10_original_start_session(lab_id)
    s = LAB_SESSIONS[public["session_id"]]
    n = s["number"]
    s["kali"] = {"user":"kali","host":"cyberlab","cwd":"~/cases/"+s["lab_id"],"prompt":f"kali@cyberlab:~/cases/{s['lab_id']}$"}
    s["network"] = {"analyst_ip":f"10.13.{n}.10","target_ip":s["target_ip"],"gateway":".".join(s["target_ip"].split(".")[:3])+".1","scope":"RFC1918 isolated fictional CyberLab"}
    s["files"]["network.txt"] = "\n".join(f"{k}: {v}" for k,v in s["network"].items())
    s["files"]["README-FIRST.txt"] = f"Case {s['lab_id']}\nFocus: {V10_CASE_FOCUS[s['module']][n-1]}\nRun: briefing -> target -> help\nWalkthrough gives hints, not answers."
    return _public(s)
# Enrich public state so the frontend can render a Kali-style terminal and reliable button flow.
_v10_original_public = _public
def _public(s: Dict[str, Any]) -> Dict[str, Any]:
    d = _v10_original_public(s)
    d.update({
        "engine_version": ENGINE_VERSION,
        "target_ip": s.get("target_ip"),
        "kali": s.get("kali", {"user":"kali","host":"cyberlab","cwd":"~/cases/"+s["lab_id"],"prompt":f"kali@cyberlab:~/cases/{s['lab_id']}$"}),
        "network": s.get("network", {}),
        "commands": lab_tools(s["module"], s["number"]),
        "walkthrough": walkthrough_for(s),
        "flow": {
            "back_to_labs": True,
            "attach_enabled": not s["target_loaded"],
            "terminal_enabled": s["target_loaded"],
            "show_walkthrough": True,
            "show_flag": bool(s["artifact_unlocked"]),
            "next_action": _next_step(s),
        },
    })
    return d
# Add Kali-like shell/navigation commands without giving host-shell access.
_v10_original_execute = execute_command
def execute_command(session_id: str, command: str) -> Dict[str, Any]:
    s = get_session(session_id)
    raw = " ".join(str(command or "").strip().split())
    parts = raw.split()
    cmd = parts[0].lower() if parts else ""
    if cmd in {"pwd","whoami","hostname","uname","clear","ifconfig"}:
        if cmd == "pwd": out = f"/home/kali/cases/{s['lab_id']}"
        elif cmd == "whoami": out = "kali"
        elif cmd == "hostname": out = "cyberlab"
        elif cmd == "uname": out = "Linux cyberlab 6.8.0-kali-training-amd64 #1 SMP x86_64 GNU/Linux"
        elif cmd == "clear": out = "__CLEAR_TERMINAL__"
        else: out = _v10_output(s,"ip-addr")
        r = _response(s,out); r["prompt"] = s.get("kali",{}).get("prompt",f"kali@cyberlab:~$"); return r
    r = _v10_original_execute(session_id, command)
    r["prompt"] = s.get("kali",{}).get("prompt",f"kali@cyberlab:~$")
    r["target_ip"] = s.get("target_ip")
    r["commands"] = lab_tools(s["module"],s["number"])
    r["flow"] = {"next_action":_next_step(s),"terminal_enabled":s["target_loaded"],"show_flag":bool(s["artifact_unlocked"])}
    return r
# ============================================================
# File Name: lab_engine.py
# Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
# Version: 11.0.0
# Description: Advanced case-based labs with unique module/lab command paths, Kali CyberLab context and walkthrough-only guidance.
# ============================================================
ENGINE_VERSION="11.0.0"
V11_TITLES={
"phishing":["Microsoft 365 Header Triage","BEC Invoice Investigation","Reply-To Identity Mismatch","QR Phishing Investigation","Lookalike Domain Hunt","OAuth Consent Phishing Review","Spear-Phishing Executive Case","Attachment & URL Correlation","Multi-Source Phishing Hunt","SOC Phishing Incident Challenge"],
"investigator":["Suspicious URL Recon","DNS Footprint Investigation","RDAP Registration Timeline","TLS Identity Verification","IP Hosting Attribution","Reverse DNS Correlation","Reputation Evidence Review","Multi-Source OSINT Pivot","Conflicting Evidence Case","AI/OSINT Threat Investigation"],
"xss":["Reflected Output Review","Stored Comment Investigation","DOM Source-to-Sink Trace","HTML Context Encoding","Attribute Context Review","Template Rendering Audit","CSP Defense Review","DOM Mutation Investigation","Multi-Context XSS Defense","Secure Rendering Challenge"],
"sqli":["Login Query Review","Search Parameter Investigation","Numeric Parameter Audit","Database Error Triage","Prepared Statement Review","ORM Query Safety Audit","Least-Privilege DB Review","Audit-Log Correlation","Multi-Parameter Query Case","Secure Data-Layer Challenge"],
"password":["Privileged Account Audit","Password Reuse Investigation","Passphrase Strength Review","MFA Coverage Audit","Lockout Control Review","Rate-Limit Investigation","Reset Workflow Review","Service Account Security","Enterprise Credential Audit","Identity Hardening Challenge"],
"malware":["Unknown File Triage","Hash & Metadata Investigation","Static Strings Hunt","PE Structure Review","YARA Indicator Review","Persistence Artifact Hunt","Process Tree Investigation","Network IOC Correlation","Multi-Artifact Malware Case","Advanced Static Triage Challenge"],
"virus":["Patient-Zero Investigation","Host Exposure Mapping","Patch Gap Review","Connection Timeline","Segment Boundary Audit","Lateral Spread Mapping","Propagation Timeline Case","Isolation Decision Lab","Multi-Host Containment","Enterprise Propagation Challenge"],
"ransomware":["Initial Alert Triage","File-Event Investigation","Process Tree Correlation","Shadow Copy Evidence","Backup Readiness Review","Scope Assessment","IOC Correlation","Containment Decision","Multi-Host Ransomware Case","Incident Recovery Challenge"],
"social":["Helpdesk Impersonation Case","Executive Urgency Request","Vendor Payment Change","MFA Fatigue Investigation","Identity Verification Case","Pretext Analysis","Channel Verification","Sensitive Request Review","Executive Fraud Investigation","Human-Layer Defense Challenge"],
"weak":["Default Account Audit","Password Reuse Exposure","MFA Gap Investigation","Lockout Policy Review","Rate-Limit Audit","Authentication Log Review","Service Account Audit","Privileged Access Review","Dormant Account Hunt","Enterprise Authentication Challenge"],
"leakage":["Public Share Investigation","PII Exposure Review","Repository Secret Hunt","Log Data Exposure","Email Attachment Case","Cloud Permission Audit","Metadata Leakage Review","DLP Enforcement Case","Sensitive Dataset Exposure","Data Exposure Response Challenge"]}
V11_PLANS={
"phishing":[["mail","headers","auth-results","extract-urls","urlscan"],["mail","headers","extract-urls","whois","ioc"],["mail","headers","auth-results","whois","timeline"],["mail","extract-urls","urlscan","dig","tls-check"],["extract-urls","whois","dig","host","tls-check","ioc"],["mail","headers","auth-results","urlscan","timeline","ioc"],["mail","headers","auth-results","extract-urls","whois","timeline"],["mail","extract-urls","urlscan","ioc","timeline","tls-check"],["headers","auth-results","dig","whois","tls-check","ioc","timeline"],["mail","headers","auth-results","extract-urls","urlscan","whois","dig","tls-check","ioc"]],
"investigator":[["urlparse","host","dig","whois","tls-check"],["urlparse","dig","host","nslookup","reverse-dns"],["urlparse","whois","rdap","dig","host"],["urlparse","tls-check","cert","host","rdap"],["host","dig","ipinfo","reverse-dns","rdap"],["host","reverse-dns","ipinfo","dig","cert"],["urlparse","reputation","rdap","tls-check","correlate"],["urlparse","dig","rdap","ipinfo","tls-check","reputation","correlate"],["urlparse","dig","rdap","cert","reputation","correlate","reverse-dns"],["urlparse","dig","host","rdap","ipinfo","reverse-dns","tls-check","cert","reputation","correlate"]],
"malware":[["ls","file","sha256sum","stat","strings"],["ls","sha256sum","stat","exiftool","file"],["file","strings","sha256sum","ioc","stat"],["file","pe-info","stat","strings","sha256sum"],["sha256sum","yara-scan","strings","ioc","file"],["strings","persistence","process-tree","ioc","stat"],["process-tree","strings","persistence","connections","ioc"],["ioc","connections","process-tree","sha256sum","yara-scan"],["file","sha256sum","strings","pe-info","yara-scan","process-tree","ioc"],["ls","file","sha256sum","stat","strings","exiftool","pe-info","yara-scan","process-tree","persistence","ioc","connections"]],
"ransomware":[["alerts","hosts","process-tree","timeline","ioc"],["alerts","file-events","timeline","process-tree","ioc"],["process-tree","file-events","connections","timeline","ioc"],["alerts","shadow-status","file-events","timeline","backup-status"],["backup-status","shadow-status","scope","timeline","recovery-check"],["hosts","scope","connections","ioc","timeline"],["ioc","connections","process-tree","file-events","scope"],["alerts","scope","isolate","backup-status","recovery-check"],["hosts","alerts","process-tree","file-events","connections","ioc","scope","isolate"],["alerts","hosts","process-tree","file-events","timeline","connections","ioc","shadow-status","backup-status","scope","isolate","recovery-check"]]}
def _v11_plan(module: str, number: int) -> list[str]:
    """Build a finite, deterministic, nonrepeating lab command plan."""
    if module not in V10_COMMAND_POOLS or not 1 <= number <= 10:
        raise ValueError("Invalid module or lab number")
    if module in V11_PLANS:
        return list(V11_PLANS[module][number - 1])
    pool = V10_COMMAND_POOLS[module]
    count = 5 if number <= 3 else 7 if number <= 7 else 9
    start = (number * 3 + sum(map(ord, module))) % len(pool)
    # Rotating the complete pool guarantees termination even when the
    # old step size and pool length had a common divisor.
    rotated = pool[start:] + pool[:start]
    return list(dict.fromkeys(rotated))[:count]

def lab_tools(module:str,number:int)->list[str]:return _v11_plan(module,number)
_v11_parse_base=parse_lab_id
def parse_lab_id(lab_id:str)->Dict[str,Any]:
    d=_v11_parse_base(lab_id);d["title"]=V11_TITLES.get(d["module"],LAB_DATA[d["module"]][1])[d["number"]-1];return d
def _required(s:Dict[str,Any])->list[str]:
    tools=lab_tools(s["module"],s["number"]);return tools[:3] if s["difficulty"]=="Easy" else tools[:5] if s["difficulty"]=="Moderate" else tools[:7]
def walkthrough_for(lab:Dict[str,Any])->list[Dict[str,str]]:
    module,n=lab["module"],lab["number"];cmds=lab_tools(module,n);focus=V10_CASE_FOCUS[module][n-1];level=lab.get("difficulty",difficulty(n));steps=[{"step":"1","title":"Understand the case","instruction":f"Read the mission and identify the investigation goal: {focus}. Note the isolated target details shown in the workspace."},{"step":"2","title":"Choose your first evidence source","instruction":f"Hint: begin with `{cmds[0]}`. Ask what this evidence proves and what it does not prove."},{"step":"3","title":"Validate independently","instruction":f"Correlate the first result with a different source. `{cmds[1]}` is a useful direction; do not rely on one indicator."}]
    if level!="Easy":steps.append({"step":"4","title":"Pivot from the evidence","instruction":f"Use the available tools to validate the strongest clue. Hint: `{cmds[2]}` may reveal a useful pivot, but choose additional commands from the lab toolset yourself."})
    else:steps.append({"step":"4","title":"Build the evidence chain","instruction":f"Compare `{cmds[2]}` with your earlier findings and record only evidence supported by the case."})
    steps.extend([{"step":"5","title":"Form an analyst conclusion","instruction":"Correlate multiple independent findings. Missing evidence must stay unavailable; do not invent a result."},{"step":"6","title":"Complete the case","instruction":"Submit the required evidence and supported verdict. When the backend validates the objectives, inspect the unlocked final artifact and submit its session flag."}]);return steps
_v11_exec_base=execute_command
def execute_command(session_id:str,command:str)->Dict[str,Any]:
    raw=" ".join(str(command or "").strip().split());cmd=raw.split()[0].lower() if raw else ""
    if cmd=="walkthrough":
        s=get_session(session_id);return _response(s,"Walkthrough guidance is available in the WALKTHROUGH panel, not inside the Kali terminal. Use the terminal only for investigation commands. Type `help` to list this lab's tools.")
    r=_v11_exec_base(session_id,command)
    if isinstance(r,dict) and isinstance(r.get("output"),str):r["output"]=r["output"].replace("\
walkthrough","")
    return r
_v11_catalog_base=catalog
def catalog()->Dict[str,Any]:
    d=_v11_catalog_base();d["version"]=ENGINE_VERSION;d["learning_model"]="Learn -> case-based practical labs -> Kali CyberLab investigation -> walkthrough hints -> performance validation -> XP";d["features"]=["case_based_labs","kali_cyberlab","lab_specific_commands","walkthrough_panel","session_network_context","performance_gated_flags","scoring","case_reports"];return d
# ============================================================
# File Name: lab_engine.py
# Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
# Version: 12.0.0
# Description: Advanced TryHackMe/HTB-inspired defensive labs with explicit per-lab toolchains, Kali workspace, API-ready passive enrichment metadata and separate walkthrough guidance.
# ============================================================
ENGINE_VERSION="12.0.0"
V12_PLANS={
"xss":[["open-app","view-source","inspect-input","inspect-output","show-sink"],["open-app","view-source","trace-source","show-sink","encoding"],["open-app","trace-source","dom-map","show-sink","console-log"],["inspect-input","inspect-output","encoding","sanitize-review","remediation"],["view-source","inspect-input","show-sink","encoding","csp"],["open-app","view-source","trace-source","sanitize-review","csp","remediation"],["trace-source","dom-map","show-sink","console-log","csp","remediation"],["view-source","show-sink","encoding","csp","sanitize-review","remediation"],["open-app","view-source","inspect-input","trace-source","inspect-output","show-sink","encoding","csp"],["open-app","view-source","inspect-input","trace-source","inspect-output","show-sink","encoding","sanitize-review","csp","dom-map","console-log","remediation"]],
"sqli":[["open-app","request","parameter-map","show-query","prepared-review"],["open-app","request","parameter-map","query-trace","db-log"],["request","parameter-map","show-query","error-log","audit"],["open-app","error-log","db-log","show-query","remediation"],["request","query-trace","db-log","prepared-review","audit"],["open-app","orm-review","query-trace","db-log","remediation"],["show-query","prepared-review","privilege-review","audit","remediation"],["request","db-log","error-log","audit","privilege-review","remediation"],["request","parameter-map","query-trace","show-query","db-log","prepared-review","audit"],["open-app","request","parameter-map","query-trace","show-query","db-log","error-log","prepared-review","orm-review","privilege-review","audit","remediation"]],
"password":[["account-audit","policy","length-check","entropy","mfa"],["account-audit","reuse-check","auth-log","mfa","policy"],["policy","length-check","entropy","hash-policy","reset-review"],["account-audit","mfa","auth-log","privilege-review","policy"],["policy","lockout","auth-log","rate-limit","account-audit"],["auth-log","rate-limit","lockout","policy","mfa","account-audit"],["reset-review","mfa","policy","auth-log","privilege-review","account-audit"],["account-audit","privilege-review","auth-log","mfa","reset-review","policy"],["account-audit","reuse-check","mfa","lockout","rate-limit","auth-log","privilege-review"],["account-audit","policy","length-check","reuse-check","entropy","mfa","lockout","rate-limit","hash-policy","reset-review","privilege-review","auth-log"]],
"virus":[["hosts","ip-addr","arp","patient-zero","timeline"],["hosts","ip-route","connections","segment-map","spread-map"],["hosts","patch-status","connections","timeline","patient-zero"],["connections","timeline","spread-map","segment-map","isolate"],["hosts","patch-status","segment-map","connections","containment-status"],["ip-route","arp","connections","segment-map","spread-map","containment-status"],["timeline","patient-zero","connections","spread-map","patch-status","isolate"],["hosts","connections","spread-map","isolate","containment-status","timeline"],["hosts","ip-route","arp","connections","timeline","spread-map","isolate","containment-status"],["hosts","ip-addr","ip-route","arp","connections","timeline","patch-status","segment-map","patient-zero","spread-map","isolate","containment-status"]],
"social":[["message","identity","channel-check","pretext","verify-route"],["message","pressure-cues","identity","channel-check","escalation"],["message","payment-change","identity","verify-route","timeline"],["message","mfa-events","pressure-cues","identity","escalation"],["identity","channel-check","verify-route","request-map","timeline"],["message","pretext","pressure-cues","request-map","identity","verify-route"],["channel-check","identity","verify-route","timeline","escalation","report-note"],["message","request-map","identity","channel-check","verify-route","escalation"],["message","identity","pressure-cues","payment-change","timeline","verify-route","escalation"],["message","identity","channel-check","timeline","request-map","pretext","pressure-cues","verify-route","mfa-events","payment-change","escalation","report-note"]],
"weak":[["accounts","default-check","policy","mfa","auth-log"],["accounts","reuse-check","auth-log","policy","mfa"],["accounts","mfa","privilege-review","auth-log","hardening"],["policy","lockout","auth-log","rate-limit","hardening"],["rate-limit","auth-log","lockout","policy","hardening"],["auth-log","accounts","dormant-check","privilege-review","mfa"],["service-accounts","privilege-review","auth-log","policy","hardening"],["accounts","privilege-review","mfa","auth-log","dormant-check","hardening"],["accounts","dormant-check","auth-log","privilege-review","service-accounts","hardening"],["accounts","policy","mfa","lockout","rate-limit","auth-log","default-check","reuse-check","service-accounts","privilege-review","dormant-check","hardening"]],
"leakage":[["ls","classify","permissions","shares","public-links"],["classify","permissions","shares","access-review","containment"],["ls","secret-scan","permissions","metadata","containment"],["ls","log-review","secret-scan","classify","access-review"],["classify","metadata","permissions","shares","containment"],["permissions","cloud-acl","shares","access-review","dlp"],["metadata","classify","permissions","secret-scan","containment"],["classify","dlp","access-review","shares","containment"],["classify","permissions","public-links","secret-scan","cloud-acl","dlp","access-review"],["ls","classify","permissions","shares","public-links","secret-scan","log-review","metadata","cloud-acl","dlp","access-review","containment"]]}
V12_API_CAPABILITIES={"phishing":["dns_over_https","rdap","tls_certificate","existing_reputation_report"],"investigator":["dns_over_https","rdap","ip_rdap","reverse_dns","tls_certificate","existing_reputation_report"],"xss":["local_mock_http"],"sqli":["local_mock_api"],"password":["local_identity_api"],"malware":["local_static_analysis_api"],"virus":["local_network_telemetry_api"],"ransomware":["local_incident_telemetry_api"],"social":["local_case_evidence_api"],"weak":["local_auth_audit_api"],"leakage":["local_data_governance_api"]}
_v12_plan_base=_v11_plan
def _v11_plan(module:str,number:int)->list[str]:
    if module in V11_PLANS:return list(V11_PLANS[module][number-1])
    if module in V12_PLANS:return list(V12_PLANS[module][number-1])
    return _v12_plan_base(module,number)
def lab_tools(module:str,number:int)->list[str]:return _v11_plan(module,number)
def _v12_extra_output(s:Dict[str,Any],cmd:str)->str|None:
    ip=s["target_ip"];host=f"case-{s['number']:02d}.{s['module']}.cyberlab.local"
    data={"length-check":"Minimum observed length: 14\nShort-password exceptions: 1 fictional service account\nAction: correlate with privilege and MFA.","reuse-check":"Reuse audit: 2 fictional identities share a training-only pattern\nNo plaintext credentials are exposed.","hash-policy":"Stored-secret policy: salted adaptive hashing required\nTraining baseline: Argon2id/bcrypt-class control.","reset-review":"Reset workflow: identity verification -> one-time token -> session revocation\nReview bypass indicators in case evidence.","patient-zero":f"Earliest correlated alert: {host} ({ip})\nConfidence: medium until timeline and connection evidence agree.","segment-map":f"Analyst VLAN: 10.13.{s['number']}.0/24\nTarget: {ip}\nBoundary: cyberlab-gateway\nAll addresses are RFC1918 training space.","spread-map":f"Propagation graph loaded for case {s['lab_id']}\nNodes: 6 fictional hosts\nSuspected edges: 3\nValidate against timeline before containment.","patch-status":"Patch telemetry: 4 current / 2 delayed fictional endpoints\nUse exposure and connection evidence to prioritize.","containment-status":"Containment dashboard: isolated=1, monitored=3, pending=2\nSimulation only; no host/network action executed.","pretext":"Pretext indicators: claimed authority, context familiarity, unusual requested action\nVerify identity independently.","pressure-cues":"Detected persuasion cues: urgency / authority / secrecy\nThese are indicators, not proof by themselves.","verify-route":"Approved verification route: trusted internal directory + known callback path\nDo not use contact details supplied by the suspicious request.","request-map":"Requested actions mapped: identity data -> approval -> sensitive action\nReview whether normal process is being bypassed.","mfa-events":"Fictional MFA telemetry: repeated prompts in short interval\nUser approval status: not assumed.","payment-change":"Payment destination change requested\nIndependent finance verification required before action.","escalation":"Recommended path: preserve evidence -> notify security/finance owner -> verify through trusted channel.","report-note":"Analyst note template created for the fictional case.","default-check":"Default-account audit: one training appliance account requires review\nNo password is displayed.","service-accounts":"Service accounts: 4\nInteractive login allowed: 1 review item\nRotation status: case-dependent.","dormant-check":"Dormant privileged identities: 1 fictional account beyond review threshold.","hardening":"Hardening checklist: unique identity, MFA, least privilege, throttling, monitoring, secure recovery.","public-links":"External sharing inventory: 2 fictional links\nOne requires classification review before exposure verdict.","log-review":"Training logs contain a candidate sensitive field\nValidate classification before reporting exposure.","cloud-acl":"Cloud ACL simulation: owner=service-role, reader=analytics-group, external=case-dependent.","access-review":"Access review: compare business need, data classification and current principals.","containment":"Simulated remediation queued: restrict sharing / revoke exposed token / preserve audit trail as applicable."}
    return data.get(cmd)
_v12_output_base=_v10_output
def _v10_output(s:Dict[str,Any],cmd:str)->str:
    extra=_v12_extra_output(s,cmd)
    return extra if extra is not None else _v12_output_base(s,cmd)
_v12_public_base=_public
def _public(s:Dict[str,Any])->Dict[str,Any]:
    d=_v12_public_base(s);d["engine_version"]=ENGINE_VERSION;d["api_capabilities"]=V12_API_CAPABILITIES.get(s["module"],[]);d["workspace"]={"terminal":"Kali CyberLab","walkthrough_location":"separate_panel","terminal_walkthrough":False,"target_ip":s.get("target_ip"),"commands":lab_tools(s["module"],s["number"])};return d
_v12_catalog_base=catalog
def catalog()->Dict[str,Any]:
    d=_v12_catalog_base();d["version"]=ENGINE_VERSION;d["features"]=["110_case_based_labs","explicit_per_lab_toolchains","kali_cyberlab","separate_walkthrough_panel","dynamic_rfc1918_targets","session_evidence_ids","api_ready_passive_enrichment","performance_gated_flags","xp_scoring","case_reports"];d["api_policy"]="Real passive APIs belong to the AI/OSINT investigator pipeline; fictional training labs use isolated/local APIs and generated evidence so labs stay safe and reproducible.";return d

# ============================================================
# File Name: lab_engine.py
# Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
# Version: 13.0.0
# Description: Completion-state consistency patch for practical/investigation labs.
# Aligns backend progress with published objectives, improves evidence UX,
# case status, report completion and progressive hints while preserving challenges.
# ============================================================
ENGINE_VERSION="13.0.0"

def _tasks(s:Dict[str,Any])->Dict[str,bool]:
    if s["lab_type"]=="theory":
        return {"learning":s["theory_read"],"example":s["example_reviewed"],"knowledge_check":s["knowledge_check"]}
    t={"briefing":s["briefing"],"cyberbox":s["target_loaded"],"investigation":all(x in s["investigated"] for x in _required(s)),"evidence_submission":len(s["submitted"])>=_needed_tags(s)}
    if s["lab_type"]=="challenge":
        t["verdict"]=s["verdict_ok"]
        t["flag"]=s["completed"]
    else:
        t["report"]=s["report_generated"]
    return t

def _progress(s:Dict[str,Any])->int:
    t=_tasks(s)
    return round(100*sum(bool(v) for v in t.values())/max(1,len(t)))

def _performance_ready(s:Dict[str,Any])->bool:
    base=(s["briefing"] and s["target_loaded"] and all(x in s["investigated"] for x in _required(s)) and len(s["submitted"])>=_needed_tags(s))
    if s["lab_type"]=="challenge":return bool(base and s["verdict_ok"])
    return bool(base and s["report_generated"])

def _next_step(s:Dict[str,Any])->str:
    if s["lab_type"]=="theory":
        if not s["theory_read"]:return "learn"
        if not s["example_reviewed"]:return "example"
        if not s["knowledge_check"]:return "check"
        return "status"
    if not s["briefing"]:return "briefing"
    if not s["target_loaded"]:return "target"
    missing=[x for x in _required(s) if x not in s["investigated"]]
    if missing:return missing[0]
    if len(s["submitted"])<_needed_tags(s):return "evidence"
    if s["lab_type"]=="challenge" and not s["verdict_ok"]:return "case"
    if s["lab_type"]!="challenge" and not s["report_generated"]:return "report"
    return "complete"

def _progressive_hint(s:Dict[str,Any])->str:
    s["hints"]+=1
    cmd=_next_step(s)
    if cmd=="complete":return "All required objectives are complete. Review the final case report."
    level=((s["hints"]-1)%3)+1
    if level==1:return f"Hint 1: Next objective: {_command_explanation(cmd)}"
    if level==2:return f"Hint 2: {_command_explanation(cmd)}"
    return f"Hint 3: Try `{cmd}`."

def _case_status(s:Dict[str,Any])->str:
    labels={"briefing":"Briefing reviewed","cyberbox":"CyberBox attached","investigation":"Required evidence investigated","evidence_submission":f"Evidence submitted ({len(s['submitted'])}/{_needed_tags(s)})","report":"Investigation report generated","verdict":"Supported verdict submitted","flag":"Performance flag submitted"}
    tasks=_tasks(s)
    rows=[f"[{'✓' if done else ' '}] {labels.get(key,key.replace('_',' ').title())}" for key,done in tasks.items()]
    nxt=_next_step(s)
    next_text="All required objectives complete." if nxt=="complete" else _command_explanation(nxt)
    return f"CASE STATUS\nCase: {s['lab_id']} — {s['title']}\nType: {s['lab_type']}\nDifficulty: {s['difficulty']}\n\n"+"\n".join(rows)+f"\n\nProgress: {_progress(s)}%\nNext objective: {next_text}"

_v13_execute_base=execute_command
def execute_command(session_id:str,command:str)->Dict[str,Any]:
    s=get_session(session_id)
    raw=" ".join(str(command or "").strip().split())
    parts=raw.split();cmd=parts[0].lower() if parts else "";args=parts[1:]
    if cmd=="help" and s["lab_type"]!="theory":
        tools="\n".join(f"{x:<14} {_command_explanation(x)}" for x in lab_tools(s["module"],s["number"]))
        out="CYBERBOX\nbriefing       Read mission\ntarget         Attach isolated CyberBox\n"+tools+"\nevidence       Show discovered evidence\nsubmit-evidence <EVIDENCE_ID>\ncase           Show objective status\nreport         Generate investigation report\nhint           Show next-objective guidance"
        return _response(s,out)
    if cmd=="evidence":
        found="\n".join("[+] "+x.upper() for x in sorted(s["discovered"])) or "none"
        return _response(s,f"Discovered evidence ({len(s['discovered'])} found, {_needed_tags(s)} required):\n{found}\n\nSubmitted: {len(s['submitted'])}/{_needed_tags(s)}\nUse: submit-evidence <EVIDENCE_ID>")
    if cmd=="submit-evidence":
        s["answer_attempts"]+=1
        tag=args[0].lower() if args else ""
        if not tag:return _response(s,"Usage: submit-evidence <EVIDENCE_ID>")
        if tag not in s["discovered"]:return _response(s,"Evidence rejected. Submit an Evidence ID shown by `evidence`.")
        if tag in s["submitted"]:return _response(s,f"Evidence already submitted: {tag.upper()}\nSubmitted: {len(s['submitted'])}/{_needed_tags(s)}")
        s["submitted"].add(tag)
        return _response(s,f"Evidence accepted: {tag.upper()}\nSubmitted: {len(s['submitted'])}/{_needed_tags(s)}")
    if cmd=="case":return _response(s,_case_status(s))
    if cmd=="hint":return _response(s,_progressive_hint(s))
    if cmd=="report" and s["lab_type"]!="theory" and s["lab_type"]!="challenge":
        ready=(s["briefing"] and s["target_loaded"] and all(x in s["investigated"] for x in _required(s)) and len(s["submitted"])>=_needed_tags(s))
        if not ready:return _response(s,"Report not ready. Complete the briefing, attach CyberBox, investigate the required evidence and submit the required Evidence IDs first.\n\n"+_case_status(s))
        first=not s["report_generated"];s["report_generated"]=True
        s["completed"] = True
        sc=calculate_score(s)
        out=_report(s)
        if first:out+="\n\n[+] Investigation report generated.\n[+] Report objective completed."
        if _progress(s)==100:out+="\n[+] All required lab objectives completed.\nStatus: COMPLETED"
        return _response(s,out)
    return _v13_execute_base(session_id,command)

_v13_public_base=_public
def _public(s:Dict[str,Any])->Dict[str,Any]:
    d=_v13_public_base(s)
    d["engine_version"]=ENGINE_VERSION
    d["tasks"]=_tasks(s);d["progress_percent"]=_progress(s);d["objectives"]=objectives_for_lab(s)
    d["next_command"]=_next_step(s)
    d["network_summary"]=(s.get("network") or {}).get("scope","CyberLab Private Range") if isinstance(s.get("network"),dict) else str(s.get("network") or "CyberLab Private Range")
    if s["lab_type"]!="challenge":
        d["completed"] = bool(s["report_generated"])
        d["show_flag_submission"]=False
        if isinstance(d.get("flow"),dict):d["flow"]["show_flag"]=False
    return d

# ============================================================
# CUSTOM ATTACKBOX MODE — simulated training only, no real VM dependency.
# Preserve all v13 lab commands, flags, XP and session behavior.
# ============================================================
ENGINE_VERSION = '15.0.0'
_custom_public_base = _public
_custom_catalog_base = catalog

def _public(s):
    result = _custom_public_base(s)
    result['vm_mode'] = 'custom_attackbox'
    result['environment_type'] = 'logical_simulation'
    result['ip_visibility'] = 'simulated_training_only'
    return result

def catalog():
    result = _custom_catalog_base()
    result['version'] = ENGINE_VERSION
    result['attackbox'] = {
        'enabled': True,
        'mode': 'custom_simulated',
        'os_isolation': False,
        'host_shell_execution': False,
        'external_network_scanning': False,
    }
    return result


# ============================================================
# v15.1 compatibility and health metadata
# ============================================================
ENGINE_VERSION = "15.1.0"

def health() -> Dict[str, Any]:
    """Non-sensitive operational metadata for the lab engine."""
    cleanup_sessions()
    _learning_cleanup()
    return {
        "status": "ok",
        "engine": "CyberLab AI Lab Engine",
        "version": ENGINE_VERSION,
        "modules": len(LAB_DATA),
        "labs": len(LAB_DATA) * 10,
        "active_lab_sessions": len(LAB_SESSIONS),
        "active_learning_sessions": len(LEARNING_SESSIONS),
        "simulation": True,
        "host_shell_execution": False,
        "external_network_scanning": False,
    }
