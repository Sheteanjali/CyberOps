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
