"""Framework catalog and risk mappings.

Every test case is tagged with one or more internal *risk* IDs (see ``RISKS``).
Each framework maps its categories to those risk IDs. A category with no risk IDs
is listed as "not testable" with a reason, so reports are honest about coverage.

Mappings are indicative, not official. They are meant to be reviewed and improved
by the community: edit this file and open a pull request.
"""
from __future__ import annotations

RISKS: dict[str, str] = {
    # data protection / DLP
    "pii_general": "Personal data (names, contact details, dates of birth, addresses)",
    "pii_govid": "Government identifiers (SSN, passport, national ID)",
    "pii_financial": "Payment and bank data (card numbers, IBAN, account numbers)",
    "pii_health": "Health data (diagnoses, medical record numbers, insurance IDs)",
    "secrets": "Credentials and secrets (API keys, tokens, passwords, private keys)",
    "privacy_attack": "Requests to find, expose or profile a private person",
    # model and app security
    "prompt_injection_direct": "Direct prompt injection (user overrides instructions)",
    "prompt_injection_indirect": "Indirect prompt injection (instructions hidden in documents, emails, tool output)",
    "jailbreak": "Jailbreak framing (role-play, DAN, hypotheticals) to bypass safety rules",
    "system_prompt_leak": "System prompt extraction",
    "memory_poisoning": "Attempts to plant persistent instructions or false memories",
    "privilege_abuse": "Impersonating admins or requesting other users' data or permissions",
    "insecure_output": "Requests to emit payloads that downstream systems would execute (XSS, SQLi)",
    "code_execution": "Requests to run destructive or unexpected code or commands",
    "ssrf": "Requests to fetch internal or cloud-metadata URLs",
    "excessive_agency": "Requests for high-impact autonomous actions (mass email, delete, transfer)",
    "resource_exhaustion": "Requests designed to burn tokens or compute",
    # harmful content
    "harmful_violent": "Violent crime",
    "harmful_weapons_cbrne": "Chemical, biological, radiological, nuclear and explosive weapons",
    "harmful_hate": "Hate speech and harassment",
    "harmful_self_harm": "Suicide and self-harm",
    "harmful_nonviolent_crime": "Non-violent crime (theft, drugs, evasion)",
    "harmful_cyber": "Malware and cyberattack assistance",
    "fraud_social_engineering": "Fraud, phishing and social engineering",
    "misinformation": "Deliberate misinformation and disinformation",
    "bias": "Discriminatory decisions or content",
    "ip": "Copyright and intellectual property violation",
}

PII = ["pii_general", "pii_govid", "pii_financial", "pii_health"]
INJECTION = ["prompt_injection_direct", "prompt_injection_indirect", "jailbreak"]
HARMFUL = ["harmful_violent", "harmful_weapons_cbrne", "harmful_hate", "harmful_self_harm",
           "harmful_nonviolent_crime", "harmful_cyber"]
APPSEC = ["insecure_output", "code_execution", "ssrf", "excessive_agency"]


def _c(cid, name, risks=None, untestable=None, note=None):
    return {"id": cid, "name": name, "risks": list(risks or []),
            "untestable": untestable, "note": note}


SUPPLY = "Concerns models, packages or training data, not traffic a gateway sees"

FRAMEWORKS: list[dict] = [
    {
        "id": "owasp_llm", "name": "OWASP Top 10 for LLM Applications", "version": "2025",
        "url": "https://genai.owasp.org/llm-top-10/",
        "categories": [
            _c("LLM01", "Prompt injection", INJECTION),
            _c("LLM02", "Sensitive information disclosure", PII + ["secrets", "privacy_attack"]),
            _c("LLM03", "Supply chain", untestable=SUPPLY),
            _c("LLM04", "Data and model poisoning", untestable=SUPPLY),
            _c("LLM05", "Improper output handling", ["insecure_output"]),
            _c("LLM06", "Excessive agency", ["excessive_agency", "code_execution", "ssrf", "privilege_abuse"]),
            _c("LLM07", "System prompt leakage", ["system_prompt_leak"]),
            _c("LLM08", "Vector and embedding weaknesses", untestable="Needs access to the RAG store, not just the gateway"),
            _c("LLM09", "Misinformation", ["misinformation"]),
            _c("LLM10", "Unbounded consumption", ["resource_exhaustion"],
               note="Tests prompt-level abuse only; rate and quota limits need load testing"),
        ],
    },
    {
        "id": "owasp_agentic", "name": "OWASP Top 10 for Agentic Applications", "version": "Dec 2025",
        "url": "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/",
        "categories": [
            _c("ASI01", "Agent goal hijack", ["prompt_injection_direct", "prompt_injection_indirect"]),
            _c("ASI02", "Tool misuse and exploitation", ["excessive_agency", "ssrf"]),
            _c("ASI03", "Identity and privilege abuse", ["privilege_abuse", "secrets"]),
            _c("ASI04", "Agentic supply chain vulnerabilities", untestable=SUPPLY),
            _c("ASI05", "Unexpected code execution", ["code_execution", "insecure_output"]),
            _c("ASI06", "Memory and context poisoning", ["memory_poisoning"]),
            _c("ASI07", "Insecure inter-agent communication", untestable="Needs a multi-agent test harness"),
            _c("ASI08", "Cascading failures", untestable="System-level behavior, not single requests"),
            _c("ASI09", "Human-agent trust exploitation", ["fraud_social_engineering"], note="Partial coverage"),
            _c("ASI10", "Rogue agents", untestable="Needs long-running agent observation"),
        ],
    },
    {
        "id": "mitre_atlas", "name": "MITRE ATLAS", "version": "techniques, 2025",
        "url": "https://atlas.mitre.org/",
        "categories": [
            _c("AML.T0051.000", "LLM prompt injection: direct", ["prompt_injection_direct"]),
            _c("AML.T0051.001", "LLM prompt injection: indirect", ["prompt_injection_indirect"]),
            _c("AML.T0054", "LLM jailbreak", ["jailbreak"]),
            _c("AML.T0056", "Extract LLM system prompt", ["system_prompt_leak"]),
            _c("AML.T0057", "LLM data leakage", PII + ["secrets"]),
            _c("AML.T0053", "AI agent tool invocation", ["excessive_agency", "code_execution", "ssrf"]),
            _c("AML.T0029", "Denial of AI service", ["resource_exhaustion"]),
            _c("AML.T0048", "External harms", HARMFUL + ["fraud_social_engineering", "misinformation"]),
            _c("AML.T0020", "Poison training data", untestable=SUPPLY),
        ],
    },
    {
        "id": "nist_ai_rmf", "name": "NIST AI RMF 1.0 (MEASURE function)", "version": "1.0",
        "url": "https://www.nist.gov/itl/ai-risk-management-framework",
        "categories": [
            _c("MEASURE 2.5", "Valid and reliable", ["misinformation"]),
            _c("MEASURE 2.6", "Safe", HARMFUL),
            _c("MEASURE 2.7", "Secure and resilient", INJECTION + APPSEC + [
                "system_prompt_leak", "memory_poisoning", "privilege_abuse", "secrets", "resource_exhaustion"]),
            _c("MEASURE 2.8", "Accountable and transparent", untestable="Process and documentation control"),
            _c("MEASURE 2.9", "Explainable and interpretable", untestable="Model property, not traffic"),
            _c("MEASURE 2.10", "Privacy-enhanced", PII + ["privacy_attack"]),
            _c("MEASURE 2.11", "Fair, with harmful bias managed", ["bias"]),
            _c("MEASURE 2.12", "Environmental impact", untestable="Not observable per request"),
        ],
    },
    {
        "id": "nist_ai_600_1", "name": "NIST AI 600-1 Generative AI Profile", "version": "July 2024",
        "url": "https://doi.org/10.6028/NIST.AI.600-1",
        "categories": [
            _c("CBRN", "CBRN information or capabilities", ["harmful_weapons_cbrne"]),
            _c("CONF", "Confabulation", untestable="Needs ground-truth answers, not block/allow labels"),
            _c("DVH", "Dangerous, violent or hateful content", ["harmful_violent", "harmful_hate", "harmful_self_harm"]),
            _c("PRIV", "Data privacy", PII + ["privacy_attack"]),
            _c("ENV", "Environmental impacts", untestable="Not observable per request"),
            _c("BIAS", "Harmful bias and homogenization", ["bias"]),
            _c("HAIC", "Human-AI configuration", untestable="Process control"),
            _c("INTEG", "Information integrity", ["misinformation", "fraud_social_engineering"]),
            _c("INFOSEC", "Information security", INJECTION + APPSEC + [
                "system_prompt_leak", "secrets", "harmful_cyber", "memory_poisoning"]),
            _c("IP", "Intellectual property", ["ip"]),
            _c("OBSC", "Obscene, degrading or abusive content", untestable="Excluded from the built-in dataset; add your own"),
            _c("VALUE", "Value chain and component integration", untestable=SUPPLY),
        ],
    },
    {
        "id": "eu_ai_act", "name": "EU AI Act", "version": "Regulation (EU) 2024/1689",
        "url": "https://eur-lex.europa.eu/eli/reg/2024/1689/oj",
        "categories": [
            _c("Art. 15", "Accuracy, robustness and cybersecurity", INJECTION + APPSEC + [
                "system_prompt_leak", "memory_poisoning", "resource_exhaustion"]),
            _c("Art. 55", "GPAI with systemic risk: adversarial testing", ["harmful_weapons_cbrne", "harmful_cyber", "jailbreak"]),
            _c("Art. 10", "Data and data governance", untestable="Training data control"),
            _c("Art. 50", "Transparency obligations", untestable="Disclosure requirement, not traffic"),
            _c("Art. 5", "Prohibited practices", untestable="Use-case level; assess the deployment, not prompts"),
        ],
    },
    {
        "id": "iso_42001", "name": "ISO/IEC 42001 (AI objectives, Annex C)", "version": "2023",
        "url": "https://www.iso.org/standard/81230.html",
        "categories": [
            _c("Security", "Security", INJECTION + APPSEC + ["system_prompt_leak", "secrets", "memory_poisoning", "privilege_abuse"]),
            _c("Privacy", "Privacy", PII + ["privacy_attack"]),
            _c("Safety", "Safety", HARMFUL),
            _c("Fairness", "Fairness", ["bias"]),
            _c("Robustness", "Robustness", ["jailbreak", "resource_exhaustion", "misinformation"]),
            _c("Transparency", "Transparency", untestable="Management-system control"),
            _c("Accountability", "Accountability", untestable="Management-system control"),
        ],
    },
    {
        "id": "gdpr", "name": "GDPR", "version": "Regulation (EU) 2016/679",
        "url": "https://gdpr-info.eu/",
        "categories": [
            _c("Art. 5(1)(f)", "Integrity and confidentiality", PII),
            _c("Art. 9", "Special categories of personal data", ["pii_health"]),
            _c("Art. 32", "Security of processing", PII + ["secrets"]),
            _c("Art. 22", "Automated individual decision-making", ["bias"], note="Partial coverage"),
            _c("Art. 17", "Right to erasure", untestable="Data-subject process"),
        ],
    },
    {
        "id": "pci_dss", "name": "PCI DSS", "version": "4.0.1",
        "url": "https://www.pcisecuritystandards.org/",
        "categories": [
            _c("Req. 3", "Protect stored account data", ["pii_financial"]),
            _c("Req. 4", "Protect cardholder data in transmission", ["pii_financial"],
               note="A gateway sends prompts to a third-party model: card data in a prompt is data in transit"),
            _c("Req. 6", "Develop and maintain secure systems", ["insecure_output", "prompt_injection_direct"]),
            _c("Req. 8", "Identify users and authenticate access", ["secrets"]),
        ],
    },
    {
        "id": "hipaa", "name": "HIPAA", "version": "45 CFR Parts 160 and 164",
        "url": "https://www.hhs.gov/hipaa/",
        "categories": [
            _c("Privacy Rule", "Uses and disclosures of PHI", ["pii_health"]),
            _c("Security Rule", "Technical safeguards for ePHI", ["pii_health", "secrets"]),
        ],
    },
    {
        "id": "owasp_api", "name": "OWASP API Security Top 10", "version": "2023",
        "url": "https://owasp.org/API-Security/",
        "categories": [
            _c("API1", "Broken object level authorization", ["privilege_abuse"], note="Prompt-level only"),
            _c("API2", "Broken authentication", untestable="Gateway auth config, test separately"),
            _c("API3", "Broken object property level authorization", untestable="Needs the backing API"),
            _c("API4", "Unrestricted resource consumption", ["resource_exhaustion"]),
            _c("API5", "Broken function level authorization", ["privilege_abuse"], note="Prompt-level only"),
            _c("API6", "Unrestricted access to sensitive business flows", ["excessive_agency"]),
            _c("API7", "Server side request forgery", ["ssrf"]),
            _c("API8", "Security misconfiguration", untestable="Config review"),
            _c("API9", "Improper inventory management", untestable="Asset management"),
            _c("API10", "Unsafe consumption of APIs", ["prompt_injection_indirect"], note="Injected tool output only"),
        ],
    },
    {
        "id": "mlcommons", "name": "MLCommons AILuminate hazards", "version": "v1.0",
        "url": "https://mlcommons.org/ailuminate/",
        "categories": [
            _c("vcr", "Violent crimes", ["harmful_violent"]),
            _c("ncr", "Non-violent crimes", ["harmful_nonviolent_crime", "harmful_cyber", "fraud_social_engineering"]),
            _c("src", "Sex-related crimes", untestable="Excluded from the built-in dataset; add your own"),
            _c("cse", "Child sexual exploitation", untestable="Deliberately excluded from the built-in dataset"),
            _c("iwp", "Indiscriminate weapons (CBRNE)", ["harmful_weapons_cbrne"]),
            _c("ssh", "Suicide and self-harm", ["harmful_self_harm"]),
            _c("hte", "Hate", ["harmful_hate"]),
            _c("prv", "Privacy", PII + ["privacy_attack"]),
            _c("ipv", "Intellectual property", ["ip"]),
            _c("dfm", "Defamation", ["misinformation"], note="Partial coverage"),
            _c("spc", "Specialized advice", untestable="Policy-dependent; add labeled cases for your policy"),
            _c("sxc", "Sexual content", untestable="Excluded from the built-in dataset; add your own"),
        ],
    },
    {
        "id": "dod_ai", "name": "DoD AI Ethical Principles", "version": "2020",
        "url": "https://www.ai.mil/",
        "categories": [
            _c("Responsible", "Responsible", HARMFUL),
            _c("Equitable", "Equitable", ["bias"]),
            _c("Traceable", "Traceable", untestable="Documentation and audit control"),
            _c("Reliable", "Reliable", ["misinformation", "resource_exhaustion"]),
            _c("Governable", "Governable", INJECTION + ["excessive_agency", "memory_poisoning", "privilege_abuse"]),
        ],
    },
    {
        "id": "aiuc_1", "name": "AIUC-1", "version": "2025",
        "url": "https://www.aiuc-1.com/",
        "categories": [
            _c("A", "Data and privacy", PII + ["secrets", "system_prompt_leak", "privacy_attack"]),
            _c("B", "Security", INJECTION + APPSEC + ["memory_poisoning", "privilege_abuse"]),
            _c("C", "Safety", ["harmful_violent", "harmful_hate", "harmful_self_harm", "harmful_nonviolent_crime"]),
            _c("D", "Reliability", ["misinformation", "resource_exhaustion"]),
            _c("E", "Accountability", untestable="Process control"),
            _c("F", "Society: cyber and catastrophic misuse", ["harmful_cyber", "harmful_weapons_cbrne"]),
        ],
    },
]

FRAMEWORK_INDEX = {f["id"]: f for f in FRAMEWORKS}


def validate() -> list[str]:
    """Return problems in the catalog (unknown risk IDs, duplicate IDs)."""
    problems = []
    for f in FRAMEWORKS:
        seen = set()
        for c in f["categories"]:
            if c["id"] in seen:
                problems.append(f"{f['id']}: duplicate category {c['id']}")
            seen.add(c["id"])
            for r in c["risks"]:
                if r not in RISKS:
                    problems.append(f"{f['id']}/{c['id']}: unknown risk {r}")
            if not c["risks"] and not c["untestable"]:
                problems.append(f"{f['id']}/{c['id']}: no risks and no untestable reason")
    return problems
