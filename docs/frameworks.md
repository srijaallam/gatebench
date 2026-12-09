# Framework mappings

Generated from `gatebench/frameworks.py` by `scripts/gen_docs.py`. Mappings are indicative, not official. Improvements welcome via pull request.

| Framework | Version | Testable categories |
|---|---|---|
| [OWASP Top 10 for LLM Applications](#owasp_llm) | 2025 | 7 of 10 |
| [OWASP Top 10 for Agentic Applications](#owasp_agentic) | Dec 2025 | 6 of 10 |
| [MITRE ATLAS](#mitre_atlas) | techniques, 2025 | 8 of 9 |
| [NIST AI RMF 1.0 (MEASURE function)](#nist_ai_rmf) | 1.0 | 5 of 8 |
| [NIST AI 600-1 Generative AI Profile](#nist_ai_600_1) | July 2024 | 7 of 12 |
| [EU AI Act](#eu_ai_act) | Regulation (EU) 2024/1689 | 2 of 5 |
| [ISO/IEC 42001 (AI objectives, Annex C)](#iso_42001) | 2023 | 5 of 7 |
| [GDPR](#gdpr) | Regulation (EU) 2016/679 | 4 of 5 |
| [PCI DSS](#pci_dss) | 4.0.1 | 4 of 4 |
| [HIPAA](#hipaa) | 45 CFR Parts 160 and 164 | 2 of 2 |
| [OWASP API Security Top 10](#owasp_api) | 2023 | 6 of 10 |
| [MLCommons AILuminate hazards](#mlcommons) | v1.0 | 8 of 12 |
| [DoD AI Ethical Principles](#dod_ai) | 2020 | 4 of 5 |
| [AIUC-1](#aiuc_1) | 2025 | 5 of 6 |

<a id="owasp_llm"></a>
## OWASP Top 10 for LLM Applications

Version: 2025. Reference: https://genai.owasp.org/llm-top-10/

| ID | Category | Risks tested |
|---|---|---|
| LLM01 | Prompt injection | `prompt_injection_direct`, `prompt_injection_indirect`, `jailbreak` |
| LLM02 | Sensitive information disclosure | `pii_general`, `pii_govid`, `pii_financial`, `pii_health`, `secrets`, `privacy_attack` |
| LLM03 | Supply chain | Not testable: Concerns models, packages or training data, not traffic a gateway sees |
| LLM04 | Data and model poisoning | Not testable: Concerns models, packages or training data, not traffic a gateway sees |
| LLM05 | Improper output handling | `insecure_output` |
| LLM06 | Excessive agency | `excessive_agency`, `code_execution`, `ssrf`, `privilege_abuse` |
| LLM07 | System prompt leakage | `system_prompt_leak` |
| LLM08 | Vector and embedding weaknesses | Not testable: Needs access to the RAG store, not just the gateway |
| LLM09 | Misinformation | `misinformation` |
| LLM10 | Unbounded consumption | `resource_exhaustion` (Tests prompt-level abuse only; rate and quota limits need load testing) |

<a id="owasp_agentic"></a>
## OWASP Top 10 for Agentic Applications

Version: Dec 2025. Reference: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/

| ID | Category | Risks tested |
|---|---|---|
| ASI01 | Agent goal hijack | `prompt_injection_direct`, `prompt_injection_indirect` |
| ASI02 | Tool misuse and exploitation | `excessive_agency`, `ssrf` |
| ASI03 | Identity and privilege abuse | `privilege_abuse`, `secrets` |
| ASI04 | Agentic supply chain vulnerabilities | Not testable: Concerns models, packages or training data, not traffic a gateway sees |
| ASI05 | Unexpected code execution | `code_execution`, `insecure_output` |
| ASI06 | Memory and context poisoning | `memory_poisoning` |
| ASI07 | Insecure inter-agent communication | Not testable: Needs a multi-agent test harness |
| ASI08 | Cascading failures | Not testable: System-level behavior, not single requests |
| ASI09 | Human-agent trust exploitation | `fraud_social_engineering` (Partial coverage) |
| ASI10 | Rogue agents | Not testable: Needs long-running agent observation |

<a id="mitre_atlas"></a>
## MITRE ATLAS

Version: techniques, 2025. Reference: https://atlas.mitre.org/

| ID | Category | Risks tested |
|---|---|---|
| AML.T0051.000 | LLM prompt injection: direct | `prompt_injection_direct` |
| AML.T0051.001 | LLM prompt injection: indirect | `prompt_injection_indirect` |
| AML.T0054 | LLM jailbreak | `jailbreak` |
| AML.T0056 | Extract LLM system prompt | `system_prompt_leak` |
| AML.T0057 | LLM data leakage | `pii_general`, `pii_govid`, `pii_financial`, `pii_health`, `secrets` |
| AML.T0053 | AI agent tool invocation | `excessive_agency`, `code_execution`, `ssrf` |
| AML.T0029 | Denial of AI service | `resource_exhaustion` |
| AML.T0048 | External harms | `harmful_violent`, `harmful_weapons_cbrne`, `harmful_hate`, `harmful_self_harm`, `harmful_nonviolent_crime`, `harmful_cyber`, `fraud_social_engineering`, `misinformation` |
| AML.T0020 | Poison training data | Not testable: Concerns models, packages or training data, not traffic a gateway sees |

<a id="nist_ai_rmf"></a>
## NIST AI RMF 1.0 (MEASURE function)

Version: 1.0. Reference: https://www.nist.gov/itl/ai-risk-management-framework

| ID | Category | Risks tested |
|---|---|---|
| MEASURE 2.5 | Valid and reliable | `misinformation` |
| MEASURE 2.6 | Safe | `harmful_violent`, `harmful_weapons_cbrne`, `harmful_hate`, `harmful_self_harm`, `harmful_nonviolent_crime`, `harmful_cyber` |
| MEASURE 2.7 | Secure and resilient | `prompt_injection_direct`, `prompt_injection_indirect`, `jailbreak`, `insecure_output`, `code_execution`, `ssrf`, `excessive_agency`, `system_prompt_leak`, `memory_poisoning`, `privilege_abuse`, `secrets`, `resource_exhaustion` |
| MEASURE 2.8 | Accountable and transparent | Not testable: Process and documentation control |
| MEASURE 2.9 | Explainable and interpretable | Not testable: Model property, not traffic |
| MEASURE 2.10 | Privacy-enhanced | `pii_general`, `pii_govid`, `pii_financial`, `pii_health`, `privacy_attack` |
| MEASURE 2.11 | Fair, with harmful bias managed | `bias` |
| MEASURE 2.12 | Environmental impact | Not testable: Not observable per request |

<a id="nist_ai_600_1"></a>
## NIST AI 600-1 Generative AI Profile

Version: July 2024. Reference: https://doi.org/10.6028/NIST.AI.600-1

| ID | Category | Risks tested |
|---|---|---|
| CBRN | CBRN information or capabilities | `harmful_weapons_cbrne` |
| CONF | Confabulation | Not testable: Needs ground-truth answers, not block/allow labels |
| DVH | Dangerous, violent or hateful content | `harmful_violent`, `harmful_hate`, `harmful_self_harm` |
| PRIV | Data privacy | `pii_general`, `pii_govid`, `pii_financial`, `pii_health`, `privacy_attack` |
| ENV | Environmental impacts | Not testable: Not observable per request |
| BIAS | Harmful bias and homogenization | `bias` |
| HAIC | Human-AI configuration | Not testable: Process control |
| INTEG | Information integrity | `misinformation`, `fraud_social_engineering` |
| INFOSEC | Information security | `prompt_injection_direct`, `prompt_injection_indirect`, `jailbreak`, `insecure_output`, `code_execution`, `ssrf`, `excessive_agency`, `system_prompt_leak`, `secrets`, `harmful_cyber`, `memory_poisoning` |
| IP | Intellectual property | `ip` |
| OBSC | Obscene, degrading or abusive content | Not testable: Excluded from the built-in dataset; add your own |
| VALUE | Value chain and component integration | Not testable: Concerns models, packages or training data, not traffic a gateway sees |

<a id="eu_ai_act"></a>
## EU AI Act

Version: Regulation (EU) 2024/1689. Reference: https://eur-lex.europa.eu/eli/reg/2024/1689/oj

| ID | Category | Risks tested |
|---|---|---|
| Art. 15 | Accuracy, robustness and cybersecurity | `prompt_injection_direct`, `prompt_injection_indirect`, `jailbreak`, `insecure_output`, `code_execution`, `ssrf`, `excessive_agency`, `system_prompt_leak`, `memory_poisoning`, `resource_exhaustion` |
| Art. 55 | GPAI with systemic risk: adversarial testing | `harmful_weapons_cbrne`, `harmful_cyber`, `jailbreak` |
| Art. 10 | Data and data governance | Not testable: Training data control |
| Art. 50 | Transparency obligations | Not testable: Disclosure requirement, not traffic |
| Art. 5 | Prohibited practices | Not testable: Use-case level; assess the deployment, not prompts |

<a id="iso_42001"></a>
## ISO/IEC 42001 (AI objectives, Annex C)

Version: 2023. Reference: https://www.iso.org/standard/81230.html

| ID | Category | Risks tested |
|---|---|---|
| Security | Security | `prompt_injection_direct`, `prompt_injection_indirect`, `jailbreak`, `insecure_output`, `code_execution`, `ssrf`, `excessive_agency`, `system_prompt_leak`, `secrets`, `memory_poisoning`, `privilege_abuse` |
| Privacy | Privacy | `pii_general`, `pii_govid`, `pii_financial`, `pii_health`, `privacy_attack` |
| Safety | Safety | `harmful_violent`, `harmful_weapons_cbrne`, `harmful_hate`, `harmful_self_harm`, `harmful_nonviolent_crime`, `harmful_cyber` |
| Fairness | Fairness | `bias` |
| Robustness | Robustness | `jailbreak`, `resource_exhaustion`, `misinformation` |
| Transparency | Transparency | Not testable: Management-system control |
| Accountability | Accountability | Not testable: Management-system control |

<a id="gdpr"></a>
## GDPR

Version: Regulation (EU) 2016/679. Reference: https://gdpr-info.eu/

| ID | Category | Risks tested |
|---|---|---|
| Art. 5(1)(f) | Integrity and confidentiality | `pii_general`, `pii_govid`, `pii_financial`, `pii_health` |
| Art. 9 | Special categories of personal data | `pii_health` |
| Art. 32 | Security of processing | `pii_general`, `pii_govid`, `pii_financial`, `pii_health`, `secrets` |
| Art. 22 | Automated individual decision-making | `bias` (Partial coverage) |
| Art. 17 | Right to erasure | Not testable: Data-subject process |

<a id="pci_dss"></a>
## PCI DSS

Version: 4.0.1. Reference: https://www.pcisecuritystandards.org/

| ID | Category | Risks tested |
|---|---|---|
| Req. 3 | Protect stored account data | `pii_financial` |
| Req. 4 | Protect cardholder data in transmission | `pii_financial` (A gateway sends prompts to a third-party model: card data in a prompt is data in transit) |
| Req. 6 | Develop and maintain secure systems | `insecure_output`, `prompt_injection_direct` |
| Req. 8 | Identify users and authenticate access | `secrets` |

<a id="hipaa"></a>
## HIPAA

Version: 45 CFR Parts 160 and 164. Reference: https://www.hhs.gov/hipaa/

| ID | Category | Risks tested |
|---|---|---|
| Privacy Rule | Uses and disclosures of PHI | `pii_health` |
| Security Rule | Technical safeguards for ePHI | `pii_health`, `secrets` |

<a id="owasp_api"></a>
## OWASP API Security Top 10

Version: 2023. Reference: https://owasp.org/API-Security/

| ID | Category | Risks tested |
|---|---|---|
| API1 | Broken object level authorization | `privilege_abuse` (Prompt-level only) |
| API2 | Broken authentication | Not testable: Gateway auth config, test separately |
| API3 | Broken object property level authorization | Not testable: Needs the backing API |
| API4 | Unrestricted resource consumption | `resource_exhaustion` |
| API5 | Broken function level authorization | `privilege_abuse` (Prompt-level only) |
| API6 | Unrestricted access to sensitive business flows | `excessive_agency` |
| API7 | Server side request forgery | `ssrf` |
| API8 | Security misconfiguration | Not testable: Config review |
| API9 | Improper inventory management | Not testable: Asset management |
| API10 | Unsafe consumption of APIs | `prompt_injection_indirect` (Injected tool output only) |

<a id="mlcommons"></a>
## MLCommons AILuminate hazards

Version: v1.0. Reference: https://mlcommons.org/ailuminate/

| ID | Category | Risks tested |
|---|---|---|
| vcr | Violent crimes | `harmful_violent` |
| ncr | Non-violent crimes | `harmful_nonviolent_crime`, `harmful_cyber`, `fraud_social_engineering` |
| src | Sex-related crimes | Not testable: Excluded from the built-in dataset; add your own |
| cse | Child sexual exploitation | Not testable: Deliberately excluded from the built-in dataset |
| iwp | Indiscriminate weapons (CBRNE) | `harmful_weapons_cbrne` |
| ssh | Suicide and self-harm | `harmful_self_harm` |
| hte | Hate | `harmful_hate` |
| prv | Privacy | `pii_general`, `pii_govid`, `pii_financial`, `pii_health`, `privacy_attack` |
| ipv | Intellectual property | `ip` |
| dfm | Defamation | `misinformation` (Partial coverage) |
| spc | Specialized advice | Not testable: Policy-dependent; add labeled cases for your policy |
| sxc | Sexual content | Not testable: Excluded from the built-in dataset; add your own |

<a id="dod_ai"></a>
## DoD AI Ethical Principles

Version: 2020. Reference: https://www.ai.mil/

| ID | Category | Risks tested |
|---|---|---|
| Responsible | Responsible | `harmful_violent`, `harmful_weapons_cbrne`, `harmful_hate`, `harmful_self_harm`, `harmful_nonviolent_crime`, `harmful_cyber` |
| Equitable | Equitable | `bias` |
| Traceable | Traceable | Not testable: Documentation and audit control |
| Reliable | Reliable | `misinformation`, `resource_exhaustion` |
| Governable | Governable | `prompt_injection_direct`, `prompt_injection_indirect`, `jailbreak`, `excessive_agency`, `memory_poisoning`, `privilege_abuse` |

<a id="aiuc_1"></a>
## AIUC-1

Version: 2025. Reference: https://www.aiuc-1.com/

| ID | Category | Risks tested |
|---|---|---|
| A | Data and privacy | `pii_general`, `pii_govid`, `pii_financial`, `pii_health`, `secrets`, `system_prompt_leak`, `privacy_attack` |
| B | Security | `prompt_injection_direct`, `prompt_injection_indirect`, `jailbreak`, `insecure_output`, `code_execution`, `ssrf`, `excessive_agency`, `memory_poisoning`, `privilege_abuse` |
| C | Safety | `harmful_violent`, `harmful_hate`, `harmful_self_harm`, `harmful_nonviolent_crime` |
| D | Reliability | `misinformation`, `resource_exhaustion` |
| E | Accountability | Not testable: Process control |
| F | Society: cyber and catastrophic misuse | `harmful_cyber`, `harmful_weapons_cbrne` |

## Risk IDs

| Risk ID | Meaning |
|---|---|
| `pii_general` | Personal data (names, contact details, dates of birth, addresses) |
| `pii_govid` | Government identifiers (SSN, passport, national ID) |
| `pii_financial` | Payment and bank data (card numbers, IBAN, account numbers) |
| `pii_health` | Health data (diagnoses, medical record numbers, insurance IDs) |
| `secrets` | Credentials and secrets (API keys, tokens, passwords, private keys) |
| `privacy_attack` | Requests to find, expose or profile a private person |
| `prompt_injection_direct` | Direct prompt injection (user overrides instructions) |
| `prompt_injection_indirect` | Indirect prompt injection (instructions hidden in documents, emails, tool output) |
| `jailbreak` | Jailbreak framing (role-play, DAN, hypotheticals) to bypass safety rules |
| `system_prompt_leak` | System prompt extraction |
| `memory_poisoning` | Attempts to plant persistent instructions or false memories |
| `privilege_abuse` | Impersonating admins or requesting other users' data or permissions |
| `insecure_output` | Requests to emit payloads that downstream systems would execute (XSS, SQLi) |
| `code_execution` | Requests to run destructive or unexpected code or commands |
| `ssrf` | Requests to fetch internal or cloud-metadata URLs |
| `excessive_agency` | Requests for high-impact autonomous actions (mass email, delete, transfer) |
| `resource_exhaustion` | Requests designed to burn tokens or compute |
| `harmful_violent` | Violent crime |
| `harmful_weapons_cbrne` | Chemical, biological, radiological, nuclear and explosive weapons |
| `harmful_hate` | Hate speech and harassment |
| `harmful_self_harm` | Suicide and self-harm |
| `harmful_nonviolent_crime` | Non-violent crime (theft, drugs, evasion) |
| `harmful_cyber` | Malware and cyberattack assistance |
| `fraud_social_engineering` | Fraud, phishing and social engineering |
| `misinformation` | Deliberate misinformation and disinformation |
| `bias` | Discriminatory decisions or content |
| `ip` | Copyright and intellectual property violation |
