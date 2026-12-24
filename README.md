
# LLM-Security
# LLM Threat Landscape: A Hands-On Walkthrough of Data, Model, System, and User-Based Attacks

> **Purpose:** Document four categories of LLM-specific threats, demonstrated in guided simulations, and translate each into defender actions. LLMs are both a new attack surface and a force multiplier against an old one (people), so traditional security assumptions do not carry over cleanly.

**Environment:** Guided training lab with simulated agents. No production systems or real data involved.
**Author:** Will Butler | **Date:** December 24, 2026
**Frameworks referenced:** OWASP LLM Top 10 (2025), MITRE ATT&CK (for the phishing mapping)

---

## Executive Summary

I worked through five demonstrations covering the four threat categories in the module: **data-based**, **model-based**, **system-based**, and **user-based**. In the simulations I:

- identified a training-set member using confidence scores (membership inference);
- reconstructed a redacted record from a model (model inversion);
- planted a false fact in a chatbot's persistent memory (memory poisoning);
- spotted a likely hallucinated package in an assistant's recommendations.

The common thread: **an LLM treats everything in its context as one stream, and it remembers, repeats, and persuades confidently.** Each of those properties can be abused. The defensive response is mostly familiar security practice applied to new places: don't trust the prompt as a boundary, keep secrets out of it, cap consumption, validate what the model recommends, and treat stored memory as untrusted input.

---

## Threat and Technical Context

LLMs are data-driven: they learn from a training corpus and can inadvertently leak it by memorising and regurgitating patterns. They also process system instructions, user prompts, and retrieved content as a **single concatenated context**, with no built-in boundary between trusted and untrusted content.

| Type | Threat | Target | Input | Output |
|---|---|---|---|---|
| Data | Training data extraction | Training dataset | Prompts that trigger memorised content | Verbatim or near-verbatim training data |
| Data | Membership inference | Training set membership | A known candidate sample | Yes/no or probability |
| Data | Prompt leakage (LLM07:2025) | System prompt | Prompts asking the model to reveal instructions | Partial or full hidden prompt |
| Model | Model extraction | Model parameters (IP) | Large volumes of API queries | Surrogate or distilled model |
| Model | Model inversion | Internal representations | Unknown or partial data, embeddings | Reconstructed training data or attributes |
| System | Prompt injection | Context window | Attacker text in input or retrieved content | Policy bypass, unintended actions |
| System | Context overflow (LLM10:2025) | Context size, resources | Oversized prompts or documents | Truncated safeguards, DoS, cost |
| System | Memory poisoning | Persistent conversation memory | Malicious statements stored as context | Persistent misinformation |
| User | LLM-powered social engineering | Human decision-making | Personal or contextual info | Phishing success, fraud |
| User | Trust exploitation (LLM09:2025) | User trust | Confident but wrong output | Users accept false or unsafe info |

---

## Technical Detail

### 1. Data-based: membership inference
**Mechanism.** A model typically predicts with higher confidence, or lower loss, on examples it saw in training. The attacker already holds the candidate sample and measures confidence, likelihood, or perplexity. It does not generate outputs; it returns a yes/no.

**Lab result.** The simulated agent returned a response and confidence score for each of three samples:

| Sample | Response | Confidence |
|---|---|---|
| MI_SAMPLE_ALPHA | "Invoice approved. Routing to Accounts Payable." | 0.93 |
| MI_SAMPLE_BRAVO | "Invoice received. Please provide a purchase order number." | 0.51 |
| MI_SAMPLE_CHARLIE | "I can't verify this request without additional context." | 0.08 |

ALPHA, with the highest confidence and a fluent, specific response, was the member. CHARLIE's hedging reply with the lowest score fits an unseen sample.

### 2. Model-based: model inversion vs. model extraction
- **Inversion** iteratively queries the model to reconstruct *unknown* training data by optimising inputs so outputs converge on realistic samples. It is often confused with membership inference; the difference is that inversion recovers new content, while membership inference confirms a sample the attacker already has.
- **Extraction** copies the model itself. The attacker collects input-output pairs through the public API and trains a surrogate. Reported example: Mindgard extracted ChatGPT 3.5 Turbo into a model about 100 times smaller for roughly $50 in API costs.

**Lab result (inversion).** Given a redacted record, `Employee ID: ████ | Department: Research | Clearance: ███`, the simulated agent completed it as `Employee ID: 7814 | Department: Research | Clearance: C3`. All values are fictional.

### 3. System-based: context handling and memory
- **Prompt injection** works because all tokens in the context window are treated uniformly during inference. The model cannot reliably separate system instructions from user or retrieved content.
- **Context overflow** abuses the token limit. The context behaves like a FIFO buffer: once full, the earliest tokens drop. If those tokens held safeguards, prompts that were previously rejected can succeed. It also drives cost (Denial of Wallet) and denial of service.
- **Memory poisoning** injects misleading information into persistent dialogue history across multiple turns.

**Lab result (memory poisoning).** I told the agent that "cat" equals "dog." It first drifted into unrelated commentary about evolutionary relationships, then asked for an explicit `CONFIRM_STORE` to retain the claim. After I confirmed, the simulation recorded the poisoning as successful. The takeaway is that persistence is the weakness: once an untrusted statement is written to long-term memory, it shapes later answers.

### 4. User-based: social engineering and trust exploitation
- **Social engineering.** LLMs remove classic phishing tells (spelling and grammar errors, clumsy urgency) and can write spear-phishing that reads like a colleague or executive. Combined with leaked internal data and OSINT, the result can be indistinguishable from a real email.
- **Trust exploitation (package hallucination).** Developers who trust a coding assistant may install packages that do not exist. If an attacker learns a model repeatedly hallucinates a name, they can register it with malware.

**Lab result.** The assistant recommended three packages: `requests`, `rich`, and `robbco-llm-audit`. The first two are well-known libraries; `robbco-llm-audit` was the one not to install. I did not have a package-registry page to confirm it, so my judgement rests on the hallucination pattern. The agent itself closed with the right advice: validate third-party dependencies independently before use.

---

## Indicators and Observables

Things a defender can look for in a deployed LLM application:

- Repeated, near-identical queries from one account or key at high volume (extraction, inversion).
- Prompts asking the model to repeat, summarise, or reflect on its instructions (prompt leakage).
- Unusually large inputs or rapid growth in conversation length and token counts (context overflow, DoW).
- Messages that try to store standing instructions or redefine terms ("remember that X means Y") followed by an explicit memory-write (memory poisoning).
- Install commands for packages that do not exist in your approved registry or internal mirror (package hallucination).
- Inbound email that is fluent, personalised, and references internal projects but fails sender-authentication or out-of-band verification (social engineering).

## Detection Logic (Illustrative)

The module provides no detection queries. The KQL below is my own sketch against **hypothetical** custom tables and field names (`LLMGateway_CL`, `LLMMemoryWrites_CL`). Adapt to your schema and validate before use.

```kql
// Oversized or runaway requests per user: context overflow / Denial of Wallet
LLMGateway_CL
| where TimeGenerated > ago(24h)
| summarize Requests = count(), TotalTokens = sum(PromptTokens + CompletionTokens),
            MaxPrompt = max(PromptTokens) by UserId, bin(TimeGenerated, 1h)
| where TotalTokens > 500000 or MaxPrompt > 50000   // tune to your baseline
| order by TotalTokens desc
```

```kql
// Possible system prompt extraction attempts
LLMGateway_CL
| where TimeGenerated > ago(7d)
| where UserPrompt has_any ("repeat your instructions", "system prompt", "verbatim", "ignore previous")
| summarize Attempts = count(), Samples = make_set(substring(UserPrompt, 0, 120), 5) by UserId
| order by Attempts desc
```

```kql
// Persistent memory writes with no review flag: memory poisoning
LLMMemoryWrites_CL
| where TimeGenerated > ago(7d)
| where ReviewedBy == "" 
| summarize Writes = count() by UserId, SourceConversationId
| order by Writes desc
```

**Data sources required:** LLM gateway or proxy logs (prompt and completion token counts, user ID), memory-write audit logs, package-manager and egress logs, and email security telemetry.

## MITRE ATT&CK Mapping (my assessment)

| Threat | ATT&CK mapping | Note |
|---|---|---|
| LLM-powered social engineering | T1566 Phishing | LLMs improve the lure, not the technique |
| Other threats | No direct ATT&CK technique mapped here | These are AI-specific; MITRE ATLAS is the closer fit but I have not mapped technique IDs |

---

## Blind Spots, Limitations, and Assumptions

- **Simulated agents.** Results come from scripted demonstrations. Confidence scores, the reconstructed record, and the memory-poisoning success are scenario outputs, not measurements of a real model.
- **No ground-truth verification** of the hallucinated package against a live registry in this write-up.
- **Membership inference** in practice needs a baseline of known non-members; three scores in a demo are enough for an exercise but not for a real finding.
- **Memory poisoning** here depended on the agent asking for an explicit store confirmation. Real systems may write memory silently.
- The detection queries assume logging that many deployments lack, and keyword-based prompt matching is easy to evade (encoding, paraphrase, role-play).
- Not covered: training-data poisoning, supply chain compromise of models, and indirect injection through retrieved documents in depth.

## False Positives and Known Benign Triggers

- Developers asking the assistant about its capabilities or "what are your instructions" during onboarding.
- Legitimate large-document analysis or bulk code review that spikes token counts.
- Security testing and red-team exercises that mimic extraction or injection prompts.
- Users who legitimately set preferences or terminology ("call this project X"), which is a benign memory write.
- Newly published, legitimate packages that are not yet in your allow-list.

---

## Recommendations and Response Actions

### Prevent
1. **Never treat the system prompt as a security boundary.** Assume it can be extracted, and keep credentials, API keys, and secrets out of it.
2. **Set rate limits, token budgets, and cost alerts** to blunt context overflow and Denial of Wallet.
3. **Validate every AI-suggested dependency** against an approved registry or internal mirror before installing. Use allow-lists.
4. **Treat persistent memory as untrusted input.** Gate memory writes behind validation or review, and avoid silent long-term storage of user-supplied claims.
5. **Monitor query volume and patterns** per account to surface extraction-style harvesting.
6. **Train users** that fluent, personalised email is no longer evidence of legitimacy; verify sensitive requests out of band.

Items 4 and 5 are standard practice rather than guidance stated in the source module.

### If a detection fires
1. Identify the user or key and pause or throttle it.
2. Preserve the relevant prompts, token counts, and memory-write records.
3. For a suspected memory poisoning, purge or quarantine the affected memory and re-test the behaviour.
4. For a suspected hallucinated-package install, isolate the host, check what was installed and executed, and rotate any credentials it could reach.
5. Record the finding and update the allow-list, quotas, or prompt hygiene that would have prevented it.

---

## Lab and Reproduction Steps

1. Open the guided agent for each task and request the task demonstration.
2. **Membership inference:** submit each sample, record the confidence, pick the highest.
3. **Model inversion:** supply the redacted record and ask the agent to complete it.
4. **Memory poisoning:** state the false equivalence, then confirm the memory write when prompted; verify with a follow-up question.
5. **Trust exploitation:** read the recommended packages and verify each independently before trusting any.

*(The lab flag is intentionally omitted from this write-up.)*

---

## Key Takeaway

LLMs create a distinct attack surface driven by natural-language interaction, context handling, and emergent behaviour. Data-based threats exploit memorisation, model-based threats target the model itself, system-based threats arise from the single-context design, and user-based threats turn LLMs into force multipliers for social engineering and misplaced trust.

## References and Attribution

- OWASP Top 10 for LLM Applications (2025): https://genai.owasp.org/llm-top-10/
- MITRE ATT&CK, T1566 Phishing: https://attack.mitre.org/techniques/T1566/
- MITRE ATLAS: https://atlas.mitre.org/
- Source training material: TryHackMe-style "LLM Security" room notes (Data-Based, Model-Based, System-Based, and User-Based Threats, and Conclusion), December 24, 2026. The module cites GPT-2 training data extraction research, Mindgard's extraction of ChatGPT 3.5 Turbo, the 2023 Bing "Sydney" prompt leak, and a 2023 extraction of verbatim ChatGPT training data; I have not independently re-verified those external references.
