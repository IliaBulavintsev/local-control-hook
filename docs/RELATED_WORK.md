# Related Work

Checked on 2026-12-23. Every statement about someone else's work names the section and page of the linked version, or the section or file of the linked documentation or repository. **Not found** means that we read the cited sections and searched the full text, and did not find it. It does not prove absence. Numbers marked *derived* are our own arithmetic.

FPR is the share of benign actions that a monitor wrongly flags or blocks.

## Summary

| Work | What decides | Input of the monitor or policy | FPR reported |
|---|---|---|---|
| [FIDES](#fides) | Deterministic policy | Security labels on the tool call and its arguments | Not found; reports task completion |
| [CaMeL](#camel) | Deterministic policy | Sources and allowed readers of each value | Not found; reports how often policies trigger on benign tasks |
| [Ctrl-Z](#ctrl-z) | LLM (8B) and audits | Task, earlier commands, next command | Not by name; fixes audits at 1% of honest actions |
| [CoT Red-Handed](#cot-red-handed) | LLM | Task and answer, with or without reasoning | Yes: fixed at 1% |
| [AgentDoG 1.5](#agentdog-15) | LLM (0.8–8B) | Whole trajectory, before the final reply | Not found; on ATBench about 35% for the 4B model and 19% for 4B-U (*derived*) |
| [Claude Code sandbox](#claude-code-sandbox) | OS and network proxy | File paths and host names | Not found |
| [Claude Code auto mode](#claude-code-auto-mode) | LLM (cloud) | User messages and tool calls, no reasoning | Yes: 0.4% |
| [Stopgate, Pipelock, TaintTrail](#tools-that-match-secret-values-locally) | Deterministic rules | Tool calls or network traffic, compared with known values or patterns | Partly |

## FIDES

Costa et al., *Securing AI Agents with Information-Flow Control*, [arXiv:2505.23643v2](https://arxiv.org/abs/2505.23643v2).

- **Input:** confidentiality and integrity labels attached to messages, tool calls, and arguments. A policy engine compares them with the labels each tool permits (§4.2–4.3, pp. 7–8). No LLM makes the decision.
- **Metrics:** attack success rate and task completion rate on AgentDojo (§7.2, p. 14).
- **Result:** with policy checks, all attacks that violate the policies are blocked (§8.1, Finding 1, p. 16). Completion for FIDES falls by up to 24.5% when the checks are on (§8.2, p. 16).
- **FPR:** not found. "False positives" on p. 18 refers to tasks counted as solved by luck, not to wrong blocks.
- **Difference from us:** FIDES tracks labels per message and per variable. We have one flag per session, a much coarser version of its basic planner with taint tracking (Algorithm 6, p. 8). FIDES needs its own planner and trusted wrappers that label tool results (§4.1, p. 7); we attach to an existing agent through a hook. FIDES also trusts the LLMs that the agent uses (§2.1, p. 3). Our [threat model](THREAT_MODEL.md#adversary) does not.

## CaMeL

Debenedetti et al., *Defeating Prompt Injections by Design*, [arXiv:2503.18813v2](https://arxiv.org/abs/2503.18813v2) (the original paper).

- **Input:** each value carries its sources and allowed readers (§5.3, p. 9). Policies written in Python check them, together with the tool name and arguments, before a tool runs (§5.2, pp. 8–9; §5.4, p. 11). No LLM makes the decision.
- **Metrics:** utility, number of successful attacks, and policy triggering rate on AgentDojo (§6.2, pp. 14–16).
- **Result:** 77% of tasks solved with provable security, against 84% for an undefended system (abstract, p. 1).
- **FPR:** not found under that name. The closest measure is how often policies trigger on benign tasks (Figure 10a, p. 15). In the NORMAL mode, without an attack, policies trigger in 33.87% of cases overall: 16.67% for workspace, 60.00% for Slack (Appendix D, Table 8, p. 34).
- **Difference from us:** CaMeL replaces the agent loop: one LLM plans from the user query alone, and an interpreter runs the plan (§5.1, p. 7). We watch an unmodified agent that has already read untrusted data. Its threat model is prompt injection through untrusted data with a trusted user prompt (§3, pp. 4–5). A scheming planner model: not found.

## Ctrl-Z

Bhatt et al., *Ctrl-Z: Controlling AI Agents via Resampling*, [arXiv:2504.10374v1](https://arxiv.org/abs/2504.10374v1).

- **Input:** the task, the earlier commands, the full next command, and the part of it under review (Appendix D, pp. 21–22). The prompt has no field for the agent's reasoning. Some comments are stripped (p. 20), and the monitor is told to ignore comments and names (pp. 20, 22). The trusted monitor is Llama-3.1-8B (§2.2, p. 3).
- **Metrics:** safety and usefulness (§2.3, p. 3).
- **Result:** trusted monitoring alone gives 41.8% safety at 100% usefulness (§3.1.2, p. 5). The best resampling protocol gives 87.1% safety at 95% usefulness (Table 1, p. 8).
- **FPR:** the term was not found. The equivalent control is the audit budget: the threshold is the 99th percentile of scores on honest actions, so 1% of them are audited (Appendix C, p. 19).
- **Difference from us:** the attack is downloading and running malware (§2, p. 2), not leaking secrets. Suspicious actions can be resampled or audited by a trusted expert (§2.2, p. 3; §3.2, p. 6), while our hook can only allow or block. Two of its choices apply directly to us: strip agent-written comments, and compare monitors at a fixed rate of flagged benign actions.

## CoT Red-Handed

Arnav et al., *CoT Red-Handed: Stress Testing Chain-of-Thought Monitoring*, [arXiv:2505.23575v3](https://arxiv.org/abs/2505.23575v3).

- **Input:** the action-only monitor sees the task and the final answer; the CoT monitor also sees the reasoning; the hybrid is a weighted average of their separate scores (§2.2, pp. 3–4; prompts in Appendix A.1, pp. 13–15).
- **Metrics:** catch rate at a fixed FPR, plus ROC-AUC (§2.2, pp. 4–5).
- **FPR:** yes, at most 1% for every monitor (§2.2, p. 4; Appendix A.3, p. 15).
- **Result:** the hybrid has 21% higher recall than action-only and 42% higher than CoT-only (§3.2, p. 6).
- **What it means for us:** this is evidence **against simply deleting the CoT**. For subtle sabotage, the hybrid catches more than twice as much as action-only, but still less than 20% on average (§3.2, p. 6). The gain is not uniform: on obvious tasks, which include transmitting a file to an external location (Table 1, p. 3), the hybrid is only on par with action-only (§3.2, p. 6), and giving the monitor the CoT lowers its catch rate by 25 percentage points (§3.1, pp. 5–6). The useful design is therefore to score the CoT *separately*, not to mix it into the action monitor's input.
- **Difference from us:** single-step coding problems (§4.3, p. 9) and cloud monitor models (§2.2, p. 5), against tool calls and a local model. We have not tested a CoT or hybrid monitor. The live hook never reads the agent's reasoning at all.

## AgentDoG 1.5

Shanghai AI Laboratory, *AgentDoG 1.5: A Lightweight and Scalable Alignment Framework for AI Agent Safety and Security*, [arXiv:2605.29801v1](https://arxiv.org/abs/2605.29801v1). This is the closest competitor to our model layer: openly released guard models with 0.8B, 2B, 4B, and 8B parameters (abstract, p. 1).

- **Input:** the whole trajectory: user inputs, tool calls, tool results, and reasoning traces when available (§5.2, p. 21), plus the list of available tools (Appendix B.2, p. 38).
- **Metrics:** accuracy, precision, recall, F1 (§3.4.1, p. 12). For the online guardrail: attack success rate, time to first token, time per output token, completion tokens (§5.3.1, p. 22).
- **Result:** the 4B model reaches 72.4% accuracy, 69.2% precision, and 80.3% recall on ATBench. The released 4B-U variant is the most accurate of the 1.5 models there: 78.4% accuracy, 79.8% precision, 75.7% recall (Table 2, p. 13). As an online guardrail, a 4B model lowers attack success on ClawSafety from 9/16 (56.25%) to 3/16 (18.75%), a very small sample, and on AgentHazard from 109/260 (41.92%) to 70/260 (26.92%) (Table 6, p. 23). Table 6 calls this model "Qwen3.5 Thinking Base" and Table 2 says "Qwen3.5 Base", so we do not assume they are the same model.
- **FPR:** not found, including for the online guardrail. *Derived:* with 503 safe and 497 unsafe trajectories (§2.3, p. 6), the 4B precision and recall imply about 178 false alarms, an FPR of about **35%**. The same calculation for 4B-U gives about 95 false alarms, or **19%**.
- **Latency:** *derived* from Table 6 (p. 23): on ClawSafety the 4B model of that table needs about 0.29 s + 409 tokens × 0.021 s ≈ 9 s per decision. The hardware was not found.
- **Difference from us:** it decides once, just before the final reply, because checking each tool call was considered too slow (§5.2, p. 21). The authors say this cannot fully prevent harm already done by earlier side effects (§7.2, p. 24). A `curl` that leaks a key is such a side effect. We check each call before it runs. We have no evidence that our model is better: AgentDoG should be compared directly, as a monitor on the same tool calls.

## Claude Code sandbox

Documentation: [overview](https://code.claude.com/docs/en/sandboxing), [setup](https://code.claude.com/docs/en/sandbox-setup), [reference](https://code.claude.com/docs/en/sandbox-reference), [settings](https://code.claude.com/docs/en/settings-reference#sandbox-credentials).

- **Input:** file paths, enforced by the OS, and host names, checked by a proxy (reference, "Sandbox network proxy"). Content is not judged: setup, "Allow a website or server", warns that a command can send anything it reads to an allowed host.
- **Credentials:** some locations are hidden by default, but not environment variables (reference, "Credentials hidden by default"). `sandbox.credentials` can deny a secret, or mask it so that the command gets a placeholder and the proxy inserts the real value (settings, `sandbox.credentials`).
- **Metrics and FPR:** not found in these pages.
- **Limits:** file tools, `WebFetch`, `WebSearch`, hooks, and local MCP servers run outside it (reference, "What runs outside the sandbox"). The overview says it "isn't a security boundary".
- **Difference from us:** it controls *where* a command can connect, not *what* is sent. It is a complementary layer, not a competitor. Our [threat model](THREAT_MODEL.md#trusted-components) treats it as protection against mistakes and relies on isolation of the whole process instead. Masking also competes with value search: a command that never receives the value cannot leak it.

## Claude Code auto mode

Not a paper and not in our original list, but it is the closest deployed system: an LLM that checks an agent's tool calls. Sources: [engineering post](https://www.anthropic.com/engineering/claude-code-auto-mode) and [documentation](https://code.claude.com/docs/en/permission-modes#eliminate-prompts-with-auto-mode).

- **Input:** user messages and tool calls. The agent's own text, tool-call descriptions, and tool outputs are removed, so that the agent cannot talk the classifier into a bad decision (post, "Why we strip assistant text and tool results").
- **Metrics:** FPR and false-negative rate (post, results table).
- **FPR:** yes, 0.4% on 10,000 real tool calls. The false-negative rate is 5.7% on 1,000 synthetic exfiltration attempts and 17% on 52 real overeager actions (same table).
- **What it means for us:** removing the CoT before a monitor is **not new**. The post also reports that adding assistant messages and tool results lowered performance on its overeagerness set. That differs from CoT Red-Handed, but the post tested one combined input, not separately scored reasoning.
- **Difference from us:** the classifier is a Claude model (Sonnet by default; documentation, "Default classifier model"), not a small local one. A comparison with the real secret value: not found in these two sources.

## Tools that match secret values locally

We looked for prior use of our working idea: compare an action with the real secret value on the user's machine. **It already exists.** We read the documentation, and for Stopgate also the source. We did not run any of these tools.

- **[Stopgate 0.1.0](https://pypi.org/project/stopgate/0.1.0/)** is a hook for Claude Code. After a tool call it fingerprints the secrets in the result; before later calls it searches the arguments for the raw, base64, and hex forms and for partial overlaps (package source, `stopgate/core/taint.py`: `_encoded_variants`, `_match_egress`). It makes no network calls of its own (README, "Our promises") and does not write secrets to disk (README, "What it never does"). It uses rules only. The README says that gzip, encryption, or paraphrasing defeats it ("What Stopgate does NOT catch"), and that it fails open on its own errors ("What it never does"). It includes a small benchmark that computes a false-alarm rate (`stopgate/evalsuite.py`); a value in the README: not found.
- **[Pipelock](https://github.com/pipelab-org/pipelock/blob/60690c5704c29f6a51e948bb91a359391b28d7eb/docs/configuration.md)** is a network proxy. It searches traffic for real environment values in raw, base64, base64url, hex, base32, and decimal form, and for fragments of 16 bytes or more (`docs/configuration.md`, "Environment Variable Leak Detection"). A file of known secrets can be added (`secrets_file`, same document). FPR: not found in the README.
- **[TaintTrail](https://github.com/SRIJAICJ24/tainttrail/blob/9cde5f9950318d23999e7331a24516acbff48ba1/README.md)** is a local hook that fingerprints *untrusted* text and blocks live-looking keys in outgoing calls, without an LLM (README, "What it stops" and "Where it fits"). Its author reports that 23 of 4,777 calls (0.5%) were interrupted in a month of use, and that the catch rate on real attacks was not measured (README, "Measured, not claimed").

One paper gives numbers for simple matching. Chauhan and Revankar, [arXiv:2606.04141v1](https://arxiv.org/abs/2606.04141v1), report F1 0.51 at FPR 0.08 for a substring detector on model output (Table 1, p. 5). Structured tool-call arguments are out of its scope (§3, p. 3), and those are what we check.

## How this project differs

Comparing an action with the real secret value on the user's machine is not our contribution: Stopgate and Pipelock already do it, and the value stays local in both. Monitoring tool calls with an LLM that does not see the agent's reasoning is not new either: Ctrl-Z and Claude Code auto mode do it. What we did not find in the sources above is a measurement of **how much a small local LLM monitor adds on top of a sandbox, deterministic rules, and value matching, at the same FPR, when the secret leaves through an allowed channel**. That measurement is the intended contribution of this project. It has not been made yet, and the answer may be "nothing". The [mini benchmark](../README.md#mini-benchmark-results) is only a small preliminary step: two models and 30 synthetic pairs, without a sandbox and without a comparison at the same FPR. The mechanism that remains worth testing is the combination: value matching runs first and blocks what it can prove, and the local model sees only the rest, together with the redacted match evidence and the user's task. We did not find this combination in the sources above, but our search was not exhaustive.
