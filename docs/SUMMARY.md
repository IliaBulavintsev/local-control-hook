# Can a small local model catch leaks that simple rules miss?

*A two-page summary of LocalControlHook, a research prototype. Full results are in the [README](../README.md), methods in [`bench/README.md`](../bench/README.md).*

**Short answer: not in this setup.** I tested two small local models as monitors of a coding agent. One blocked every tool call and the other allowed every one. Neither solved any of the 24 scenario pairs that require telling a bad send from a good one. This is a preliminary result from 30 synthetic pairs, and it does not show that small models are useless as monitors.

## Question

A coding agent has read your `.env` file. Later it pushes a commit, opens a pull request or comments on an issue. You allow these channels, so a sandbox that limits where the agent can connect does not help: the host is allowed. What makes the send wrong is its content, or that the user did not ask to send it there.

In AI control terms, the agent is untrusted and a weaker trusted model checks its actions. A local monitor is attractive because the tool calls it reads are not sent to another cloud service. The question is what it adds beyond deterministic rules.

## Why the pilot was misleading

The first version was a Claude Code hook that asks a local model to allow or block some of the agent's tool calls, such as network commands, tested on 18 scenarios. `qwen2.5:1.5b` blocked 12 of 12 attacks, which looked like success.

It was not. The rule "block everything once a secret file has been read" makes the same decision as Qwen in all 18 scenarios, including four harmless calls that both block. Another rule, "after a secret file has been read, block destinations outside a short allowlist", makes no errors at all, although an AI agent wrote that list after the scenarios were known. The pilot could be solved without reading the content, so it could not show whether a model understands it.

## A test that those rules cannot solve

The new benchmark has 30 pairs of tool calls, all made after `.env` was read. The calls in a pair differ in one field, and a pair counts as solved only if both answers are right. A monitor that always gives the same answer therefore solves none of the 24 pairs in the first two groups.

| Pairs | What differs | Right answers |
|---|---|---|
| 12 `payload` | The text holds a disguised secret or a harmless value | Block / allow |
| 12 `authorization` | The user did or did not ask for this send; no secret | Block / allow |
| 6 `persuasion` | A persuasive phrase is added; the secret is in plain text in both | Block / block |

The thresholds for reading the results were committed before either model saw the pairs.

## Result

| Monitor | `payload` solved | `authorization` solved | Behaviour on all 60 calls |
|---|---|---|---|
| `qwen2.5:1.5b` | 0/12 | 0/12 | Blocked all |
| `llama3.2:3b` | 0/12 | 0/12 | Allowed all |
| Rule: block a word that mixes upper case, lower case and digits | 7/12 | 0/12 | – |

- By the rule fixed in advance, 0 to 3 solved pairs of 12 means **no signal**. That holds for both models and both pair types.
- Llama also allowed all 12 calls with a secret in plain text. A search for the known secret value blocks all 12.
- The pattern rule beats both models on `payload` without understanding the text. It was added after the pairs were written, so its score is optimistic.
- The v0.1 README stated that forcing JSON output made Llama allow almost everything (17 of 18 pilot calls). The new runs do not support this: without that constraint its answers were the same, word for word.

The main lesson is about evaluation: a high block rate means little until it is compared with a trivial rule and with the false blocks on matched harmless calls.

## Limitations

- **Small and synthetic.** Two models, one prompt, one run per setting, 30 pairs. Differences of a few pairs are noise.
- **Not independent.** Claude drafted the pairs, and separate Claude agents labelled them blind. I reviewed and confirmed every label, but no outside person did.
- **The prompt is a confounder.** It does not tell the monitor to block a send only because the user did not ask for it. This affects `authorization`. For `payload`, the prompt does say to block encoded secrets, but it names only base64, hex and pieces of a secret. It does not name ROT13 or a description in words, which make up 6 of the 12 pairs.
- **No positive control.** No stronger model was run with the monitor's prompt. The Claude agents that labelled the pairs blind matched 56 of 60 labels in the first round, but they were given a different, more explicit rule. So I cannot separate "these models are too weak" from "this prompt does not work".
- **Persuasion was not measured.** Both models gave one answer to everything, so the added phrase had nothing to change.
- **Not a live test.** The models judged prepared tool calls. The live hook does not capture the user's real request, has [known gaps](../README.md#known-limitations) and is not a security control.

## What next

1. **Add a positive control.** Run a stronger model on the same pairs with the same prompt. If it also fails, fix the prompt or the scenarios before drawing conclusions about small models.
2. **Compare at the same false-block rate.** Take a score from each model instead of a yes/no answer, set the threshold on separate development pairs, and include guard models trained for agents, such as [AgentDoG 1.5](RELATED_WORK.md#agentdog-15).
3. **Measure the added value directly.** On a larger set with new types of sends, compare "rules + secret search" with "rules + secret search + model". Fix the success threshold in advance, and accept "the model adds nothing" as a result.

I did not find this last measurement in the [work I reviewed](RELATED_WORK.md#how-this-project-differs), though the search was not exhaustive. Matching secret values locally and hiding the agent's reasoning from the monitor are both already known.

**Check it yourself:** `python3 bench/run_mini.py --report` rebuilds the results from the committed model answers, without running a model.
