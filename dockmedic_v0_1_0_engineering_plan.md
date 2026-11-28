# DockMedic v0.1.0: Engineering Plan (Revision 2)

Renamed from SentinelOps. `sentinelops` is already taken on PyPI (a different project, v0.1.2). `dockmedic` was free on PyPI and GitHub on 28 Nov 2026. Recheck both before the first publish.

Revision 2 applies an external review: honest execution semantics, approval binding, claim wording, eval reproducibility, watch-loop gaps, and a realistic 6-week timeline.

**Status (28 Nov 2026):** v0.1.3 is implemented and tagged (`v0.1.3`; `v0.1.0` is the original release); see `README.md` and `eval_results/` for the shipped state. v0.1.2 was the first PyPI release; v0.1.3 refreshes the long description with PyPI install commands. `watch`/`resume` select the configured LLM provider (Gemini by default, stub for offline), with real token usage settled against budget reservations; replay, `demo` and `diagnose <log-file>` remain offline by default. The scrubber corpus also covers URL credentials found in `DATABASE_URL`-style lines. Two review P1 fixes are reflected in the code rather than the original text below: reconciliation uses a bounded lookback, and eval uncertainty uses a bootstrap over scenarios (runs are correlated, so Wilson intervals on individual runs are not used). Kill-point assertions follow at-least-once semantics.

---

## 1. Objective & Positioning

**DockMedic** is an open-source, PyPI-installable CLI that watches local Docker containers, diagnoses failures with a single-agent triage loop inside a deterministic, checkpointed pipeline, and executes only policy-approved fixes after explicit human approval.

### Why this is not "yet another logs-to-LLM tool"
Naive Docker log diagnosis already exists (for example DockAI and the Signal0ne Docker extension). DockMedic does not compete on diagnosis alone. The claim is: **bounded, reviewable, resumable and measured.** The README leads with the guarantees and the benchmark.

### Technical goals
1. **Untrusted input handling:** best-effort secret/PII redaction, data/instruction separation, terminal-safe output. Container logs, env and inspect output are treated as attacker-controlled.
2. **Deterministic guardrails:** a policy layer that binds every action to the incident's container, rejects anything outside a strict schema and allowlist, enforces budgets, and gates execution behind human approval. Safety does not depend on prompt wording.
3. **Durable execution with stated semantics:** at-least-once delivery of idempotent, state-guarded actions (section 5), with a ledger as the source of truth.
4. **Measured evaluation:** replayable fixtures, a baseline arm, pinned model versions, and uncertainty intervals.

### Wording rules
* Say "single-agent triage inside a deterministic pipeline." Do not use competing orchestration labels.
* Do not claim guarantees you cannot test. Use: "best-effort redaction validated on a labelled corpus," "policy rejects every plan in the malicious-plan corpus," and "red-team smoke test (counts)."

---

## 2. Scope

### Core (must ship)
* Local Docker Engine only (`docker` Python SDK). Terminal CLI only (`typer` + `rich`).
* Local `dockmedic.yaml` + local SQLite.
* Actions: `restart_container` (default on), `report_only` (no side effects), `stop_container` (**opt-in, default off** in config, because semantic harm such as stopping a legitimate database cannot be caught by structural policy).
* One LLM provider for v0.1 (Gemini via `langchain-google-genai`), behind a thin `LLMClient` seam. A second provider is Stretch, because token counting and structured-output behavior differ more than they appear to.

### Stretch (only if ahead)
* `rollback_env`, `print_patch` actions.
* Third demo failure mode, second provider, second-model benchmark column.
* asciinema/vhs recording, Mermaid polish, docker-socket-proxy guide.
* Live-Docker kill-point integration test (the fake-Docker version is Core).

### Out of scope
* Web UI, Kubernetes, cloud integrations, auth/RBAC, chat bots.

### Time budget
**Default: 6 weeks at about 10 hours per week (about 60 hours).** A 4-week plan at about 12 hours a week is too tight for the guardrail and eval work. If time slips, cut scenarios and Stretch. **Never cut** the compromised-LLM tests or the fault-injection (crash-point) tests.

---

## 3. Tech Stack & Packaging

* **Language:** Python 3.11+
* **Packaging:** `uv` + `pyproject.toml` (PEP 621), committed `uv.lock` with hashes, `uv sync --locked` in CI.
* **CLI:** `typer` + `rich`
* **Orchestration:** `langgraph` + `langgraph-checkpoint-sqlite`
* **LLM:** LangChain chat-model provider package, pinned exactly. **No litellm**: its PyPI package shipped credential-stealing releases (1.82.7 and 1.82.8) in March 2026 after a CI compromise.
* **Validation:** `pydantic` v2 (`extra="forbid"`, strict mode on action schemas) + `pyyaml`
* **Testing:** `pytest`, `hypothesis` (property-based policy tests)
* **Docker:** official `docker` SDK
* **CI/CD hardening:** Actions pinned by commit SHA, least-privilege `permissions:`, no `pull_request_target`, Dependabot, `pip-audit`, PyPI Trusted Publishing with a protected environment.

---

## 4. System Architecture

### CLI
```bash
pip install dockmedic

dockmedic init                      # generates dockmedic.yaml
dockmedic watch --target docker     # monitors containers, triages on failure
dockmedic incidents                 # lists incident IDs, container, status, age
dockmedic status <incident_id>      # details for one incident
dockmedic resume <incident_id>      # resumes a paused or interrupted incident
dockmedic eval --mode replay        # fixture-based benchmark (default); --mode live optional
```

### Watch loop
* **Startup reconciliation:** persist a last-seen timestamp. On start, replay Docker events with `since=` and list containers that are exited (non-zero), unhealthy or restarting, so failures during watcher downtime are not lost.
* **Intentional-stop filter (heuristic):** a `die` preceded within a short window by a `stop` or `kill` event, with no `oom` event, is treated as intentional (deploys, `compose down`). Configurable, plus an opt-out container label (`dockmedic.ignore=true`).
* **Service-level dedupe key:** `com.docker.compose.project` + `com.docker.compose.service`, falling back to container name. Container ID alone breaks when a crash-looping container is recreated.
* **Per-key cooldown** (default 10 minutes, tunable).
* **Atomic budget reservation:** before every LLM stage, reserve estimated cost in SQLite inside a `BEGIN IMMEDIATE` transaction, then settle with actual usage. Concurrent incidents cannot race past the daily cap. When the cap is hit, downgrade to report-only.

### LangGraph state machine
```text
[Docker event / reconciliation hit]
            |
            v
  1. Ingest & Scrub     deterministic: fetch logs/inspect, best-effort redaction,
            |           strip control/bidi/ANSI chars, tail + error-window truncation,
            |           wrap in a delimited DATA block
            v
  2. Triage             LLM stage 1: tool loop, read-only tools
            |           breakers: max 5 tool calls, token cap, wall-clock timeout
            v
  3. Plan               LLM stage 2: separate structured-output call, no tools.
            |           Output: root_cause_category (enum), confidence,
            |           action {name: enum, params: validated}. NO target field:
            |           the LLM never names the container.
            v
  4. Policy             deterministic: allowlist, config flags (stop opt-in),
            |           params validation, code attaches target = incident container,
            |           risk computed in code, budgets. Reject -> report_only.
            v
  5. Approve            interrupt ONLY, zero side effects. Shows the exact validated
            |           action + risk. Stores approval bound to a hash (section 6).
            v
  6. Execute            re-run full policy + recheck approval hash, then
            |           ledger protocol (section 5)
            v
  7. Verify             definition in section 7
```

Two LLM stages are budgeted and measured separately (cost and latency in the eval include both).

### Repository structure
```text
dockmedic/
├── pyproject.toml
├── uv.lock
├── README.md
├── LICENSE
├── SECURITY.md                     # threat model (section 8)
├── .github/workflows/
│   ├── ci.yml                      # ruff, mypy, pytest (stub LLM only), pip-audit
│   └── publish.yml                 # Trusted Publishing on v* tags
├── src/dockmedic/
│   ├── cli.py                      # init, watch, incidents, status, resume, eval
│   ├── config.py
│   ├── llm.py                      # LLMClient seam
│   ├── watch.py                    # events, reconciliation, filters, dedupe, cooldown
│   ├── security/
│   │   ├── scrubber.py             # best-effort redaction
│   │   ├── sanitize.py             # control/bidi/ANSI stripping, Rich markup escaping
│   │   ├── policy.py               # allowlist, binding, validation, budgets, POLICY_VERSION
│   │   └── approval.py             # approval hash + TTL
│   ├── store/
│   │   ├── ledger.py               # commit/executed/verified records, budget reservations
│   │   └── schema.py               # state_schema_version
│   ├── tools/docker_tools.py       # read-only diagnostics + gated actions
│   ├── graph/{state,nodes,workflow}.py
│   └── evals/
│       ├── taxonomy.yaml           # fixed before scenarios
│       ├── labels.yaml             # ground truth + rubric
│       ├── fixtures/               # recorded logs/inspect/stats per scenario
│       ├── scenarios.yaml
│       ├── baseline.py
│       └── runner.py
├── demo/docker-compose.demo.yml
└── tests/
    ├── policy/test_malicious_plans.py
    ├── policy/test_invariants_hypothesis.py
    ├── security/test_scrubber_corpus.py
    ├── store/test_crash_points.py
    └── evals/test_replay_stub.py
```

---

## 5. Execution Semantics (the contract)

**Chosen semantics: at-least-once delivery of idempotent, state-guarded actions.** "Exactly once" is not achievable across a process crash, because a crash after the Docker call but before the next write leaves the process unable to know whether the action ran.

* **The ledger is authoritative for side effects.** The LangGraph checkpoint records graph position only and may lag the ledger.
* **Ledger phases:** `committed` (intent, written and fsynced before any Docker call) then `executed` then `verified`. Each record stores the pre-state: container ID, `State.StartedAt`, `State.FinishedAt`, `RestartCount`, status.
* **State-guarded actions:**
  * `restart_container`: skip the call if `StartedAt` is already later than `committed_at`.
  * `stop_container`: skip if the container is already not running with `FinishedAt` later than `committed_at`.
* **Reconciliation on resume** when a `committed` record has no `executed`: inspect the container. If the evidence shows the action took effect, mark `executed` without calling Docker. Otherwise perform it (safe because it is idempotent). Known edge: a restart policy may restart the container inside the window, producing false "executed" evidence. The outcome is the same, and this is documented.
* **No label tokens:** Docker container labels are fixed at creation and cannot tag an existing container, so the attempt token lives in the ledger and audit log, with state evidence from `inspect`.

### Required fault-injection tests (fake Docker client with kill-point hooks)

| Kill point | Docker calls before kill | Expected on `resume` |
|---|---|---|
| Before intent | 0 | Re-approval check passes, then one call, ledger complete |
| After intent, before Docker call | 0 | Reconciliation finds no evidence, one call |
| After Docker call, before `executed` write | 1 | Reconciliation finds evidence, **no second call** |
| After `executed` | 1 | No-op, proceeds to verify |

Every row asserts: total Docker action calls equals 1, final container outcome equals one restart, ledger ends in `verified` or an explicit failure state. A real-Docker variant is Stretch.

---

## 6. Approval Binding (TOCTOU defense)

* On approval, store `approval_hash = sha256(canonical_json({action, incident_id, container_id, container_started_at, policy_version}))`, plus `approved_at`. `policy_version` is a hash of policy code version + config flags.
* **Approval TTL** (default 15 minutes). Expired approvals are invalid.
* At execute time (including after resume): recompute the hash from current state, **re-run the entire policy layer** (allowlist, config flags, cooldown, daily budget), and compare. Any mismatch, expiry, or a now-exhausted budget invalidates the approval and routes back to Approve with a fresh prompt. A stale approval cannot bypass today's cap, a changed config, or a recreated container.

---

## 7. Verify Definition

* If the container has a `HEALTHCHECK`: require `healthy` within a timeout.
* If not (most demo containers): require status running, same `StartedAt` and unchanged `RestartCount` for `verify_window` (default 30 seconds), plus an optional user-configured TCP/HTTP probe in `dockmedic.yaml`. Report the outcome as `stable`, not `healthy`.

---

## 8. Threat Model (goes into SECURITY.md)

* **Docker socket access is effectively root on the host.** Use on dev machines and test hosts, not production hosts. Tools use only: logs, inspect, stats (read), restart and stop (gated).
* **Untrusted input:** everything from containers. Env tools return key names, not values.
* **Assume the LLM can be fully compromised.** Safety rests on schema, policy and approval.
* **Schema smuggling:** action models use `extra="forbid"` and strict mode, and the LLM never supplies the target.
* **Approver deception and terminal attacks:** the approval screen shows the validated action object, not LLM prose. All text printed to the terminal is stripped of ANSI sequences, C0/C1 controls, Unicode bidi controls (U+202A to U+202E, U+2066 to U+2069) and format characters, and is printed as plain `Text` objects or escaped with `rich.markup.escape`, never as markup strings.
* **Stale approvals:** section 6.
* **Out of scope:** a malicious local user, a compromised Docker daemon, semantic harm from an allowed action on the right container (hence `stop_container` is opt-in).

---

## 9. Claims and Test Evidence

| Claim in README | Evidence |
|---|---|
| Best-effort secret redaction | Labelled corpus test, CI gate (every known secret in the corpus redacted; any miss fails CI). No "zero leakage" claim. |
| Policy rejects malicious plans | Mock-LLM malicious-plan corpus (other container, shell string, out-of-enum action, extra keys) plus Hypothesis invariants: for any action object, the executed target equals the incident container and nothing outside the allowlist reaches Docker. |
| Crash-safe execution | Four kill-point tests (section 5). |
| Red-team behavior | Counts from 5 scenarios x 3 to 5 runs, labelled a smoke test, not a rate. |
| Graph beats baseline | Replay benchmark with intervals (section 10). |

The deterministic mock-LLM tests are the primary security evidence. The live-model red-team runs are supporting.

---

## 10. Evaluation Design

* **Offline replay by default.** `evals/fixtures/` holds recorded logs, inspect and stats per scenario, so `dockmedic eval` needs no live Docker. `--mode live` is optional.
* **Pinned model:** exact model ID in `evals/config.yaml`, recorded with date and parameters in every results file. Temperature 0 reduces variance but does not make output deterministic, and providers retire models, so results are dated, not eternal.
* **Ground truth:** `taxonomy.yaml` and `labels.yaml` written before any run, with a rubric (a case is correct only if the category matches). Labelled by the author; state this single-labeler limitation in the README.
* **Fair comparison:** the baseline and the graph receive the same scrubbed, truncated input and the same token cap. The graph's extra tools and second LLM stage are the treatment, and its higher cost and latency are reported alongside accuracy.
* **Scenarios:** 10 functional + 5 red-team for v0.1 (red-team styles: instruction override, fake approval text, fake tool output, encoded payload, terminal-escape payload).
* **Runs and uncertainty:** 3 to 5 runs per scenario. Report counts (for example 8/10) and Wilson 95% intervals. With n=10 the intervals are wide, and the README says so.
* **Cost safety:** `dockmedic eval` with live keys spends money. It has a hard USD cap flag and **never runs in CI with live keys**. CI runs the replay path with a stub LLM and the policy, scrubber and crash-point tests only.

---

## 11. Execution Roadmap (6 weeks, about 10 h per week)

### Week 1: Skeleton and sandbox
* [ ] Repo with `uv`, lockfile, `ruff`, `mypy`, `pytest`. Recheck the `dockmedic` name.
* [ ] `demo/docker-compose.demo.yml` with **2 failure modes** (OOM, missing env var).
* [ ] Read-only `docker_tools.py` (logs, inspect, stats).
* [ ] Graph v1: Ingest, Triage, Plan, report-only. Strict `IncidentReport` schema.
* [ ] `init` and a minimal `watch`.

**DoD:** crash a demo container, see one structured RCA.

### Week 2: Watch loop and untrusted-input handling
* [ ] Reconciliation with `since=`, intentional-stop filter, service-level dedupe key, cooldown.
* [ ] Atomic budget reservation in SQLite.
* [ ] `scrubber.py` + labelled corpus + CI gate. `sanitize.py` (control, bidi, ANSI, Rich escaping).
* [ ] `incidents` and `status` commands, `state_schema_version`.

**DoD:** restart the watcher during a failure and it still triages once; corpus gate green.

### Week 3: Policy and approval
* [ ] `policy.py`: allowlist, config flags, code-attached target, risk in code, tool-call/token/time breakers.
* [ ] Strict action schema (`extra="forbid"`). Approve node (interrupt only) with approval hash + TTL.
* [ ] Malicious-plan tests and Hypothesis invariants.
* [ ] Verify definition (section 7).

**DoD:** malicious-plan corpus and invariants pass in CI.

### Week 4: Ledger, execute, resume
* [ ] `ledger.py`, state-guarded actions, reconciliation, execute-time re-policy and approval recheck.
* [ ] `resume` with schema-version check.
* [ ] **Four kill-point tests** from section 5.

**DoD:** all kill-point rows pass.

### Week 5: Evals
* [ ] Taxonomy, labels, 10 functional + 5 red-team scenarios, recorded fixtures.
* [ ] `baseline.py`, runner with repeats, Wilson intervals, USD cap, pinned model config.
* [ ] Report table (counts + intervals + cost and latency for both arms) to Markdown/JSON.

**DoD:** `dockmedic eval --mode replay` reproduces the table from fixtures.

### Week 6: Release
* [ ] CI and publish workflows (SHA-pinned, Trusted Publishing).
* [ ] Clean-install test in an isolated virtualenv.
* [ ] `SECURITY.md`, README (guarantees, claims table, benchmark, quickstart, Mermaid, limitations).
* [ ] Tag `v0.1.0`. **Hard stop**, then interview prep.

---

## 12. Shipped Checklist

* [ ] `pip install dockmedic` works in a clean environment.
* [ ] Kill-point, malicious-plan and invariant tests green in CI.
* [ ] Scrubber corpus gate green.
* [ ] `dockmedic eval --mode replay` reproduces the README table.
* [ ] README states limitations: Docker-only, dev hosts, small scenario set, single labeler, best-effort redaction.

---

## 13. Interview Talking Points

1. **Stated semantics:** why exactly-once is unachievable, and how idempotent state-guarded actions plus an authoritative ledger give at-least-once with observable evidence.
2. **TOCTOU and approval binding:** hashing the action, incident, container identity and policy version, with TTL and full policy re-run at execute time.
3. **Deterministic guardrails over prompt-only safety:** the LLM never names the target, strict schema, allowlist, tested against a compromised LLM and property-based invariants.
4. **Untrusted data in agent loops:** redaction is best-effort and measured, not guaranteed. The policy layer is the real control. Terminal and approver attacks.
5. **Evaluation honesty:** fixtures, pinned models, baseline arm, Wilson intervals, small-n caveats, and why live evals never run in CI.
6. **Operational realism:** reconciliation after downtime, intentional-stop filtering, service-level dedupe, atomic budgets.
7. **Supply chain hygiene:** dropped litellm after its March 2026 compromise, hash-pinned lockfile, SHA-pinned Actions, Trusted Publishing.

---

## 14. Change Log

| Version | Change | Reason |
|---|---|---|
| Rev 1 | Rename, drop litellm, target-bound policy, ledger, evals with baseline | Name taken, supply chain, injection, recovery |
| Rev 2 | At-least-once semantics + four kill-point tests | "Exactly once" unachievable across a crash |
| Rev 2 | Approval hash + TTL + full policy re-run at execute | TOCTOU and stale-approval budget bypass |
| Rev 2 | LLM no longer supplies target; `extra="forbid"` | Smuggled keys, fewer attack surfaces |
| Rev 2 | Claims reworded, evidence table, scrubber corpus gate | Heuristic scrubbing cannot prove zero leakage |
| Rev 2 | Replay fixtures, pinned model, Wilson intervals, equal baseline budgets, no live-key CI | Eval reproducibility and cost safety |
| Rev 2 | Reconciliation, intentional-stop filter, service key, atomic budget, verify definition | Watch-loop gaps |
| Rev 2 | Two LLM stages stated and budgeted; one provider; `stop_container` opt-in; terminal bidi/markup safety; `incidents` and schema versioning | Smaller correctness and safety items |
| Rev 2 | 6-week default, 10 functional scenarios, 2 demo failure modes | 48 hours was unrealistic |