# Security policy

## Scope

DockMedic is a portfolio project for local Docker development hosts. It is **not**
a production safety product. It is designed around one assumption: **the LLM can be
fully compromised**. Safety therefore comes from code, not from prompt wording.

Out of scope: a malicious local user, a compromised Docker daemon, and semantic
harm from an allowed action on the correct container (which is why
`stop_container` is opt-in).

## Threat model and controls

| Threat | Control | Evidence |
| --- | --- | --- |
| Logs contain credentials or PII | Best-effort regex scrubbing plus control/bidi/ANSI sanitisation before the LLM sees evidence | `tests/security/test_scrubber_corpus.py`, `tests/test_sanitize.py` |
| LLM asks for another container or a shell command | Strict Pydantic schema (`extra="forbid"`), no target field in the action, deterministic policy allowlist, code-attached target | `tests/policy/test_malicious_plans.py` |
| Approval screen is spoofed by log text | Human sees the validated action object printed as plain text, never LLM prose or Rich markup | `approve_node` + `terminal_safe` |
| Approval is stale or reused | SHA-256 over canonical action + incident + container + `started_at` + policy version, with 15-minute TTL; re-approval binds to the re-inspected state | `tests/policy/test_approval.py`, `tests/test_resume.py` |
| Process dies mid-action | Fsync'd committed ledger record before Docker, state-guarded reconciliation and at-least-once execution of idempotent actions; declined or exhausted re-approval closes the intent as `abandoned` | `tests/store/test_crash_points.py`, `tests/test_resume.py` |

"Best-effort redaction" is deliberate wording: the labelled corpus gate proves the
known patterns are removed, not that every possible secret is caught.

## Reporting a vulnerability

Open a GitHub issue with a minimal reproduction. Do not include live credentials
or production logs. There is no bug-bounty programme; this is a portfolio project.

## Supply chain

Dependencies are locked in `uv.lock` with hashes and installed with `uv sync --locked`
in CI. Actions are pinned to full commit SHAs. No `litellm`: its PyPI package
shipped credential-stealing releases in March 2026 after a CI compromise. The only
LLM provider is the official Gemini package, behind `LLMClient`.
