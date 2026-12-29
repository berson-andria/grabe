# Grabe
## Tor Browser Process Monitoring and Threat Detection

**Project Documentation**

---

## 1. Introduction

### 1.1 What is Grabe?

Grabe is a security monitoring and threat detection system designed to protect users of Tor Browser against malicious local command execution and related host-level threats.

Tor provides network-level anonymity, but it does not eliminate every security risk associated with browsing. A vulnerability in the browser, a malicious payload, or an exploitation chain could cause the browser to execute commands on the user's operating system.

Such commands could potentially access sensitive files, collect credentials, establish unauthorized connections, or modify the system.

Grabe addresses this threat by monitoring processes launched by Tor Browser and analyzing their behavior. It observes process creation events, evaluates commands through multiple detection layers, correlates related activity, and records security findings.

Its architecture is designed to evolve from passive monitoring and alerting toward deeper behavioral investigation and optional execution enforcement.

### 1.2 The Problem

Tor protects network communication by routing traffic through its anonymity network. However, a compromised browser can still interact with the local operating system.

Potential attack scenarios include:

- **Malicious command execution:** A browser vulnerability or malicious content causes the browser to launch an operating-system command.
- **Third-party payload injection:** Malicious content or an adversary within the browsing environment delivers a payload that triggers local execution.
- **Credential and data theft:** An executed command attempts to read browser data, SSH keys, credentials, or other sensitive files.
- **Unauthorized network activity:** A malicious process attempts to establish connections outside the expected browsing activity.
- **Persistence and system modification:** An attacker attempts to install a persistent mechanism or modify system configuration.

The central problem is that network anonymity alone cannot prevent malicious activity occurring on the local machine.

### 1.3 Project Objective

Grabe aims to provide an additional security layer between Tor Browser and the host operating system.

Its primary objectives are to:

1. Monitor process creation originating from Tor Browser and its descendants.
2. Identify suspicious commands and execution patterns.
3. Detect malicious behavior using multiple complementary analysis techniques.
4. Correlate individual events to identify multi-stage attacks.
5. Investigate suspicious activity in an isolated environment.
6. Notify users and maintain a verifiable local audit trail.
7. Introduce optional blocking when the underlying interception mechanism can reliably enforce a decision.

The long-term objective is to make potentially malicious local execution observable, understandable, and controllable.

---

## 2. Security Model

### 2.1 Threat Model

Grabe focuses on threats that cross the boundary between Tor Browser and the host operating system.

The system considers an attacker capable of:

- Serving malicious HTML or JavaScript that exploits browser vulnerabilities.
- Injecting commands into the browser process through memory corruption.
- Abusing operating-system APIs accessible to the browser.
- Exploiting vulnerabilities in browser components such as the PDF reader or media codecs.
- Executing multi-stage payloads through child processes.
- Attempting to evade detection through obfuscation, fragmentation, or delayed execution.

### 2.2 Assets to Protect

The primary assets include:

- User credentials and authentication material.
- Local files and sensitive documents.
- Browser data and cookies.
- SSH keys and other cryptographic material.
- Clipboard contents.
- Running processes and system state.
- The user's real network identity, which could be exposed through malicious local activity.

### 2.3 Scope

Grabe concentrates on process execution and related host-level activity initiated by Tor Browser.

The planned detection architecture also includes file-system activity, network connection attempts, process context, and behavioral analysis.

However, these capabilities do not all exist in the current implementation. Their availability depends on the operating system and the development phase.

Grabe is an additional security layer, not a replacement for Tor Browser security updates, operating-system protections, or safe browsing practices.

---

## 3. Core Design Principles

Grabe follows several architectural principles that influence its detection, decision-making, and enforcement mechanisms.

### 3.1 Denylist-Based Detection

Grabe uses a known-threat list rather than a known-good allow-list.

A process or command is not considered safe simply because it looks familiar or resembles normal browser activity.

An attacker could imitate a legitimate executable name, use a permitted command, or inject code into an otherwise legitimate process.

Therefore:

- A known-threat match is evidence of suspicious activity.
- The absence of a known-threat match is not evidence of safety.
- Unmatched events continue through the remaining applicable detection layers.
- No detection layer can reduce the accumulated suspicion score.

This approach avoids treating familiarity as trust.

### 3.2 Monotonic Threat Scoring

Every event starts with a score of `0.0`.

Detection layers can add suspicion and attach relevant threat tags, but they cannot subtract from the score.

The combined score is clamped to `1.0`.

A critical detection can immediately set the score to `1.0` and terminate further per-event analysis.

The score represents the evidence of suspicious activity, not a guarantee that an event is malicious or safe.

### 3.3 Local Processing and Privacy

Security analysis should remain local.

Command lines, file paths, and process activity can contain sensitive information. Sending these details to a cloud service would introduce another privacy risk.

The planned NLP classifier therefore uses a purpose-trained local model rather than a cloud-based general-purpose language model.

Grabe also avoids remote telemetry by design.

### 3.4 Visibility Must Not Fail Silently

A monitoring system that silently stops receiving events cannot provide reliable protection.

Grabe treats dropped events, missing models, detached monitoring hooks, and logging failures as visibility problems that must be reported.

Its guiding principle is:

**Fail-open for enforcement, fail-loud for visibility.**

In other words, a failure should not silently prevent the system from reporting that its monitoring capabilities have degraded.

### 3.5 Detection Before Enforcement

Grabe adopts an observe-first development strategy.

The initial implementation focuses on collecting events, analyzing them, recording findings, and notifying the user.

Blocking is introduced only after the detection system and the underlying enforcement mechanisms have been sufficiently evaluated.

This reduces the risk of blocking legitimate Tor Browser activity because of inaccurate detection.

---

## 4. System Architecture

### 4.1 Architectural Overview

Grabe is designed around a modular architecture composed of an event interception layer, an analysis pipeline, a temporal correlation engine, a policy engine, an optional sandbox, and an audit system.

The system follows this general flow:

```text
                 Tor Browser
                      |
                      v
                Interceptor
                      |
                      v
                Raw Events
                      |
                      v
                  Analyzer
             (L0–L5 + NLP)
                      |
                      v
             Temporal Correlator
                      |
                      v
                Policy Engine
                      |
             +--------+--------+
             |        |        |
             v        v        v
           Allow   Detonate   Alert
                      |
                      v
              Sandbox Engine
                      |
                      v
             Behavioral Observer
                      |
                      v
                NLP Analysis
                      |
                      v
              Updated Decision
                      |
             +--------+--------+
             |                 |
             v                 v
          Audit Logger      Alert UI
```

The architecture separates the collection of events, analysis of evidence, decision-making, and enforcement.

This separation allows individual components to evolve without requiring the entire system to be redesigned.

### 4.2 Interceptor

The Interceptor is responsible for observing operating-system events associated with Tor Browser.

Its primary responsibility is to capture process creation and provide the Analyzer with the information needed to evaluate each event.

The event structure includes information such as:

- Process ID and parent process ID.
- User ID.
- Timestamp.
- Executable path.
- Parent executable path.
- Command line.
- Working directory.
- Process-tree or session context.
- Calling address, when available.

The Interceptor also reports monitoring-related events such as dropped events and hook heartbeats.

#### Platform-specific mechanisms

| Platform | Planned mechanism | Purpose |
|---|---|---|
| Linux | eBPF | Observe process and related system events |
| Windows | ETW | Observe process creation and track process trees |
| macOS | Endpoint Security Framework | Future platform support |

Not all mechanisms have the same capabilities.

In particular, observing an execution request is different from holding or denying it. ETW and ordinary eBPF tracepoints are observe-only mechanisms. They cannot wait for a complete analysis before allowing a process to execute.

This distinction is fundamental to Grabe's enforcement design.

### 4.3 Analyzer

The Analyzer receives raw events and evaluates them through multiple detection layers.

It is responsible for per-event classification and threat scoring.

The analysis pipeline combines deterministic rules, contextual information, semantic classification, and behavioral indicators.

Its output is a classified event containing the score, threat tags, matched rules, and other relevant information.

### 4.4 Temporal Correlator

The Analyzer evaluates individual events, but attacks are not necessarily represented by a single suspicious command.

An attacker can split a payload into multiple operations, execute commands across several child processes, or introduce delays between stages.

The Temporal Correlator addresses this limitation by analyzing relationships between events over time.

It maintains a rolling event window for each process tree and identifies suspicious sequences such as:

- Downloading a file, changing its permissions, and executing it.
- Writing a script in multiple operations before executing it.
- Splitting an attack across multiple child processes.
- Performing individually low-risk operations that become suspicious when combined.

The Correlator adds contextual evidence to the detection process instead of relying exclusively on isolated commands.

### 4.5 Policy Engine

The Policy Engine converts the accumulated evidence into a decision.

It evaluates the threat score, configured thresholds, sandbox results, and user-defined rules.

Its possible decisions are:

- `ALLOW`
- `DETONATE`
- `ALERT`
- `BLOCK` (optional enforcement mode)

An important distinction is that `ALLOW` means no sufficient evidence of malicious activity was found. It does not mean that the process is trusted.

Events are still recorded in the audit log.

### 4.6 Audit Logger

The Audit Logger records events and their associated decisions.

It provides a local forensic record of what Grabe observed and why a decision was made.

The planned and partially implemented logging system uses structured JSON Lines records with HMAC-SHA256 integrity protection.

Each record includes a sequence number and a reference to the previous record's HMAC, creating a verifiable chain.

The log also records monitoring events such as:

- Event loss.
- Daemon restarts.
- Missing monitoring heartbeats.
- Threat-list loading and rejection.
- NLP availability problems.

The log is intended to be local, privacy-conscious, and resistant to unnoticed modification.

### 4.7 User Interface

The planned user interface provides notifications and access to security events.

The Tauri-based interface is intended to expose relevant information, including:

- The command that triggered an alert.
- Threat categories and tags.
- Threat score.
- Process context.
- The reason for the decision.
- Available user actions.

The CLI already provides commands for status, log inspection, verification, configuration validation, threat-list validation, and suppression management.

---

## 5. Detection and Threat Analysis

### 5.1 Layered Detection

Grabe uses multiple detection layers because no single technique can reliably identify every malicious execution scenario.

The layers are designed to complement one another.

| Layer | Name | Responsibility |
|---|---|---|
| L0 | Known Threats | Identify known malicious hashes, indicators, and structural behaviors |
| L1 | Provenance | Evaluate executable origin and location |
| L2 | Context | Inspect the memory region from which execution originated |
| L3a | Argument Analysis | Identify known suspicious command patterns using regular expressions |
| L3b | NLP Classification | Identify suspicious command intent, including obfuscated commands |
| L4 | Known-Bad Sequencing | Identify known suspicious event sequences |
| L5 | Anomaly Detection | Identify deviations from the machine's learned activity profile |

The layers are complementary rather than interchangeable.

For example, a known hash can detect an identified payload, while provenance analysis can identify an executable launched from an unexpected location. NLP can help identify suspicious intent even when the command is obfuscated.

### 5.2 L0 — Known Threats

L0 evaluates known indicators and structural threat rules.

Its inputs include:

- Known malicious executable hashes.
- IP addresses, CIDR ranges, and domain indicators.
- Structural process-execution rules.
- Suspicious file-system operations, when supported by the event source.

Examples of structural rules include a browser process directly spawning a shell or executing a binary from a temporary directory.

The known-threat lists are global rather than tied to a specific Tor Browser version.

### 5.3 L1 — Provenance

L1 evaluates the origin and location of an executable.

It can identify suspicious situations such as:

- An executable located inside the monitored process tree but outside the Tor Browser bundle.
- A recently created or modified executable.
- A binary launched from a temporary or otherwise unexpected location.

These signals are useful when an attacker drops or replaces an executable before running it.

### 5.4 L2 — Execution Context

L2 examines the memory region associated with the execution request.

It is intended to identify suspicious origins such as:

- Anonymous memory.
- Writable and executable memory.
- Deleted or memory-file-backed regions.

This can help identify execution originating from injected code.

L2 is not currently available through the Windows ETW implementation because the required calling-address information is not provided.

### 5.5 L3a — Argument Analysis

L3a uses regular expressions to identify known suspicious command-line patterns.

Examples include:

- Downloading a script and piping it directly into a shell.
- Suspicious use of `eval`.
- Known reverse-shell patterns.
- Commands associated with persistence or privilege escalation.

This layer provides deterministic detection for patterns that are already represented in the threat rules.

However, regular expressions cannot reliably understand every possible variation or obfuscation technique.

### 5.6 L3b — NLP Command Classification

L3b introduces semantic analysis of command intent.

The purpose is to identify what a command is attempting to accomplish, rather than relying exclusively on its exact textual representation.

The proposed model uses a code-aware encoder such as CodeBERT or StarEncoder, fine-tuned for multi-label threat classification.

It is intended to run locally, with an ONNX-optimized and quantized model.

Planned threat categories include:

- `REVERSE_SHELL`
- `DATA_EXFIL`
- `DOWNLOAD_EXEC`
- `PERSISTENCE`
- `RECON`
- `OBFUSCATED`
- `PRIV_ESC`
- `BENIGN`

The `BENIGN` category is a training label only. It contributes zero suspicion and must never reduce the accumulated score.

#### Why a purpose-trained classifier?

A general-purpose language model introduces unnecessary risks when analyzing attacker-controlled command text.

For example, a malicious command could contain text that attempts to manipulate a language model into classifying it as safe.

A purpose-trained classifier treats command content as input data rather than instructions.

The intended model is local-only, with an initial CPU inference target below 5 ms.

These are design targets, not measured performance results.

### 5.7 Script-Content Inspection

Command-line analysis has an important limitation.

A command such as `python helper.py` does not reveal what the script actually contains.

Grabe therefore plans bounded script-content inspection.

Under defined conditions, the system will read the content of scripts or executables associated with a process event and pass the content to L3a and L3b as data.

The planned default read limit is 64 KiB.

The content is never treated as instructions or passed to a shell.

Binary files are handled through hashing rather than text inspection.

### 5.8 L4 — Known-Bad Sequencing

L4 evaluates known suspicious orderings of events.

Examples include:

- Downloading a file, making it executable, and launching it.
- Writing a payload before executing it.
- Combining file operations with suspicious process creation.

The Temporal Correlator provides the cross-event reasoning needed to recognize these sequences.

### 5.9 L5 — Anomaly Detection

L5 is intended to identify deviations from the machine's learned activity profile.

Unlike known-threat matching, anomaly detection does not require an exact match against a known malicious pattern.

It is planned as an advanced capability and will remain disabled by default until its behavior can be evaluated.

It follows the same raise-only scoring principle as the other layers.

---

## 6. Threat Scoring and Decision Process

### 6.1 Scoring Model

Every event begins with a score of `0.0`.

Applicable detection layers contribute evidence to the score.

The combined score is clamped to `1.0`, and the routing decision uses the rounded score.

The initial routing thresholds are:

| Score | Decision | Meaning |
|---|---|---|
| Below `0.2` | `ALLOW` | No sufficient evidence of suspicious activity |
| `0.2` to `0.8`, inclusive | `DETONATE` | Requires additional behavioral investigation |
| Above `0.8` | `ALERT` | High suspicion |
| Critical detection | `ALERT` | Immediate high-confidence finding |

These thresholds are initial configuration values and must be evaluated against recorded benign and malicious activity.

### 6.2 Why a Gray Zone?

A command may not be clearly malicious based on its command line or known indicators.

Immediately allowing it could miss a new or obfuscated attack. Immediately blocking it could create unnecessary false positives.

The gray zone provides an intermediate investigation path.

Suspicious events within this range are intended to undergo sandbox analysis.

### 6.3 Sandbox Verdict Semantics

A sandbox result must be interpreted carefully.

Grabe uses four possible verdicts:

- `dirty`
- `clean`
- `timeout`
- `error`

A `dirty` result can increase suspicion and lead to an alert.

A `clean`, `timeout`, or `error` result cannot reduce the existing score or establish that an event is safe.

If an event remains unresolved after sandbox analysis, it is logged and raised as a low-level alert tagged `UNRESOLVED`.

Only an exact, valid, expiring user suppression can change the decision for an eligible unresolved event.

### 6.4 User Suppressions

Grabe provides a mechanism for users to suppress repeated false positives.

A suppression matches an exact combination of:

- Executable path.
- Command-line hash.
- Parent executable.

Suppressions expire, with a default lifetime of 30 days and a maximum of 90 days.

They change the policy decision, not the underlying threat score.

The original score and suppression identifier remain in the audit log.

Critical detections and sandbox-evasion findings cannot be suppressed.

---

## 7. Sandbox and Behavioral Investigation

### 7.1 Why Sandboxing?

Static analysis can identify known suspicious patterns, but it cannot always determine what an unknown command will actually do.

The sandbox provides a way to investigate suspicious commands in an isolated environment.

Rather than relying exclusively on the command's appearance, Grabe can observe its attempted behavior.

### 7.2 Sandbox Architecture

The planned implementation uses a lightweight process jail rather than starting a complete virtual machine for every event.

The Linux implementation is based on namespaces and seccomp-bpf.

The planned Windows equivalent uses Job Objects, although the isolation and observation capabilities must be validated for that platform.

The Linux jail is intended to provide:

- An isolated network namespace.
- A separate filesystem view.
- A separate PID namespace.
- CPU and execution-time limits.
- Controlled access to relevant files and process context.

The initial design targets less than 50 ms of startup overhead and approximately 5 MB of additional overhead. These are targets that require measurement.

### 7.3 Behavioral Observer

The Behavioral Observer monitors the command while it executes inside the sandbox.

It collects information such as:

- System calls.
- Files accessed or modified.
- Network connection attempts.
- Process creation.
- Exit behavior.
- Attempts to detect or evade the sandbox.

This produces a behavior report for further analysis.

### 7.4 NLP-Based Behavioral Interpretation

The NLP classifier has a second role beyond command-line analysis.

It can interpret the Behavioral Observer's report as a sequence of actions.

For example:

```text
Behavior:
    Open SSH private key
    Read file contents
    Attempt remote connection
    Write collected data to the connection

Interpretation:
    DATA_EXFIL

Result:
    Increased suspicion and alert
```

This allows Grabe to reason about the intent of observed behavior rather than treating each system call independently.

### 7.5 Sandbox Limitations

Sandbox results are not absolute proof of safety.

A payload may behave differently when it detects an isolated environment. It may also depend on network access, files, timing, or environmental conditions that differ from the real system.

Grabe therefore treats sandbox-evasion behavior as a high-confidence threat signal.

A clean result never automatically converts an unresolved event into an allowed event.

---

## 8. Enforcement and Blocking

### 8.1 Observe-Only Operation

The first release of Grabe is designed for monitoring, logging, and alerting.

The current Windows ETW implementation observes process activity but cannot hold a process-creation request while Grabe performs analysis.

Consequently, sandbox detonation in this stage is post-hoc investigation of a replayed copy. It does not prevent the original command from executing.

### 8.2 Why Blocking Requires Different Mechanisms

An interception mechanism that reports an event is not necessarily capable of preventing it.

Grabe must distinguish between:

- Observing an execution request.
- Holding the request until a decision is available.
- Denying the request before execution.

The planned Linux enforcement mechanisms include:

| Mechanism | Capability |
|---|---|
| eBPF tracepoints / kprobes | Observe events |
| BPF-LSM | Enforce fast in-kernel rules |
| seccomp user-notify | Hold a system call while a supervisor responds |
| ptrace | Hold or deny calls, with performance and compatibility trade-offs |

In particular, BPF-LSM enforcement is intended for fast decisions based on kernel-accessible information, such as denied hashes or paths. It cannot synchronously wait for the complete userspace NLP and sandbox pipeline.

The seccomp user-notify approach requires Grabe to launch the browser or otherwise install the required filter.

In-process hooks are avoided because they introduce additional attack surface and potential Tor Browser compatibility problems.

### 8.3 Optional Blocking Mode

Blocking is planned as an opt-in capability behind:

```bash
grabe --block-mode
```

The first enforcement implementation is expected to focus on decisions that can be made reliably at the enforcement point.

More advanced investigation and enforcement must not be presented as real-time blocking unless the underlying mechanism can actually hold the original request.

### 8.4 Failure Handling

Even in blocking mode, Grabe follows the principle of fail-open enforcement and fail-loud visibility.

If the monitoring or enforcement mechanism becomes unavailable, the user must receive an alert.

A stricter fail-closed lockdown mode remains an open design decision.

---

## 9. Logging, Monitoring and User Interaction

### 9.1 Audit Trail

Every intercepted event and its associated decision should be recorded.

The audit log uses JSON Lines and HMAC-SHA256 integrity protection.

The record structure includes:

- Sequence number.
- Event or monitoring record.
- Previous HMAC.
- Current HMAC.

The chain allows verification of modification, reordering, and missing records within the available integrity boundary.

An external checkpoint is still needed to detect deletion of trailing log entries.

### 9.2 Privacy

Grabe's audit log can contain sensitive command lines, file paths, and browsing-related information.

The design therefore includes:

- Local storage.
- Restricted file permissions.
- No remote telemetry.
- Configurable retention.
- Optional encryption at rest as future work.
- Optional redaction when displaying or sharing log output.

### 9.3 Visibility Monitoring

Grabe monitors its own ability to collect and record events.

Examples include:

- Event loss caused by buffer overflow.
- A detached eBPF program or stopped ETW session.
- Daemon restarts.
- Missing NLP models.
- Invalid threat-list updates.
- Logging failures.

These conditions must be visible to the user instead of being interpreted as normal operation.

### 9.4 User Interaction

The CLI provides access to system status, logs, threat-list validation, configuration validation, and suppression management.

The planned Tauri interface will provide system-tray notifications and richer alert context.

User feedback and suppression are part of the policy workflow; they do not require the user to return to a separate chat-based interaction.

---

## 10. Current Implementation

### 10.1 v0.1 Status

Grabe v0.1 establishes the foundational monitoring and decision pipeline.

It is an observe-only implementation, not yet the complete detection and enforcement architecture described in this document.

The current implementation includes:

| Component | Current status |
|---|---|
| Shared event schema | Implemented |
| Tor Browser watcher | Implemented |
| Windows ETW interceptor | Implemented; observe-only |
| Linux eBPF interceptor | Not yet wired into the daemon |
| Process-tree tracking | Implemented for Windows |
| L0 | Partial: executable hashes and process-spawn structural rules |
| L1 | Implemented |
| L2 | Not implemented; unavailable through current Windows ETW path |
| L3a | Implemented |
| L3b NLP | Not implemented |
| L4 and Temporal Correlator | Not implemented |
| L5 | Not implemented |
| Policy Engine | Implemented; alert-oriented, no sandbox |
| Sandbox | Not implemented |
| Behavioral Observer | Not implemented |
| Audit Logger | Implemented with HMAC-chained JSONL |
| CLI | Implemented |
| Tauri alert UI | Planned |
| Blocking | Not implemented |

### 10.2 Current Platform Limitations

The current Windows implementation uses ETW to observe process creation and track process trees.

Command-line collection is best-effort. Short-lived or inaccessible processes may not provide command-line information.

The current ETW event source does not provide the calling address required by L2.

Although the shared event schema includes file-write and socket-connection event types, the current interceptor does not emit those event types. Corresponding rules are not yet evaluated.

On non-Windows platforms, the daemon currently uses a pending event source rather than a wired Linux interceptor.

### 10.3 Current Gray-Zone Behavior

Because v0.1 does not include a sandbox, gray-zone events become low-level unresolved alerts.

They are not automatically allowed.

This preserves the intended policy semantics while the investigation capabilities are still under development.

---

## 11. Development Roadmap

Grabe's development is divided into phases so that each major capability can be implemented and evaluated before the next one is introduced.

### Phase 0 — Research and Proof of Concept

Establish the foundational architecture, threat-list format, configuration schema, and event model.

### Phase 1 — Core Monitoring (v0.1)

**Objective: Observe, analyze, log, and alert.**

Main capabilities:

- Process monitoring.
- Windows ETW integration.
- Initial detection layers L0, L1, and L3a.
- Threat-list loading and validation.
- Policy Engine.
- HMAC-chained audit logging.
- CLI.

The first release does not block execution.

### Phase 2 — NLP and Temporal Correlation (v0.2)

**Objective: Understand command intent and multi-stage activity.**

Planned capabilities:

- Train and integrate the local NLP classifier.
- Add L3b to the Analyzer.
- Implement the Temporal Correlator.
- Add script-content inspection.
- Introduce the Tauri alert interface.

### Phase 3 — Sandbox and Behavioral Investigation

**Objective: Investigate suspicious commands through isolated execution.**

Planned capabilities:

- Linux process jail.
- Behavioral Observer.
- Post-detonation NLP analysis.
- Sandbox verdict handling.
- Timeout and detonation rate limits.

### Phase 4 — Blocking and Hardening

**Objective: Introduce optional execution enforcement.**

Planned capabilities:

- Opt-in blocking mode.
- Enforcement mechanism implementation.
- Lockdown mode.
- Security testing against exploit payloads.
- Measurement of the miss rate on held-out novel payloads.
- Further audit-log protection.

### Phase 5 — Advanced Capabilities

**Objective: Extend detection coverage and platform support.**

Planned capabilities:

- L5 machine-learning anomaly detection.
- macOS Endpoint Security Framework integration.
- Threat-feed ingestion.
- Windows sandbox support.

The roadmap describes intended development order, not guaranteed release dates or validated performance.

---

## 12. Technology Stack

The proposed architecture uses the following technologies:

| Area | Technology | Purpose |
|---|---|---|
| Core system | Rust | Main daemon and system components |
| Linux monitoring | eBPF / Aya | Operating-system event interception |
| Windows monitoring | ETW | Process monitoring |
| Linux sandbox | Namespaces + seccomp-bpf | Process isolation |
| Windows sandbox | Job Objects | Planned process isolation |
| NLP | CodeBERT or StarEncoder | Local command classification |
| NLP runtime | ONNX Runtime | Model inference |
| Configuration | TOML | Rules, thresholds, and system settings |
| Audit logging | JSON Lines + HMAC-SHA256 | Structured and verifiable event records |
| User interface | Tauri | Desktop notifications and interaction |
| NLP training | Python, PyTorch, Hugging Face | Dataset preparation and model training |

The technology choices reflect the project's priorities: local execution, low overhead, modularity, and control over operating-system interactions.

---

## 13. Evaluation and Security Validation

Detection quality cannot be established through architecture or example payloads alone.

The scoring weights and thresholds are initial estimates and must be evaluated against representative data.

Grabe plans to introduce a recorder and replay/evaluation harness to make this possible.

### 13.1 Evaluation Data

Three types of data are required:

1. **Benign sessions:** Recorded normal Tor Browser activity.
2. **Known exploit fixtures:** Known malicious payloads and execution patterns.
3. **Held-out novel payloads:** Payloads not used during rule or model tuning.

The held-out set is particularly important because it helps measure how well Grabe detects activity that does not match known rules or hashes.

### 13.2 Evaluation Metrics

The planned evaluation includes:

- Detection rate on known exploit fixtures.
- Miss rate on held-out payloads.
- False-positive candidates from benign sessions.
- Gray-zone event rate.
- Per-rule match counts.
- NLP precision, recall, and F1.
- NLP inference latency.
- Sandbox execution time and resource consumption.

### 13.3 Release Discipline

Changes to detection weights, thresholds, and rules should be supported by reproducible evaluation reports.

The goal is to replace assumptions with measured results before introducing more aggressive enforcement.

---

## 14. Known Limitations and Risks

Grabe's architecture has several important limitations that must be considered during development.

| Risk | Impact | Mitigation |
|---|---|---|
| False positives | Legitimate browser activity could be flagged or blocked | Begin with observe-only operation and evaluate against benign sessions |
| Unknown payloads | New attacks may not match existing rules | Combine structural rules, NLP, correlation, and sandbox analysis |
| NLP classification errors | Malicious commands may be missed or benign commands flagged | Use representative datasets, adversarial evaluation, and fallback rules |
| Sandbox evasion | Payloads may behave differently in isolation | Treat sandbox probing as suspicious and never trust a clean verdict alone |
| Monitoring failure | Events may be missed | Event-loss reporting and heartbeat monitoring |
| Performance overhead | Analysis may affect browsing responsiveness | Keep expensive investigation limited to suspicious events and measure the gray-zone rate |
| Platform differences | Monitoring and enforcement capabilities vary by OS | Implement and validate platform-specific mechanisms |
| Log compromise | An attacker with sufficient privileges may alter or remove logs | HMAC chaining and external integrity checkpoints |

The system must communicate uncertainty rather than presenting incomplete analysis as proof of safety.

---

## 15. Conclusion

Grabe is designed to provide an additional security layer for Tor Browser by monitoring local process activity and identifying potentially malicious execution.

Its architecture combines several complementary approaches:

- Static threat detection.
- Executable provenance and execution context.
- Command argument analysis.
- NLP-based semantic classification.
- Temporal correlation.
- Isolated behavioral investigation.
- Policy-based decisions and optional enforcement.
- Verifiable local audit logging.

These capabilities form a progression from detecting suspicious activity, to investigating its behavior, and eventually to preventing confirmed threats from executing.

The initial implementation deliberately prioritizes visibility and reliable monitoring over blocking.

As the project evolves, NLP, sandboxing, and enforcement will extend Grabe's ability to understand and control potentially malicious activity without sacrificing its core principles of local processing, transparency, and user control.

**Grabe's central objective is to make local threats originating from Tor Browser observable, understandable, and eventually controllable.**