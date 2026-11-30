# AEGIS Methodology & Engineering Architecture

## 1. Executive Summary & Research Question

Modern Security Operations Centers (SOCs) face an existential scalability bottleneck: **alert fatigue driven by disjointed, high-volume telemetry**. Traditional SIEM alerting produces isolated alerts for each atomic technique detection. When an adversary executes an attack chain—such as Initial Access via an HTA LOLBin, PowerShell execution, LSASS memory dumping, and subsequent SMB lateral movement—the SOC receives dozens of distinct alerts scattered across multiple systems, users, and timestamps.

**Core Research Question:**
> *Can automated entity resolution and graph-based temporal linking of behavioral Sigma detections reduce raw alert volume by >70% while accelerating root-cause discovery and blast-radius assessment without requiring an external SIEM backend?*

AEGIS answers this question affirmatively. By pairing **behavioral Sigma detection rules** (Direction 1) with **in-memory entity-graph incident correlation** (Direction 3), AEGIS converts noisy, disparate log events into unified, causal kill-chain incidents with automated triage scoring and interactive attack-graph visualizations.

---

## 2. System Architecture

```
                   ┌──────────────────────────────────────┐
                   │          TELEMETRY INGEST            │
                   │ Sysmon, Security EVTX, PowerShell,   │
                   │ Zeek Conn/DNS, Auditd                │
                   └──────────────────┬───────────────────┘
                                      │
                                      ▼
                   ┌──────────────────────────────────────┐
                   │      SIGMA DETECTION ENGINE          │
                   │ - 13 Production Sigma Rules          │
                   │ - pySigma Sysmon -> ECS Pipeline     │
                   │ - Native AST Lucene / ES Compiler    │
                   └──────────────────┬───────────────────┘
                                      │ Raw Alert Stream
                                      ▼
 ┌───────────────────────────────────────────────────────────────────────┐
 │                       AEGIS CORRELATION ENGINE                        │
 │                                                                       │
 │  1. Entity Resolution:                                                │
 │     Host, User, Process, Logon Session, IP Entities                   │
 │     Composite keys: {hostname}|{ProcessGuid}, {hostname}|{LogonId}    │
 │     Canonical user normalization: DOMAIN\user <-> user@domain.com     │
 │                                                                       │
 │  2. Semantic Linking:                                                 │
 │     - Process Lineage: parent_process_guid <-> process_guid (95% conf)│
 │     - Session Continuity: Same Logon ID on Host (90% conf)            │
 │     - Lateral Movement: Network connect A->B + Logon on B (75% conf)  │
 │     - User Activity: Shared account across hosts (60% conf)           │
 │                                                                       │
 │  3. Temporal Windowing (Union-Find):                                  │
 │     - Sliding window: 30 minutes default                              │
 │     - Silence gap timeout: 10 minutes default                         │
 │                                                                       │
 │  4. Multi-Factor Risk Scoring:                                        │
 │     - Kill-Chain Progress (30%) + Technique Diversity (25%)          │
 │     - Privilege Escalation (25%) + Asset Criticality (20%)            │
 └──────────────────┬─────────────────────────────────┬──────────────────┘
                    │                                 │
                    ▼                                 ▼
   ┌────────────────────────────────┐ ┌────────────────────────────────┐
   │    INTERACTIVE ATTACK GRAPH    │ │     CONTAINMENT PLAYBOOKS      │
   │ - Cytoscape.js HTML Report     │ │ - Credential Theft Playbook    │
   │ - Chronological Alert Timeline │ │ - Lateral Movement Playbook    │
   │ - Blast Radius Metrics         │ │ - Malware Execution Playbook   │
   │ - Self-Contained, Zero-Server  │ │ - Active Directory Abuse       │
   └────────────────────────────────┘ └────────────────────────────────┘
```

---

## 3. Telemetry Foundation & Log Source Selection

AEGIS enforces strict log source validation to guarantee detection coverage without overwhelming log storage:

| Telemetry Source | Primary Event IDs | Detection Capability |
|------------------|-------------------|----------------------|
| **Microsoft Sysmon** | Event ID 1 (Process Create) | PPID Spoofing, LOLBins (`mshta`, `certutil`, `rundll32`), command-line flags |
| **Microsoft Sysmon** | Event ID 3 (Network Connect) | Ingress tool downloads from LOLBins, outbound C2 beacons |
| **Microsoft Sysmon** | Event ID 8 (CreateRemoteThread) | Cross-process code injection into `explorer.exe`, `svchost.exe` |
| **Microsoft Sysmon** | Event ID 10 (ProcessAccess) | LSASS memory handle access (`0x1010`, `0x1410`, `0x1FFFFF`), cross-process write access |
| **Microsoft Sysmon** | Event ID 25 (ProcessTampering) | Process hollowing, process herpaderping, PE unmapping |
| **Windows Security** | Event ID 4624 (Logon Type 3) | Network logons, remote service invocation, lateral movement |
| **Windows Security** | Event ID 4768 / 4769 | AS-REP Roasting (pre-auth 0), Kerberoasting (RC4 ticket 0x17) |
| **Windows Security** | Event ID 4886 / 4887 | AD CS certificate requests with Subject Alternative Name (SAN) abuse (ESC1) |
| **PowerShell Operational**| Event ID 4104 (ScriptBlock) | Obfuscated memory execution, reflection, IEX, download cradles |
| **Zeek Network Sensor**| `conn.log`, `dns.log` | L4 session tracking, lateral movement confirmation across subnets |

---

## 4. Entity Resolution & Stitching Edge Cases

Stitching alerts across disparate Windows endpoints introduces three significant real-world pitfalls:

1. **Process GUID Recycling Across Reboots:**
   Sysmon's `ProcessGuid` is constructed from machine boot time and process sequence numbers. However, across reboots, sequence numbers can repeat, and multi-tenant clones or snapshot restores can produce identical GUIDs across different machines.
   *Mitigation:* AEGIS creates a composite key: `"{hostname}|{process_guid}"`.
2. **Logon ID Non-Uniqueness:**
   Windows Security Logon IDs (LUIDs like `0x3E7` or `0x1A2B3C`) are only unique *within a single OS instance*. Two different workstations running simultaneously will have identical LUIDs for their local `SYSTEM` accounts.
   *Mitigation:* AEGIS scopes logon sessions globally: `"{hostname}|{logon_id}"`.
3. **Identity Representation Variance:**
   Active Directory authentications oscillate between Downlevel Logon Names (`CORP\jdoe`) and User Principal Names (`jdoe@corp.local`).
   *Mitigation:* The `EntityResolver` normalizes both variants into lowercase canonical `domain\samaccountname`. Computer accounts ending with `$` are categorized with `is_machine_account=True` to prevent false grouping with human interactive logins.

---

## 5. Evaluation

### Labeled replay

The versioned [alert fixture](../tests/fixtures/benchmark/v1/alerts.json) contains eight synthetic records. Separate [ground truth](../tests/fixtures/benchmark/v1/truth.json) assigns every record to one investigation or maintenance job and labels five expected evidence pairs. A relay observation belongs to the first investigation according to the scenario author, but its telemetry lacks the identifiers needed to establish that association. Only the evaluator reads the labels.

The evaluator runs the production resolver, linker and clusterer. It scores incident membership on unordered alert pairs. A false merge places alerts from different labeled groups together. A false split separates two records from the same labeled group. It also compares the alert pairs named in the linker's evidence records against the adjudicated evidence pairs. Precision is the fraction of predicted pairs that match. Recall is the fraction of expected pairs recovered. These metrics evaluate association, independent of edge direction.

The comparison baseline links every pair within the same configured time window. It builds temporal components and splits them at the configured inactivity gap. The two legacy replays report record-to-incident compression from the production engine. Their records are ingested as alerts, and the ratio measures queue size. Detection accuracy and analyst triage time require separate evaluation.

### Reproduction

From an installed repository checkout, run:

```sh
python -m aegis.eval.benchmark
python -m aegis.eval.benchmark --format markdown --output docs/benchmark.md
python -m aegis.eval.benchmark --dense 5000
```

The JSON result includes the input checksum (UTF-8 with LF line endings), fixture version, window and inactivity settings. The [generated table](benchmark.md) is checked against the evaluator in the test suite. The sample is a regression scenario; deployment accuracy requires broader, independently labeled records.

The dense-session run measures one prebuilt host-to-session edge during clustering. Its timer and Python allocation tracer exclude graph construction, upstream linking and process startup. On an edge with 5,000 alert IDs there are 12,497,500 possible pairs. Sorting by time and checking 4,999 adjacent pairs preserves the same connected components. A gap longer than the window excludes every pair that crosses it. Elapsed time and peak allocated bytes are reported per run.

### Detection rule fixtures
Evaluated against lightly modified attack permutations to ensure rules do not rely on fragile single indicators:
- **Renamed Binaries:** `certutil.exe` renamed to arbitrary names; rule continues firing on command-line switches (`-urlcache`, `-split`, `-decode`).
- **Access Mask Variations:** LSASS rule captures 4 distinct GrantedAccess masks (`0x1010`, `0x1410`, `0x1438`, `0x1FFFFF`).
- **Script Protocol Variants:** MSHTA rule covers `javascript:`, `vbscript:`, `about:`, `http://`, and `https://` protocols.
- **Cross-Process Rights:** Evaluated for both `PROCESS_VM_WRITE` (`0x0020`) and `PROCESS_ALL_ACCESS` (`0x1FFFFF`).

---

## 6. Blind Spots, Detection Limitations & Evading Countermeasures

Engineering credibility requires transparently documenting what the detection stack **cannot** see:

| Technique | Evasion Technique | Sysmon / EVTX Blind Spot | Compensating Telemetry |
|-----------|-------------------|--------------------------|------------------------|
| **PPID Spoofing** | Adversary calls `UpdateProcThreadAttribute` with `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` | Sysmon Event 1 only records the *claimed* parent process passed to `CreateProcess`. | Kernel ETW (`Microsoft-Windows-Kernel-Process`) records actual creator PID. |
| **Direct System Calls** | Adversary executes unhooked `NtOpenProcess` via assembly stubs (SysWhispers, Tartarus) | Userland API hooks in EDR DLLs are bypassed. Sysmon Event 10 kernel driver (`SysmonDrv.sys`) still captures the handle, but call stack will point outside `ntdll.dll`. | Call stack inspection inside Sysmon Event 10; kernel ETW threat intelligence provider. |
| **In-Memory Injection** | Process Doppelgänging / Module Overwriting | Sysmon Event 25 catches classic hollowing; module overwriting into legitimate DLL space may evade image base mismatch checks. | Memory scanners (e.g. Moneta, PE-Sieve) integrated via Velociraptor sweeps. |
