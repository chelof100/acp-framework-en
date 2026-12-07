# ACP — Agent Control Protocol

> ⚠️ **Security notice:** the ACP reference server implementation (including the Docker image) is under security review. Do not use it in production until the review is complete and a validated version is published.
>
> **Do not expose this server on any network, including internal ones. Do not use any key published in this repository.**
>
> **Scope:** the code in `impl/` is a partial, experimental implementation. It is **not** conformant with any ACP conformance level. The HTTP server does not enforce the authentication and authorization requirements of ACP-API-1.0.
>
> **What this README describes is the design.** The experimental code does not provide all of it. In particular, the delegation library does not perform the verification the specification requires, including signature verification: do not use it to authorize actions.

**Admission control for agent actions.**

Before any agent mutates system state, ACP answers four questions: *Who is this agent? What are they authorized to do? Is this action policy-compliant? Can the outcome be traced to an accountable institution?*

`Cryptographic identity · Scoped capability tokens · Verifiable delegation chains · Execution proof`

## Official Website

https://agentcontrolprotocol.xyz

## Paper

**Agent Control Protocol: Admission Control for Agent Actions**
Marcelo Fernandez (TraslaIA), 2026

DOI: [10.5281/zenodo.19672575](https://doi.org/10.5281/zenodo.19672575) &nbsp;·&nbsp; arXiv: [2603.18829](https://arxiv.org/abs/2603.18829)

---

## Research Series

ACP is the published foundation of a ten-paper series on formal agent governance. Each paper addresses a distinct layer of the governance stack.

| Paper | Title | Repo | Status |
|---|---|---|---|
| **Paper 0** | Atomic Decision Boundaries | [decision-boundary-model](https://github.com/chelof100/decision-boundary-model) | [Zenodo](https://doi.org/10.5281/zenodo.19670649) · [arXiv:2604.17511](https://arxiv.org/abs/2604.17511) |
| **Paper 1** | Agent Control Protocol (ACP) — this repo | [acp-framework-en](https://github.com/chelof100/acp-framework-en) | [Zenodo](https://doi.org/10.5281/zenodo.19672575) · [arXiv:2603.18829](https://arxiv.org/abs/2603.18829) |
| **Paper 2** | From Admission to Invariants (IML) | [iml-benchmark](https://github.com/chelof100/iml-benchmark) | [Zenodo](https://doi.org/10.5281/zenodo.19672589) · [arXiv:2604.17517](https://arxiv.org/abs/2604.17517) |
| **Paper 3/4** | Irreducible Governance Structure | [governance-structure](https://github.com/chelof100/governance-structure) | [Zenodo](https://doi.org/10.5281/zenodo.19708496) · arXiv: on appeal |
| **Paper 5** | Reconstructive Authority Model (RAM) | [reconstructive-authority-model](https://github.com/chelof100/reconstructive-authority-model) | [Zenodo](https://doi.org/10.5281/zenodo.19669430) · [arXiv:2604.22898](https://arxiv.org/abs/2604.22898) |
| **Paper 6** | Operationalizing Reconstructive Authority | [operationalizing-ram](https://github.com/chelof100/operationalizing-ram) | [Zenodo](https://doi.org/10.5281/zenodo.19699460) · [arXiv:2605.23935](https://arxiv.org/abs/2605.23935) |
| **Paper 7** | Closing the Execution Gap (Empirical) | [agent-governance-applied](https://github.com/chelof100/agent-governance-applied) | [Zenodo](https://doi.org/10.5281/zenodo.19929771) · arXiv: on appeal |
| **Paper 8** | Identity-Bound Governance (APB) | [identity-bound-governance](https://github.com/chelof100/identity-bound-governance) | [Zenodo](https://doi.org/10.5281/zenodo.20157139) · arXiv: on appeal |
| **Paper 9** | MCP-Native Governance | [mcp-governed-agents](https://github.com/chelof100/mcp-governed-agents) | [Zenodo](https://doi.org/10.5281/zenodo.20162878) · arXiv: pending |
| **Paper 10** | Non-Blocking Governance | [non-blocking-governance](https://github.com/chelof100/non-blocking-governance) | [Zenodo](https://doi.org/10.5281/zenodo.20214654) · arXiv: pending |

**Series logic:** Paper 0 proves *when* admissibility can be guaranteed → Paper 1 (ACP) builds the protocol → Paper 2 detects drift invisible to enforcement → Paper 3/4 proves correct enforcement ≠ fair allocation and establishes the irreducibility of the four-layer architecture → Paper 5 (RAM) provides operational closure: when to execute under partial observability → Paper 6 operationalizes RAM as a runtime Recovery Loop → Paper 7 provides the first empirical validation of the full stack on real LangGraph agents → Paper 8 establishes identity-bound accountability for halted agents (Phase II: governance of governance) → Paper 9 deploys that governance transparently at the MCP protocol layer → Paper 10 makes it non-blocking via escrow-based asynchronous human oversight.

---

## Why ACP Exists

Autonomous agents are moving from experimentation into production. They already interact with APIs, enterprise systems, financial infrastructure, and other agents.

When one acts across organizations, several questions immediately arise:

- Who authorized the agent to act?
- What capabilities does the agent actually have?
- What policy allowed the action?
- What exactly was executed?
- Can that execution be verified later?
- Can the full interaction history be reconstructed?

Today, most systems cannot answer these questions reliably.

ACP introduces the infrastructure to answer all of them.

---

## ACP vs Related Protocols

Several initiatives address how autonomous agents interact with systems.
Most focus on **tool access or communication**.
ACP focuses on **authority, execution verification, and institutional accountability**.

| Protocol | Focus | Scope boundary |
|---|---|---|
| MCP (Model Context Protocol) | Tool access for LLMs | Authority verification, policy enforcement, execution auditability |
| A2A (Agent-to-Agent) | Agent communication patterns | Institutional trust, governance, accountability chain |
| OpenAI Agents SDK | Tool orchestration | Cross-organization authority, provenance, liability |
| Agent Client Protocol ¹ | Runtime client/agent integration | Governance, delegation chains, verifiable execution history |
| **ACP (Agent Control Protocol)** | **Governance & accountability infrastructure** | **—** |

ACP addresses a different layer: **who authorized the action, under what policy, and who is accountable for the outcome**.

### ACP vs Policy & Auth Systems

Engineers evaluating ACP often ask: "why not use OPA?" These systems are complementary, not competitive.

| System | What it does | What ACP adds |
|---|---|---|
| **OPA** (Open Policy Agent) | Evaluates policies from data and rules | Cryptographic agent identity + delegation chain + execution proof |
| **AWS IAM / Azure RBAC** | Static permission model for cloud resources | Dynamic agent-to-agent delegation with verifiable chain + ledger |
| **OAuth 2.0 + OIDC** | User and service authorization via tokens | Multi-hop agent delegation with non-escalation + institutional liability |
| **SPIFFE / SPIRE** | Cryptographic workload identity | ACP builds on workload identity to add capability scoping + governance |
| **ACP** | Admission control for agent actions | — |

OPA can be used as the policy evaluation engine *inside* an ACP-compliant system. ACP does not replace OPA — it adds the agent identity layer, delegation chain, and execution proof that OPA does not provide.

---

¹ ACP (Agent Control Protocol) is unrelated to other initiatives sharing the same acronym.

---

## ACP as Admission Control

Kubernetes uses an Admission Controller to intercept API requests before they reach the cluster — evaluating policies, enforcing quotas, rejecting non-compliant operations. ACP applies the same pattern to agent actions.

```
agent intent
    ↓
[1] Identity check       →  pkg/agent + pkg/hp       (ACP-AGENT-1.0, ACP-HP-1.0)
    ↓
[2] Capability check     →  pkg/ct + pkg/dcma         (ACP-CT-1.0, ACP-DCMA-1.0)
    ↓
[3] Policy check         →  pkg/risk + pkg/psn        (ACP-RISK-3.0, ACP-PSN-1.0)
    ↓
[4] ADMIT / DENY / ESCALATE
    ↓  (if ADMIT)
[5] Execution token      →  pkg/exec                  (ACP-EXEC-1.0)
    ↓
[6] Ledger record        →  pkg/ledger                (ACP-LEDGER-1.3)
    ↓
system state mutation
```

The difference from Kubernetes: ACP operates across institutional boundaries. An agent from Bank A can be admitted by Bank B without Bank B trusting Bank A's internal infrastructure — only the cryptographic proof matters.

---

## How ACP Works

ACP treats agent interactions as **governed operations**, not simple requests.

Every interaction passes through six structured stages:

1. **Identity verification** — confirm who the agent is (`ACP-AGENT-1.0`, `ACP-HP-1.0`)
2. **Capability validation** — confirm what the agent is authorized to do (`ACP-CT-1.0`, `ACP-DCMA-1.0`)
3. **Policy authorization** — confirm the action is permitted under current policy (`ACP-RISK-3.0`, `ACP-PSN-1.0`)
4. **Deterministic execution** — execute exactly what was authorized, nothing more (`ACP-EXEC-1.0`)
5. **Verifiable recording** — produce cryptographic proof of what occurred (`ACP-LEDGER-1.3`, `ACP-PROVENANCE-1.0`)
6. **Trust update** — update reputation and attestation state based on the interaction (`ACP-REP-1.2`, `ACP-LIA-1.0`)

This allows interactions to become traceable, auditable and attributable across organizations.

---

## Constitutional Invariant

ACP execution is governed by a single architectural invariant.

```
Execute(request) ⟹
    ValidIdentity  ∧  ValidCapability  ∧  ValidDelegationChain  ∧  AcceptableRisk
```

| Condition | Meaning |
|---|---|
| `ValidIdentity` | The agent has a verified, signed identity |
| `ValidCapability` | The agent holds an authorized Capability Token |
| `ValidDelegationChain` | Every delegation step is traceable to an institutional root |
| `AcceptableRisk` | The risk score is within institutional policy thresholds |

No agent action is executed unless all four conditions are satisfied simultaneously.

The protocol layers exist to enforce this invariant at every interaction boundary.

---

## Protocol Architecture

ACP is organized in five protocol layers.
Each layer builds on the previous and adds a distinct governance capability.

```
                    ACP PROTOCOL ARCHITECTURE

             ┌──────────────────────────────────────┐
             │                ACTORS                │
             │       Humans · Systems · Agents      │
             └──────────────────────────────────────┘
                                │
                                ▼
==================================================================== L1 — CORE EXECUTION

┌──────────────────────────────────────────────────────────────────┐
│ IDENTITY & CAPABILITIES                                          │
│ SIGN · AGENT · CT · CAP-REG                                      │
│                                                                  │
│ Agent identity, credential verification and capability registry  │
└──────────────────────────────────────────────────────────────────┘
                                │
                                ▼
┌──────────────────────────────────────────────────────────────────┐
│ POLICY & AUTHORITY                                               │
│ HP · DCMA                                                        │
│                                                                  │
│ Policy evaluation and authorization decision                     │
└──────────────────────────────────────────────────────────────────┘
                                │
                                ▼
┌──────────────────────────────────────────────────────────────────┐
│ EXECUTION                                                        │
│ MESSAGES                                                         │
│                                                                  │
│ Deterministic command execution and interaction handling         │
└──────────────────────────────────────────────────────────────────┘

==================================================================== L2 — TRUST LAYER

┌──────────────────────────────────────────────────────────────────┐
│ RISK MANAGEMENT                                                  │
│ RISK · REV                                                       │
│                                                                  │
│ Risk scoring and revocation control                              │
└──────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────┐
│ INTERACTION TRUST                                                │
│ ITA                                                              │
│                                                                  │
│ Trust attestations for interactions                              │
└──────────────────────────────────────────────────────────────────┘

==================================================================== L3 — VERIFIABLE EXECUTION

┌──────────────────────────────────────────────────────────────────┐
│ EXECUTION RECORD                                                 │
│ EXEC · POLICY-CTX                                                │
│                                                                  │
│ Proof of execution and policy context snapshot                   │
└──────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────┐
│ PROVENANCE                                                       │
│ PROVENANCE GRAPH                                                 │
│                                                                  │
│ Interaction lineage and cross-system event tracking              │
└──────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────┐
│ LEDGER                                                           │
│                                                                  │
│ Tamper-resistant storage for verifiable execution history        │
└──────────────────────────────────────────────────────────────────┘

==================================================================== L4 — GOVERNANCE

┌──────────────────────────────────────────────────────────────────┐
│ GOVERNANCE EVENTS                                                │
│ GOV-EVENTS                                                       │
│                                                                  │
│ Institutional governance tracking                                │
└──────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────┐
│ REPUTATION & LIABILITY                                           │
│ REP · LIA                                                        │
│                                                                  │
│ Reputation accumulation and liability attribution                │
└──────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────┐
│ HISTORICAL RECORD                                                │
│ HIST                                                             │
│                                                                  │
│ Verifiable long-term interaction history                         │
└──────────────────────────────────────────────────────────────────┘

==================================================================== L5 — FEDERATION

┌──────────────────────────────────────────────────────────────────┐
│ DECENTRALIZED ACP                                                │
│ ACP-D                                                            │
│                                                                  │
│ Cross-institution federation and verification                    │
└──────────────────────────────────────────────────────────────────┘
```

→ **New to ACP? Start here:** [docs/admission-flow.md](docs/admission-flow.md) — the complete step-by-step guide to the admission check

→ Formal domain model and dependency graph: [ARCHITECTURE.md](ARCHITECTURE.md)

---

## Cross-Institution Interaction

ACP is designed for interactions between independent systems.
Every step produces a verifiable artifact that becomes part of the permanent interaction record.

```
      INSTITUTION A                               INSTITUTION B
┌─────────────────────────────┐           ┌─────────────────────────────┐
│                             │           │                             │
│           AGENT A           │           │           AGENT B           │
│                             │           │                             │
└──────────────┬──────────────┘           └──────────────┬──────────────┘
               │                                         │
               │  1  interaction request                 │
               └────────────────────────────────────────►│
                                                         ▼
                                          ┌───────────────────────────┐
                                          │       AUTHORITY (HP)      │
                                          │  policy evaluation        │
                                          │  capability validation    │
                                          │  risk / revocation check  │
                                          └─────────────┬─────────────┘
                                                        │  2  decision
                                                        ▼
                                          ┌───────────────────────────┐
                                          │        EXECUTION          │
                                          │  deterministic action     │
                                          │  command execution        │
                                          └─────────────┬─────────────┘
                                                        │  3  execution record
                                                        ▼
                                          ┌───────────────────────────┐
                                          │        PROVENANCE         │
                                          │  interaction lineage      │
                                          │  cross-org attribution    │
                                          └─────────────┬─────────────┘
                                                        │  4  verifiable record
                                                        ▼
                                          ┌───────────────────────────┐
                                          │          LEDGER           │
                                          │  execution hash           │
                                          │  policy context snapshot  │
                                          └─────────────┬─────────────┘
                                                        │  5  trust update
                                                        ▼
                                          ┌───────────────────────────┐
                                          │        REPUTATION         │
                                          │  ITA attestation          │
                                          │  reputation update        │
                                          └───────────────────────────┘
```

---

## Design Principles

### Explicit Authority
Every agent action must be authorized by a defined policy.
No implicit permissions. No ambient access.

### Deterministic Execution
Execution must match the authorized command exactly.
What was authorized is what gets executed — nothing more.

### Verifiable History
Every interaction produces cryptographically verifiable artifacts.
Execution can be proven after the fact, without trusting any single party.

### Institutional Accountability
Responsibility is always attributable to an identifiable actor.
Delegation chains are complete and traceable to an institutional root.

### Federated Trust
Independent systems can verify each other without a central authority.
Trust is earned through verifiable interaction history, not assumed.

---

## Protocol Components

### L1 · Core Execution
Identity, capabilities, policy enforcement and deterministic execution.

| Component | Role |
|---|---|
| **SIGN** | Cryptographic signing — foundation of all protocol objects |
| **AGENT** | Formal agent identity specification `A=(ID,C,P,D,L,S)` |
| **CT** | Capability Token — structure, issuance and verification |
| **CAP-REG** | Canonical capability registry `acp:cap:*` |
| **HP** | Handshake Protocol — cryptographic proof of capability possession |
| **DCMA** | Multi-hop delegation — non-escalation and transitive revocation |
| **MESSAGES** | Wire format — 5 normalized message types |

### L2 · Trust Layer
Dynamic risk evaluation and interaction trust management.

| Component | Role |
|---|---|
| **RISK** | Deterministic risk engine — Risk Score RS (0–100) |
| **REV** | Revocation protocol — endpoint and CRL |
| **ITA** | Institutional Trust Anchor — trust attestations per interaction |

### L3 · Verifiable Execution
Every interaction leaves a complete, cryptographically verifiable record.

| Component | Role |
|---|---|
| **EXEC** | Execution Tokens — single-use, 300s validity |
| **POLICY-CTX** | Policy Context Snapshot — signed policy state at execution time |
| **PROVENANCE** | Authority Provenance — retrospective proof of delegation chain |
| **LEDGER** | Audit Ledger — append-only, hash-chained |

### L4 · Governance
Long-term accountability and institutional oversight.

| Component | Role |
|---|---|
| **GOV-EVENTS** | Governance event stream — institutional tracking |
| **REP** | Reputation Extension — composite score `0.6·ITS + 0.4·ERS` |
| **LIA** | Liability Traceability — attributed liability chain |
| **HIST** | History Query API — audited execution history |

### L5 · Federation
Interoperability across independent institutions.

| Component | Role |
|---|---|
| **ACP-D** | Decentralized ACP — cross-institution federation, BFT quorum |

---

## Active Specification Versions

Current active version per specification. This table is the authoritative reference for "which version to implement".

| Spec | Active version | Level |
|---|---|---|
| ACP-SIGN | **2.0** ¹ | L1 |
| ACP-AGENT | 1.0 | L1 |
| ACP-CT | 1.0 | L1 |
| ACP-CAP-REG | 1.0 | L1 |
| ACP-HP | 1.0 | L1 |
| ACP-DCMA | 1.0 | L1 |
| ACP-MESSAGES | 1.0 | L1 |
| ACP-RISK | **3.0** | L2 |
| ACP-REV | 1.0 | L2 |
| ACP-ITA | 1.1 | L2/L4 |
| ACP-API | 1.0 | L3 |
| ACP-EXEC | 1.0 | L3 |
| ACP-LEDGER | **1.3** | L3 |
| ACP-PROVENANCE | 1.0 | L3 |
| ACP-POLICY-CTX | 1.0 | L3 |
| ACP-PSN | 1.0 | L3 |
| ACP-PAY | 1.0 | L4 |
| ACP-REP | **1.2** | L4 |
| ACP-GOV-EVENTS | 1.0 | L4 |
| ACP-LIA | 1.0 | L4 |
| ACP-HIST | 1.0 | L4 |
| ACP-NOTIFY | 1.0 | L4 |
| ACP-DISC | 1.0 | L4 |
| ACP-BULK | 1.0 | L4 |
| ACP-CROSS-ORG | 1.0 | L4 |
| ACP-REP-PORTABILITY | 1.1 | L4 |
| **ACP-CONF** | **1.2** | — |

¹ ACP-SIGN-1.0 remains active as the Ed25519 baseline. ACP-SIGN-2.0 adds the post-quantum extension (ML-DSA-65). Both are in effect until Dilithium is deployed in production.

Superseded versions are archived in [`archive/specs/`](archive/specs/README.md).

---

## Conformance Levels

Implementations may adopt ACP incrementally, starting from L1.

| Level | Name | What you get |
|---|---|---|
| **L1** | Core | Identity, capability tokens and execution |
| **L2** | Security | Risk scoring, revocation and trust anchors |
| **L3** | Verifiable Execution | Execution tokens, ledger and provenance |
| **L4** | Governance | Reputation, history and liability |
| **L5** | Federation | Decentralized ACP networks |

Full normative requirements per level:

| Level | Required specs |
|---|---|
| **L1** | SIGN · AGENT · CT · CAP-REG · HP · DCMA · MESSAGES |
| **L2** | L1 + RISK · REV · ITA-1.0 |
| **L3** | L2 + API · EXEC · LEDGER · PROVENANCE · POLICY-CTX · PSN |
| **L4** | L3 + PAY · REP-1.2 · ITA-1.1 · GOV-EVENTS · LIA · HIST · NOTIFY · DISC · BULK · CROSS-ORG · REP-PORTABILITY |
| **L5** | L4 + ACP-D · ITA-1.1 BFT quorum |

→ Normative conformance definition: [`spec/governance/ACP-CONF-1.2.md`](spec/governance/ACP-CONF-1.2.md)

---

## Specifications

### L1 · Core Execution
- [ACP-SIGN-1.0](spec/core/ACP-SIGN-1.0.md) — cryptographic signing, Ed25519 baseline
- [ACP-SIGN-2.0](spec/core/ACP-SIGN-2.0.md) — post-quantum hybrid signing (Ed25519 + ML-DSA-65)
- [ACP-AGENT-1.0](spec/core/ACP-AGENT-1.0.md) — formal agent identity `A=(ID,C,P,D,L,S)`
- [ACP-CT-1.0](spec/core/ACP-CT-1.0.md) — Capability Token structure, issuance and verification
- [ACP-CAP-REG-1.0](spec/core/ACP-CAP-REG-1.0.md) — canonical capability registry `acp:cap:*`
- [ACP-HP-1.0](spec/core/ACP-HP-1.0.md) — Handshake Protocol, cryptographic proof of capability possession
- [ACP-DCMA-1.0](spec/core/ACP-DCMA-1.0.md) — multi-hop delegation, non-escalation and transitive revocation
- [ACP-MESSAGES-1.0](spec/core/ACP-MESSAGES-1.0.md) — wire format, 5 normalized message types

### L2 · Trust Layer
- [ACP-RISK-2.0](spec/security/ACP-RISK-2.0.md) — deterministic risk engine, Risk Score RS (0–100), `F_anom` + cooldown
- [ACP-RISK-3.0](spec/security/ACP-RISK-2.0.md) — context-scoped anomaly enforcement (no separate document yet; link goes to RISK-2.0); Rule 1 keyed by `PatternKey(agentID, cap, res)`. It removes the cross-context state-mixing of Rule 1 only: denial history and cooldown remain agent-scoped
- [ACP-REV-1.0](spec/security/ACP-REV-1.0.md) — revocation protocol, endpoint and CRL
- [ACP-ITA-1.0](spec/security/ACP-ITA-1.0.md) — Institutional Trust Anchor, centralized model
- [ACP-ITA-1.1](spec/security/ACP-ITA-1.1.md) — Trust Anchor Governance, distributed BFT model

### L3 · Verifiable Execution
- [ACP-EXEC-1.0](spec/operations/ACP-EXEC-1.0.md) — Execution Tokens, single-use, 300s validity
- [ACP-POLICY-CTX-1.0](spec/operations/ACP-POLICY-CTX-1.0.md) — signed policy state at execution time
- [ACP-PROVENANCE-1.0](spec/core/ACP-PROVENANCE-1.0.md) — retrospective proof of delegation chain at execution
- [ACP-LEDGER-1.3](spec/operations/ACP-LEDGER-1.3.md) — audit ledger, append-only, hash-chained, mandatory institutional sig
- [ACP-PSN-1.0](spec/operations/ACP-PSN-1.0.md) — Policy Snapshot (ACP-CONF-1.2 §6.6 describes PSN as a per-session record)
- [ACP-API-1.0](spec/operations/ACP-API-1.0.md) — HTTP API, all institutional endpoints

### L4 · Governance
- [ACP-GOV-EVENTS-1.0](spec/governance/ACP-GOV-EVENTS-1.0.md) — institutional governance event stream
- [ACP-REP-1.2](spec/security/ACP-REP-1.2.md) — reputation extension, composite score `0.6·ITS + 0.4·ERS`
- [ACP-LIA-1.0](spec/operations/ACP-LIA-1.0.md) — attributed liability chain
- [ACP-HIST-1.0](spec/operations/ACP-HIST-1.0.md) — audited execution history query API
- [ACP-PAY-1.0](spec/operations/ACP-PAY-1.0.md) — verifiable financial capability extension
- [ACP-NOTIFY-1.0](spec/operations/ACP-NOTIFY-1.0.md) — events and webhooks
- [ACP-DISC-1.0](spec/operations/ACP-DISC-1.0.md) — agent registry and resolution
- [ACP-BULK-1.0](spec/operations/ACP-BULK-1.0.md) — batch capability execution
- [ACP-CROSS-ORG-1.0](spec/operations/ACP-CROSS-ORG-1.0.md) — inter-institutional agent interactions

### L5 · Federation
- [ACP-D-1.0](spec/decentralized/ACP-D-1.0.md) — decentralized ACP, cross-institution federation, BFT quorum

### Governance
- [ACP-CONF-1.2](spec/governance/ACP-CONF-1.2.md) — normative conformance definition (current)
- [ACP-CHANGELOG](CHANGELOG.md) — version history

---

## Repository Structure

```
acp-framework/
├── spec/
│   ├── core/          ← L1: identity, capability, delegation
│   ├── security/      ← L2: trust, risk, revocation
│   ├── operations/    ← L3–L4: execution, ledger, governance
│   ├── governance/    ← conformance, events, process
│   └── decentralized/ ← L5: ACP-D
├── openapi/
│   └── acp-api-1.0.yaml  ← OpenAPI 3.1.0 spec for all ACP-API-1.0 endpoints
├── compliance/
│   ├── ACP-TS-1.1.md      ← test vector format specification
│   ├── test-vectors/      ← single-shot conformance vectors (CORE · DCMA · HP · LEDGER · EXEC · RISK-2.0)
│   │   └── sequence/      ← stateful sequence vectors (ACR-1.0, 5 scenarios)
│   ├── adversarial/       ← adversarial evaluation (Exp 1–14)
│   └── runner/            ← ACR-1.0 compliance runner (library mode + HTTP mode)
├── tla/
│   ├── ACP.tla                   ← base formal model — Safety · LedgerAppendOnly · RiskDeterminism (v1.17)
│   ├── ACP.cfg                   ← TLC configuration for ACP.tla
│   ├── ACP_Extended.tla          ← extended model — F_anom · cooldown · liveness · 11 invariants + 4 temporal (v1.25)
│   ├── ACP_Extended.cfg          ← single-agent config — 5,684,342 states · 3,147,864 distinct · depth 15 · 0 violations
│   ├── ACP_Extended_2agents.cfg  ← two-agent config, safety only — LEDGER_BOUND=5 · 1,650,024 distinct states · 9 invariants · 0 violations
│   └── ACP_Extended_2agents_lb6.cfg  ← two agents, safety only — LEDGER_BOUND=6 · 27,648,560 distinct states · 11 invariants · 0 violations
├── archive/
│   └── specs/         ← superseded specification versions (historical reference)
├── impl/
│   └── go/            ← experimental implementation
├── ARCHITECTURE.md    ← formal domain model, dependency graph
├── CHANGELOG.md
└── README.md
```

---

## Quick Start

> **Suspended.** Instructions for running the reference server are temporarily withdrawn while it is under security review. Do not run it, including the previously published Docker image.

```bash
# Option 6: ACR-1.0 sequence compliance runner (library mode). As published it needs `go 1.22.0` in go.mod
cd compliance/runner
go run . --mode library --dir ../test-vectors/sequence --strict
# PASS 5/5 — SEQ-BENIGN-001 SEQ-BOUNDARY-001 SEQ-PRIVJUMP-001 SEQ-FANOM-RULE3-001 SEQ-COOLDOWN-001

# Option 5: Multi-org demo (build of the published directory not re-verified)
cd examples/multi-org-demo
docker compose up
# Org-A: http://localhost:8081  |  Org-B: http://localhost:8082

# Option 2: Python SDK — core admission control pattern (no server required)
cd impl/python
pip install -e .
python examples/admission_control_demo.py

# Option 3: Python SDK — LangChain integration (@acp_tool decorator)
cd impl/python
pip install -e .
python examples/langchain_agent_demo.py

# Option 4: LangChain + real LLM agent
pip install langchain langchain-openai
export OPENAI_API_KEY=sk-...
python examples/langchain_agent_demo.py --with-llm

# Option 7: Real-LLM demo (Ollama + DeepSeek-R1:8b) — illustration only: a standalone script with a
# Requires: ollama serve && ollama pull deepseek-r1:8b
cd demos/ollama-agent
python agent_demo.py
# simplified inline rule; it does not use ACP code and does not validate ACP
```

---

## Roadmap

| Item | Status |
|---|---|
| ACP-CONF-1.2 | ✅ Complete — sole normative conformance source |
| ACP-LEDGER-1.3 | ✅ Complete — sig normatively mandatory |
| OpenAPI spec (`openapi/acp-api-1.0.yaml`) | ✅ Document complete (18 paths) — the server implements only 12 and is not conformant |
| Conformance test vectors (CORE · DCMA · HP · LEDGER · EXEC · PROV · PCTX · REP · RISK-2.0) | ⚠️ Published — 73 signed + 65 RISK-2.0 unsigned; the reference evaluator passes 12 of the signed ones |
| Experimental Go implementation (`impl/go/`) | ⚠️ Partial — no conformance level claimed |
| `pkg/psn` policy snapshot | ✅ Complete — atomic transitions, single ACTIVE snapshot |
| Python SDK — `ACPAdmissionGuard` + `@acp_tool` (LangChain) | ⚠️ Partial — `impl/python/`; not a conforming client for all API endpoints |
| ACP-RISK-2.0 — `F_anom` + Cooldown + `pkg/risk` | ⚠️ Library — evaluation and state update are not atomic; the 65 RISK-2.0 vectors end in an execution error with the current evaluator |
| ACP-RISK-3.0 — context-scoped Rule 1 (`pkg/risk/engine.go`) | ⚠️ v1.22 · removes the Rule 1 cross-context interference only; the agent-wide rate signal is lost |
| Payment-agent demo (`examples/payment-agent/`) | ⚠️ v1.16 — needs a `go.mod` fix as published |
| ACP-SIGN-2.0 — post-quantum hybrid (`pkg/sign2/`) | ⚠️ Experimental — Ed25519 + Dilithium mode3; not FIPS 204 ML-DSA-65 and not ACP-SIGN-2.0 as specified |
| ACR-1.0 sequence compliance runner (`compliance/runner/`) | ⚠️ v1.17 · library mode 5/5 after a one-line `go.mod` fix · HTTP mode not exercised |
| Sequence test vectors (`compliance/test-vectors/sequence/`) | ✅ Complete — v1.17 · 5 stateful scenarios |
| TLA+ base model (`tla/ACP.tla`) | ✅ v1.17 · 4 invariants + 1 temporal property · 0 violations (run with `-deadlock`) |
| TLA+ extended model (`tla/ACP_Extended.tla`) | ⚠️ Bounded model only · one agent: 11 invariants + 4 temporal properties, 5,684,342 states, 0 violations · two agents: safety only (LEDGER_BOUND 5 and 6); the LEDGER_BOUND=11 run did not complete; liveness is violated with two agents in a reduced configuration |
| Adversarial evaluation (`compliance/adversarial/`) | ✅ v1.29 · 14 experiments on the library · throughput figures depend on the machine |
| Redis pipelining (`compliance/adversarial/redis_pipelined.go`) | ✅ Complete — v1.20 · 2 RTTs/request · ~1.8× speedup |
| Hybrid signature benchmarks (`pkg/sign2/sign2_bench_test.go`) | ⚠️ Ed25519 + Dilithium mode3 · original i7: sign 100–130 µs, verify 81 µs · re-run on i9: sign 355 µs (median), verify 57 µs |
| NullQuerier + StatelessEngine (`pkg/risk/null_querier.go`, `stateless_engine.go`) | ✅ Complete — v1.21 · zero-state LedgerQuerier baseline for stateless/stateful comparison |
| Stateless vs. stateful experiment (Exp 6, `pkg/risk/stateless_comparison_test.go`) | ✅ Complete — v1.21 · 500 req · stateless 500/500 vs ACP 2/500 (0.4%) · detection latency 11 actions |
| State-mixing vulnerability test (Exp 7, `pkg/risk/statemixing_test.go`) | ⚠️ Skipped in the current code (documents RISK-2.0) |
| State-mixing attack analysis (paper §State-Mixing Vulnerability) | ✅ Complete — v1.21 · formal characterization · Exp 7 numbers · ACP-RISK-3.0 mitigation path |
| State-mixing fix (Exp 8, `pkg/risk/statemixing_fix_test.go`) | ✅ Complete — v1.22 · RISK-3.0 · 3 scenarios · clean RS=50 ESCALATED · contaminated RS=50 ESCALATED · same-context burst RS=85 DENIED |
| Paper v1.23 — Sprint fixes | ✅ Complete — v1.23 · §RISK-3.0 in §Technical Mechanisms · contrafactual thesis · 767--921 ns unified · Exp 3b→Exp 4 renumbered · Exp 3 N=5 · all 7 cross-check fixes |
| Deviation collapse (Exp 9, `compliance/adversarial/exp_deviation_collapse.go`) | ✅ v1.23 · BAR 0.70 → 0.00 under sanitization · 1.00 on fixed high-risk requests, evaluated separately |
| Phase D drift simulation (Exp 9 extension) | ✅ Complete — v1.25 · 5 batches × 20 cases · 0%→80% sanitization · ΔBAR early-warning fires at batch 2 (3 batches before collapse) |
| ITA trust model (paper §Trust Model and Failure Modes) | ✅ Complete — v1.20 · bootstrap / compromise window / revocation authority — semi-formal claims |
| TypeScript SDK (`impl/typescript/`) | ✅ Complete — v1.4.0 · zero-deps · 68 tests |
| Rust SDK (`impl/rust/`) | ✅ Complete — v1.4.0 · ed25519-dalek v2 · 43 tests |
| `pkg/barmonitor` — BAR-Monitor with ΔBAR trend detection (`impl/go/pkg/barmonitor/`) | ✅ Complete — v1.24 · 18 tests · AlertThreshold + AlertTrend (fires before threshold) · thread-safe ring buffer |
| `EvaluateCounterfactual` API (`impl/go/pkg/risk/counterfactual.go`) | ✅ Complete — v1.24 · 14 tests · 3 mutation factories (structural/behavioral/temporal) · BAR(results) · fail-closed |
| Phase D drift simulation (Exp 9) + `computeTrend()` ring buffer fix | ✅ Complete — v1.25 · ΔBAR early-warning before threshold · temporal order bug fixed |
| TLA+ `FailureConditionPreservation` + `NoDegenerateAdmissibility` | ✅ v1.27 · 0 violations in the completed bounded configurations |
| `POST /acp/v1/counterfactual` HTTP endpoint (`impl/go/cmd/acp-server/`) | ⚠️ Experimental — evaluates a different engine version than `/authorize` |
| Formal adversary model A=(K,S,B) + experiment taxonomy (Exp 1–14) | ✅ Complete — v1.29 · black-box / formula-aware / full-state · all experiments mapped |
| Threshold sensitivity analysis (Exp 11, 5 configs ±10 pts) | ⚠️ v1.26 · false-denial rate 0.00 in all configurations, so this dataset does not select a threshold · BAR 0.75→0.60 |
| Detection guarantees — Proposition + binomial P(detect) | ✅ v1.26 · W=40 τ=0.10 · P=1.00 at p₁=0.00 · P≈0.86 at p₁=0.05 |
| AgentSpec functional comparison (5 dimensions) | ✅ Complete — v1.26 · composable, not competitive · governance collapse detection differentiator |
| Exp 12: Multi-tool IPI admission control (`compliance/adversarial/exp_agent_multitool.go`) | ✅ Complete — v1.27 · 4 tools · 3 phases · BAR A=0.30/B=1.00/C=0.30 · stateful F_anom 24h persistence |
| Real-LLM IPI demo (`demos/ollama-agent/agent_demo.py`) | ⚠️ Illustration only — standalone script with a simplified inline rule; does not use ACP code |
| False-denial rate analysis (§False-Denial Rate Analysis) | ✅ Complete — v1.27 · 0.00 clean-state (Exp 11) · 0.00 post-attack low-risk (Exp 12 Phase C) |
| Deployment maturity model (Tier 1/2/3) + PolicyConfig profiles | ⚠️ v1.27 · proposal; BAR ranges per profile are illustrative, not measured |
| Exp 13: coordination window (`compliance/adversarial/exp_coordination_window.go`) | ⚠️ v1.28 · 2N approvals in the tested scenario only (`financial.transfer`, thresholds 2); `data.read` has no such bound |
| LLM Agent Integration subsection moved to §Technical Mechanisms | ✅ Complete — v1.28 · after §Deterministic Risk Evaluation · composable with IPI prompt filters |
| Exp 14: OPA vs ACP (`compliance/adversarial/exp_opa_benchmark.go`) | ✅ v1.29 · 3 scenarios · a stateless engine needs history supplied from outside · ACP ~852 ns vs OPA ~16,000 ns originally; 583 ns vs 10,624–12,405 ns on re-run |
| §Related Work — Formal Verification and Runtime Enforcement (expanded) | ✅ Complete — v1.29 · OPA expressiveness boundary · Schneider security automaton alignment · Exp 14 cross-reference |
| Governance series integration: Papers 3–4 cited in §15; `fernandez2026comp` bib entry | ✅ Complete — v1.30 |
| v1.x | Core protocol — active; implementation experimental |
| v2.0 | Decentralized ACP (ACP-D) — in design |
| future | ZK verification, decentralized governance |

---

## License

Apache 2.0
