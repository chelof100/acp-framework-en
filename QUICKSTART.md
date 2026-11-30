# ACP Framework — Quickstart

> ⚠️ **Security notice:** the ACP reference server implementation (including the Docker image) is under security review. Do not use it in production until the review is complete and a validated version is published.
>
> **Do not expose this server on any network, including internal ones. Do not use any key published in this repository.**

## One-liner (Docker)

> **Suspended.** Instructions for running the reference server are temporarily withdrawn while it is under security review. Do not run it, including the previously published Docker image.

---

## Make targets

```bash
make test          # run Go library tests (server excluded)
make vectors       # run the test vectors (12 of 73 signed ones pass)
make python-demo   # run Python admission control demo (no server needed)
```

---

## Choose your path

### Path A — Understand the protocol design

Start here to understand what ACP solves and how it is structured.

1. [`docs/admission-flow.md`](docs/admission-flow.md) — **Start here**: complete 6-step admission check guide
2. [`README.md`](README.md) — What ACP is and why it exists
3. [`ARCHITECTURE.md`](ARCHITECTURE.md) — Formal domain model and dependency graph
4. [`spec/core/ACP-SIGN-1.0.md`](spec/core/ACP-SIGN-1.0.md) — Base cryptographic layer
5. [`spec/core/ACP-CT-1.0.md`](spec/core/ACP-CT-1.0.md) — Capability Token format
6. [`spec/core/ACP-HP-1.0.md`](spec/core/ACP-HP-1.0.md) — Handshake Protocol

### Path B — Implement ACP

Start here if you want to build a conformant ACP implementation.

1. [`spec/governance/ACP-CONF-1.2.md`](spec/governance/ACP-CONF-1.2.md) — Normative conformance definition (L1–L5)
2. [`openapi/acp-api-1.0.yaml`](openapi/acp-api-1.0.yaml) — OpenAPI 3.1.0 spec for all HTTP endpoints
3. [`compliance/ACP-TS-1.1.md`](compliance/ACP-TS-1.1.md) — Test vector format
4. [`compliance/test-vectors/`](compliance/test-vectors/) — 73 signed test vectors, plus unsigned RISK-2.0 and sequence vectors
5. [`compliance/ACR-1.0.md`](compliance/ACR-1.0.md) — Compliance runner protocol

### Path C — Test vectors (server execution suspended)

> **Suspended.** Instructions for running the reference server are temporarily withdrawn while it is under security review. Do not run it, including the previously published Docker image.

**Run the test vectors**

The current evaluator does not pass them all: 12 of the 73 signed vectors pass and 61 fail; the 65 RISK-2.0 vectors end in error. The runner reports `NON_CONFORMANT`.

```bash
cd impl/go

# Build the IUT evaluator
go build ./cmd/acp-evaluate

# Run the compliance suite against all test vectors
go run ./cmd/acp-runner run \
  --impl ./acp-evaluate \
  --suite ../../compliance/test-vectors
```

### Path D — Contribute to the framework

1. [`CONTRIBUTING.md`](CONTRIBUTING.md) — RFC process for normative changes
2. [`SECURITY.md`](SECURITY.md) — Responsible vulnerability disclosure

---

## Conformance Levels

| Level | Name | Required specs |
|---|---|---|
| **L1** | Core | SIGN · AGENT · CT · CAP-REG · HP · DCMA · MESSAGES |
| **L2** | Security | L1 + RISK · REV · ITA-1.0 |
| **L3** | Verifiable Execution | L2 + API · EXEC · LEDGER · PROVENANCE · POLICY-CTX · PSN |
| **L4** | Governance | L3 + PAY · REP-1.2 · ITA-1.1 · GOV-EVENTS · LIA · HIST · NOTIFY · DISC · BULK · CROSS-ORG · REP-PORTABILITY |
| **L5** | Federation | L4 + ACP-D · ITA-1.1 BFT quorum |

Most production deployments target **L3** or **L4**.

Full normative requirements: [`spec/governance/ACP-CONF-1.2.md`](spec/governance/ACP-CONF-1.2.md)

---

## Key Concepts

**Capability Token (CT):** Signed JSON object granting an agent permission to execute a specific action. Contains: agent DID, capabilities, expiry, issuer signature.

**ITA (Institutional Trust Anchor):** Entity authorized to issue Capability Tokens. Centralized (single key) or distributed (BFT quorum).

**DCMA (Delegation Chain):** Multi-hop delegation with non-escalation and transitive revocation guarantees.

**HP (Handshake Protocol):** Two-phase challenge/response protocol proving possession of a CT before any protected endpoint is accessed.

**DID (Decentralized Identifier):** Agent cryptographic identity, independent of provider or platform.

---

## Questions and Contributions

- General questions: [GitHub Discussions](https://github.com/chelof100/acp-framework-en/discussions)
- Security vulnerabilities: [`SECURITY.md`](SECURITY.md)
- Normative changes: RFC process in [`CONTRIBUTING.md`](CONTRIBUTING.md)
