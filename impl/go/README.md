# ACP Go — Experimental Server

> ⚠️ **Security notice:** the ACP server in this repository is under security review. Do not run it, do not expose it on any network (internal ones included), and do not use any key published in this repository.
>
> **Scope:** the code in `impl/` is a partial, experimental implementation. It is **not** conformant with any ACP conformance level. The HTTP server does not enforce the authentication and authorization requirements of ACP-API-1.0.

Experimental Go code (Go 1.22) for selected mechanisms of the **Agent Control Protocol (ACP)**: libraries, test-vector tools and an HTTP server.

## Specification Coverage

No conformance claim is made for any specification. Libraries cover selected mechanisms, with uneven test coverage. With the current reference evaluator, 12 of the 73 signed conformance vectors pass.

## Package Structure

```
pkg/
├── api/         # ACP-API-1.0: middleware, request IDs, signed response envelopes
├── crypto/      # Primitives: Ed25519, JCS, SHA-256, base58, base64url
├── delegation/  # Delegation chain (partial; no signature verification: not for authorization)
├── execution/   # ACP-EXEC-1.0: execution token issuance and consumption
├── handshake/   # ACP-HP-1.0: challenge/verify with Proof of Possession
├── iut/         # Test-vector evaluator (capability objects only)
├── ledger/      # ACP-LEDGER-1.0: append-only audit log with hash chain
├── registry/    # Agent registry with autonomy levels
├── reputation/  # ACP-REP-1.1: reputation engine
├── revocation/  # ACP-REV-1.0: revocation store
├── risk/        # ACP-RISK-1.0: risk evaluation and decision thresholds
└── tokens/      # ACP-CT-1.0: capability token issuance and verification
```

## Requirements

- Go 1.22+
- Dependencies: `github.com/gowebpki/jcs v1.0.1` (JCS RFC 8785, used by ledger)

## Build and Tests

```bash
go build ./...

# Library tests only. The cmd/acp-server tests start the server, listening on all interfaces: do not run them.
go test $(go list ./... | grep -v '/cmd/acp-server$') -count=1

go vet ./...
```

A passing run is not evidence of conformance: some tests are skipped and several packages have no tests.

## Running

> **Suspended.** Instructions for running the server are withdrawn while it is under security review. Do not run it, including any previously published Docker image.

## Endpoints

Routes registered by the server. Descriptions state intent, not verified or conformant behaviour.

| Method | Path | Spec | Description |
|--------|------|------|-------------|
| `GET` | `/acp/v1/handshake/challenge` | ACP-HP-1.0 | Get challenge nonce for PoP |
| `POST` | `/acp/v1/verify` | ACP-HP-1.0 | Verify Proof of Possession |
| `POST` | `/acp/v1/agents` | ACP-API-1.0 | Register agent with public key |
| `GET` | `/acp/v1/agents/{agent_id}` | ACP-API-1.0 | Get agent data |
| `POST` | `/acp/v1/agents/{agent_id}/state` | ACP-API-1.0 | Change agent state (active/suspended/revoked) |
| `POST` | `/acp/v1/authorize` | ACP-RISK-1.0 | Request authorization — evaluates risk, returns APPROVED/DENIED/ESCALATED |
| `POST` | `/acp/v1/authorize/escalations/{id}/resolve` | ACP-RISK-1.0 | Resolve manual escalation |
| `POST` | `/acp/v1/tokens` | ACP-CT-1.0 | Issue capability token |
| `POST` | `/acp/v1/exec-tokens/{et_id}/consume` | ACP-EXEC-1.0 | Consume execution token (single-use) |
| `GET` | `/acp/v1/exec-tokens/{et_id}/status` | ACP-EXEC-1.0 | Query execution token status |
| `POST` | `/acp/v1/audit/query` | ACP-LEDGER-1.0 | Query audit ledger events |
| `GET` | `/acp/v1/audit/verify/{event_id}` | ACP-LEDGER-1.0 | Verify event chain integrity |
| `GET` | `/acp/v1/rev/check` | ACP-REV-1.0 | Check if a token is revoked |
| `POST` | `/acp/v1/rev/revoke` | ACP-REV-1.0 | Revoke token |
| `GET` | `/acp/v1/rep/{agent_id}` | ACP-REP-1.1 | Get agent reputation |
| `GET` | `/acp/v1/rep/{agent_id}/events` | ACP-REP-1.1 | Agent reputation event history |
| `POST` | `/acp/v1/rep/{agent_id}/state` | ACP-REP-1.1 | Update reputation state |
| `GET` | `/acp/v1/health` | — | Health check with component status |

## Audit Ledger (experimental)

`pkg/ledger` implements a SHA-256 hash chain over JCS (RFC 8785) with Ed25519 signatures, held in memory. The server does not meet ACP-LEDGER-1.3: do not rely on its ledger or on `chain_valid` as audit evidence.

## Core Invariant

Stated by the specification. This code does not enforce it.

```
Execute(request) ≡ ValidIdentity ∧ ValidCapability ∧ ValidDelegationChain ∧ AcceptableRisk
```

---

**Version:** 1.5.0 | **License:** Apache 2.0 | **Author:** Marcelo Fernandez — [TraslaIA](https://traslaia.com)
