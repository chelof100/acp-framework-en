# ACP Experimental Implementation

> ⚠️ **Security notice:** the ACP server in this repository is under security review. Do not run it, do not expose it on any network (internal ones included), and do not use any key published in this repository.
>
> **Scope:** the code in `impl/` is a partial, experimental implementation. It is **not** conformant with any ACP conformance level. The HTTP server does not enforce the authentication and authorization requirements of ACP-API-1.0.

> **Agent Control Protocol** — experimental implementation

This directory contains experimental implementations of parts of ACP.

## Structure

```
reference-impl/
├── acp-go/              # Go — Institutional Validator + IUT (Reference Implementation)
│   ├── pkg/
│   │   ├── crypto/      # Ed25519 identity, AgentID derivation (ACP-SIGN-1.0)
│   │   ├── tokens/      # Capability Token parsing & 9-step verification (ACP-CT-1.0)
│   │   ├── handshake/   # Challenge/PoP server-side (ACP-HP-1.0)
│   │   ├── delegation/  # Delegation chain validation (ACP-CT-1.0 §7)
│   │   ├── risk/        # Risk assessment engine (ACP-RISK-1.0)
│   │   └── iut/         # IUT evaluation core — L1/L2 compliance logic (ACP-IUT-PROTOCOL-1.0)
│   ├── cmd/
│   │   ├── acp-server/       # HTTP server exposing ACP endpoints
│   │   ├── acp-evaluate/     # IUT binary — STDIN→evaluate→STDOUT (ACP-IUT-PROTOCOL-1.0)
│   │   ├── acp-runner/       # Compliance runner — executes test suites (ACR-1.0)
│   │   └── acp-sign-vectors/ # Tool to sign PLACEHOLDER signatures in test vectors
│   └── go.mod
│
└── sdk/
    ├── python/          # Python — Agent SDK (for AI agents)
    │   ├── acp/
    │   │   ├── identity.py   # Ed25519 identity, AgentID
    │   │   ├── signer.py     # JCS canonicalization, token signing/verification
    │   │   └── client.py     # HTTP client with automatic PoP handshake
    │   ├── examples/
    │   │   └── agent_payment.py
    │   └── pyproject.toml
    └── typescript/      # TypeScript/Node.js — Agent SDK (zero runtime deps)
        ├── src/
        │   ├── identity.ts   # Ed25519 identity via node:crypto, AgentID, DID
        │   ├── signer.ts     # JCS canonicalize (RFC 8785), sign/verify
        │   └── client.ts     # HTTP client with automatic PoP handshake
        ├── tests/
        │   ├── identity.test.ts
        │   ├── signer.test.ts
        │   └── client.test.ts
        ├── package.json
        └── tsconfig.json
```

## Quick Start

### Go Server

> **Suspended.** Instructions for running the server are withdrawn while it is under security review. Do not run it, including any previously published Docker image.

### Python SDK

```bash
cd sdk/python

# Install
pip install -e ".[dev]"

# Run example
ACP_SERVER_URL=http://localhost:8080 python examples/agent_payment.py
```

### TypeScript SDK

```bash
cd sdk/typescript

# Install (no runtime dependencies — Node.js 18+ only)
npm install

# Run tests
npm test
# 68 tests passed

# Use in your project
```
```typescript
import { AgentIdentity, ACPSigner, ACPClient } from './src';

const agent = AgentIdentity.generate();
const signer = new ACPSigner(agent);
const client = new ACPClient('http://localhost:8080', agent, signer);

await client.register();
const health = await client.health();
console.log(health); // { status: 'ok', version: '1.0.0' }
```

## Specification Coverage

No conformance claim is made for any specification. Libraries cover selected mechanisms, with uneven test coverage. With the current reference evaluator, 12 of the 73 signed conformance vectors pass.

## Design Decisions

**Go for the validator**: Concurrency (goroutines), type safety, small binaries,
`crypto/ed25519` in stdlib. Ideal for institutional deployments.

**Python for the SDK**: AI/ML agent ecosystem (LangChain, AutoGen, crewAI, Claude SDK)
is Python-native. `pip install acp-sdk` is the target distribution.

**Separation of concerns**: The Go validator is the source of truth for authorization.
The Python SDK is a client that produces correctly-structured requests.

## Security Notes

- Private keys MUST be stored in hardware security modules (HSM) in production
- The nonce store MUST be persistent (Redis/PostgreSQL) across server restarts
- TLS is MANDATORY in production (ACP does not provide transport security)
- Revocation endpoint (ACP-REV-1.0) MUST be implemented before production use
