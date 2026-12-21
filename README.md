# primebrick-core

value model, ext-json codec and crypto primitives of the Primebrick fabric — zero I/O.

Part of the Primebrick polyglot conformance program — Rust lane.
Governing plan: `primebrick-workspace/ai-plans/arch-polyglot-rust-microservices.md`.

## Development

Everything runs inside the pinned dev container — see `AGENTS.md` for the
exact commands. The chain (`scripts/chain.sh`) is the gate:
fmt → clippy → test → cargo-deny → cargo-audit → arch-lint.
