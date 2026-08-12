# Contributing to Aegis

## Prerequisites

- Rust 1.85+
- Node.js 22+

## Setup

1. Run `npm install` and `npm run build` in `console/`.
2. Run `cargo test --workspace`.
3. Copy `aegis.example.yaml` to `aegis.yaml` or run `cargo run -- init --defaults`.
4. Start the server with `cargo run -- dev`.

## Pre-commit checks

Before submitting a pull request, ensure all checks pass:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd console && npm run build
```

## Rules

- **Testing:** Protocol changes require both positive and negative tests. Security fixes must include a regression test.
- **Secrets:** Never log passwords, authorization codes, cookies, client secrets, or raw tokens.
- **Architecture:** Keep the architecture as a modular monolith.
- **IDs:** Public IDs must remain opaque (`usr_`, `ses_`, etc.).
- **Security:** Redirect URI validation must remain exact.
