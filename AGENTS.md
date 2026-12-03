# Working in adam-stream

Two pure Rust crates, `adam-llm-stream` and `adam-cose-stream`, extracted from skyengpro/another-backend. Other
repositories pin a revision of this one, so a change here is a change to their wire.

Before you change anything, read:

1. [How we work](docs/how-we-work.md), the method every pull request follows.
2. The ADRs, in the private repository skyengpro/another-context, `adr/another-backend/`: ADR-0058 (the compact
   stream), ADR-0034 (the COSE stream), ADR-0080 (this repository). An accepted ADR outranks a ticket, a pull request
   description or a comment.

Rules:

- Never change the wire without an ADR: media types, header names and values, CBOR layouts, constants, error kinds and
  the files in `vectors/`. The wire lands here first, then each consumer bumps its pin.
- Run `just check` before pushing. CI calls `tools/ci/<job>.sh`; a new check goes into its script, never only into
  `.github/workflows/ci.yml`.
- Load the `aa-ssdlc` skill before any change. Install it with `npx skills add vaam-apps/aa-ssdlc`.
- The pull request description is the change record: fill `.github/pull_request_template.md`.
- This repository is public. Nothing about the business goes in: no prices, margins, customers, hosts or model ids. The
  keys in `vectors/` are made up and marked `test-only`.
