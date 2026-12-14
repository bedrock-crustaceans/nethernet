# Contributing to `nethernet`

Thank you for your interest in contributing to `nethernet`! This guide explains how to set up your environment, make changes, run checks, and submit pull requests in this workspace.

## Before You Start

1. Fork the repository and create a branch from `main`.
2. Keep each branch focused on a single change: a bug fix, a feature or a refactor.
3. Discuss larger changes first in a [GitHub issue](https://github.com/bedrock-crustaceans/nethernet/issues) or on [Discord](https://discord.com/invite/VCVcrvt3JC).

## Setup

1. **Rust**: Install the latest stable Rust toolchain via [rustup](https://rustup.rs/).
2. **Clone the repository**:
   ```bash
   git clone https://github.com/bedrock-crustaceans/nethernet.git
   cd nethernet
   ```
3. **Build the workspace**: Required components are configured via `rust-toolchain.toml`.
   ```bash
   cargo build --workspace
   ```

## Before Opening a Pull Request

1. **Format**: Apply consistent code formatting with `rustfmt`.
   ```bash
   cargo fmt --all
   ```
2. **Lint**: Run `clippy` and treat warnings as errors.
   ```bash
   cargo clippy --workspace --tests --examples -- -D warnings
   ```
3. **Test**: Run the full test suite, including unit and integration tests.
   ```bash
   cargo test --workspace
   ```

## Commits

Keep each commit focused on a single change with a clear subject describing what it does. Follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), matching recent history:

* `feat: advertise all usable interfaces`
* `fix(bevy): drive sessions from update without a thread and hold messages until both channels open`
* `refactor: use aws-lc-rs instead of ring`

Additional guidelines:

* Put formatting-only changes in their own commit.
* The message names the author's intent and nothing else: no tool or assistant attribution lines.

## Reporting Bugs and Proposing Features

Open an issue on [GitHub](https://github.com/bedrock-crustaceans/nethernet/issues) and include:

* Reproduction steps
* Expected versus actual behavior
* Your operating system and Rust version
* The crate (`nethernet`, `nethernet-tokio` or `bevy-nethernet`) and its enabled Cargo features

## Community

Join the discussion on [Discord](https://discord.com/invite/VCVcrvt3JC).
