# Kirino Build System
#
# Usage:
#   just <recipe>        - Run specified recipe
#   just --list          - List all available recipes
#
# Main tasks:
#   just check           - Check compilation
#   just clippy          - Run Clippy lints
#   just fmt             - Format code
#   just fmt-check       - Check formatting
#   just enforce-groups  - Enforce use group layout (rewrites files)
#   just enforce-groups-check - Check that grouping without modifying files
#   just test            - Run unit tests
#   just ci              - Run all CI checks

set shell := ["bash", "-c"]
# Windows: PowerShell (the 5.1 floor ships with every Windows; pwsh 7 is
# NOT assumed). Linewise recipes must stay PS-5.1-safe: no `&&` chains,
# `cd X; cmd` instead of `cd X && cmd`. Bash-only recipes use
# [script('bash')] and need Git Bash (or WSL) when actually run.
set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-Command", "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $PSDefaultParameterValues['*:Encoding']='utf8';"]
set unstable
set lists

# Repo definitions override the shared template's (imported above).
set allow-duplicate-recipes
set allow-duplicate-variables

# Shared celestia-devtools recipes — NOT in git. Stage with: just fetch.
# `import?` silently skips when absent, so this justfile parses pre-fetch.
import? "./.just/celestia-devtools.just"

python := if os_family() == "windows" { "python" } else { "python3" }

default:
    @just --list

# ============================================================================
# Build tasks
# ============================================================================

# Build all crates. Release by default; `--dev` for debug, `--clean` to clean first.
build *FLAGS='':
    just _build ":" "cargo build --all" "cargo build --release --all" {{FLAGS}}

# ============================================================================
# Code quality checks
# ============================================================================

# Check compilation
#
# `--workspace` makes both recipes below cover every workspace crate:
# without it the root package (the checkout root carries its own
# `[package]`) is the only thing `just ci` compiles and lints, and a
# break in kirino-session or kirino-macro stays invisible until the
# lint workflows run — their clippy step runs exactly this clippy
# command, and without `--workspace` the recipes would diverge from it.
check:
    @echo "Checking compilation..."
    cargo check --workspace --all-targets --all-features

# Run Clippy linter
clippy:
    @echo "Running Clippy..."
    cargo clippy --workspace --all-targets --all-features -- -D warnings

# Format all code
fmt:
    just fmt-toml
    cargo fmt --all
    python3 scripts/enforce_use_groups.py

# Check formatting without modifying files
fmt-check:
    @echo "Checking code formatting..."
    cargo fmt --all -- --check

# Enforce use statement grouping (which statement holds which members) — rewrites files
enforce-groups:
    @echo "Enforcing use statement grouping..."
    {{python}} scripts/enforce_use_groups.py

# Check use statement grouping without modifying files
enforce-groups-check:
    @echo "Checking use statement grouping..."
    {{python}} scripts/enforce_use_groups.py --check

# ============================================================================
# Test tasks
# ============================================================================

# Run the whole test suite.
#
# `--all-features` so the modules behind an off-by-default feature
# (`auth-oauth`, `auth-oidc-provider`, and kirino-session's `relay`) are
# compiled and tested here too: with the default feature set a PR that
# touches them is green without ever reaching them. `--workspace` (not
# `--lib`) so the macro crate, the session crate, the `tests/` directories
# and the doc tests run as well — the same scope the CI workflow tests, so
# `just ci` and CI cannot disagree about what "tested" means.
test:
    @echo "Running tests..."
    cargo test --workspace --all-features

# ============================================================================
# CI
# ============================================================================

# Run all CI checks (check + clippy + fmt-check + enforce-groups-check + test)
ci: check clippy fmt-check enforce-groups-check test
    @echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    @echo "All CI checks passed!"
    @echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# ============================================================================
# Cleanup
# ============================================================================

# Clean all build artifacts
clean:
    cargo clean
