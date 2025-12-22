#!/usr/bin/env bash
set -euo pipefail
echo "== CI: format, lint, test, build =="
cargo fmt -- --check || { echo 'Run cargo fmt' ; exit 1; }
cargo clippy -- -D warnings
cargo test --release
cargo build --release
echo "CI run completed"
