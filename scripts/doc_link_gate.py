#!/usr/bin/env python3
"""Hold `cargo doc` for `kirino-crypto` to its recorded broken-link baseline.

The facade carries pre-existing broken intra-doc links, so "warnings are
errors" cannot be the gate yet: it would fail on debt nobody introduced. What
*can* be a gate is the count per feature combination - the baseline lives in
`docs/doc-baseline.toml`, and this script fails when a combination exceeds it.

Why a count and not the link names: the names churn as modules move, while the
number is the thing a reviewer ratchets down. A PR that fixes a link lowers the
number in the same commit; a PR that adds one has to raise it and say why.

    python3 scripts/doc_link_gate.py                # compare against the baseline
    python3 scripts/doc_link_gate.py --selftest     # prove the gate can fail
    python3 scripts/doc_link_gate.py --print        # show what it measured
"""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / "docs" / "doc-baseline.toml"
CRATE = "kirino-crypto"
UNRESOLVED = re.compile(r"error\[?[\w:]*\]?: unresolved link to `(?P<target>[^`]+)`")


def count_broken_links(features: str) -> tuple[int, list[str]]:
    """`cargo doc` for one feature combination; return (count, reported targets)."""
    command = ["cargo", "doc", "-p", CRATE, "--no-deps", "--quiet"]

    if features == "no-default-features":
        command.append("--no-default-features")
    elif features == "all-features":
        command.append("--all-features")
    elif features:
        command += ["--no-default-features", "--features", features]

    # A broken link makes the build exit non-zero (the root manifest denies the
    # lint), so the output is read regardless of the return code.
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
    output = result.stdout + result.stderr
    targets = [match.group("target") for match in UNRESOLVED.finditer(output)]

    return len(targets), targets


def read_baseline() -> dict[str, int]:
    with BASELINE.open("rb") as handle:
        return tomllib.load(handle)["combinations"]


def compare() -> int:
    baseline = read_baseline()
    failures: list[str] = []

    for features, allowed in baseline.items():
        measured, targets = count_broken_links(features)
        label = features or "default"

        if measured > allowed:
            failures.append(f"  {label}: {measured} broken link(s), baseline {allowed} - {sorted(set(targets))}")
            continue

        note = "" if measured == allowed else f" (baseline {allowed} - ratchet docs/doc-baseline.toml down)"

        print(f"  {label}: {measured}{note}")

    if failures:
        print("\nDoc links regressed:", file=sys.stderr)
        print("\n".join(failures), file=sys.stderr)
        print(
            "\nFix the link, or raise the baseline in docs/doc-baseline.toml and say why in the PR.",
            file=sys.stderr,
        )
        return 1

    return 0


def selftest() -> int:
    """Plant one dangling link and prove the measurement notices it."""
    scratch = ROOT / "packages" / "crypto" / "src" / "doc_gate_selftest.rs"

    if scratch.exists():
        print(f"refusing to run: {scratch} already exists", file=sys.stderr)
        return 1

    # `this_link_does_not_exist` resolves nowhere in any feature combination,
    # and the `//!` doc makes it part of the crate docs rather than dead code
    # the compiler strips.
    scratch.write_text(
        "//! Gate self-test: this line carries a link to [`this_link_does_not_exist`].\n",
        encoding="utf-8",
    )

    try:
        before, _ = count_broken_links("")
        # Declaring the module is what makes rustdoc look at it.
        declared = ROOT / "packages" / "crypto" / "src" / "lib.rs"
        original = declared.read_text(encoding="utf-8")
        declared.write_text(original + "\n#[cfg(doc)]\npub mod doc_gate_selftest;\n", encoding="utf-8")

        try:
            after, targets = count_broken_links("")
        finally:
            declared.write_text(original, encoding="utf-8")
    finally:
        scratch.unlink(missing_ok=True)

    planted = "this_link_does_not_exist" in " ".join(targets)

    if after == before + 1 and planted:
        print(f"selftest: OK (default combination went {before} -> {after} with the planted link)")
        return 0

    print(
        f"selftest: FAILED - planted link not detected (before {before}, after {after}, seen {targets})",
        file=sys.stderr,
    )
    return 1


def main(argv: list[str]) -> int:
    if "--selftest" in argv:
        return selftest()

    if "--print" in argv:
        for features in read_baseline():
            measured, targets = count_broken_links(features)
            print(f"{features or 'default'}: {measured} {sorted(set(targets))}")
        return 0

    return compare()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
