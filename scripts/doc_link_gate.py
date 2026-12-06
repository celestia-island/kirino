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
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / "docs" / "doc-baseline.toml"
CRATE = "kirino-crypto"
#: rustdoc's link lints, counted per class: a build can go red on the second or
#: third while the first is unchanged, and a gate that watched only the first
#: would wave that through.
LINT_CLASSES = {
    "unresolved": re.compile(r"error\[?[\w:]*\]?: unresolved link to `(?P<target>[^`]+)`"),
    "redundant": re.compile(r"error\[?[\w:]*\]?: redundant explicit link target"),
    "private": re.compile(r"error\[?[\w:]*\]?: public documentation for `[^`]+` links to private item"),
}


#: The combinations this gate knows how to build. A baseline key outside this
#: set is a typo, not an extension: `cargo` accepts any `--features` name for a
#: crate that does not declare it, so a misspelling measures a real build of the
#: wrong thing and compares it against its own key.
KNOWN_COMBINATIONS = frozenset(
    {
        "",
        "no-default-features",
        "classic",
        "sm",
        "pq",
        "kem",
        "classic,pq",
        "sm,pq",
        "full",
        "kem,pq",
        "all-features",
    },
)


#: Set while this process is the one running the selftest.
_IN_SELFTEST = [False]

#: Scratch target dirs, removed after every measurement has read its output.
_SCRATCH_DIRS: list[Path] = []


def _cleanup_scratch_dirs() -> None:
    while _SCRATCH_DIRS:
        shutil.rmtree(_SCRATCH_DIRS.pop(), ignore_errors = True)


#: Dropped by the selftest while it holds a planted link in the tree, so a
#: measurement started concurrently refuses instead of reporting the plant.
SELFTEST_MARKER = Path(tempfile.gettempdir()) / "doc-link-gate-selftest.running"


#: How old an abandoned scratch directory must be before a starting run removes
#: it. An in-flight measurement owns its directory for as long as one `cargo doc`
#: takes; anything older than this is a corpse.
_ABANDONED_AFTER_SECONDS = 30 * 60


def _reclaim_abandoned_scratch_dirs() -> int:
    """Remove scratch directories a killed run left behind.

    `SIGKILL` cannot be handled and `SIGINT` is swallowed by `subprocess.run`,
    so a measurement killed mid-build strands a full target tree - two of them
    measured at 106 MiB each on this host. Waiting on signal handling would be
    wishful; what a starting run can do is clean up after the last one.
    """
    reclaimed = 0
    parent = Path(tempfile.gettempdir())

    for candidate in parent.glob("doc-link-gate-*"):
        if not candidate.is_dir() or candidate == SELFTEST_MARKER:
            continue

        try:
            age = time.time() - candidate.stat().st_mtime
        except OSError:
            continue

        if age < _ABANDONED_AFTER_SECONDS:
            continue

        shutil.rmtree(candidate, ignore_errors = True)
        reclaimed += 1

    return reclaimed


def scratch_target_dir() -> Path:
    """A fresh target directory for one measurement, removed by the caller."""
    return Path(tempfile.mkdtemp(prefix = "doc-link-gate-"))


def count_broken_links(features: str) -> tuple[dict[str, int], list[str], int]:
    """`cargo doc` for one combination; return ({class: count}, unresolved targets, rc)."""
    if SELFTEST_MARKER.exists() and not _IN_SELFTEST[0]:
        raise RuntimeError(
            "a selftest is running and has a planted link in the tree; "
            "measure again once it finishes"
        )

    # A private target directory per measurement: one review suspected stale
    # rustdoc output behind a contradictory pair of runs, and four attempts could
    # not reproduce it - so this is not a fix for a known failure. What it buys
    # is that the question cannot come back: without it, a verdict depends on
    # what else ran in the same `target`, which is the one input a gate should
    # not have. CI sets no `CARGO_TARGET_DIR` and runs no clean step.
    #
    # The cost is a full doc build per cell with no cache: eleven cells, a few
    # minutes rather than seconds.
    command = [
        "cargo",
        "doc",
        "-p",
        CRATE,
        "--no-deps",
        "--quiet",
        "--target-dir",
        str(scratch_target_dir()),
    ]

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
    counts = {name: len(pattern.findall(output)) for name, pattern in LINT_CLASSES.items()}
    targets = LINT_CLASSES["unresolved"].findall(output)

    # The first class is the one the baseline's numbers are about; the other two
    # are held at zero, because neither has any instance in this tree and a new
    # one is always somebody's mistake.
    # Registered now, removed once the whole run has read its output. Deleting
    # inside the measurement left a window another process could observe: seen
    # as `--print` and `compare` reporting different counts for one cell, and
    # once as a link that exists in no source file.
    _SCRATCH_DIRS.append(Path(command[command.index("--target-dir") + 1]))

    return counts, targets, result.returncode


def read_baseline() -> dict[str, int]:
    with BASELINE.open("rb") as handle:
        return tomllib.load(handle)["combinations"]


def verdict(measured: int, allowed: int) -> str:
    """Classify one combination's measurement against its allowance.

    Three answers rather than a boolean because `under` is what the ratchet
    hint is about. `compare()` does not read this to decide pass/fail - it
    tests the comparison inline and cross-checks this helper against that
    result, so a mutation in either one is loud (the helper alone used to
    decide, and inverting it waved real regressions through). The selftest
    drives this directly.
    """
    if measured > allowed:
        return "over"

    if measured < allowed:
        return "under"

    return "at"


def compare() -> int:
    baseline = read_baseline()
    failures: list[str] = []

    if not baseline:
        print("baseline is empty - the gate would pass anything; refusing", file=sys.stderr)
        return 1

    # Every known combination needs a cell. A subset check let a deleted key pass
    # because another cell's count was larger - the combination simply stopped
    # being measured while the gate stayed green.
    missing = KNOWN_COMBINATIONS - baseline.keys()

    if missing:
        # Dropping one key is not the same as an empty table, and it used to
        # pass green: the combination simply went unmeasured.
        print(f"baseline has no cell for: {sorted(missing)}", file=sys.stderr)

        return 1

    unknown = [features for features in baseline if features not in KNOWN_COMBINATIONS]

    if unknown:
        # A typo ("kem," for "kem") used to run a different combination and
        # report green: cargo accepts an unknown feature name for a crate that
        # does not declare it, so the measurement was real but of the wrong
        # thing, and the baseline key it was compared with was the typo's own.
        print(
            f"baseline names combination(s) this gate does not know: {unknown}",
            file=sys.stderr,
        )
        print(f"known: {sorted(KNOWN_COMBINATIONS)}", file=sys.stderr)

        return 1

    for features, allowed in baseline.items():
        counts, targets, _code = count_broken_links(features)
        measured = counts["unresolved"]
        label = features or "default"

        extra = {name: count for name, count in counts.items() if name != "unresolved" and count}

        if extra:
            failures.append(f"  {label}: rustdoc lint class(es) with no allowance - {extra}")
            continue

        # A build that failed while reporting no unresolved links is not a
        # clean build: either a lint class this table does not count fired, or
        # the feature string named something cargo could not build - and in the
        # second case the count is of the wrong thing entirely. Counting alone
        # said "0, ratchet down" for a tree with five real links.
        if measured == 0 and _code != 0:
            failures.append(
                f"  {label}: doc build failed (rc={_code}) while reporting no unresolved links "
                "- the measurement is not of a clean build"
            )
            continue

        found = verdict(measured, allowed)

        # The failure test is written here, plainly, rather than read off
        # `verdict()`: that helper is what the selftest drives, and a mutation
        # inside it turned every real regression into "at" while the main path
        # stayed green. The inline test is what decides now, `verdict()` only
        # shapes the ratchet hint - so an inverted `verdict()` cannot hide a
        # regression. Two mutations, though, still travel alone: inverting this
        # line, or (before) inverting the helper. The cross-check below makes
        # the first one loud.
        inline_over = measured > allowed
        helper_over = verdict(measured, allowed) == "over"

        if inline_over != helper_over:
            failures.append(
                f"  {label}: the baseline comparison disagrees with itself - inline says "
                f"over={inline_over}, verdict() says {verdict(measured, allowed)!r}"
            )
            continue

        if inline_over:
            failures.append(f"  {label}: {measured} broken link(s), baseline {allowed} - {sorted(set(targets))}")
            continue

        # A measurement of zero is not a ratchet opportunity - it is a build
        # that reported nothing, and the baseline's number is what the other
        # combinations are held to.
        note = ""
        if found == "under" and measured > 0:
            note = f" (baseline {allowed} - ratchet docs/doc-baseline.toml down)"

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
        before, baseline_targets, _ = count_broken_links("")
        before = before["unresolved"]

        if "this_link_does_not_exist" in baseline_targets:
            print("selftest: the tree already carries the planted link - refusing to judge", file=sys.stderr)

            return 1
        # Tell any concurrent measurement that the tree carries the plant.
        SELFTEST_MARKER.touch()
        _IN_SELFTEST[0] = True

        # Declaring the module is what makes rustdoc look at it.
        declared = ROOT / "packages" / "crypto" / "src" / "lib.rs"
        original = declared.read_text(encoding="utf-8")
        declared.write_text(original + "\n#[cfg(doc)]\npub mod doc_gate_selftest;\n", encoding="utf-8")

        try:
            after, targets, _ = count_broken_links("")
            after = after["unresolved"]
        finally:
            declared.write_text(original, encoding="utf-8")
    finally:
        scratch.unlink(missing_ok=True)
        SELFTEST_MARKER.unlink(missing_ok=True)
        _IN_SELFTEST[0] = False

    direction = [
        verdict(6, 5) == "over",
        verdict(5, 5) == "at",
        verdict(4, 5) == "under",
        # The inversion that motivated this check: `measured < allowed` would
        # call a regression "under" and a clean tree "over".
        verdict(7, 5) != "under",
    ]

    if not all(direction):
        print(f"selftest: FAILED - verdict() is not ordering as it should: {direction}", file=sys.stderr)

        return 1

    planted = "this_link_does_not_exist" in " ".join(targets)

    if after == before + 1 and planted:
        print(f"selftest: OK (default combination went {before} -> {after} with the planted link)")
        return 0

    print(
        f"selftest: FAILED - planted link not detected (before {before}, after {after}, seen {targets})",
        file=sys.stderr,
    )
    return 1


USAGE = """usage: doc_link_gate.py [--selftest | --print | --check]

  (no argument)  compare every baseline combination against a fresh `cargo doc`
  --check        the same comparison, named, so a script can say what it means
  --print        show what each combination measures, without judging
  --selftest     plant a dangling link and prove the checker notices
"""


def main(argv: list[str]) -> int:
    try:
        return _run(argv)
    finally:
        _cleanup_scratch_dirs()


def _run(argv: list[str]) -> int:
    # Before measuring anything: a run that was killed left its target tree on
    # disk, and nothing else will ever remove it.
    reclaimed = _reclaim_abandoned_scratch_dirs()

    if reclaimed:
        print(f"reclaimed {reclaimed} abandoned scratch dir(s)", file = sys.stderr)

    known = {"--selftest", "--print", "--check", "-h", "--help"}

    unknown = [argument for argument in argv if argument not in known]

    if unknown:
        # A typo used to degrade silently into the full comparison and report
        # green; the peer `enforce_use_groups.py` exits 2 for the same reason.
        print(f"unknown argument(s): {' '.join(unknown)}\n\n{USAGE}", file=sys.stderr)

        return 2

    if "-h" in argv or "--help" in argv:
        print(USAGE, end = "")

        return 0

    if "--selftest" in argv:
        return selftest()

    if "--print" in argv:
        for features in read_baseline():
            counts, targets, _ = count_broken_links(features)
            print(f"{features or 'default'}: {counts} {sorted(set(targets))}")

        return 0

    return compare()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
