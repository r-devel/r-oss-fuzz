#!/usr/bin/env python3
"""Check each carried fix against the pull request it was taken from.

A patch in patches/ is a copy of an upstream proposal, and the copy can
go stale in ways the apply check (R_PATCH_ONLY=1 R_PATCH_STRICT=1
./ossfuzz.sh) does not see: the pull request is revised, it is closed,
or trunk moves under it and it stops merging.  For every patch whose
"Upstream status:" cites an r-devel/r-svn pull request, this prints

    state    OPEN, CLOSED or MERGED.  R core commits to SVN and never
             merges on GitHub, so OPEN says nothing about whether the
             fix landed (the apply check does); a pull request that is
             not open either landed and was closed by hand, in which
             case the patch should already be gone, or was given up.
    merges   whether GitHub can merge it into its base branch.  Shown
             but not counted: most conflicts are in the regression
             test file, which is not carried.  Together with "part" or
             "differs" a conflict usually means that the patch was
             rebased here and the pull request was not.
    carried  how the patch compares with the pull request's diff, over
             the files the patch touches:
               same     both make the same change
               part     the pull request changes more: lines in those
                        files, or files other than tests and NEWS
               differs  the patch makes a change the pull request does
                        not, so one of them was edited without the other

Patches citing the same pull request are compared with it together.  The
comparison is of the lines each side adds and removes per file, as
multisets and after cancelling a line that a side both adds and removes:
the same change is cut into different hunks depending on the base it is
diffed against, so the diff texts differ when the changes do not.  A
reordering of the same lines therefore goes unnoticed.

A patch that is "part" on purpose says so with a header line

    Carried in part: <why>

and is then not counted.  It still hides a later addition to the pull
request, so use it only where the difference is permanent.

Exit status: 0 every patch is in step, 1 something needs a look, 2 error.
Needs gh, authenticated or with GH_TOKEN set; the pull requests are
public.  Only read requests are made.

Usage:
    scripts/check-carries.py [--verbose] [PATCH ...]

PATCH limits the check to the named patches, by path or by number
(0024).  --verbose prints the lines behind each "part" or "differs".
"""

import argparse
import collections
import concurrent.futures
import json
import pathlib
import re
import subprocess
import sys
import time

UPSTREAM_OWNER = "r-devel"
UPSTREAM_NAME = "r-svn"
UPSTREAM_REPO = UPSTREAM_OWNER + "/" + UPSTREAM_NAME

REPO = pathlib.Path(__file__).resolve().parent.parent

# What a carry leaves out of its pull request by convention: the
# regression test and the NEWS entry, which conflict with trunk far more
# often than the fix does.
UNCARRIED_PREFIXES = ("tests/", "doc/NEWS")

HUNK_HEADER = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")
PR_CITATION = re.compile(r"r-devel/r-svn\s+PR\s+#(\d+)")
PARTIAL_MARKER = re.compile(r"^Carried in part:", re.MULTILINE)

# GitHub computes mergeability on demand and answers UNKNOWN until it has.
MERGEABLE_RETRIES = 3
MERGEABLE_RETRY_SECONDS = 4


class Failure(Exception):
    pass


def gh(*args):
    try:
        result = subprocess.run(
            ["gh", *args],
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        raise Failure("needs gh (https://cli.github.com)")

    if result.returncode != 0:
        lines = result.stderr.strip().splitlines()
        raise Failure("gh %s: %s" % (" ".join(args[:3]), lines[-1] if lines else "failed"))
    return result.stdout


def diff_path(field):
    path = field.split("\t")[0].strip()
    if path == "/dev/null":
        return None
    return re.sub(r"^[ab]/", "", path)


def parse_diff(text):
    """Split a patch into its header and the lines it adds and removes.

    Returns (header, {path: (added, removed)}) with a Counter of lines
    for each side.  Hunk bodies are consumed by the line counts in their
    "@@" headers, so a removed line that starts with "-- " is never taken
    for a file header.
    """
    lines = text.split("\n")
    changes = {}
    header_end = None
    path = None

    i = 0
    while i < len(lines):
        line = lines[i]

        if line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            if header_end is None:
                header_end = i
            path = diff_path(lines[i + 1][4:]) or diff_path(line[4:])
            changes.setdefault(path, (collections.Counter(), collections.Counter()))
            i += 2
            continue

        hunk = HUNK_HEADER.match(line)
        if hunk and path is not None:
            added, removed = changes[path]
            old_left = int(hunk.group(1) or 1)
            new_left = int(hunk.group(2) or 1)
            i += 1
            while i < len(lines) and (old_left > 0 or new_left > 0):
                body = lines[i]
                if body.startswith("+"):
                    added[body[1:]] += 1
                    new_left -= 1
                elif body.startswith("-"):
                    removed[body[1:]] += 1
                    old_left -= 1
                elif not body.startswith("\\"):
                    old_left -= 1
                    new_left -= 1
                i += 1
            continue

        if line.startswith("diff --git ") and header_end is None:
            header_end = i
        i += 1

    header = "\n".join(lines[: header_end if header_end is not None else len(lines)])
    return header, changes


def net_change(added, removed):
    """Cancel the lines a diff both adds and removes."""
    return added - removed, removed - added


def cited_pull_request(header):
    status = header.find("Upstream status:")
    if status < 0:
        return None
    match = PR_CITATION.search(header, status)
    return int(match.group(1)) if match else None


def select_patches(names):
    patches = sorted((REPO / "patches").glob("*.patch"))
    if not names:
        return patches

    selected = []
    for name in names:
        matches = [p for p in patches if p.name.startswith(name) or p.resolve() == pathlib.Path(name).resolve()]
        if not matches:
            raise Failure("no patch in patches/ matches '%s'" % name)
        selected.extend(matches)
    return sorted(set(selected))


def pull_request_states(numbers):
    """Return {number: (state, mergeable)} from one GraphQL request."""
    fields = " ".join(
        "p%d: pullRequest(number: %d) { state mergeable }" % (n, n)
        for n in numbers
    )
    query = 'query { repository(owner: "%s", name: "%s") { %s } }' % (
        UPSTREAM_OWNER,
        UPSTREAM_NAME,
        fields,
    )

    for attempt in range(MERGEABLE_RETRIES):
        data = json.loads(gh("api", "graphql", "-f", "query=" + query))
        nodes = data["data"]["repository"]
        states = {n: (nodes["p%d" % n]["state"], nodes["p%d" % n]["mergeable"]) for n in numbers}
        pending = [n for n in numbers if states[n] == ("OPEN", "UNKNOWN")]
        if not pending:
            break
        if attempt + 1 < MERGEABLE_RETRIES:
            time.sleep(MERGEABLE_RETRY_SECONDS)
    return states


def pull_request_diff(number):
    return gh("pr", "diff", str(number), "-R", UPSTREAM_REPO, "--color=never")


def compare(carried, upstream):
    """Compare the carried change with the pull request's.

    Both arguments map a path to its (added, removed) Counters.  Returns
    (only_patch, only_upstream, uncarried_files): per path, the changed
    lines only one side has, as lists of "+line" / "-line"; and the files
    only the pull request touches, bar those left out by convention.
    """
    only_patch = {}
    only_upstream = {}
    empty = (collections.Counter(), collections.Counter())

    for path in sorted(carried):
        ours_added, ours_removed = net_change(*carried[path])
        theirs_added, theirs_removed = net_change(*upstream.get(path, empty))

        ours = ["+" + l for l in (ours_added - theirs_added).elements()]
        ours += ["-" + l for l in (ours_removed - theirs_removed).elements()]
        theirs = ["+" + l for l in (theirs_added - ours_added).elements()]
        theirs += ["-" + l for l in (theirs_removed - ours_removed).elements()]

        if ours:
            only_patch[path] = ours
        if theirs:
            only_upstream[path] = theirs

    uncarried_files = sorted(
        path
        for path in upstream
        if path not in carried and not path.startswith(UNCARRIED_PREFIXES)
    )
    return only_patch, only_upstream, uncarried_files


def main():
    parser = argparse.ArgumentParser(
        description="Check each carried fix against the pull request it was taken from.",
    )
    parser.add_argument("--verbose", action="store_true", help="print the lines behind each 'part' or 'differs'")
    parser.add_argument("patches", nargs="*", metavar="PATCH", help="patch path or number (default: all of patches/)")
    args = parser.parse_args()

    # Read the patches and group them by the pull request they cite.
    groups = collections.OrderedDict()
    uncited = []
    for patch in select_patches(args.patches):
        header, changes = parse_diff(patch.read_text(errors="replace"))
        number = cited_pull_request(header)
        if number is None:
            uncited.append(patch)
            continue

        group = groups.setdefault(number, {"patches": [], "changes": {}, "declared": True})
        group["patches"].append(patch)
        group["declared"] = group["declared"] and bool(PARTIAL_MARKER.search(header))
        for path, (added, removed) in changes.items():
            total = group["changes"].setdefault(path, (collections.Counter(), collections.Counter()))
            total[0].update(added)
            total[1].update(removed)

    if not groups:
        raise Failure("no patch cites an %s pull request" % UPSTREAM_REPO)

    # Fetch each pull request's state and diff.
    numbers = list(groups)
    states = pull_request_states(numbers)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        diffs = dict(zip(numbers, pool.map(pull_request_diff, numbers)))

    # Compare, and print a row per patch.
    rows = []
    notes = []
    flagged = 0
    conflicting = 0
    for number, group in groups.items():
        state, mergeable = states[number]
        _, upstream = parse_diff(diffs[number])
        only_patch, only_upstream, uncarried_files = compare(group["changes"], upstream)
        label = "#%d (%s)" % (number, ", ".join(p.name[:4] for p in group["patches"]))
        problems = []

        if state != "OPEN":
            problems.append("is %s: if the fix landed, delete the patch; if not, decide whether to keep carrying it" % state)

        merges = {"MERGEABLE": "yes", "CONFLICTING": "conflict"}.get(mergeable, "?")
        if state != "OPEN":
            merges = "-"
        elif mergeable == "CONFLICTING":
            conflicting += 1

        if only_patch:
            verdict = "differs"
            problems.append("the patch makes changes the pull request does not")
        elif only_upstream or uncarried_files:
            verdict = "part"
            if not group["declared"]:
                problems.append("the pull request changes more than the patch carries (no 'Carried in part:' line)")
        else:
            verdict = "same"

        for path in sorted(set(only_patch) | set(only_upstream)):
            detail = "%s: %s: %d changed line(s) only in the patch, %d only in the pull request" % (
                label,
                path,
                len(only_patch.get(path, [])),
                len(only_upstream.get(path, [])),
            )
            if problems or args.verbose:
                notes.append(detail)
            if args.verbose:
                notes.extend("    patch         " + l for l in only_patch.get(path, []))
                notes.extend("    pull request  " + l for l in only_upstream.get(path, []))
        if uncarried_files and (problems or args.verbose):
            notes.append("%s: not carried: %s" % (label, ", ".join(uncarried_files)))
        notes.extend("%s: %s" % (label, problem) for problem in problems)

        if problems:
            flagged += 1
        elif verdict == "part":
            verdict = "part (declared)"
        for patch in group["patches"]:
            rows.append((patch.name[:4], "#%d" % number, state, merges, verdict, "<--" if problems else ""))

    print("%-6s %-13s %-7s %-9s %s" % ("patch", "pull request", "state", "merges", "carried"))
    for row in sorted(rows):
        print(("%-6s %-13s %-7s %-9s %s  %s" % row).rstrip())
    for patch in uncited:
        print("%-6s no %s pull request cited" % (patch.name[:4], UPSTREAM_REPO))

    if notes:
        print()
        print("\n".join(notes))

    print()
    print(
        "check-carries.py: %d patch(es) against %d pull request(s): %s; %d conflict(s) with the base"
        % (len(rows), len(groups), "%d need a look" % flagged if flagged else "all in step", conflicting)
    )
    return 1 if flagged else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Failure as failure:
        print("check-carries.py: %s" % failure, file=sys.stderr)
        sys.exit(2)
