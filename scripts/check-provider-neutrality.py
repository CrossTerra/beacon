"""Check new public text against a private, newline-separated literal denylist.

Usage: python3 scripts/check-provider-neutrality.py BASE PRIVATE_TERMS [PR_BODY]
Use a committed tree. Only file names and diff line numbers are reported.
"""

import pathlib
import re
import subprocess
import sys


def matches(diff, terms):
    path, line = None, 0
    for row in diff.splitlines():
        if row.startswith("diff --git "):
            path, line = None, 0
        elif match := re.match(r"^@@ .* \+(\d+)(?:,\d+)? @@", row):
            line = int(match[1])
        elif row.startswith("+++ ") and not line:
            path = row[4:]
            if path != "/dev/null" and any(term in path.casefold() for term in terms):
                yield "new file name contains a private term"
        elif path and line:
            if row.startswith("+") and any(term in row[1:].casefold() for term in terms):
                yield f"{path}:{line}: private term"
            if row.startswith(("+", " ")):
                line += 1


def main():
    if len(sys.argv) not in (3, 4):
        raise SystemExit(__doc__)
    terms = {s.strip().casefold() for s in pathlib.Path(sys.argv[2]).read_text().splitlines() if s.strip()}
    if not terms:
        raise SystemExit("A private term list is required.")
    base = subprocess.check_output(["git", "rev-parse", "--verify", "--end-of-options", sys.argv[1] + "^{commit}"], text=True).strip()
    diff = subprocess.check_output(["git", "diff", "--no-ext-diff", "--unified=0", base, "HEAD", "--"], text=True)
    problems = list(matches(diff, terms))
    if len(sys.argv) == 4:
        body = pathlib.Path(sys.argv[3]).read_text().casefold()
        if any(term in body for term in terms):
            problems.append("PR text contains a private term")
    for problem in problems:
        print(problem, file=sys.stderr)
    return int(bool(problems))


if __name__ == "__main__":
    raise SystemExit(main())
