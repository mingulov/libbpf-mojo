# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Check one selected test file's plain TestSuite report (pinned Mojo 1.2)."""
from pathlib import Path
import re
import sys


def complete(source, output):
    # Omitted kernel cases may emit NOT_RUN outside the report. They are
    # not selections. A selected SKIP, by contrast, can still exit zero.
    # Ignore ordinary diagnostics such as "Running a setup check".
    prefix = re.compile(r"^\s*(?:Running\s+\d+\s+tests?\s+for\b|(?:PASS|SKIP|FAIL|Summary)\s*\[)")
    rows = [line.strip() for line in output.splitlines() if prefix.match(line)]
    if len(rows) < 3:
        return False
    start = re.fullmatch(r"Running ([1-9]\d*) tests? for (.+)", rows[0])
    if not start or Path(start[2]).resolve() != source.resolve():
        return False
    count = start[1]
    if count != str(len(rows) - 2):
        return False
    names = set()
    for row in rows[1:-1]:
        passed = re.fullmatch(r"PASS\s+\[[^]]+\]\s+(.+)", row)
        if not passed or passed[1] in names:
            return False
        names.add(passed[1])

    end = re.fullmatch(r"Summary\s+\[[^]]+\]\s+(\d+) tests? run:\s*(\d+) passed\s*,"
                       r"\s*0 failed\s*,\s*0 skipped", rows[-1])
    return bool(end and end[1] == end[2] == count)


if __name__ == "__main__":
    source, log = map(Path, sys.argv[1:])
    if not complete(source, log.read_text()):
        sys.exit(f"test: incomplete Mojo TestSuite for {source}")
