#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Keep validation separate from distribution without running a hosted job."""

from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
PUSH_TAG = "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"


def step(text, title):
    entries = text.split("      - name: ")
    matches = [item.split("\n", 1)[1] for item in entries[1:]
               if item.split("\n", 1)[0].strip() == title]
    if len(matches) != 1:
        raise AssertionError(f"expected exactly one workflow step: {title}")
    return matches[0]


class ReleaseScope(unittest.TestCase):
    def test_validation_jobs_use_read_only_checkouts(self):
        for name in ("offline.yml", "package.yml", "privileged.yml"):
            with self.subTest(workflow=name):
                text = (WORKFLOWS / name).read_text()
                self.assertIn("\npermissions:\n  contents: read\n", text)
                self.assertNotIn(": write", text)
                checkouts = text.split("- uses: actions/checkout@")[1:]
                self.assertTrue(checkouts)
                for checkout in checkouts:
                    step_body = checkout.split("\n      - ", 1)[0]
                    self.assertIn("persist-credentials: false", step_body)

    def test_only_tag_pushes_can_attest_or_publish(self):
        text = (WORKFLOWS / "release.yml").read_text()
        # A manual dispatch ref can be a tag. Checking only the ref
        # risks turning a manual dry run into a real publication.
        for title in ("Tag matches package version", "Attest build provenance",
                      "Publish GitHub Release"):
            with self.subTest(title=title):
                body = step(text, title)
                self.assertEqual(re.findall(r"^        if: (.+)$", body, re.M),
                                 [PUSH_TAG])
        self.assertIn("gh release upload", step(text, "Publish GitHub Release"))
        self.assertIn("actions/attest-build-provenance@",
                      step(text, "Attest build provenance"))

    def test_ordinary_ci_keeps_only_the_checked_hash(self):
        text = (WORKFLOWS / "package.yml").read_text()
        self.assertIn("./tools/test package || exit 1",
                      step(text, "Clean-room package lane"))
        self.assertEqual(text.count("actions/upload-artifact@"), 1)
        receipt = step(text, "Keep proof of the tested package")
        self.assertIn("actions/upload-artifact@", receipt)
        self.assertIn("path: dist/SHA256SUMS.txt", receipt)
        self.assertNotIn(".tar.gz", receipt)
        body = step(text, "Hash the tested package")
        command = textwrap.dedent(body.split("run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as work:
            dest = Path(work) / "dist"
            dest.mkdir()

            def run():
                return subprocess.run(["bash", "-euc", command], cwd=work,
                                      capture_output=True, text=True)

            self.assertNotEqual(run().returncode, 0)
            first = dest / "libbpf-mojo-0.3.0.tar.gz"
            first.write_bytes(b"fixture")
            self.assertEqual(run().returncode, 0)
            subprocess.run(["sha256sum", "--check", "SHA256SUMS.txt"],
                           cwd=dest, check=True, capture_output=True)
            (dest / "libbpf-mojo-0.3.1.tar.gz").write_bytes(b"other")
            self.assertNotEqual(run().returncode, 0)


if __name__ == "__main__":
    unittest.main()
