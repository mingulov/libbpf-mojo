#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Keep validation separate from distribution without running a hosted job."""

from pathlib import Path
import json
import os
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

    def test_kernel_jobs_admit_only_known_sources_before_checkout(self):
        for name in ("package.yml", "privileged.yml"):
            with self.subTest(workflow=name), tempfile.TemporaryDirectory() as work:
                text = (WORKFLOWS / name).read_text()
                self.assertIn("\n  pull_request:\n    types: [opened, reopened, synchronize]\n", text)
                self.assertNotIn("pull_request_target", text)
                self.assertNotIn("secrets.", text)
                self.assertNotIn("continue-on-error", text)
                self.assertIn("runs-on: ubuntu-26.04", text)
                self.assertIn("steps:\n      - name: Select a trusted commit", text)
                gate = step(text, "Select a trusted commit").split("\n      - uses:", 1)[0]
                self.assertIn("id: source", gate)
                self.assertIn("BASE_ID: ${{ github.event.repository.id }}", gate)
                self.assertIn("HEAD_ID: ${{ github.event.pull_request.head.repo.id }}", gate)
                self.assertIn("HEAD_SHA: ${{ github.event.pull_request.head.sha }}", gate)
                self.assertIn("ref: ${{ steps.source.outputs.sha }}", text)
                self.assertIn('git rev-parse HEAD', step(text, "Check the selected commit"))
                command = textwrap.dedent(gate.split("run: |\n", 1)[1])
                output = Path(work) / "output"
                summary = Path(work) / "summary"
                for event, base, repo, sha, expected in (
                    ("pull_request", "12", "12", "a" * 40, "a" * 40),
                    ("push", "12", "", "", "b" * 40),
                    ("workflow_dispatch", "12", "", "", "b" * 40),
                    ("pull_request", "12", "13", "a" * 40, None),
                    ("pull_request", "", "", "a" * 40, None),
                    ("pull_request", "12", "", "a" * 40, None),
                    ("pull_request", "12", "12", "", None),
                    ("pull_request", "12", "12", "main", None),
                    ("pull_request_target", "12", "12", "a" * 40, None),
                ):
                    output.write_text("")
                    summary.write_text("")
                    result = subprocess.run(
                        ["bash", "-euc", command], cwd=work, capture_output=True,
                        env=dict(GITHUB_EVENT_NAME=event, GITHUB_REF_TYPE="branch", BASE_ID=base,
                                 HEAD_ID=repo, HEAD_SHA=sha, GITHUB_SHA="b" * 40,
                                 GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(summary)),
                    )
                    if expected:
                        self.assertEqual(result.returncode, 0)
                        self.assertEqual(output.read_text(), f"sha={expected}\n")
                        self.assertIn(expected, summary.read_text())
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(output.read_text(), "")
                        self.assertIn("NOT RUN", summary.read_text())

    def test_privileged_receipt_must_be_complete_and_match_the_checkout(self):
        text = (WORKFLOWS / "privileged.yml").read_text()
        live = step(text, "Required live-suite results")
        self.assertIn('sudo -n python3 ./tools/qualification-results '
                      '"$RUNNER_TEMP/qualification" live-tracepoint cleanup', live)
        checked = step(text, "Verify tested source and live results")
        self.assertIn("EXPECTED: ${{ steps.source.outputs.sha }}", checked)
        upload = step(text, "Upload native status receipts")
        self.assertIn("if: always() && (steps.live.outcome == 'success' || "
                      "steps.live.outcome == 'failure')", upload)
        self.assertEqual(re.findall(r"^            (.+)$", upload, re.M),
                         ["${{ runner.temp }}/qualification/" + name for name in
                          ("results.json", "live-tracepoint.log", "cleanup.log")])
        self.assertIn("if-no-files-found: error", upload)
        lane = dict(native_exit=0, status="PASS", timed_out=False, timeout_seconds=1800,
                    cleanup=None, leaked_processes=False, raw_log_sha256="a" * 64)
        suites = ["live-tracepoint", "cleanup"]
        sha = "b" * 40
        doc = dict(schema="qualification-results/2", status="PASS", kernel="fixture",
                   required=suites, command=dict(tool="tools/qualification-results", suites=suites),
                   source=dict(commit=sha, dirty=False), toolchain={"compiler": "fixture"},
                   build=dict(present=True, git=sha, sources_digest="c" * 64,
                              artifacts={"fixture": "d" * 64}),
                   lanes=[dict(lane, suite=s) for s in suites])
        script = textwrap.dedent(checked.split("run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "qualification"
            folder.mkdir()
            for edit in ({}, {"source": dict(commit=sha, dirty=True)},
                         {"source": dict(commit="0" * 40, dirty=False)},
                         {"build": dict(doc["build"], git="0" * 40)},
                         {"lanes": doc["lanes"][:1]},
                         {"lanes": doc["lanes"][::-1]},
                         {"lanes": [dict(row, native_exit=77) for row in doc["lanes"]]},
                         {"lanes": [dict(row, timed_out=True) for row in doc["lanes"]]}):
                (folder / "results.json").write_text(json.dumps({**doc, **edit}))
                result = subprocess.run(
                    ["bash", "-euc", script], cwd=ROOT, capture_output=True,
                    env=dict(os.environ, EXPECTED=sha, RUNNER_TEMP=work),
                )
                self.assertEqual(result.returncode == 0, not edit, result.stderr)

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

    def test_only_a_release_tag_has_publication_permissions(self):
        release = (WORKFLOWS / "release.yml").read_text()
        self.assertIn('\non:\n  push:\n    tags:\n      - "v*"\n\npermissions: {}\n', release)
        self.assertNotIn("workflow_dispatch", release)
        self.assertNotIn("actions/upload-artifact@", release)
        self.assertIn("persist-credentials: false", release)
        self.assertIn("\n  release:\n    if: " + PUSH_TAG + "\n    permissions:\n", release)
        self.assertIn("gh release create \"$TAG\" --verify-tag",
                      step(release, "Publish GitHub Release"))
        self.assertNotIn("run: ./tools/package", release)
        rehearsal = (WORKFLOWS / "package.yml").read_text()
        self.assertIn("\n  workflow_dispatch:\n", rehearsal)
        self.assertNotIn("gh release", rehearsal)
        self.assertNotIn("attest-build-provenance", rehearsal)
        gate = step(rehearsal, "Select a trusted commit").split("\n      - uses:", 1)[0]
        command = textwrap.dedent(gate.split("run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as work:
            output = Path(work) / "output"
            result = subprocess.run(
                ["bash", "-euc", command], cwd=work, capture_output=True,
                env=dict(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF_TYPE="tag",
                         GITHUB_SHA="a" * 40, GITHUB_OUTPUT=str(output),
                         GITHUB_STEP_SUMMARY=str(Path(work) / "summary")),
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(output.exists())

    def test_package_and_release_check_the_same_archive(self):
        package = (WORKFLOWS / "package.yml").read_text()
        release = (WORKFLOWS / "release.yml").read_text()
        names = ["Test packaged consumers", "Record the consumer-tested archive", "Clean-room package lane",
                 "Check the source export", "Hash the tested package"]
        for title in names:
            self.assertEqual(step(package, title), step(release, title))
        for text, destination in ((package, "Keep proof of the tested package"),
                                  (release, "Attest build provenance")):
            self.assertIn("./tools/test package-consumer", step(text, names[0]))
            order = [text.index("      - name: " + name) for name in names + [destination]]
            self.assertEqual(order, sorted(order))
            self.assertIn("./tools/test source-export", step(text, names[3]))
            self.assertIn("sha256sum --strict --check", step(text, names[-1]))
        publication = step(release, "Publish GitHub Release")
        self.assertIn('cmp "$RUNNER_TEMP/consumer-package.sha256" dist/SHA256SUMS.txt',
                      publication)
        self.assertIn("sha256sum --strict --check", publication)
        self.assertIn('"dist/libbpf-mojo-${TAG#v}.tar.gz"', publication)

    def test_ordinary_ci_keeps_only_the_checked_hash(self):
        text = (WORKFLOWS / "package.yml").read_text()
        self.assertIn("./tools/test package || exit 1",
                      step(text, "Clean-room package lane"))
        self.assertEqual(text.count("actions/upload-artifact@"), 1)
        receipt = step(text, "Keep proof of the tested package")
        self.assertIn("actions/upload-artifact@", receipt)
        self.assertIn("path: dist/SHA256SUMS.txt", receipt)
        self.assertNotIn(".tar.gz", receipt)
        remember = step(text, "Record the consumer-tested archive")
        confirm = step(text, "Hash the tested package")
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "pixi.toml").write_text('[workspace]\nversion = "0.3.0"\n')
            dest = root / "dist"
            dest.mkdir()

            def run(step_body):
                command = textwrap.dedent(step_body.split("run: |\n", 1)[1])
                return subprocess.run(["bash", "-euc", command], cwd=work,
                                      env=dict(os.environ, RUNNER_TEMP=work),
                                      capture_output=True, text=True).returncode

            first = dest / "libbpf-mojo-0.3.0.tar.gz"
            other = dest / "libbpf-mojo-0.3.1.tar.gz"
            self.assertNotEqual(run(remember), 0)
            other.write_bytes(b"stale")
            self.assertNotEqual(run(remember), 0)
            first.write_bytes(b"fixture")
            self.assertNotEqual(run(remember), 0)
            other.unlink()
            self.assertNotEqual(run(confirm), 0)
            self.assertEqual(run(remember), 0)
            first.write_bytes(b"changed")
            self.assertNotEqual(run(confirm), 0)
            self.assertFalse((dest / "SHA256SUMS.txt").exists())
            first.write_bytes(b"fixture")
            other.write_bytes(b"extra")
            self.assertNotEqual(run(confirm), 0)
            other.unlink()
            self.assertEqual(run(confirm), 0)
            subprocess.run(["sha256sum", "--check", "SHA256SUMS.txt"],
                           cwd=dest, check=True, capture_output=True)
            first.rename(root / "same-bytes")
            first.symlink_to(root / "same-bytes")
            self.assertNotEqual(run(remember), 0)
            self.assertNotEqual(run(confirm), 0)


if __name__ == "__main__":
    unittest.main()
