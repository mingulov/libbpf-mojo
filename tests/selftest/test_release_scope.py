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


def jobs():
    """Main CI workflow text by job, relying on its two-space job keys."""
    body = (WORKFLOWS / "ci.yml").read_text().split("\njobs:\n", 1)[1]
    parts = re.split(r"(?m)^  ([a-z-]+):\n", body)
    return dict(zip(parts[1::2], parts[2::2]))


def step(text, title):
    entries = text.split("      - name: ")
    matches = [item.split("\n", 1)[1] for item in entries[1:]
               if item.split("\n", 1)[0].strip() == title]
    if len(matches) != 1:
        raise AssertionError(f"expected exactly one workflow step: {title}")
    return matches[0]


class ReleaseScope(unittest.TestCase):
    def test_each_commit_is_checked_once(self):
        text = (WORKFLOWS / "ci.yml").read_text()
        events = text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertEqual(events.strip("\n"),
                         "  push:\n    branches: [main]\n"
                         "  pull_request:\n    types: [opened, reopened, synchronize]\n"
                         "  workflow_dispatch:")
        self.assertEqual(sorted(path.name for path in WORKFLOWS.iterdir()),
                         ["ci.yml", "source-release.yml"])

    def test_gate_covers_every_job_and_always_runs(self):
        found = jobs()
        gate = found.pop("ci")
        self.assertIn("    if: always()\n", gate)
        self.assertNotIn("    name:", gate.split("    steps:", 1)[0])
        needs = re.search(r"(?m)^    needs: \[(.+)\]$", gate)[1].split(", ")
        self.assertEqual(sorted(needs), sorted(found))
        for name, body in found.items():
            with self.subTest(job=name):
                # Jobs start together, and none can opt out of a run.
                self.assertNotRegex(body, r"(?m)^    (?:needs|if|name|continue-on-error):")
                self.assertNotIn("continue-on-error", body)

    def test_gate_accepts_only_success(self):
        gate = step(jobs()["ci"], "Require every other job to succeed")
        self.assertIn("NEEDS: ${{ toJSON(needs) }}", gate)
        command = textwrap.dedent(gate.split("run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as work:
            def run(results):
                needs = {f"job{i}": {"result": r, "outputs": {}} for i, r in enumerate(results)}
                return subprocess.run(
                    ["bash", "-euc", command], cwd=work, capture_output=True,
                    env=dict(os.environ, NEEDS=json.dumps(needs),
                             GITHUB_STEP_SUMMARY=str(Path(work) / "summary"))).returncode
            self.assertEqual(run(["success", "success"]), 0)
            for bad in (["failure"], ["cancelled"], ["skipped"], [""]):
                with self.subTest(result=bad):
                    self.assertNotEqual(run(["success", *bad]), 0)
                    self.assertNotEqual(run([*bad, "success"]), 0)
            self.assertNotEqual(run([]), 0)

    def test_release_requires_exactly_the_jobs_of_main_ci(self):
        expected = []
        for name, body in jobs().items():
            matrix = re.search(r"(?m)^        image: \[(.+)\]$", body)
            self.assertEqual("matrix:" in body, bool(matrix), name)
            expected += [f"{name} ({image})" for image in re.findall(r"'([^']+)'", matrix[1])] \
                if matrix else [name]
        release = (WORKFLOWS / "source-release.yml").read_text()
        listed = re.search(r"\(\[\.jobs\[\]\.name\] \| sort\) == \(\[(.+?)\] \| sort\)", release, re.S)
        self.assertEqual(sorted(re.findall(r'"([^"]+)"', listed[1])), sorted(expected))

    def test_each_suite_runs_in_the_job_that_owns_it(self):
        found = jobs()
        text = "".join(found.values())
        self.assertEqual(text.count("./tools/test package-consumer"), 1)
        self.assertIn("./tools/test package-consumer", found["package"])
        self.assertIn("run: sudo -n ./tools/test native\n", found["privileged"])
        self.assertIn("run: ./tools/test library-override", found["privileged"])
        for suite in ("native --host-only", "mojo --host-only"):
            self.assertIn("./tools/test " + suite, found["offline"])
        self.assertIn("for suite in runner selftest docs provenance; do", found["offline"])

    def test_validation_jobs_use_read_only_checkouts(self):
        text = (WORKFLOWS / "ci.yml").read_text()
        self.assertIn("\npermissions:\n  contents: read\n", text)
        self.assertNotIn(": write", text)
        for name, body in jobs().items():
            with self.subTest(job=name):
                self.assertNotIn("permissions:", body)
                checkouts = body.split("- uses: actions/checkout@")[1:]
                self.assertEqual(bool(checkouts), name != "ci")
                for checkout in checkouts:
                    step_body = checkout.split("\n      - ", 1)[0]
                    self.assertIn("persist-credentials: false", step_body)

    def test_kernel_jobs_admit_only_known_sources_before_checkout(self):
        for name in ("package", "privileged"):
            with self.subTest(job=name), tempfile.TemporaryDirectory() as work:
                text = jobs()[name]
                self.assertNotIn("secrets.", text)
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
        text = jobs()["privileged"]
        live = step(text, "Required live-suite results")
        self.assertIn('sudo -n python3 ./tools/qualification-results '
                      '"$RUNNER_TEMP/qualification" live-tracepoint live-attach cleanup', live)
        checked = step(text, "Verify tested source and live results")
        self.assertIn("EXPECTED: ${{ steps.source.outputs.sha }}", checked)
        upload = step(text, "Upload native status receipts")
        self.assertIn("if: always() && (steps.live.outcome == 'success' || "
                      "steps.live.outcome == 'failure')", upload)
        self.assertEqual(re.findall(r"^            (.+)$", upload, re.M),
                         ["${{ runner.temp }}/qualification/" + name for name in
                          ("results.json", "live-tracepoint.log", "live-attach.log", "cleanup.log")])
        self.assertIn("if-no-files-found: error", upload)
        lane = dict(native_exit=0, status="PASS", timed_out=False, timeout_seconds=1800,
                    cleanup=None, leaked_processes=False, raw_log_sha256="a" * 64)
        suites = ["live-tracepoint", "live-attach", "cleanup"]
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

    def test_failed_live_lane_shows_the_end_of_its_output(self):
        live = step(jobs()["privileged"], "Required live-suite results")
        script = textwrap.dedent(live.split("run: |\n", 1)[1])
        lanes = ("live-tracepoint", "live-attach", "cleanup")
        for failing in ((), ("live-attach",), ("live-attach", "cleanup"), None):
            with self.subTest(failing=failing), tempfile.TemporaryDirectory() as work:
                # Stands for sudo: writes what the collector would, or nothing.
                fake = Path(work) / "sudo"
                fake.write_text("#!/bin/sh\n[ \"$2\" = python3 ] || { shift; exec \"$@\"; }\n"
                                + "exit 1\n" * (failing is None) + "mkdir -p \"$4/raw\"\n"
                                + "".join(f"seq -f '{lane} line %g.' 100 > \"$4/raw/{lane}.log\"\n"
                                          f"echo '{{\"status\": \"{'SKIP' if lane in (failing or ()) else 'PASS'}\"}}'"
                                          f" > \"$4/{lane}.log\"\n" for lane in lanes)
                                + f"exit {int(bool(failing))}\n")
                fake.chmod(0o755)
                done = subprocess.run(
                    ["bash", "-e", "-c", script], capture_output=True, text=True, cwd=work,
                    env=dict(os.environ, PATH=f"{work}:{os.environ['PATH']}", RUNNER_TEMP=work))
                self.assertEqual(done.returncode == 0, failing == (), done.stderr)
                for lane in lanes:
                    shown = [line for line in done.stdout.splitlines() if line.startswith(lane + " line")]
                    self.assertEqual(shown, [f"{lane} line {n}." for n in range(41, 101)]
                                     if lane in (failing or ()) else [])

    def test_no_ordinary_workflow_can_publish_or_run_on_a_source_tag(self):
        for workflow in sorted(WORKFLOWS.glob("*.y*ml")):
            if workflow.name == "source-release.yml":
                continue
            with self.subTest(workflow=workflow.name):
                text = workflow.read_text()
                self.assertIn("\non:\n  push:\n    branches:", text)
                self.assertIn("\npermissions:\n  contents: read\n", text)
                self.assertNotRegex(text, r"(?m)^[ \t]*tags(?:-ignore)?:")
                self.assertNotRegex(text, r"(?m)^[ \t]*[a-z-]+: write$")
                for forbidden in ("gh release", "actions/attest@", "attest-build-provenance",
                                  "${{ secrets.", "publish-release", "pull_request_target"):
                    self.assertNotIn(forbidden, text)
                self.assertNotRegex(text, r"(?m)^ +(?:- )?uses: \.\.")
        self.assertFalse((WORKFLOWS / "release.yml").exists(),
                         "legacy tag-triggered runtime publisher is present")

    def test_source_release_is_the_only_writer_and_carries_one_artifact_id(self):
        path = WORKFLOWS / "source-release.yml"
        self.assertTrue(path.is_file(), "approved CI release workflow is missing")
        text = path.read_text()
        events = text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertEqual(re.findall(r"^  ([a-z_]+):", events, re.M), ["push", "workflow_dispatch"])
        self.assertIn('tags: ["v*.*.*"]', events)
        self.assertNotIn("branches:", events)
        self.assertIn("\npermissions: {}\n", text)
        # A rehearsal must not reach a job that can write.
        for job in re.split(r"(?m)^  (?=[a-z]+:$)", text.split("\njobs:\n", 1)[1])[1:]:
            if ": write" in job:
                self.assertIn("\n    if: github.event_name == 'push'\n", job)
        self.assertEqual(text.count("      contents: write"), 1)
        self.assertEqual(text.count("      attestations: write"), 1)
        self.assertEqual(text.count("      id-token: write"), 1)
        self.assertEqual(text.count("actions/attest@"), 1)
        artifacts = text.count("artifact-ids: ${{ needs.prepare.outputs.artifact_id }}")
        self.assertEqual(artifacts, 2)
        self.assertIn("needs: [prepare, attest]", text)
        self.assertNotIn("./tools/package", text)
        self.assertNotIn("releases/upload", text)
        self.assertIn("source-release.yml", text)

    def test_downloads_by_artifact_id_use_a_release_that_extracts_into_path(self):
        # Before v5, actions/download-artifact put a download by ID into
        # path/<artifact name>/. Later steps read the files directly in path.
        found = 0
        for workflow in sorted(WORKFLOWS.glob("*.y*ml")):
            for body in re.split(r"(?m)^ {6}- ", workflow.read_text())[1:]:
                if not re.search(r"(?m)^ +artifact-ids:", body):
                    continue
                found += 1
                with self.subTest(workflow=workflow.name, step=body.splitlines()[0]):
                    pin = re.search(r"uses: actions/download-artifact@[0-9a-f]{40}"
                                    r" +# v(\d+)\.\d+\.\d+$", body, re.M)
                    self.assertIsNotNone(pin, "download by ID needs a pinned, versioned action")
                    self.assertGreaterEqual(int(pin.group(1)), 5)
        self.assertGreater(found, 0, "no download by artifact ID was checked")

    def test_source_rehearsal_uses_same_local_builder_as_release_runbook(self):
        text = jobs()["passive"]
        prepare = step(text, "Prepare real checkout and Git-free export of identical revision")
        self.assertIn("./tools/source-dist", prepare)
        self.assertNotIn("git archive", prepare)
        recipe = (ROOT / "tests/passive/Dockerfile").read_text()
        self.assertIn("sha256sum --strict --check SHA256SUMS.txt", recipe)
        self.assertIn("tar xzf libbpf-mojo-*-source.tar.gz", recipe)
        self.assertIn("docker run --rm --network=none --cap-drop=ALL", text)
        self.assertNotIn("actions/upload-artifact", text)

    def test_legacy_rehearsal_still_rejects_tag_dispatch_before_checkout(self):
        rehearsal = jobs()["package"]
        gate = step(rehearsal, "Select a trusted commit").split("\n      - uses:", 1)[0]
        command = textwrap.dedent(gate.split("run: |\n", 1)[1])
        for event in ("workflow_dispatch", "push"):
            with self.subTest(event=event), tempfile.TemporaryDirectory() as work:
                output = Path(work) / "output"
                result = subprocess.run(
                    ["bash", "-euc", command], cwd=work, capture_output=True,
                    env=dict(GITHUB_EVENT_NAME=event, GITHUB_REF_TYPE="tag",
                             GITHUB_SHA="a" * 40, GITHUB_OUTPUT=str(output),
                             GITHUB_STEP_SUMMARY=str(Path(work) / "summary")),
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(output.exists())

    def test_ordinary_ci_keeps_only_the_checked_hash(self):
        text = jobs()["package"]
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
            (root / "pixi.toml").write_text('[workspace]\nversion = "1.2.3"\n')
            dest = root / "dist"
            dest.mkdir()

            def run(step_body):
                command = textwrap.dedent(step_body.split("run: |\n", 1)[1])
                return subprocess.run(["bash", "-euc", command], cwd=work,
                                      env=dict(os.environ, RUNNER_TEMP=work),
                                      capture_output=True, text=True).returncode

            first = dest / "libbpf-mojo-1.2.3.tar.gz"
            other = dest / "libbpf-mojo-1.2.4.tar.gz"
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
