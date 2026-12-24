#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Execute the real release gates against local, non-network fixtures."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import textwrap
import unittest

HERE = Path(__file__).resolve().parents[2]
FLOW = (HERE / ".github/workflows/source-release.yml").read_text()
COMMIT = "e" * 40
VERSION = tomllib.loads((HERE / "pixi.toml").read_text())["workspace"]["version"]
TAG = "v" + VERSION
NAME = f"libbpf-mojo-{VERSION}-source.tar.gz"
# Every job of the main CI workflow, as GitHub reports it.
CI_JOBS = ("offline", "sanitize", "package", "source-export", "passive (ubuntu:24.04)",
           "passive (fedora:44)", "privileged", "ci")


def command(step):
    body = FLOW.split("      - name: " + step + "\n", 1)[1]
    raw = body.split("        run: |\n", 1)[1].splitlines()
    result = []
    for line in raw:
        if line.strip() and not line.startswith("          "):
            break
        result.append(line)
    return textwrap.dedent("\n".join(result))


class Dispatch(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.candidate = self.root / "candidate"
        self.candidate.mkdir()
        (self.candidate / NAME).write_bytes(b"synthetic release asset, not a program")
        digest = hashlib.sha256((self.candidate / NAME).read_bytes()).hexdigest()
        sums = f"{digest}  {NAME}\n".encode()
        (self.candidate / "SHA256SUMS.txt").write_bytes(sums)
        self.env = dict(os.environ, CI_JOBS=json.dumps(CI_JOBS), GITHUB_REPOSITORY="mingulov/libbpf-mojo",
                        GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_RUN_ATTEMPT="1",
                        GITHUB_ACTOR="mingulov", GITHUB_TRIGGERING_ACTOR="mingulov",
                        GITHUB_REF="refs/tags/" + TAG, GITHUB_REF_TYPE="tag", GITHUB_REF_PROTECTED="true",
                        APPROVAL=f"publish {TAG} source-only", TAG=TAG, VERSION=VERSION,
                        RELEASE_ENV="source-release", EXPECTED=COMMIT, GITHUB_SHA=COMMIT,
                        ARCHIVE=NAME, CHECKSUMS="SHA256SUMS.txt", ARCHIVE_SHA=digest,
                        CHECKSUM_SHA=hashlib.sha256(sums).hexdigest(),
                        RUNNER_TEMP=str(self.root), GITHUB_RUN_ID="42",
                        GITHUB_OUTPUT=str(self.root / "output"))
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        jq = shutil.which("jq")
        self.assertTrue(jq, "release workflow shell contract requires jq")
        for tool in ("git", "gh"):
            target = bin_dir / tool
            target.write_text("#!/usr/bin/env python3\n" + textwrap.dedent('''
                import json, os, sys
                from pathlib import Path
                args = sys.argv[1:]
                root = Path(os.environ["RUNNER_TEMP"])
                with (root / "trace").open("a") as log:
                    print(json.dumps(args), file=log)
                case = os.environ.get("TEST_SCENARIO", "")
                if args[:2] == ["ls-remote", "--tags"]:
                    sha = os.environ["EXPECTED"] if case != "moved-tag" else "0" * 40
                    # Annotated tag must use the dereferenced line.
                    print("a" * 40, os.environ["GITHUB_REF"], sep="\\t")
                    print(sha, os.environ["GITHUB_REF"] + "^{}", sep="\\t")
                elif args[:2] == ["attestation", "verify"]:
                    expected = ["--repo", os.environ["GITHUB_REPOSITORY"], "--signer-workflow",
                        os.environ["GITHUB_REPOSITORY"] + "/.github/workflows/source-release.yml",
                        "--source-ref", os.environ["GITHUB_REF"], "--source-digest",
                        os.environ["EXPECTED"], "--deny-self-hosted-runners"]
                    assert args[3:] == expected
                    if case == "missing-attestation":
                        sys.exit(1)
                elif args[:2] == ["release", "create"]:
                    assert "--draft" in args and "--verify-tag" in args
                    assert args[2:5] == [os.environ["TAG"], os.environ["ARCHIVE"], os.environ["CHECKSUMS"]]
                    (root / "draft").touch()
                elif args[0] == "api":
                    endpoint = next(arg for arg in args[1:] if arg.startswith("repos/"))
                    if endpoint.endswith("/approvals"):
                        print(json.dumps([{"state": "approved",
                            "user": {"login": "other" if case == "no-owner-review" else "mingulov"},
                            "environments": [{"name": "source-release"}]}]))
                    elif endpoint.endswith("/deployment-branch-policies"):
                        print(json.dumps({"total_count": 1, "branch_policies": [
                            {"type": "tag", "name": os.environ["TAG"] if case != "wrong-policy" else "*"}]}))
                    elif "/environments/" in endpoint:
                        print(json.dumps({"deployment_branch_policy": {"custom_branch_policies": True},
                            "protection_rules": [] if case == "unprotected" else [
                                {"type": "required_reviewers", "prevent_self_review": False,
                                 "reviewers": [{"type": "User", "reviewer": {"login": "mingulov"}}]}]}))
                    elif "/actions/runs?" in endpoint:
                        assert "head_sha=" + os.environ["EXPECTED"] in endpoint
                        assert "branch=main" in endpoint and "event=push" in endpoint
                        run = {"id": 7, "name": "ci", "path": ".github/workflows/ci.yml",
                               "head_sha": os.environ["EXPECTED"], "head_branch": "main",
                               "event": "push", "conclusion": "success",
                               "created_at": "2026-12-17T17:00:00Z"}
                        newer = dict(run, id=8, created_at="2026-12-17T18:00:00Z")
                        print(json.dumps({"workflow_runs": {
                            "no-main-ci": [],
                            "bad-main-ci": [dict(run, conclusion="failure")],
                            "running-main-ci": [dict(run, conclusion=None)],
                            "newer-red-ci": [dict(newer, conclusion="failure"), run],
                            "other-workflow": [dict(run, path=".github/workflows/other.yml")],
                            "other-commit": [dict(run, head_sha="0" * 40)],
                            "other-branch": [dict(run, head_branch="topic")],
                        }.get(case, [run])}))
                    elif endpoint.endswith("/actions/runs/7/jobs?per_page=100"):
                        jobs = [{"name": name, "conclusion": "success"}
                                for name in json.loads(os.environ["CI_JOBS"])]
                        if case == "missing-ci-job":
                            jobs.pop(0)
                        elif case == "skipped-ci-job":
                            jobs[0]["conclusion"] = "skipped"
                        elif case == "extra-red-job":
                            jobs.append({"name": "new", "conclusion": "failure"})
                        print(json.dumps({"total_count": len(jobs) + (case == "more-ci-jobs"),
                                          "jobs": jobs}))
                    elif "/contents/" in endpoint:
                        assert endpoint.endswith("/contents/release-notes/%s.md?ref=%s" % (
                            os.environ["VERSION"], os.environ["EXPECTED"])), endpoint
                        print("Verified notes fixture")
                    elif endpoint.endswith("releases?per_page=100"):
                        if case == "api-error":
                            sys.exit(1)
                        if (root / "draft").exists() or case == "existing":
                            print("17" if "select(" in args[-1] else os.environ["TAG"])
                    elif endpoint.endswith("/releases/17"):
                        if "PATCH" in args:
                            assert args[-1] == "draft=false" and (root / "draft").exists()
                            print(json.dumps({"draft": False, "prerelease": False, "tag_name": os.environ["TAG"]}))
                        else:
                            print(json.dumps({"draft": True, "prerelease": False, "tag_name": os.environ["TAG"],
                                "assets": [
                                  {"name": os.environ["ARCHIVE"], "state": "uploaded",
                                   "digest": "sha256:" + ("f" * 64 if case == "stored-drift" else os.environ["ARCHIVE_SHA"])},
                                  {"name": os.environ["CHECKSUMS"], "state": "uploaded",
                                   "digest": "sha256:" + os.environ["CHECKSUM_SHA"]}]}))
                    else:
                        sys.exit("unrecognized fixture endpoint: " + endpoint)
                else:
                    sys.exit("unexpected fixture invocation")
                '''))
            target.chmod(0o755)
        self.env["PATH"] = str(bin_dir) + os.pathsep + os.environ["PATH"]

    def run_step(self, label, **edits):
        return subprocess.run(["bash", "-euc", command(label)], cwd=self.candidate,
                              env={**self.env, **edits}, text=True, capture_output=True)

    def test_exact_owner_tag_request_only(self):
        name = "Validate explicit release request"
        self.assertEqual(self.run_step(name).returncode, 0)
        for edit in (dict(GITHUB_REF="refs/heads/main", GITHUB_REF_TYPE="branch"),
                     dict(GITHUB_EVENT_NAME="push"),
                     dict(GITHUB_ACTOR="other"),
                     dict(GITHUB_TRIGGERING_ACTOR="other"),
                     dict(GITHUB_RUN_ATTEMPT="2"),
                     dict(GITHUB_REF_PROTECTED="false"),
                     dict(APPROVAL="publish"),
                     dict(APPROVAL=f"publish {TAG}0 source-only"),
                     dict(TAG="v1", GITHUB_REF="refs/tags/v1", APPROVAL="publish v1 source-only"),
                     dict(TAG="main", GITHUB_REF="refs/tags/main",
                          APPROVAL="publish main source-only"),
                     dict(EXPECTED="f" * 40)):
            with self.subTest(edit=edit):
                self.assertNotEqual(self.run_step(name, **edit).returncode, 0)
        self.assertFalse((self.root / "trace").exists())

    def test_tag_must_name_the_version_of_the_checked_out_source(self):
        name = "Match the tag to the source version"
        manifest = self.candidate / "pixi.toml"
        output = self.root / "output"
        manifest.write_text(f'[workspace]\nversion = "{VERSION}"\n')
        ok = self.run_step(name)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(output.read_text(), f"version={VERSION}\n")
        output.unlink()
        for text in ('[workspace]\nversion = "99.0.0"\n', f'[workspace]\nversion = "{TAG}"\n',
                     '[workspace]\n', f'version = "{VERSION}"\n'):
            with self.subTest(manifest=text):
                manifest.write_text(text)
                self.assertNotEqual(self.run_step(name).returncode, 0)
                self.assertFalse(output.exists())

    def test_no_workflow_names_a_release_version(self):
        for path in sorted((HERE / ".github/workflows").glob("*.y*ml")):
            with self.subTest(workflow=path.name):
                self.assertNotRegex(path.read_text(),
                                    r"libbpf-mojo-v?\d+\.\d|(?:refs/tags/|TAG: )v\d|publish v?\d")

    def test_environment_scope_and_successful_main_ci_required(self):
        name = "Check release environment and exact main CI"
        ok = self.run_step(name)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        for scenario in ("unprotected", "wrong-policy", "existing", "api-error",
                         "no-main-ci", "bad-main-ci", "running-main-ci", "newer-red-ci",
                         "other-workflow", "other-commit", "other-branch", "missing-ci-job",
                         "skipped-ci-job", "extra-red-job", "more-ci-jobs"):
            with self.subTest(scenario=scenario):
                self.assertNotEqual(self.run_step(name, TEST_SCENARIO=scenario).returncode, 0)
        self.assertFalse((self.root / "draft").exists())

    def test_sealed_files_must_be_directly_in_the_download_directory(self):
        name = "Match the sealed source outputs"
        flat = self.run_step(name)
        self.assertEqual(flat.returncode, 0, flat.stderr)
        nested = self.candidate / f"libbpf-mojo-{TAG}-source-release"
        nested.mkdir()
        for file in (NAME, "SHA256SUMS.txt"):
            (self.candidate / file).rename(nested / file)
        self.assertNotEqual(self.run_step(name).returncode, 0)

    def test_verified_assets_promoted_and_no_negative_can_publish(self):
        name = "Verify and promote exactly the attested source files"
        for scenario in ("no-owner-review", "missing-attestation", "moved-tag",
                         "existing", "api-error", "stored-drift"):
            with self.subTest(scenario=scenario):
                result = self.run_step(name, TEST_SCENARIO=scenario)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                trace = (self.root / "trace")
                self.assertNotIn('"PATCH"', trace.read_text())
                trace.unlink()
                (self.root / "draft").unlink(missing_ok=True)
        a = self.candidate / NAME
        original = a.read_bytes()
        a.write_bytes(b"changed")
        self.assertNotEqual(self.run_step(name).returncode, 0)
        self.assertFalse((self.root / "draft").exists())
        a.write_bytes(original)
        good = self.run_step(name)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertTrue((self.root / "draft").exists())
        self.assertIn('"PATCH"', (self.root / "trace").read_text())


if __name__ == "__main__":
    unittest.main()
