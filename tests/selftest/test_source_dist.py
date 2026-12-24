#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Local source-release contract. Uses disposable repositories, not remotes."""
import hashlib
import pathlib
import subprocess
import tarfile
import tempfile
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
VERSION = tomllib.loads((ROOT / "pixi.toml").read_text())["workspace"]["version"]


class SourceDist(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        required = ("pixi.toml", "pixi.lock", "LICENSE", "LICENSES/LLVM-exception.txt",
                    "README.md", "RELEASING.md", "docs/build.md", "toolchain.lock.json",
                    "tools/build", "tools/inspect", "examples/replay.mojo",
                    "examples/inspect/demo.bpf.c", "examples/inspect/demo.elf",
                    "examples/inspect/main.mojo", "native/CMakeLists.txt",
                    "tests/fixtures/mojobpf/count.elf",
                    "src/libbpf_mojo/__init__.mojo", f"release-notes/{VERSION}.md")
        for path in required:
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            source = ROOT / path
            target.write_bytes(source.read_bytes() if source.exists() else b"fixture notes\n")
        (self.repo / "tools/inspect").chmod(0o755)
        self.commit()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True)

    def commit(self):
        self.git("add", ".")
        self.git("-c", "user.name=Contract test", "-c", "user.email=contract@example.invalid",
                 "commit", "-qm", "test fixture")

    def build(self, suffix="out"):
        dest = self.root / suffix
        tool = ROOT / "tools/source-dist"
        return subprocess.run(["python3", str(tool), str(dest), "--repo", str(self.repo)],
                              text=True, capture_output=True), dest

    def test_exact_deterministic_archive_and_checksum(self):
        a, out = self.build()
        b, repeat = self.build("repeat")
        self.assertEqual(a.returncode, 0, a.stderr)
        self.assertEqual(b.returncode, 0, b.stderr)
        name = f"libbpf-mojo-{VERSION}-source.tar.gz"
        data = (out / name).read_bytes()
        self.assertEqual(data, (repeat / name).read_bytes())
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["SHA256SUMS.txt", name])
        self.assertEqual((out / "SHA256SUMS.txt").read_text(),
                         hashlib.sha256(data).hexdigest() + "  " + name + "\n")
        self.assertEqual(data[4:8], b"\0" * 4)
        head = self.git("rev-parse", "HEAD").strip()
        with tarfile.open(out / name, "r:gz") as t:
            self.assertEqual(t.pax_headers.get("comment"), head)
            self.assertEqual(t.getmember(f"libbpf-mojo-{VERSION}/tools/inspect").mode, 0o755)
            prefix = f"libbpf-mojo-{VERSION}/"
            self.assertEqual({m.name.removeprefix(prefix) for m in t if m.isfile()},
                             set(self.git("ls-files").splitlines()))

    def test_dirty_and_existing_destination_refused(self):
        (self.repo / "untracked.txt").write_text("uncommitted")
        result, dest = self.build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("clean checkout", result.stderr)
        self.assertFalse(dest.exists())
        (self.repo / "untracked.txt").unlink()
        dest.mkdir()
        marker = dest / "keep"
        marker.write_text("unchanged")
        result, _ = self.build()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(marker.read_text(), "unchanged")

    def test_reject_runtime_blobs_and_git_archive_transforms(self):
        for path, data, diagnostic in (
            ("other.so.1", b"hidden in text", "runtime/artifact"),
            ("renamed.txt", b"\x7fELF\x00", "non-text"),
            (".gitattributes", b"tools/inspect export-ignore\n", "closure"),
        ):
            with self.subTest(path=path):
                (self.repo / path).write_bytes(data)
                self.commit()
                result, dest = self.build()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(diagnostic, result.stderr)
                self.assertFalse(dest.exists())
                self.git("reset", "--hard", "HEAD^")

    def test_reject_changed_objects(self):
        for path in ("examples/inspect/demo.elf", "tests/fixtures/mojobpf/count.elf"):
            with self.subTest(path=path):
                with (self.repo / path).open("ab") as stream:
                    stream.write(b"\0")
                self.commit()
                result, dest = self.build()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{path} does not match its checksum", result.stderr)
                self.assertFalse(dest.exists())
                self.git("reset", "--hard", "HEAD^")

    def test_refuse_symlink_and_missing_repository_ingredients(self):
        (self.repo / "link").symlink_to("LICENSE")
        self.commit()
        result, dest = self.build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("regular", result.stderr)
        self.assertFalse(dest.exists())
        self.git("reset", "--hard", "HEAD^")
        (self.repo / "pixi.lock").unlink()
        self.commit()
        result, dest = self.build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pixi.lock", result.stderr)
        self.assertFalse(dest.exists())


if __name__ == "__main__":
    unittest.main()
