#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Offline scope controls: selected skips fail, host exclusions are declared.

A required selected live test that exits 77, or an ABI probe subcase
that skips, must make the suite result non-success even though CTest's
own aggregate status stays zero. Host-only exclusions are declared
NOT_RUN cases, never a hidden pass.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

SKIPPED_CTEST = """\
Test project /fake/build
    Start 1: ring_framing
1/3 Test  #1: ring_framing .....................   Passed    0.01 sec
    Start 2: poll_semantics
2/3 Test  #2: poll_semantics ...................***Skipped   0.00 sec
    Start 3: exports
3/3 Test  #3: exports ..........................   Passed    0.04 sec

100% tests passed, 0 tests failed out of 3

Total Test time (real) =   0.05 sec

The following tests did not run:
\t  2 - poll_semantics (Skipped)
"""

PASSED_CTEST = """\
Test project /fake/build
    Start 1: ring_framing
1/2 Test #1: ring_framing ......................   Passed    0.01 sec
    Start 2: exports
2/2 Test #2: exports ...........................   Passed    0.04 sec

100% tests passed, 0 tests failed out of 2

Total Test time (real) =   0.05 sec
"""

HOST_SKIPPED_CTEST = """\
Test project /fake/build
    Start 1: native_host_ring_framing
1/2 Test  #1: native_host_ring_framing .........***Skipped   0.00 sec
    Start 2: exports
2/2 Test  #2: exports ..........................   Passed    0.04 sec

50% tests passed, 0 tests failed out of 2

Total Test time (real) =   0.05 sec

The following tests did not run:
\t  1 - native_host_ring_framing (Skipped)
"""

TIMEOUT_CTEST = """\
Test project /fake/build
    Start 1: ring_framing
1/3 Test  #1: ring_framing .....................   Passed    0.01 sec
    Start 2: poll_semantics
2/3 Test  #2: poll_semantics ...................***Timeout   1.50 sec
    Start 3: exports
3/3 Test  #3: exports ..........................   Passed    0.04 sec

66% tests passed, 1 tests failed out of 3

Total Test time (real) =   1.55 sec

The following tests FAILED:
\t  2 - poll_semantics (Timeout)
"""

FAILED_SKIPPED_CTEST = """\
Test project /fake/build
    Start 1: ring_framing
1/3 Test  #1: ring_framing .....................***Failed    0.01 sec
    Start 2: poll_semantics
2/3 Test  #2: poll_semantics ...................***Skipped   0.00 sec
    Start 3: exports
3/3 Test  #3: exports ..........................   Passed    0.04 sec

33% tests passed, 1 tests failed out of 3

Total Test time (real) =   0.05 sec

The following tests FAILED:
\t  1 - ring_framing (Failed)

The following tests did not run:
\t  2 - poll_semantics (Skipped)
"""

FAILED_CTEST = """\
Test project /fake/build
    Start 1: ring_framing
1/2 Test  #1: ring_framing .....................***Failed    0.01 sec
    Start 2: exports
2/2 Test  #2: exports ..........................   Passed    0.04 sec

50% tests passed, 1 tests failed out of 2

Total Test time (real) =   0.05 sec

The following tests FAILED:
\t  1 - ring_framing (Failed)
"""

V1_SYMBOLS = (
    "lmb_open lmb_load lmb_attach lmb_poll lmb_map_info lmb_map_read "
    "lmb_map_write lmb_stats lmb_last_error lmb_detach lmb_close"
).split()


class MojoScope(unittest.TestCase):
    def run_mojo(self, output, status=0, omit=None, args=(), extra=None,
                 body='cat "$arg"\nexit "$CODE"\n', bins=None):
        """Exercise the actual runner with a synthetic compiler. No native build.

        extra maps further suite names to their reports, body is what the
        synthetic compiler does for a suite, bins adds PATH commands.
        """
        with tempfile.TemporaryDirectory(prefix="Mojo scope ") as tmp:
            root = Path(tmp).resolve()
            (root / "tools").mkdir()
            (root / "build/fixtures").mkdir(parents=True)
            (root / "tests/mojo/compile_pass").mkdir(parents=True)
            (root / "tests/mojo/compile_fail").mkdir()
            for name in ("test", "mojo_summary.py", "compile_fail_diagnostics.py"):
                shutil.copy(ROOT / "tools" / name, root / "tools")
            for name in ("libbpf_mojo.so.1", "fixtures/ring_test.bpf.o",
                         "liblmb_testfake.so", "liblmb_stub.so", "liblmb_generic_testfake.so",
                         "liblmb_generic_objectonly.so", "liblmb_host_guard.so"):
                (root / "build" / name).touch()
            for variant in ("testfake", "no_events", "no_attach", "no_link_close",
                            "no_buffer_open", "no_buffer_poll", "no_buffer_close", "no_buffer_stats"):
                (root / "build" / f"liblmb_events_{variant}.so").touch()
            case = root / "tests/mojo/test_synthetic.mojo"
            if omit != "suite":
                case.write_text(output.replace("CASE", str(case)))
            for name, report in (extra or {}).items():
                other = case.with_name(name)
                other.write_text(report.replace("CASE", str(other)))
            if omit != "compile_pass":
                # Standalone programs are not TestSuites. Silence is valid.
                (case.parent / "compile_pass/silent.mojo").touch()
            if omit != "compile_fail":
                (case.parent / "compile_fail/invalid.mojo").write_text("# CHECK: invalid case\n")
            pixi = root / "pixi"
            pixi.write_text("""#!/bin/sh
for arg do
    case "$arg" in
      */compile_fail/*) echo "$arg:1:1: error: invalid case"; echo "broken("; echo "^"; exit 1 ;;
      */compile_pass/*) exit 0 ;;
    esac
done
""" + body)
            pixi.chmod(0o755)
            (root / "bin").mkdir()
            for name, script in (bins or {}).items():
                (root / "bin" / name).write_text("#!/bin/sh\n" + script)
                (root / "bin" / name).chmod(0o755)
            return subprocess.run(
                [str(root / "tools/test"), "mojo", *args], cwd=root,
                env={"PATH": str(root / "bin") + os.pathsep + os.environ["PATH"],
                     "PIXI_BIN": str(pixi), "CODE": str(status), "MEET": str(root)},
                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)

    OK = ("NOT_RUN intended.kernel-case\nRunning 2 tests for CASE \n"
          "    PASS [ 0.001 ] test_one\n    PASS [ 0.002 ] test_two\n"
          "--------\nSummary [ 0.004 ] 2 tests run: 2 passed , 0 failed , 0 skipped \n"
          "NOT_RUN another.kernel-case\n")

    def test_selected_tests_and_silent_compile_pass(self):
        proc = self.run_mojo(self.OK)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("test: mojo suite passed", proc.stdout)

    def test_unrelated_diagnostic_text_does_not_count_as_report(self):
        proc = self.run_mojo("Running a setup check\nSummary follows\n" + self.OK +
                             "PASS through text\n")
        self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_incomplete_mojo_result_is_not_success(self):
        skipped = self.OK.replace("PASS [ 0.002", "SKIP [ 0.002")
        skipped = skipped.replace("2 passed", "1 passed").replace("0 skipped", "1 skipped")
        for bad in (skipped, "", "test: mojo suite passed (1 files)\n", self.OK * 2,
                    self.OK.replace("test_two", "test_one"), self.OK.replace("CASE", "wrong.mojo"),
                    self.OK.replace("2 passed", "1 passed"), self.OK.replace("0 failed", "1 failed"),
                    self.OK.replace("Running 2", "Running 3"), self.OK.split("Summary")[0],
                    "Running 0 tests for CASE\nSummary [ 0.001 ] 0 tests run: 0 passed , 0 failed , 0 skipped\n"):
            with self.subTest(output=bad):
                proc = self.run_mojo(bad)
                self.assertEqual(proc.returncode, 1, proc.stdout)
                self.assertIn("incomplete Mojo TestSuite", proc.stdout)
                self.assertIn("test: mojo suite FAILED", proc.stdout)

    def test_empty_fixture_groups_are_not_a_pass(self):
        for group in ("suite", "compile_pass", "compile_fail"):
            with self.subTest(group=group):
                proc = self.run_mojo(self.OK, omit=group)
                self.assertNotEqual(proc.returncode, 0, proc.stdout)
                self.assertIn("test: no Mojo", proc.stdout)

    def test_nonzero_process_cannot_pass_with_valid_summary(self):
        proc = self.run_mojo(self.OK, status=3)
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("test: mojo suite FAILED", proc.stdout)

    # Passes only when two suites are inside the compiler together.
    MEETING = """
touch "$MEET/$(basename "$arg").started"
tries=0
while [ "$(ls "$MEET" | grep -c 'started$')" -lt 2 ]; do
    tries=$((tries + 1))
    [ "$tries" -lt 300 ] || { echo "no other suite started"; exit 1; }
    sleep 0.1
done
cat "$arg"
"""
    # Passes only when no two suites are inside the compiler together.
    ALONE = """
mkdir "$MEET/busy" || { echo "another suite is running"; exit 1; }
sleep 0.3
rmdir "$MEET/busy"
cat "$arg"
"""

    def test_jobs_sets_how_many_suites_run_at_once(self):
        for jobs, body in (("2", self.MEETING), ("1", self.ALONE)):
            with self.subTest(jobs=jobs):
                proc = self.run_mojo(self.OK, args=("--jobs", jobs), body=body,
                                     extra={"test_peer.mojo": self.OK})
                self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_default_jobs_follow_the_cpu_count_up_to_four(self):
        for cpus, jobs in ((1, 1), (3, 3), (64, 4)):
            with self.subTest(cpus=cpus):
                proc = self.run_mojo(self.OK, bins={"nproc": "echo %d\n" % cpus})
                self.assertEqual(proc.returncode, 0, proc.stdout)
                self.assertIn("at most %d at a time" % jobs, proc.stdout)

    def test_every_failed_suite_is_named_with_its_output(self):
        broken = "marker of CASE\n"
        proc = self.run_mojo(self.OK, args=("--jobs", "2"), extra={
            "test_a_broken.mojo": broken, "test_z_broken.mojo": broken})
        self.assertEqual(proc.returncode, 1, proc.stdout)
        for name in ("test_a_broken.mojo", "test_z_broken.mojo"):
            self.assertRegex(proc.stdout, r"marker of .*/" + name)
            self.assertRegex(proc.stdout, r"(?m)^test: FAILED .*" + name + "$")
        self.assertNotRegex(proc.stdout, r"test: FAILED .*test_synthetic")

    def test_suite_that_dies_without_a_summary_fails_by_name(self):
        # The compiler process dies, then the shell that waits for it.
        for victim in ("$$", "$PPID"):
            with self.subTest(victim=victim):
                proc = self.run_mojo(
                    self.OK, args=("--jobs", "2"), extra={"test_dies.mojo": self.OK},
                    body='case "$arg" in */test_dies.mojo) kill -9 %s; sleep 1; exit 0 ;; esac\n'
                         'cat "$arg"\n' % victim)
                self.assertEqual(proc.returncode, 1, proc.stdout)
                self.assertRegex(proc.stdout, r"(?m)^test: FAILED .*test_dies.mojo")
                self.assertIn("test: mojo suite FAILED", proc.stdout)

    def test_job_count_and_option_placement_are_checked(self):
        for args in (("--jobs",), ("--jobs", "0"), ("--jobs", "two"), ("--jobs", "-1"),
                     ("--jobs", "2", "extra"), ("--unknown",)):
            with self.subTest(args=args):
                proc = self.run_mojo(self.OK, args=args)
                self.assertEqual(proc.returncode, 2, proc.stdout)
        for args in (("docs", "--jobs", "2"), ("native", "--jobs", "2")):
            with self.subTest(args=args):
                proc = subprocess.run([str(ROOT / "tools/test"), *args], cwd=ROOT, text=True,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                self.assertEqual(proc.returncode, 2, proc.stdout)


class OfflineScope(unittest.TestCase):
    def run_native(self, ctest_output, args, with_guard=False, ctest_rc=0):
        """Drive tools/test native against a canned ctest transcript."""
        build_name = "build-selftest-scope"
        build_dir = ROOT / build_name
        self.assertFalse(build_dir.exists(), "stale fake build tree")
        with tempfile.TemporaryDirectory() as tmp:
            bindir = Path(tmp) / "bin"
            bindir.mkdir()
            fake = bindir / "ctest"
            fake.write_text("#!/bin/sh\ncat <<'EOF'\n" + ctest_output
                            + "EOF\nexit %d\n" % ctest_rc)
            fake.chmod(0o755)
            build_dir.mkdir()
            try:
                (build_dir / "CTestTestfile.cmake").write_text("# fake\n")
                if with_guard:
                    (build_dir / "liblmb_host_guard.so").write_bytes(b"fake")
                env = dict(os.environ)
                # Select this canned CTest transcript by its explicit arguments,
                # not the parent shell's scope. No native leaf runs here.
                env.pop("LMB_HOST_ONLY", None)
                env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
                env["LMB_BUILD_DIR"] = build_name
                proc = subprocess.run(
                    [str(ROOT / "tools/test"), "native", *args],
                    cwd=ROOT, env=env, text=True,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                return proc.returncode, proc.stdout
            finally:
                shutil.rmtree(build_dir, ignore_errors=True)

    def test_empty_native_selections_are_not_passes(self):
        # CTest defaults to success when no tests match. Drive an actual
        # empty project, not the canned transcripts used for skipped cases.
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            (project / "CTestTestfile.cmake").write_text("# No tests\n")
            (project / "liblmb_host_guard.so").touch()  # No leaf executes.
            env = dict(os.environ, LMB_BUILD_DIR=os.path.relpath(project, ROOT))
            env.pop("LMB_HOST_ONLY", None)
            for args in (["--host-only"], []):
                with self.subTest(args=args):
                    proc = subprocess.run(
                        [str(ROOT / "tools/test"), "native", *args],
                        cwd=ROOT, env=env, text=True,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    self.assertIn("No tests were found", proc.stdout)
                    self.assertNotEqual(proc.returncode, 0, proc.stdout)

    def test_required_live_skip_fails_native_suite(self):
        rc, out = self.run_native(SKIPPED_CTEST, [])
        self.assertNotEqual(rc, 0,
                            "a skipped required live test must fail the suite")
        self.assertIn("selection incomplete, skipped or not run: "
                      "poll_semantics", out)

    def test_clean_native_selection_passes(self):
        rc, _ = self.run_native(PASSED_CTEST, [])
        self.assertEqual(rc, 0)

    def test_timeout_preserves_ctest_exit_code(self):
        rc, out = self.run_native(TIMEOUT_CTEST, [], ctest_rc=8)
        self.assertEqual(rc, 8,
                         "a genuine CTest failure code must survive diagnostics")
        self.assertIn("selection incomplete, skipped or not run: "
                      "poll_semantics", out)

    def test_failed_plus_skipped_preserves_ctest_exit_code(self):
        rc, out = self.run_native(FAILED_SKIPPED_CTEST, [], ctest_rc=8)
        self.assertEqual(rc, 8,
                         "a genuine CTest failure code must survive diagnostics")
        self.assertIn("selection incomplete, skipped or not run: "
                      "poll_semantics", out)

    def test_failed_alone_preserves_ctest_exit_code(self):
        rc, _ = self.run_native(FAILED_CTEST, [], ctest_rc=8)
        self.assertEqual(rc, 8)

    def test_host_only_skip_fails_and_exclusion_is_declared(self):
        rc, out = self.run_native(HOST_SKIPPED_CTEST, ["--host-only"],
                                  with_guard=True)
        self.assertNotEqual(rc, 0,
                            "a skipped selected host test must fail the suite")
        self.assertIn("host-only selection incomplete, skipped or not run: "
                      "native_host_ring_framing", out)
        self.assertIn("NOT_RUN", out)

    def test_probe_subcase_skip_exits_77(self):
        cc = (shutil.which("cc") or shutil.which("gcc")
              or shutil.which("clang"))
        self.assertIsNotNone(cc, "a system C compiler is required")
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            stub_c = tmpdir / "stub.c"
            stub_c.write_text("".join(
                "int %s(void){return 0;}\n" % name for name in V1_SYMBOLS))
            stub_so = tmpdir / "stub.so"
            subprocess.run(
                [cc, "-shared", "-fPIC", "-o", str(stub_so), str(stub_c)],
                check=True, cwd=ROOT, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True)
            probe = tmpdir / "probe"
            build = subprocess.run(
                [cc, "-std=c11", "-D_GNU_SOURCE", "-o", str(probe),
                 str(ROOT / "tests/native/generic_abi_probe.c"),
                 "-I", str(ROOT / "native/include"), "-ldl"],
                cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True)
            self.assertEqual(build.returncode, 0, build.stdout)
            # Both probe paths must use the temporary v1-only stub. This
            # tests an explicit skip, not a host-only exclusion.
            env = dict(os.environ, LMB_GENERIC_LIB=str(stub_so))
            env.pop("LMB_HOST_ONLY", None)
            proc = subprocess.run(
                [str(probe), str(stub_so)], cwd=ROOT, env=env, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertIn("SKIP generic-behavior", proc.stdout)
            self.assertEqual(proc.returncode, 77,
                             "a skipped probe subcase must exit 77, never 0")


if __name__ == "__main__":
    unittest.main()
