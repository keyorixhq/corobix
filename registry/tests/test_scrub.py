import os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fz_scrub as S

PANIC_OUT = """--- FAIL: FuzzTiny/aaaa (0.00s)
panic: runtime error: index out of range [7] with length 3 [recovered]
\tpanic: runtime error: index out of range [7] with length 3

goroutine 21 [running]:
testing.tRunner.func1.2({0x1, 0x2})
\t/usr/local/go/src/testing/testing.go:1700 +0x1
runtime.goPanicIndex(0x7, 0x3)
\t/usr/local/go/src/runtime/panic.go:115 +0x1
example.com/lib@v1.2.3/sub.(*Parser).Next(0xc000, {0x1, 0x2})
\t/home/x/go/pkg/mod/example.com/lib@v1.2.3/sub/p.go:42 +0x1
example.com/lib/sub.Parse(...)
\t/home/x/go/pkg/mod/example.com/lib@v1.2.3/sub/p.go:10
tinyharness.helper(0x1)
\t/work/tiny.go:9 +0x1
example.com/lib/other.Decode({0x1})
\t/home/x/go/pkg/mod/example.com/lib@v1.2.3/other/o.go:5 +0x1
tinyharness.FuzzTiny.func1(0xc000)
\t/work/tiny_test.go:20 +0x1
testing.tRunner(0xc000, 0x1)
\t/usr/local/go/src/testing/testing.go:1800 +0x1

goroutine 1 [chan receive]:
example.com/lib/ignored.Run()
\t/x.go:1 +0x1
"""


class ScrubTests(unittest.TestCase):
    def test_drops_fuzz_header_and_literals(self):
        raw = "\n".join([
            "go test fuzz v1",
            '[]byte("QUJD")',
            "ok line",
            '    t.go:3: got "secret" want x',
            "has \\x41\\x42 escape",
            "converted string(b) here",
            "keep this one",
        ])
        out = S.scrub(raw).splitlines()
        self.assertEqual(out, ["ok line", "keep this one"])

    def test_hex_descriptors_dropped_but_stack_frames_kept(self):
        raw = "\n".join([
            "    x_test.go:9: PANIC decode(0xfc) truncated: runtime error: index out of range [1] with length 0",
            "    x_test.go:10: offset 0x54 changed",
            "goroutine 5 [running]:",
            "example.com/lib.Parse({0xc000012345, 0x7}, 0x1)",
            "\t/home/x/lib/p.go:42 +0x1c",
            "ok line",
        ])
        out = S.scrub(raw).splitlines()
        self.assertEqual(out, ["goroutine 5 [running]:", "example.com/lib.Parse({0xc000012345, 0x7}, 0x1)",
                               "\t/home/x/lib/p.go:42 +0x1c", "ok line"])

    def test_truncates_long_lines(self):
        out = S.scrub("a" * 500)
        self.assertEqual(len(out), 160)

    def test_indented_fuzz_header_dropped(self):
        self.assertEqual(S.scrub("   go test fuzz v1\nfine"), "fine")


class ClassifyTests(unittest.TestCase):
    def test_panic_subtypes(self):
        self.assertEqual(S.classify(S.scrub("panic: runtime error: invalid memory address or nil pointer dereference")),
                         ("panic", "nil-dereference"))
        self.assertEqual(S.classify(PANIC_OUT), ("panic", "index-slice-out-of-range"))
        self.assertEqual(S.classify("panic: runtime error: integer divide by zero"), ("panic", "runtime-error"))
        self.assertEqual(S.classify("panic: boom"), ("panic", "other"))

    def test_recovered_by_harness(self):
        self.assertEqual(S.classify("x_test.go:9: panic with a=1: runtime error: slice bounds out of range [:5] with capacity 3"),
                         ("panic", "index-slice-out-of-range"))

    def test_timeout_and_guard(self):
        self.assertEqual(S.classify("guard.go:32: Parse exceeded 3s — possible amplification or hang")[0], "timeout")
        self.assertEqual(S.classify("panic: test timed out after 2m0s")[0], "timeout")
        self.assertEqual(S.classify("guard.go:79: BOUNDED-WORK: Parse allocated 9 bytes for a 1-byte input")[0],
                         "bounded-allocation")

    def test_harness_error_oracle_unknown(self):
        self.assertEqual(S.classify("FAIL\tx [build failed]")[0], "harness-error")
        self.assertEqual(S.classify("--- FAIL: FuzzX (0.00s)\n    x_test.go:12: mismatch between a and b\nFAIL")[0], "oracle")
        self.assertEqual(S.classify("nothing useful")[0], "unknown")


class SignatureTests(unittest.TestCase):
    def test_frames_skip_runtime_testing_harness_and_test_files(self):
        fr = S.frames(PANIC_OUT, harness_module="tinyharness")
        self.assertEqual(fr, ["example.com/lib/sub.(*Parser).Next", "example.com/lib/sub.Parse",
                              "example.com/lib/other.Decode"])

    def test_versions_stripped_and_first_goroutine_only(self):
        fr = S.frames(PANIC_OUT, harness_module="tinyharness")
        self.assertTrue(all("@v" not in f for f in fr))
        self.assertNotIn("example.com/lib/ignored.Run", fr)

    def test_signature_stable_across_addresses_and_lines(self):
        other = PANIC_OUT.replace("0xc000", "0xc999").replace("p.go:42", "p.go:77").replace("v1.2.3", "v1.9.0")
        a = S.signature(PANIC_OUT, "FuzzTiny", "tinyharness")
        b = S.signature(other, "FuzzTiny", "tinyharness")
        self.assertEqual(a[0], b[0])
        self.assertEqual(len(a[0]), 64)

    def test_signature_differs_by_frames_and_class(self):
        other = PANIC_OUT.replace("Parser).Next", "Parser).Prev")
        self.assertNotEqual(S.signature(PANIC_OUT, "F", "tinyharness")[0], S.signature(other, "F", "tinyharness")[0])

    def test_frameless_falls_back_to_fuzz_function(self):
        t = "x_test.go:3: mismatch"
        self.assertNotEqual(S.signature(t, "FuzzA")[0], S.signature(t, "FuzzB")[0])


if __name__ == "__main__":
    unittest.main()
