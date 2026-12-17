"""Unit tests for apple-feedback CLI."""

from __future__ import annotations

import os
import tarfile
import tempfile
import unittest
import urllib.parse

from apple_feedback.catalog import FeedbackCatalog, eval_conditions
from apple_feedback.cli import _occurred_at_answers
from apple_feedback.privatize import Redactor, privatize_sysdiagnose
from apple_feedback.sysinfo import generate_privatized_sysinfo
from apple_feedback.url_builder import (
    FeedbackDraftRequest,
    _ensure_mac_sysdiagnose_filename,
    build_feedback_url,
    stage_attachments,
    validate_url_with_feedbackcore,
)


class TestCatalogAndUrlBuilder(unittest.TestCase):
    def test_occurred_at_buckets(self) -> None:
        import datetime

        now = datetime.datetime(2026, 12, 16, 20, 30, 0, tzinfo=datetime.timezone(datetime.timedelta(hours=-8)))
        ans_now = _occurred_at_answers("now", now=now)
        self.assertEqual(ans_now[":datetime_req"], "It's happening right now")
        self.assertIn(":time_now_picker_req", ans_now)

        ans_30m = _occurred_at_answers("2026-12-16T20:00:00-08:00", now=now)
        self.assertEqual(ans_30m[":datetime_req"], "Less than 1 hour ago")
        self.assertEqual(ans_30m[":timenew_req"], "Yes")
        self.assertEqual(ans_30m[":time_picker_req"], "2026-12-17T04:00:00Z")

        ans_old = _occurred_at_answers("2026-12-15T15:49:09-08:00", now=now)
        self.assertEqual(ans_old[":datetime_req"], "More than 24 hours ago")
        self.assertEqual(ans_old[":date_req"], "Yes")
        self.assertEqual(ans_old[":date_picker_req"], "2026-12-15T23:49:09Z")

    def test_eval_conditions_ast(self) -> None:
        # Finder conditional question: area == seedx:finder AND type_req == Serious Bug
        cond = [[":area", ":==", "seedx:finder"], ":and", [":type_req", ":==", "Serious Bug"]]
        self.assertTrue(eval_conditions(cond, {":area": "seedx:finder", ":type_req": "Serious Bug"}))
        self.assertFalse(eval_conditions(cond, {":area": "seedx:finder", ":type_req": "Application Performance"}))

        # :type_req hidden when area == seedx:sysperform
        type_cond = [
            [":area", ":!=", "seedx:charging"],
            ":and",
            [":area", ":!=", "seedx:sysperform"],
        ]
        self.assertFalse(eval_conditions(type_cond, {":area": "seedx:sysperform"}))
        self.assertTrue(eval_conditions(type_cond, {":area": "seedx:other"}))

        # OR + nested AND
        or_cond = [
            [[":area", ":==", "seedx:sysperform"], ":or", [":area", ":==", "seedx:wifi"]],
            ":and",
            [":type_req", ":!=", "Enhancement Request"],
        ]
        self.assertTrue(eval_conditions(or_cond, {":area": "seedx:wifi", ":type_req": "Serious Bug"}))
        self.assertFalse(eval_conditions(or_cond, {":area": "seedx:wifi", ":type_req": "Enhancement Request"}))

    def test_resolve_area_aliases(self) -> None:
        cat = FeedbackCatalog(db_path="/nonexistent/feedback.sqlite")
        self.assertEqual(cat.resolve_area("other"), "seedx:other")
        self.assertEqual(cat.resolve_area("Something else not on this list"), "seedx:other")
        self.assertEqual(cat.resolve_area("sysperform"), "seedx:sysperform")
        self.assertEqual(cat.resolve_area("displays"), "seedx:displaysgraphics")

    def test_generate_privatized_sysinfo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_spx = os.path.join(tmp, "SystemInformation_PRIVATIZED.spx")
            path, sz, leaks = generate_privatized_sysinfo(out_spx)
            self.assertEqual(path, out_spx)
            self.assertGreater(sz, 500)
            self.assertEqual(leaks, [])
            with open(out_spx, "r") as f:
                txt = f.read()
            self.assertIn("<string>REDACTED-SERIAL-1</string>", txt)
            self.assertIn("<string>REDACTED-UUID-1</string>", txt)
            self.assertIn("<string>REDACTED-DISPLAY-ID-1</string>", txt)
            self.assertIn("<key>machine_model</key>", txt)
            self.assertIn("macOS", txt)
            self.assertIn("SPHardwareDataType", txt)
            self.assertIn("SPSoftwareDataType", txt)
            self.assertIn("SPDisplaysDataType", txt)
    def test_resolve_form_identifier_aliases(self) -> None:
        cat = FeedbackCatalog(db_path="/nonexistent/feedback.sqlite")
        self.assertEqual(cat.resolve_form_identifier("macos"), "public.macos")
        self.assertEqual(cat.resolve_form_identifier("ios"), "public.ios")
        self.assertEqual(cat.resolve_form_identifier("devtools"), "developertools.fba")
        self.assertEqual(cat.resolve_form_identifier("public.macos"), "public.macos")

    def test_resolve_type_aliases(self) -> None:
        cat = FeedbackCatalog(db_path="/nonexistent/feedback.sqlite")
        self.assertEqual(cat.resolve_type("bug"), "Serious Bug")
        self.assertEqual(cat.resolve_type("perf"), "Application Performance")
        self.assertEqual(cat.resolve_type("crash"), "Crash")
        self.assertEqual(cat.resolve_type("suggestion"), "Enhancement Request")

    def test_sysdiagnose_mac_filename_normalization(self) -> None:
        self.assertEqual(
            _ensure_mac_sysdiagnose_filename("sysdiagnose_2026-12-16_Finder_PRIVATIZED.tar.gz"),
            "sysdiagnose_2026-12-16_Finder_PRIVATIZED_macOS.tar.gz",
        )
        self.assertEqual(
            _ensure_mac_sysdiagnose_filename("sysdiagnose_2026.12.16_macOS_Finder.tar.gz"),
            "sysdiagnose_2026.12.16_macOS_Finder.tar.gz",
        )

    def test_stage_and_build_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_sysd = os.path.join(tmp, "sysdiagnose_finder.tar.gz")
            src_repro = os.path.join(tmp, "repro.zip")
            with open(src_sysd, "wb") as f:
                f.write(b"fake-sysdiag")
            with open(src_repro, "wb") as f:
                f.write(b"fake-repro")

            stage_root = os.path.join(tmp, "stage")
            staged = stage_attachments([("repro", src_repro)], sysdiagnose_path=src_sysd, stage_root=stage_root)
            self.assertEqual(len(staged), 2)
            self.assertTrue(os.path.basename(staged[0].staged_path).endswith("_macOS.tar.gz"))

            req = FeedbackDraftRequest(
                form_identifier="public.macos",
                title="Test title",
                description="Test description",
                area="seedx:finder",
                issue_type="Application Performance",
                extra_answers={":finder_area_req": "Other"},
            )
            url = build_feedback_url(req, staged_attachments=staged)
            parsed = urllib.parse.urlparse(url)
            qs = urllib.parse.parse_qs(parsed.query)
            self.assertEqual(parsed.scheme, "applefeedback")
            self.assertEqual(parsed.netloc, "new")
            self.assertEqual(qs["form_identifier"], ["public.macos"])
            self.assertEqual(qs["answers[:area]"], ["seedx:finder"])
            self.assertEqual(qs["answers[:type_req]"], ["Application Performance"])
            self.assertEqual(qs["answers[:finder_area_req]"], ["Other"])
            self.assertEqual(qs["attach[sysdiagnose]"], [staged[0].staged_path])
            self.assertEqual(qs["attach[repro]"], [staged[1].staged_path])

            val = validate_url_with_feedbackcore(url)
            self.assertTrue(val.get("ok"), msg=f"FeedbackCore validation failed: {val}")
            if not val.get("skipped"):
                self.assertEqual(val.get("form_identifier"), "public.macos")
                self.assertEqual(len(val.get("validated_attachments", {})), 2)


class TestPrivatize(unittest.TestCase):
    def test_redactor_and_allowlist(self) -> None:
        r = Redactor("alice", [("MY-HOST-14", "HOST"), ("C02XYZ123456", "SERIAL")])
        sample = (
            "Host MY-HOST-14 again MY-HOST-14 serial C02XYZ123456 user /Users/alice/work/secret.txt "
            "emails alice@example.com bob@example.com alice@example.com "
            "ips 192.168.1.42 10.0.0.5 192.168.1.42 mac aa:bb:cc:dd:ee:ff\n"
            "Beta Identifier: 1234-ABCD-5678\n"
            "  com.local.private.daemon com.local.other.daemon com.local.private.daemon\n"
            "Version 1857.1.9.100\n"
        )
        out = r.redact_text(sample)
        self.assertNotIn("MY-HOST-14", out)
        self.assertNotIn("C02XYZ123456", out)
        self.assertNotIn("/Users/alice", out)
        self.assertNotIn("alice@example.com", out)
        self.assertNotIn("bob@example.com", out)
        self.assertNotIn("192.168.1.42", out)
        self.assertNotIn("10.0.0.5", out)
        self.assertNotIn("aa:bb:cc:dd:ee:ff", out)
        self.assertNotIn("1234-ABCD-5678", out)
        self.assertNotIn("com.local.private.daemon", out)
        # Verify deterministic pseudonymization preserves repetition patterns
        self.assertIn("Host REDACTED-HOST-1 again REDACTED-HOST-1", out)
        self.assertIn("serial REDACTED-SERIAL-1", out)
        self.assertIn("user /Users/REDACTED-USER-1/work/secret.txt", out)
        self.assertIn("emails REDACTED-EMAIL-1 REDACTED-EMAIL-2 REDACTED-EMAIL-1", out)
        self.assertIn("ips REDACTED-IP-1 REDACTED-IP-2 REDACTED-IP-1", out)
        self.assertIn("mac REDACTED-MAC-1", out)
        self.assertIn("Beta Identifier: REDACTED-BETA-ID-1", out)
        self.assertIn("REDACTED-LAUNCHD-1 REDACTED-LAUNCHD-2 REDACTED-LAUNCHD-1", out)
        self.assertIn("1857.1.9.100", out)
        self.assertEqual(r.audit_text("sample.txt", out), [])

    def test_privatize_sysdiagnose_strips_unrelated_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw = os.path.join(tmp, "sysdiagnose_raw")
            os.makedirs(os.path.join(raw, "WiFi"))
            with open(os.path.join(raw, "WiFi", "secrets.plist"), "w") as f:
                f.write("MyHomeSSID_Secret")
            with open(os.path.join(raw, "sw_vers.txt"), "w") as f:
                f.write("ProductVersion: 27.2.1\n")
            with open(os.path.join(raw, "spindump.txt"), "w") as f:
                f.write(
                    "OS Version: macOS 27.2.1\n\n"
                    "Process: Finder [77488]\n  Finder stack line\n\n"
                    "Process: PrivateApp [999]\n  Secret stack line\n\n"
                    "Process: WindowServer [432]\n  WS stack line\n"
                )
            out_tgz = os.path.join(tmp, "out_PRIVATIZED.tar.gz")
            res = privatize_sysdiagnose(raw, out_tgz, process_name="Finder", pid=77488, privatizer="builtin")
            self.assertEqual(res.backend, "builtin")
            self.assertEqual(res.audit_leaks, [])
            with tarfile.open(out_tgz, "r:gz") as tf:
                names = tf.getnames()
                self.assertFalse(any("WiFi" in n or "secrets" in n for n in names))
                sp = tf.extractfile("out_PRIVATIZED/spindump_filtered.txt")
                assert sp is not None
                txt = sp.read().decode("utf-8")
                self.assertIn("Finder [77488]", txt)
                self.assertIn("WindowServer [432]", txt)
                self.assertNotIn("PrivateApp", txt)

    def test_pluggable_privatizer_backends(self) -> None:
        import subprocess, sys

        with tempfile.TemporaryDirectory() as tmp:
            raw = os.path.join(tmp, "sysdiagnose_raw")
            os.makedirs(raw)
            with open(os.path.join(raw, "sw_vers.txt"), "w") as f:
                f.write("ProductVersion: 27.2.1\n")

            # Fake fakemustache executable
            fake_fm = os.path.join(tmp, "fakemustache")
            with open(fake_fm, "w") as f:
                f.write(
                    "#!/bin/sh\n"
                    "out=''\n"
                    "while [ $# -gt 0 ]; do\n"
                    "  if [ \"$1\" = '-o' ]; then out=\"$2\"; shift 2; continue; fi\n"
                    "  shift\n"
                    "done\n"
                    "printf 'fm-ok' > \"$out\"\n"
                )
            os.chmod(fake_fm, 0o755)

            out_fm = os.path.join(tmp, "fm_out.tar.gz")
            old_fm = os.environ.get("FAKEMUSTACHE_BIN")
            try:
                os.environ["FAKEMUSTACHE_BIN"] = fake_fm
                res = privatize_sysdiagnose(raw, out_fm, privatizer="fakemustache", privatizer_profile="strict")
                self.assertEqual(res.backend, "fakemustache (strict)")
                self.assertTrue(os.path.isfile(out_fm))
            finally:
                if old_fm is None:
                    os.environ.pop("FAKEMUSTACHE_BIN", None)
                else:
                    os.environ["FAKEMUSTACHE_BIN"] = old_fm

            # Fake sysdiagnose-inspector executable
            fake_si = os.path.join(tmp, "sysdiagnose-inspector")
            with open(fake_si, "w") as f:
                f.write(
                    "#!/bin/sh\n"
                    "out=''\n"
                    "while [ $# -gt 0 ]; do\n"
                    "  if [ \"$1\" = '--out' ]; then out=\"$2\"; shift 2; continue; fi\n"
                    "  shift\n"
                    "done\n"
                    "printf 'si-ok' > \"$out\"\n"
                )
            os.chmod(fake_si, 0o755)

            out_si = os.path.join(tmp, "si_out.tar.gz")
            old_si = os.environ.get("SYSDIAGNOSE_INSPECTOR_BIN")
            try:
                os.environ["SYSDIAGNOSE_INSPECTOR_BIN"] = fake_si
                res = privatize_sysdiagnose(raw, out_si, privatizer="sysdiagnose-inspector")
                self.assertEqual(res.backend, "sysdiagnose-inspector")
                self.assertTrue(os.path.isfile(out_si))
            finally:
                if old_si is None:
                    os.environ.pop("SYSDIAGNOSE_INSPECTOR_BIN", None)
                else:
                    os.environ["SYSDIAGNOSE_INSPECTOR_BIN"] = old_si

            # Verify python -m apple_feedback works as a module
            proc = subprocess.run(
                [sys.executable, "-m", "apple_feedback", "--version"],
                cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("apple-feedback", proc.stdout)


if __name__ == "__main__":
    unittest.main()
