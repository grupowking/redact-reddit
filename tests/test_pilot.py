import contextlib
import io
import json
import shutil
import sqlite3
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from delete_reddit_comments import (
    Checkpoint, Manifest, Reddit, Response, Scope, Stop, TransportFailure, execute, lock, main, run,
)

FIXTURES = Path(__file__).parent / "fixtures"
FIX = json.loads((FIXTURES / "fake_api.json").read_text())
MANIFEST = Manifest.read(FIXTURES / "synthetic.ids")
SCOPE = Scope("synthetic_owner", "SyntheticForum", "C", MANIFEST)
KEY = MANIFEST.ids[0]
THREAD = FIX["comment"]["link_id"]


class SimulatedAPI:
    def __init__(self):
        self.calls = []
        self.overrides = {}
        self.deleted = set()
        self.effects = []
        self.abort_after_write = False

    def __call__(self, verb, path, fields):
        self.calls.append((verb, path, fields))
        if path in self.overrides:
            values = self.overrides[path]
            if values:
                result = values.pop(0)
                if isinstance(result, Exception):
                    raise result
                return result
        if path == "/api/v1/me":
            return Response(200, FIX["identity"], {})
        if path == "/api/info":
            key = fields["id"]
            data = FIX["deleted"] if key in self.deleted else FIX["comment"]
            return Response(200, {"kind": "Listing", "data": {"children": [
                {"kind": "t1", "data": {"name": key, **data}}
            ]}}, {})
        if (verb, path) == ("POST", "/api/del"):
            self.effects.append(fields["id"])
            self.deleted.add(fields["id"])
            if self.abort_after_write:
                raise KeyboardInterrupt
            return Response(200, {}, {})
        raise AssertionError("Unexpected endpoint")

class PilotTests(unittest.TestCase):
    def setUp(self):
        self.sim = SimulatedAPI()
        self.waits = []
        self.api = Reddit(self.sim, wait=self.waits.append, progress=lambda _: None)
        parent = Path(__file__).resolve().parent
        self.root = (parent / f".pilot-test-{uuid.uuid4().hex}").resolve()
        self.assertEqual(self.root.parent, parent)
        self.root.mkdir()
        self.addCleanup(shutil.rmtree, self.root)
        self.state = self.root / "checkpoint.sqlite3"

    def local_execution(self):
        with contextlib.redirect_stdout(io.StringIO()):
            return execute(SCOPE, self.api, self.state)

    def load_summary(self):
        return json.loads(self.state.with_suffix(".summary.json").read_text())

    def test_reject_untyped_embedded_mixed_uppercase_duplicate_control(self):
        expected_bad = (b"", b"rawid\n", b"t3_post\n", b"junk t1_ok\n", b"t1_OK\n", b"t1_ok\nt1_ok\n",
                        b"t1_ok\n\n", b"t1_ok\rt1_other\n", b"t1_ok\x0bt1_other\n", b"\xef\xbb\xbft1_ok\n")
        for data in expected_bad:
            with self.subTest(data=data):
                path = self.root / "inputs.ids"
                path.write_bytes(data)
                with self.assertRaises(Stop):
                    Manifest.read(path)
        path.write_bytes(b"t1_ok\r\nt1_other\r\n")
        self.assertEqual(Manifest.read(path).ids, ("t1_ok", "t1_other"))

    def test_manifest_scope_count_and_approval(self):
        SCOPE.validate(MANIFEST, MANIFEST.sha256)
        for scope, eligible, sha, reason in [
            (Scope(SCOPE.account, SCOPE.subreddit, "D", MANIFEST), MANIFEST, MANIFEST.sha256, "stage_count"),
            (SCOPE, Manifest((KEY,), "x"), MANIFEST.sha256, "outside_eligible"),
            (SCOPE, MANIFEST, "0" * 64, "approved_digest"),
        ]:
            with self.subTest(reason=reason), self.assertRaisesRegex(Stop, reason):
                scope.validate(eligible, sha)

    def test_offline_default_has_no_transport(self):
        with patch("delete_reddit_comments.OAuthTransport", side_effect=AssertionError), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--ids-file", str(FIXTURES / "synthetic.ids")]), 0)
            self.assertEqual(main(["--ids-file", str(FIXTURES / "synthetic.ids"), "--execute"]), 2)

    def test_preflight_only_reads_exact_scope(self):
        run(SCOPE, self.api, progress=lambda _: None)
        self.assertEqual([fields["id"] for verb, _, fields in self.sim.calls if fields], list(MANIFEST.ids))
        self.assertTrue(all(verb == "GET" for verb, _, _ in self.sim.calls))

    def test_identity_mismatch_fail_closed(self):
        self.sim.overrides["/api/v1/me"] = [Response(200, {"name": "other"}, {})]
        with self.assertRaisesRegex(Stop, "account_mismatch"):
            run(SCOPE, self.api, progress=lambda _: None)
        self.assertEqual(len(self.sim.calls), 1)

    def test_auth_401_and_permission_403_stop_immediately(self):
        for status in (401, 403):
            self.sim.overrides["/api/v1/me"] = [Response(status, None, {})]
            with self.assertRaisesRegex(Stop, "permission_denied"):
                run(SCOPE, self.api, progress=lambda _: None)
        self.assertFalse(self.sim.effects)

    def test_full_preflight_stops_before_writes_on_wrong_subreddit(self):
        self.sim.overrides["/api/info"] = [Response(200, {"kind": "Listing", "data": {"children": [
            {"kind": "t1", "data": {"name": KEY, **FIX["comment"], "subreddit": "out_of_scope"}}
        ]}}, {})]
        self.assertEqual(self.local_execution(), 2)
        self.assertEqual(self.load_summary()["status"], "comment_subreddit_mismatch")
        self.assertFalse(self.sim.effects)

    def test_verified_only_after_lookup_and_idempotent_restart(self):
        self.assertEqual(self.local_execution(), 0)
        self.assertEqual(self.sim.effects, list(MANIFEST.ids))
        self.assertEqual(self.load_summary()["verified"], 5)
        self.assertEqual(self.local_execution(), 0)
        self.assertEqual(self.sim.effects, list(MANIFEST.ids))

    def test_post_200_with_error_never_verified(self):
        self.sim.overrides["/api/del"] = [Response(200, {"json": {"errors": [["BAD", "test", ""]] }}, {})]
        self.assertEqual(self.local_execution(), 2)
        self.assertEqual(self.load_summary()["pending_verification"], 1)
        self.assertEqual(self.load_summary()["verified"], 0)

    def test_200_and_missing_lookup_cannot_close_checkpoint(self):
        def missing_after_write(verb, path, params):
            if path == "/api/info" and self.sim.effects:
                return Response(200, {"kind":"Listing","data":{"children":[]}}, {})
            return self.sim(verb, path, params)
        self.api.transport = missing_after_write
        self.assertEqual(self.local_execution(), 2)
        self.assertEqual(self.load_summary()["status"], "lookup_missing_inconclusive")
        self.assertEqual(self.sim.effects, [KEY])
        self.assertEqual(self.local_execution(), 2)
        self.assertEqual(self.sim.effects, [KEY])

    def test_interrupted_after_write_resume_verifies_without_reissuing(self):
        self.sim.abort_after_write = True
        self.assertEqual(self.local_execution(), 130)
        self.assertEqual(self.load_summary()["pending_verification"], 1)
        self.sim.abort_after_write = False
        self.assertEqual(self.local_execution(), 0)
        self.assertEqual(self.sim.effects, list(MANIFEST.ids))

    def test_uncertain_timeout_stops_without_resend(self):
        self.sim.overrides["/api/del"] = [TransportFailure()]
        self.assertEqual(self.local_execution(), 2)
        self.assertEqual(self.load_summary()["pending_verification"], 1)
        self.assertEqual(self.local_execution(), 2)
        self.assertEqual(sum(verb == "POST" for verb, _, _ in self.sim.calls), 1)

    def test_bounded_rate_limit_and_reset_delay(self):
        self.sim.overrides["/api/v1/me"] = [Response(429, None, {"Retry-After": "9"})] * 3
        with self.assertRaisesRegex(Stop, "retries_exhausted"):
            self.api.authenticate(SCOPE)
        self.assertEqual(self.waits, [9, 9])
        self.assertEqual(len(self.sim.calls), 3)
        self.assertEqual(self.api.telemetry["http_429"], 3)
        self.assertEqual(self.api.telemetry["backoff_seconds"], 18)
        self.waits.clear()
        self.sim.overrides["/api/v1/me"] = [Response(200, FIX["identity"], {
            "X-Ratelimit-Remaining": "0", "X-Ratelimit-Reset": "12"
        })]
        self.api.authenticate(SCOPE)
        self.api.lookup(KEY)
        self.assertIn(12, self.waits)

    def test_retry_after_http_date_and_long_wait_stop(self):
        self.api.now = lambda: 1445412480
        self.sim.overrides["/api/v1/me"] = [
            Response(429, None, {"Retry-After": "Wed, 21 Oct 2015 07:28:09 GMT"})
        ]
        self.api.authenticate(SCOPE)
        self.assertEqual(self.waits, [9])
        self.sim.overrides["/api/v1/me"] = [Response(429, None, {"Retry-After": "121"})]
        with self.assertRaisesRegex(Stop, "wait_exceeds"):
            self.api.authenticate(SCOPE)

    def test_checkpoint_bound_to_manifest_account_subreddit_and_stage(self):
        with contextlib.closing(sqlite3.connect(self.state)) as db:
            cp = Checkpoint(db, SCOPE)
            cp.intent(KEY, THREAD)
            changed = Scope("different", SCOPE.subreddit, SCOPE.stage, MANIFEST)
            with self.assertRaisesRegex(Stop, "checkpoint_scope"):
                Checkpoint(db, changed)

    def test_checkpoint_local_lock_rejects_second_writer(self):
        path = self.state.with_suffix(".lock")
        with lock(path), self.assertRaisesRegex(Stop, "already_in_use"):
            with lock(path):
                self.fail("acquired second lock")


if __name__ == "__main__":
    unittest.main()
