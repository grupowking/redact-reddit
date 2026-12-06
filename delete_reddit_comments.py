#!/usr/bin/env python3
"""Delete explicitly approved comments through the Reddit OAuth Data API."""

import argparse
import contextlib
import hashlib
import json
import math
import os
import re
import sqlite3
import sys
import time
from collections import Counter
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

ORIGIN = "https://oauth.reddit.com"
COMMENT_ID = re.compile(r"t1_[a-z0-9]{1,32}", re.ASCII)
SUBMISSION_ID = re.compile(r"t3_[a-z0-9]{1,32}", re.ASCII)
LABEL = re.compile(r"[A-Za-z0-9_-]{1,32}", re.ASCII)
SHA256 = re.compile(r"[a-f0-9]{64}", re.ASCII)
STAGE_LIMITS = {"C": 5, "D": 50, "E": 200}
MARKERS = {"[deleted]", "[removed]", "[unavailable]", "[removed by reddit]", "[redacted]"}


class Stop(RuntimeError):
    """A safe reason code without remote response content or credentials."""


@dataclass(frozen=True)
class Manifest:
    ids: tuple[str, ...]
    sha256: str

    @classmethod
    def read(cls, path):
        data = path.read_bytes()
        try:
            ids = tuple(data.decode("ascii").replace("\r\n", "\n").removesuffix("\n").split("\n"))
        except UnicodeDecodeError:
            raise Stop("manifest_not_ascii") from None
        if not ids or any(not COMMENT_ID.fullmatch(i) for i in ids):
            raise Stop("manifest_requires_one_typed_comment_id_per_line")
        if len(ids) != len(set(ids)):
            raise Stop("manifest_has_duplicate_ids")
        return cls(ids, hashlib.sha256(data).hexdigest())


@dataclass(frozen=True)
class Scope:
    account: str
    subreddit: str
    stage: str
    manifest: Manifest

    def validate(self, eligible, approved_hash=None):
        if not LABEL.fullmatch(self.account) or not LABEL.fullmatch(self.subreddit):
            raise Stop("invalid_expected_account_or_subreddit")
        if self.stage not in {*STAGE_LIMITS, "F"}:
            raise Stop("invalid_stage")
        limit = STAGE_LIMITS.get(self.stage)
        if limit is not None and len(self.manifest.ids) != limit:
            raise Stop("stage_count_mismatch")
        if not set(self.manifest.ids) <= set(eligible.ids):
            raise Stop("manifest_outside_eligible_scope")
        if approved_hash is not None and (
            not SHA256.fullmatch(approved_hash) or approved_hash != self.manifest.sha256
        ):
            raise Stop("approved_digest_mismatch")

    @property
    def key(self):
        fields = [self.account.casefold(), self.subreddit.casefold(), self.stage, self.manifest.sha256]
        return hashlib.sha256(json.dumps(fields).encode()).hexdigest()


@dataclass(frozen=True)
class Response:
    status: int
    data: object
    headers: dict


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OAuthTransport:
    """Send only the supported request shapes to the documented OAuth origin."""

    def __init__(self, token, agent):
        if not token or not re.fullmatch(r"[!-~]+", token):
            raise Stop("approved_access_token_required")
        if not agent or not re.fullmatch(r"[ -~]+", agent):
            raise Stop("descriptive_user_agent_required")
        self.headers = {"Authorization": f"Bearer {token}", "User-Agent": agent, "Accept": "application/json"}
        self.opener = build_opener(NoRedirects())

    def __call__(self, method, path, fields=None):
        params = urlencode(fields or {})
        url = ORIGIN + path
        data = None
        if method == "GET" and params:
            url += "?" + params
        if method == "POST":
            data = params.encode("ascii")
        req = Request(url, data=data, headers=self.headers, method=method)
        try:
            with self.opener.open(req, timeout=15) as reply:
                raw = reply.read(1_000_001)
                if len(raw) > 1_000_000:
                    raise Stop("response_too_large")
                try:
                    payload = json.loads(raw)
                except (ValueError, UnicodeError):
                    payload = None
                return Response(reply.status, payload, dict(reply.headers.items()))
        except HTTPError as error:
            with error:
                return Response(error.code, None, dict(error.headers.items()))
        except (URLError, OSError, HTTPException) as error:
            raise TransportFailure() from error


class TransportFailure(Exception):
    pass


def retry_after(value, now):
    if not value:
        return 0.0
    try:
        try:
            wait = float(value)
        except ValueError:
            wait = parsedate_to_datetime(value).timestamp() - now
    except (ValueError, OverflowError, TypeError):
        raise Stop("invalid_retry_after") from None
    if not math.isfinite(wait):
        raise Stop("invalid_retry_after")
    return max(0.0, wait)


class Reddit:
    def __init__(self, transport, *, wait=time.sleep, now=time.time, progress=print):
        self.transport = transport
        self.wait = wait
        self.now = now
        self.progress = progress
        self.delay = 0.0
        self.telemetry = Counter()

    def request(self, method, path, fields=None):
        for attempt in range(1, 4):
            if self.delay > 120:
                raise Stop("platform_wait_exceeds_run_limit")
            if self.delay:
                if self.delay > 1:
                    self.progress(f"Platform/backoff wait {self.delay:.1f}s")
                    self.telemetry["backoff_seconds"] += self.delay
                self.wait(self.delay)
            self.delay = 1.0
            try:
                self.telemetry[f"{method.lower()}_attempts"] += 1
                response = self.transport(method, path, fields)
            except TransportFailure:
                self.telemetry["transport_failures"] += 1
                if method == "POST":
                    raise Stop("write_outcome_uncertain")
                if attempt == 3:
                    raise Stop("read_transport_retries_exhausted")
                self.delay = max(self.delay, 2 ** attempt)
                continue
            headers = {key.casefold(): value for key, value in response.headers.items()}
            self.telemetry[f"http_{response.status}"] += 1
            if response.status in {401, 403}:
                raise Stop("authentication_or_permission_denied")
            self.delay = max(self.delay, retry_after(headers.get("retry-after"), self.now()))
            try:
                if float(headers.get("x-ratelimit-remaining", "2")) <= 1:
                    self.delay = max(self.delay, retry_after(headers.get("x-ratelimit-reset"), self.now()))
            except ValueError:
                raise Stop("invalid_rate_limit_header") from None
            retry = response.status == 429 or (method == "GET" and 500 <= response.status <= 599)
            if retry:
                if attempt == 3:
                    raise Stop("platform_retries_exhausted")
                self.delay = max(self.delay, 2 ** attempt)
                continue
            if response.status != 200:
                raise Stop(f"unexpected_{method.lower()}_http_{response.status}")
            return response.data
        raise Stop("platform_retries_exhausted")

    def authenticate(self, scope):
        data = self.request("GET", "/api/v1/me")
        name = data.get("name") if isinstance(data, dict) else None
        if not isinstance(name, str) or name.casefold() != scope.account.casefold():
            raise Stop("authenticated_account_mismatch_or_unverified")

    def lookup(self, key):
        data = self.request("GET", "/api/info", {"id": key, "raw_json": "1"})
        if not isinstance(data, dict) or data.get("kind") != "Listing" or not isinstance(data.get("data"), dict):
            raise Stop("lookup_response_invalid")
        children = data["data"].get("children")
        if children == []:
            raise Stop("lookup_missing_inconclusive")
        if not isinstance(children, list) or len(children) != 1 or not isinstance(children[0], dict):
            raise Stop("lookup_response_invalid")
        item = children[0].get("data")
        if children[0].get("kind") != "t1" or not isinstance(item, dict) or item.get("name") != key:
            raise Stop("lookup_id_or_type_mismatch")
        return item

    def validate_owned(self, scope, key):
        item = self.lookup(key)
        author, sub, thread, body = (item.get(k) for k in ("author", "subreddit", "link_id", "body"))
        if not isinstance(author, str) or author.casefold() != scope.account.casefold():
            raise Stop("comment_author_mismatch_or_unavailable")
        if not isinstance(sub, str) or sub.casefold() != scope.subreddit.casefold():
            raise Stop("comment_subreddit_mismatch")
        if not isinstance(thread, str) or not SUBMISSION_ID.fullmatch(thread):
            raise Stop("comment_thread_unverified")
        if not isinstance(body, str) or not body.strip() or body.strip().casefold() in MARKERS:
            raise Stop("comment_source_unavailable")
        return thread

    def delete(self, key):
        data = self.request("POST", "/api/del", {"id": key})
        if data != {} and data != {"json": {"errors": []}}:
            # A 200 may contain a structured rejection or an unexpected payload.
            raise Stop("write_acknowledgement_unverified")

    def verify(self, scope, key, thread):
        # A second API operation supplies evidence independently of the write acknowledgement.
        # An empty listing or a single marker is ambiguous and cannot close the checkpoint.
        item = self.lookup(key)
        sub = item.get("subreddit")
        if (item.get("link_id") != thread or not isinstance(sub, str)
                or sub.casefold() != scope.subreddit.casefold()):
            raise Stop("verification_scope_mismatch")
        if item.get("author") != "[deleted]" or item.get("body") != "[deleted]":
            raise Stop("deletion_unverified")


@contextlib.contextmanager
def lock(path):
    """Exclude another local process using the same checkpoint, including on Windows."""
    with path.open("a+b") as handle:
        if not path.stat().st_size:
            handle.write(b"0")
            handle.flush()
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Stop("checkpoint_already_in_use") from None
        yield


class Checkpoint:
    def __init__(self, db, scope):
        self.db = db
        db.execute("PRAGMA synchronous = FULL")
        db.execute("CREATE TABLE IF NOT EXISTS scope (singleton INTEGER PRIMARY KEY CHECK(singleton=1), digest TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS operations (id TEXT PRIMARY KEY, thread TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('intent','verified')))")
        db.execute("INSERT OR IGNORE INTO scope VALUES (1, ?)", (scope.key,))
        if db.execute("SELECT digest FROM scope").fetchone() != (scope.key,):
            raise Stop("checkpoint_scope_mismatch")
        if any(key not in scope.manifest.ids or not SUBMISSION_ID.fullmatch(thread)
               for key, thread in db.execute("SELECT id,thread FROM operations")):
            raise Stop("checkpoint_contains_out_of_scope_record")
        db.commit()

    def get(self, key):
        return self.db.execute("SELECT thread,state FROM operations WHERE id=?", (key,)).fetchone()

    def intent(self, key, thread):
        with self.db:
            self.db.execute("INSERT INTO operations VALUES (?, ?, 'intent')", (key, thread))

    def verified(self, key):
        with self.db:
            if self.db.execute("UPDATE operations SET state='verified' WHERE id=? AND state='intent'", (key,)).rowcount != 1:
                raise Stop("invalid_checkpoint_transition")

    def counts(self):
        counts = dict(self.db.execute("SELECT state,COUNT(*) FROM operations GROUP BY state"))
        return {"verified": counts.get("verified", 0), "pending_verification": counts.get("intent", 0)}


def run(scope, api, checkpoint=None, progress=print):
    api.authenticate(scope)
    ready = {}
    for key in scope.manifest.ids:
        state = checkpoint.get(key) if checkpoint else None
        if state:
            thread, status = state
            if status == "intent":
                api.verify(scope, key, thread)
                checkpoint.verified(key)
            elif status != "verified":
                raise Stop("invalid_checkpoint_state")
            continue
        ready[key] = api.validate_owned(scope, key)
    progress(f"Preflight verified ownership and scope for {len(ready)} current comments.")
    if checkpoint is None:
        return
    for index, key in enumerate(scope.manifest.ids, start=1):
        if key not in ready:
            progress(f"{index}/{len(scope.manifest.ids)} already verified.")
            continue
        thread = ready[key]
        checkpoint.intent(key, thread)
        api.delete(key)
        api.verify(scope, key, thread)
        checkpoint.verified(key)
        progress(f"{index}/{len(scope.manifest.ids)} independently verified via API.")


def report(value, path=None):
    encoded = json.dumps(value, sort_keys=True)
    if path is not None:
        temporary = path.with_suffix(".tmp")
        temporary.write_text(encoded + "\n", encoding="utf-8")
        temporary.replace(path)
    print(encoded)


def execute(scope, api, path):
    if path.suffix != ".sqlite3":
        raise Stop("checkpoint_requires_sqlite3_extension")
    if not path.parent.is_dir():
        raise Stop("checkpoint_directory_missing")
    with lock(path.with_suffix(".sqlite3.lock")), contextlib.closing(sqlite3.connect(path)) as db:
        checkpoint = Checkpoint(db, scope)
        status, code = "completed", 0
        try:
            run(scope, api, checkpoint)
        except Stop as error:
            status, code = str(error), 2
        except KeyboardInterrupt:
            status, code = "interrupted", 130
        except (OSError, sqlite3.Error):
            status, code = "local_io_or_checkpoint_error", 2
        finally:
            report({"stage": scope.stage, "manifest_sha256": scope.manifest.sha256, "status": status,
                    "planned": len(scope.manifest.ids), "requests": dict(api.telemetry), **checkpoint.counts()},
                   path.with_suffix(".summary.json"))
        return code


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ids-file", type=Path, required=True)
    parser.add_argument("--eligible-file", type=Path)
    parser.add_argument("--expected-account")
    parser.add_argument("--subreddit")
    parser.add_argument("--stage", choices=("C", "D", "E", "F"))
    parser.add_argument("--user-agent")
    parser.add_argument("--reddit-access-reference", help="Operator's reference for Reddit's approval covering this use.")
    parser.add_argument("--approved-sha256")
    parser.add_argument("--checkpoint", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--preflight", action="store_true", help="Authorize identity and scope reads only.")
    modes.add_argument("--execute", action="store_true", help="Execute exactly one explicitly approved stage.")
    args = parser.parse_args(argv)
    try:
        manifest = Manifest.read(args.ids_file)
        if not (args.preflight or args.execute):
            report({"status": "offline_preview", "planned": len(manifest.ids), "manifest_sha256": manifest.sha256})
            return 0
        if not all((args.eligible_file, args.expected_account, args.subreddit, args.stage,
                    args.user_agent, args.reddit_access_reference)):
            raise Stop("live_mode_requires_scope_and_reddit_approval_reference")
        if args.execute and not (args.approved_sha256 and args.checkpoint):
            raise Stop("execution_requires_approved_digest_and_checkpoint")
        scope = Scope(args.expected_account, args.subreddit, args.stage, manifest)
        scope.validate(Manifest.read(args.eligible_file), args.approved_sha256)
        paths = {args.ids_file.resolve(), args.eligible_file.resolve()}
        if args.execute:
            root = args.checkpoint.resolve()
            if paths & {root, root.with_suffix(".sqlite3.lock"), root.with_suffix(".summary.json"), root.with_suffix(".summary.tmp")}:
                raise Stop("checkpoint_and_input_paths_overlap")
        transport = OAuthTransport(os.environ.get("REDDIT_APPROVED_OAUTH_TOKEN", ""), args.user_agent)
        api = Reddit(transport)
        if args.preflight:
            run(scope, api)
            report({"status": "preflight_passed", "planned": len(manifest.ids), "manifest_sha256": manifest.sha256,
                    "requests": dict(api.telemetry)})
            return 0
        return execute(scope, api, root)
    except Stop as error:
        report({"status": str(error)})
        return 2
    except (OSError, sqlite3.Error):
        report({"status": "local_io_or_checkpoint_error"})
        return 2
    except KeyboardInterrupt:
        report({"status": "interrupted"})
        return 130


if __name__ == "__main__":
    sys.exit(main())
