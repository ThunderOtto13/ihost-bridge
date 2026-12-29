from __future__ import annotations

import asyncio
import hashlib
import json
import os
import stat
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from bridge.auth import SETUP_TTL, SetupAuth
from bridge.app import BridgeApp
from bridge.cube.server import api_auth_setup, api_auth_setup_grant, api_auth_setup_request


class SetupAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.auth = SetupAuth(Path(self.temp_dir.name))

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def approve(self, request_id: str) -> str:
        self.assertTrue(self.auth.approve_setup_request(self.auth._setup_key(request_id)))
        grant = self.auth.claim_setup_grant(request_id)
        self.assertIsNotNone(grant)
        return str(grant)

    def test_approval_required_and_only_request_holder_gets_one_time_grant(self) -> None:
        request_id = self.auth.new_setup_request()
        self.assertNotIn(request_id, self.auth._setup_requests)
        self.assertEqual(hashlib.sha256(request_id.encode()).hexdigest(), next(iter(self.auth._setup_requests)))
        with self.assertRaises(PermissionError):
            self.auth.claim_setup_grant("invalid-request")
        self.assertIsNone(self.auth.claim_setup_grant(request_id))
        with self.assertRaises(PermissionError):
            self.auth.set_first_pin("secure-pin", request_id, "unapproved-grant")

        grant = self.approve(request_id)
        self.assertNotEqual(grant, self.auth._setup_requests[self.auth._setup_key(request_id)].grant_hash)
        with self.assertRaises(PermissionError):
            self.auth.claim_setup_grant(request_id)
        with self.assertLogs("bridge.auth", level="INFO") as captured:
            session = self.auth.set_first_pin("secure-pin", request_id, grant)
        self.assertTrue(self.auth.session_ok(session))
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.auth.file).st_mode))
        self.assertNotIn("secure-pin", "\n".join(captured.output))
        self.assertNotIn(request_id, "\n".join(captured.output))
        self.assertNotIn(grant, "\n".join(captured.output))
        with self.assertRaises(PermissionError):
            self.auth.set_first_pin("another-pin", request_id, grant)

    def test_short_pin_does_not_consume_grant_and_unlock_still_works(self) -> None:
        request_id = self.auth.new_setup_request()
        grant = self.approve(request_id)
        with self.assertRaises(ValueError):
            self.auth.set_first_pin("12345", request_id, grant)
        session = self.auth.set_first_pin("123456", request_id, grant)
        self.assertIsNone(self.auth.unlock("12345"))
        self.assertIsNotNone(self.auth.unlock("123456"))
        self.assertTrue(self.auth.session_ok(session))

    def test_setup_grant_expires_after_300_seconds(self) -> None:
        with patch("bridge.auth.time.monotonic", return_value=100):
            request_id = self.auth.new_setup_request()
            grant = self.approve(request_id)
        with patch("bridge.auth.time.monotonic", return_value=100 + SETUP_TTL + 1):
            with self.assertRaises(PermissionError):
                self.auth.set_first_pin("123456", request_id, grant)
        self.assertFalse(self.auth.pin_set)

    def test_existing_pin_file_cannot_be_overwritten(self) -> None:
        request_id = self.auth.new_setup_request()
        grant = self.approve(request_id)
        self.auth.set_first_pin("123456", request_id, grant)
        original = self.auth.file.read_bytes()
        with self.assertRaises(PermissionError):
            self.auth.new_setup_request()
        self.assertEqual(original, self.auth.file.read_bytes())

    def test_simultaneous_setup_requests_only_create_one_attempt(self) -> None:
        barrier = Barrier(2)

        def begin() -> str | None:
            barrier.wait()
            try:
                return self.auth.new_setup_request()
            except PermissionError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: begin(), range(2)))
        self.assertEqual(1, sum(result is not None for result in results))

    def test_simultaneous_registration_only_writes_one_pin(self) -> None:
        request_id = self.auth.new_setup_request()
        grant = self.approve(request_id)
        barrier = Barrier(2)

        def register() -> bool:
            barrier.wait()
            try:
                self.auth.set_first_pin("123456", request_id, grant)
                return True
            except PermissionError:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: register(), range(2)))
        self.assertEqual(1, sum(results))
        self.assertTrue(self.auth.pin_set)
        self.assertIsNotNone(self.auth.unlock("123456"))

    def test_failed_file_write_leaves_no_pin_file_or_reusable_grant(self) -> None:
        request_id = self.auth.new_setup_request()
        grant = self.approve(request_id)
        with patch("bridge.auth.os.link", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.auth.set_first_pin("123456", request_id, grant)
        self.assertFalse(self.auth.pin_set)
        self.assertFalse(self.auth.file.exists())
        self.assertEqual([], list(self.auth.file.parent.glob(".setup-pin-*.tmp")))
        with self.assertRaises(PermissionError):
            self.auth.set_first_pin("123456", request_id, grant)


class ApprovalFlowTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.bridge = BridgeApp(SimpleNamespace(data_dir=Path(self.temp_dir.name)))
        self.bridge.client = _ApprovalClient()
        self.bridge.sync = AsyncMock(return_value=(True, "synced"))

    async def asyncTearDown(self) -> None:
        self.temp_dir.cleanup()

    async def test_setup_approval_issues_grant_only_after_own_approval(self) -> None:
        request_id = self.bridge.request_pin_setup()
        self.assertIsNotNone(request_id)
        task = self.bridge._approval_task
        await self.bridge.client.started.wait()
        self.assertIsNone(self.bridge.auth.claim_setup_grant(str(request_id)))
        self.bridge.client.approve()
        await task
        grant = self.bridge.auth.claim_setup_grant(str(request_id))
        self.assertIsNotNone(grant)
        session = self.bridge.auth.set_first_pin("123456", str(request_id), str(grant))
        self.assertTrue(self.bridge.auth.session_ok(session))

    async def test_token_request_cannot_authorize_pin_setup(self) -> None:
        self.assertTrue(self.bridge.request_token())
        token_task = self.bridge._approval_task
        await self.bridge.client.started.wait()
        self.assertIsNone(self.bridge.request_pin_setup())
        self.bridge.client.approve()
        await token_task
        self.assertFalse(self.bridge.auth.pin_set)

    async def test_token_approval_cannot_authorize_pin_reset(self) -> None:
        request_id = self.bridge.auth.new_setup_request()
        self.bridge.auth.approve_setup_request(self.bridge.auth._setup_key(request_id))
        grant = self.bridge.auth.claim_setup_grant(request_id)
        self.bridge.auth.set_first_pin("123456", request_id, str(grant))

        self.assertTrue(self.bridge.request_token())
        token_task = self.bridge._approval_task
        await self.bridge.client.started.wait()
        self.assertFalse(self.bridge.request_pin_reset())
        self.bridge.client.approve()
        await token_task
        self.assertTrue(self.bridge.auth.pin_set)

    async def test_reset_needs_its_own_approval_and_still_clears_pin(self) -> None:
        request_id = self.bridge.auth.new_setup_request()
        self.bridge.auth.approve_setup_request(self.bridge.auth._setup_key(request_id))
        grant = self.bridge.auth.claim_setup_grant(request_id)
        self.bridge.auth.set_first_pin("123456", request_id, str(grant))
        self.bridge.client = _ApprovalClient()
        self.assertTrue(self.bridge.request_pin_reset())
        reset_task = self.bridge._approval_task
        await self.bridge.client.started.wait()
        self.assertFalse(self.bridge.request_token())
        self.bridge.client.approve()
        await reset_task
        self.assertFalse(self.bridge.auth.pin_set)

    async def test_timeout_invalidates_setup_request(self) -> None:
        request_id = self.bridge.request_pin_setup()
        task = self.bridge._approval_task
        await self.bridge.client.started.wait()
        self.bridge.client.reject()
        await task
        with self.assertRaises(PermissionError):
            self.bridge.auth.claim_setup_grant(str(request_id))
        self.assertIsNone(self.bridge._approval_task)

    async def test_reset_timeout_keeps_existing_pin(self) -> None:
        request_id = self.bridge.auth.new_setup_request()
        self.bridge.auth.approve_setup_request(self.bridge.auth._setup_key(request_id))
        grant = self.bridge.auth.claim_setup_grant(request_id)
        self.bridge.auth.set_first_pin("123456", request_id, str(grant))
        self.assertTrue(self.bridge.request_pin_reset())
        task = self.bridge._approval_task
        await self.bridge.client.started.wait()
        self.bridge.client.reject()
        await task
        self.assertTrue(self.bridge.auth.pin_set)
        self.assertFalse(self.bridge._pin_reset_pending)

    async def test_exception_during_approval_invalidates_setup_request(self) -> None:
        request_id = self.bridge.request_pin_setup()
        task = self.bridge._approval_task
        await self.bridge.client.started.wait()
        self.bridge.client.fail()
        await task
        with self.assertRaises(PermissionError):
            self.bridge.auth.claim_setup_grant(str(request_id))

    async def test_cancelled_setup_approval_cannot_be_reused(self) -> None:
        request_id = self.bridge.request_pin_setup()
        task = self.bridge._approval_task
        await self.bridge.client.started.wait()
        self.assertTrue(self.bridge.cancel_pin_setup(str(request_id)))
        with self.assertRaises(asyncio.CancelledError):
            await task
        with self.assertRaises(PermissionError):
            self.bridge.auth.claim_setup_grant(str(request_id))

    async def test_public_status_does_not_expose_setup_credentials(self) -> None:
        request_id = self.bridge.auth.new_setup_request()
        self.bridge.auth.approve_setup_request(self.bridge.auth._setup_key(request_id))
        grant = self.bridge.auth.claim_setup_grant(request_id)
        self.bridge.client = SimpleNamespace(
            host="ihost", token=None, token_valid=False, last_error=None
        )
        self.bridge.registry = SimpleNamespace(
            service_address="http://ihost", last_sync_error=None, synced=False, status=lambda: []
        )
        self.bridge.cfg.midea = SimpleNamespace(keys_file=None)
        response = repr(self.bridge.status())
        self.assertNotIn(request_id, response)
        self.assertNotIn(str(grant), response)

    async def test_http_setup_endpoints_gate_grant_and_register_pin(self) -> None:
        request_response = await api_auth_setup_request(_JsonRequest(self.bridge))
        request_id = json.loads(request_response.text)["request_id"]
        grant_response = await api_auth_setup_grant(_JsonRequest(self.bridge, {"request_id": request_id}))
        self.assertTrue(json.loads(grant_response.text)["pending"])

        await self.bridge.client.started.wait()
        task = self.bridge._approval_task
        self.bridge.client.approve()
        await task
        grant_response = await api_auth_setup_grant(_JsonRequest(self.bridge, {"request_id": request_id}))
        grant = json.loads(grant_response.text)["grant"]
        register_response = await api_auth_setup(
            _JsonRequest(self.bridge, {"request_id": request_id, "grant": grant, "pin": "123456"})
        )
        self.assertEqual(200, register_response.status)
        self.assertTrue(self.bridge.auth.pin_set)


class _ApprovalClient:
    def __init__(self) -> None:
        self.started = asyncio.Event()
        self._result: bool | Exception | None = None

    def approve(self) -> None:
        self._result = True

    def reject(self) -> None:
        self._result = False

    def fail(self) -> None:
        self._result = RuntimeError("approval request failed")

    async def wait_for_token(self) -> bool:
        self.started.set()
        while self._result is None:
            await asyncio.sleep(0)
        if isinstance(self._result, Exception):
            raise self._result
        return self._result


class _JsonRequest:
    def __init__(self, bridge: BridgeApp, body: dict | None = None) -> None:
        self.app = {"bridge": bridge}
        self.body = body or {}

    async def json(self) -> dict:
        return self.body


if __name__ == "__main__":
    unittest.main()
