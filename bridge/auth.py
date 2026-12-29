"""Who may change things through the bridge.

Reading stays open on the home network; everything that changes a device, the
router or the bridge's settings needs one of:

- an app's gateway access token (`Authorization: Bearer <token>`), the one the app
  got when the user pressed Allow on the iHost; the bridge asks the gateway
  whether it is genuine (see BridgeApp.hub_token_ok);
- a setup-page session (`X-Bridge-Session`), handed out for the setup PIN.

The first PIN requires its own approval on the iHost before it can be registered;
the request identifier and one-time setup grant are kept only as hashes on the
server. The PIN itself is stored only as a salted PBKDF2 hash. A forgotten PIN is
cleared after a separate iHost approval; it cannot reuse an unrelated token
request. Wrong PINs lock the check for a while, doubling each time.

Gateway directives on /webhook carry no credentials, so that route instead only
accepts requests from the gateway's own addresses.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)

PIN_MIN_LENGTH = 6
SESSION_TTL = 30 * 86400
TRIES_BEFORE_LOCK = 5
FIRST_LOCK = 300
MAX_LOCK = 86400
PBKDF2_ROUNDS = 200_000
SETUP_TTL = 300


@dataclass
class _SetupRequest:
    state: str
    expires_at: float
    grant_hash: str | None = None


class PinLocked(Exception):
    def __init__(self, seconds: int) -> None:
        super().__init__(f"too many wrong PINs; try again in {max(1, seconds // 60)} min")
        self.seconds = seconds


class SetupAuth:
    def __init__(self, data_dir: Path) -> None:
        self.file = data_dir / "setup_pin.json"
        self._sessions: dict[str, float] = {}  # sha256(session) -> expiry (monotonic)
        self._lock = threading.RLock()
        self._failures = 0
        self._locks = 0
        self._locked_until = 0.0
        self._setup_requests: dict[str, _SetupRequest] = {}

    # ----- the PIN ---------------------------------------------------------------

    def _stored(self) -> dict[str, str] | None:
        try:
            data = json.loads(self.file.read_text())
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) and data.get("hash") and data.get("salt") else None

    @property
    def pin_set(self) -> bool:
        return self._stored() is not None

    @staticmethod
    def _hash(pin: str, salt: bytes) -> str:
        return hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, PBKDF2_ROUNDS).hex()

    @staticmethod
    def _setup_key(request_id: str) -> str:
        return hashlib.sha256(request_id.encode()).hexdigest()

    def _expire_setup_requests(self) -> None:
        now = time.monotonic()
        self._setup_requests = {
            key: request for key, request in self._setup_requests.items() if request.expires_at > now
        }

    def new_setup_request(self) -> str:
        """Create one pending setup request, retaining only its hash."""
        with self._lock:
            if self.file.exists():
                raise PermissionError("a setup PIN is already set")
            self._expire_setup_requests()
            if self._setup_requests:
                raise PermissionError("a setup request is already in progress")
            request_id = secrets.token_urlsafe(32)
            self._setup_requests[self._setup_key(request_id)] = _SetupRequest(
                "pending", time.monotonic() + SETUP_TTL
            )
            return request_id

    def approve_setup_request(self, request_key: str) -> bool:
        with self._lock:
            self._expire_setup_requests()
            request = self._setup_requests.get(request_key)
            if request is None or request.state != "pending":
                return False
            request.state = "approved"
            request.expires_at = time.monotonic() + SETUP_TTL
            return True

    def fail_setup_request(self, request_key: str) -> None:
        with self._lock:
            self._setup_requests.pop(request_key, None)

    def claim_setup_grant(self, request_id: str) -> str | None:
        """Return a one-time grant after approval; None means approval is pending."""
        with self._lock:
            self._expire_setup_requests()
            request = self._setup_requests.get(self._setup_key(request_id))
            if request is None:
                raise PermissionError("setup request is invalid or expired")
            if request.state == "pending":
                return None
            if request.state != "approved":
                raise PermissionError("setup grant was already claimed")
            grant = secrets.token_urlsafe(32)
            request.state = "granted"
            request.expires_at = time.monotonic() + SETUP_TTL
            request.grant_hash = hashlib.sha256(grant.encode()).hexdigest()
            return grant

    def set_first_pin(self, pin: str, request_id: str, grant: str) -> str:
        """Save a PIN with an approved, unexpired, one-time setup grant."""
        with self._lock:
            pin = str(pin or "")
            if len(pin) < PIN_MIN_LENGTH:
                raise ValueError(f"the PIN needs at least {PIN_MIN_LENGTH} characters")
            if self.file.exists():
                raise PermissionError("a setup PIN is already set")
            self._expire_setup_requests()
            request_key = self._setup_key(request_id)
            request = self._setup_requests.get(request_key)
            supplied_hash = hashlib.sha256(str(grant or "").encode()).hexdigest()
            if (
                request is None
                or request.state != "granted"
                or request.grant_hash is None
                or not hmac.compare_digest(supplied_hash, request.grant_hash)
            ):
                raise PermissionError("setup grant is invalid, expired, or already used")

            self._setup_requests.pop(request_key, None)
            salt = secrets.token_bytes(16)
            temp_path: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=self.file.parent,
                    prefix=".setup-pin-",
                    suffix=".tmp",
                    delete=False,
                ) as f:
                    temp_path = Path(f.name)
                    os.fchmod(f.fileno(), 0o600)
                    json.dump({"salt": salt.hex(), "hash": self._hash(pin, salt)}, f)
                    f.flush()
                    os.fsync(f.fileno())
                try:
                    os.link(temp_path, self.file)
                except FileExistsError as exc:
                    raise PermissionError("a setup PIN is already set") from exc
            finally:
                if temp_path is not None:
                    temp_path.unlink(missing_ok=True)

            log.info("Setup PIN chosen")
            return self._new_session()

    def unlock(self, pin: str) -> str | None:
        """A session for the right PIN, None for a wrong one. Raises PinLocked while locked."""
        with self._lock:
            now = time.monotonic()
            if now < self._locked_until:
                raise PinLocked(int(self._locked_until - now))
            stored = self._stored()
            if stored is None:
                return None
            if hmac.compare_digest(self._hash(str(pin or ""), bytes.fromhex(stored["salt"])), stored["hash"]):
                self._failures = 0
                self._locks = 0
                return self._new_session()
            self._failures += 1
            log.warning("Wrong setup PIN (%d in a row)", self._failures)
            if self._failures >= TRIES_BEFORE_LOCK:
                self._failures = 0
                self._locked_until = now + min(MAX_LOCK, FIRST_LOCK * 2**self._locks)
                self._locks += 1
                raise PinLocked(int(self._locked_until - now))
            return None

    def clear(self) -> None:
        """Forget the PIN and every session (after Allow was pressed on the iHost)."""
        with self._lock:
            try:
                self.file.unlink()
            except FileNotFoundError:
                pass
            self._sessions.clear()
            self._setup_requests.clear()
            self._failures = self._locks = 0
            self._locked_until = 0.0
        log.warning("Setup PIN cleared; a new iHost approval is required to choose another")

    # ----- sessions -----------------------------------------------------------------

    @staticmethod
    def _key(session: str) -> str:
        return hashlib.sha256(session.encode()).hexdigest()

    def _new_session(self) -> str:
        now = time.monotonic()
        self._sessions = {k: v for k, v in self._sessions.items() if v > now}
        session = secrets.token_urlsafe(32)
        self._sessions[self._key(session)] = now + SESSION_TTL
        return session

    def session_ok(self, session: str | None) -> bool:
        with self._lock:
            if not session:
                return False
            until = self._sessions.get(self._key(session))
            return until is not None and until > time.monotonic()
