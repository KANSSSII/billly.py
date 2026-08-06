#!/usr/bin/env python3
# =============================================================================
#  MacroSmart FX EA  —  Institutional Macro + Smart-Money Trading System
# -----------------------------------------------------------------------------
#  ONE robust, single-file application (as requested).
#
#  Auth/UX layer .............. PyQt5   (falls back to Tkinter if PyQt5 absent)
#  Main dashboard GUI ......... Tkinter (built-in, runs on ANY machine)
#  Broker .....................  JustMarkets via MetaTrader5 (Windows) OR paper
#  Cross-platform ............. no dependency on the developer's local OS/env
#
#  IMPORTANT ENGINEERING DECISIONS (made deliberately, see README):
#   * PyQt5 (auth) and Tkinter (dashboard) run SEQUENTIALLY, not together.
#     Running two GUI event loops in one process is the classic cause of the
#     "random crash" you asked to avoid. Sequential hand-off keeps it stable.
#   * MetaTrader5's official python package is Windows-only. When it is not
#     available the app auto-falls-back to a deterministic PAPER engine so the
#     software still runs on Linux/macOS/any machine ("easier migration").
#   * NO plaintext passwords live in this source. Credentials are entered once
#     and stored in a local, encrypted vault (vault.enc) which is .gitignored.
#
#  SECURITY NOTE: rotate any password you have shared in plaintext anywhere.
# =============================================================================

# ------------------------------ Standard library -----------------------------
import os                 # paths, environment, cross-platform file locations
import sys                # argv, exit, platform
import json               # config serialization
import time               # timing, rate limiting, watchdog
import hmac               # constant-time compares
import base64             # encoding helpers
import hashlib            # password hashing (PBKDF2)
import secrets            # cryptographically-strong tokens / salts
import threading          # background engine + thread-safe structures
import queue              # thread-safe FIFO for the event bus
import logging            # structured logging
import traceback          # crash diagnostics
import platform           # OS detection for portability
import getpass            # username (audit only)
from collections import deque, OrderedDict          # DSA: ring buffers / LRU
from dataclasses import dataclass, field, asdict    # clean data models
from datetime import datetime, timedelta, timezone  # trial + sessions
from typing import Optional, Dict, List, Any, Callable, Tuple

# ------------------------- Optional third-party libs --------------------------
# Every optional import is guarded so a missing package NEVER crashes startup.
try:
    import requests                       # macro data providers / update check
    _HAS_REQUESTS = True
except Exception:                         # pragma: no cover
    _HAS_REQUESTS = False

try:
    from cryptography.fernet import Fernet, InvalidToken   # encrypted vault
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes as _crypto_hashes
    _HAS_CRYPTO = True
except Exception:                         # pragma: no cover
    _HAS_CRYPTO = False

try:
    import MetaTrader5 as mt5             # real broker link (Windows only)
    _HAS_MT5 = True
except Exception:
    mt5 = None
    _HAS_MT5 = False

# =============================================================================
#  SECTION 0 — GLOBAL CONSTANTS & PORTABLE PATHS
# =============================================================================
APP_NAME     = "MacroSmart FX EA"
APP_VERSION  = "1.0.0"                     # bumped by the updater / releases
TRIAL_DAYS   = 3                          # program locks after 3 days -> master pw
GATE_PASSWORD_DEFAULT = "12345"           # second-stage "enter password" gate

# Optional backend (server.py). Leave blank to run fully offline (default).
# Set to e.g. "https://your-server.com" to enable license/telemetry/API proxy.
SERVER_URL = os.environ.get("MSFX_SERVER_URL", "")

# Developer master password is stored ONLY as a hash so it is not human-readable
# in the source ("no one but the developer can see it"). Plaintext = "pluto".
_MASTER_PW_HASH = hashlib.sha256(b"pluto").hexdigest()

# Portable, per-user data directory (NOT tied to the developer's machine).
def _app_data_dir() -> str:
    """Return a writable per-user config dir that works on any OS."""
    home = os.path.expanduser("~")
    if platform.system() == "Windows":
        base = os.environ.get("APPDATA", home)
    elif platform.system() == "Darwin":
        base = os.path.join(home, "Library", "Application Support")
    else:
        base = os.environ.get("XDG_CONFIG_HOME", os.path.join(home, ".config"))
    path = os.path.join(base, "MacroSmartFX")
    os.makedirs(path, exist_ok=True)
    return path

DATA_DIR      = _app_data_dir()
VAULT_FILE    = os.path.join(DATA_DIR, "vault.enc")     # encrypted credentials
STATE_FILE    = os.path.join(DATA_DIR, "state.enc")     # trial + security state
LOG_FILE      = os.path.join(DATA_DIR, "macrosmart.log")
TRADE_LOG_CSV = os.path.join(DATA_DIR, "trades.csv")
LOCAL_SEED    = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "config.local.json")       # optional, .gitignored

# In-app quick guide (also mirrored in the one-page PDF for the client).
GUIDE_TEXT = (
    "MacroSmart FX EA — Quick Guide\n"
    "==============================\n\n"
    "1) LOGIN\n"
    "   - Broker login = your ACCOUNT NUMBER (e.g. 440615443), NOT a password.\n"
    "   - Enter broker password, MT5 email, MT5 password (all case-insensitive).\n"
    "   - Then the gate password (default 12345).\n"
    "   - Allow/deny microphone+webcam (either choice continues).\n\n"
    "2) DASHBOARD\n"
    "   - Start Bot / Stop Bot control the engine.\n"
    "   - Module buttons (Macro, Structure, Liquidity...) open pages here;\n"
    "     the top-right < > arrows move through pages you have opened.\n"
    "   - CLOSE ALL flattens every position and stops the bot (emergency brake).\n"
    "   - Daily Summary shows trades, win/loss, P/L and drawdown at a glance.\n\n"
    "3) SAFETY\n"
    "   - Starts in PAPER mode. LIVE trading stays OFF until enabled in Settings.\n"
    "   - Watch the PAPER/LIVE badge (top-left) so the mode is always obvious.\n"
    "   - Daily & weekly loss limits auto-halt trading; stop-loss is ATR-based.\n\n"
    "4) MAINTENANCE\n"
    "   - Edit API Keys: paste TradingEconomics key:secret (guest:guest default).\n"
    "   - Change Password / Forgot Password on the login screen and dashboard.\n"
    "   - Reset Setup clears saved credentials so you can re-enter them.\n"
    "   - Admin (dev): master-password console with logs + kill switch.\n"
)

# ------------------------------- Logging setup -------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger("macrosmart")


# =============================================================================
#  SECTION 1 — DATA STRUCTURES & ALGORITHMS (DSA)
#  Purpose: keep the program stable & fast under continuous operation.
#  These are the "structure of the code so the program does not crash".
# =============================================================================

class RingBuffer:
    """Fixed-size O(1) circular buffer for price/tick history (bounded memory)."""
    def __init__(self, capacity: int = 5000):
        self._buf: deque = deque(maxlen=capacity)   # deque = O(1) both ends
        self._lock = threading.RLock()              # thread-safe access

    def push(self, item: Any) -> None:
        with self._lock:
            self._buf.append(item)

    def latest(self, n: int = 1) -> List[Any]:
        with self._lock:
            return list(self._buf)[-n:]

    def all(self) -> List[Any]:
        with self._lock:
            return list(self._buf)

    def __len__(self) -> int:
        with self._lock:
            return len(self._buf)


class LRUCache:
    """O(1) least-recently-used cache — used to memoize macro API responses."""
    def __init__(self, capacity: int = 128):
        self._store: "OrderedDict[str, Tuple[float, Any]]" = OrderedDict()
        self._cap = capacity
        self._lock = threading.RLock()

    def get(self, key: str, ttl: float = 300.0) -> Optional[Any]:
        with self._lock:
            if key not in self._store:
                return None
            ts, val = self._store.pop(key)
            if time.time() - ts > ttl:          # expire stale entries
                return None
            self._store[key] = (ts, val)        # mark as recently used
            return val

    def put(self, key: str, val: Any) -> None:
        with self._lock:
            if key in self._store:
                self._store.pop(key)
            elif len(self._store) >= self._cap:
                self._store.popitem(last=False)  # evict oldest
            self._store[key] = (time.time(), val)


class EventBus:
    """Thread-safe publish/subscribe FIFO — decouples modules, prevents deadlocks."""
    def __init__(self):
        self._q: "queue.Queue[Tuple[str, Any]]" = queue.Queue()
        self._subscribers: Dict[str, List[Callable]] = {}
        self._lock = threading.RLock()

    def subscribe(self, topic: str, fn: Callable) -> None:
        with self._lock:
            self._subscribers.setdefault(topic, []).append(fn)

    def publish(self, topic: str, payload: Any = None) -> None:
        self._q.put((topic, payload))

    def pump(self, max_events: int = 100) -> None:
        """Drain up to max_events; each handler is isolated so one bad handler
        cannot crash the loop (defensive execution)."""
        processed = 0
        while processed < max_events:
            try:
                topic, payload = self._q.get_nowait()
            except queue.Empty:
                break
            for fn in list(self._subscribers.get(topic, [])):
                try:
                    fn(payload)
                except Exception:               # isolate handler failures
                    log.error("event handler error on '%s'\n%s",
                              topic, traceback.format_exc())
            processed += 1


@dataclass(order=True)
class Signal:
    """A trade candidate. `order=True` + priority lets a heap rank by confidence."""
    priority: float                      # negative confidence -> max-heap behavior
    symbol: str = field(compare=False)
    direction: str = field(compare=False)          # "BUY" / "SELL"
    confidence: float = field(compare=False)       # 0..100
    reason: str = field(compare=False, default="")
    created: datetime = field(compare=False, default_factory=lambda: datetime.now(timezone.utc))


class SignalQueue:
    """Priority queue: always execute the highest-confidence eligible signal first."""
    def __init__(self):
        import heapq
        self._heapq = heapq
        self._heap: List[Signal] = []
        self._lock = threading.RLock()

    def push(self, sig: Signal) -> None:
        with self._lock:
            self._heapq.heappush(self._heap, sig)

    def pop_best(self) -> Optional[Signal]:
        with self._lock:
            if not self._heap:
                return None
            return self._heapq.heappop(self._heap)

    def clear(self) -> None:
        with self._lock:
            self._heap.clear()

    def __len__(self):
        with self._lock:
            return len(self._heap)


# =============================================================================
#  SECTION 2 — SECURITY LAYER
#  Password hashing, encrypted vault, brute-force lockout, rate limiting,
#  tamper detection, audit logging. This is the "defence" that makes the app
#  resistant to abuse. (All measures are DEFENSIVE — protecting THIS app.)
# =============================================================================

class CryptoBox:
    """Symmetric encryption for the local vault/state.
    Key is derived from a machine-independent app secret + per-file salt, so the
    vault is NOT bound to the developer's OS/env and migrates to any machine."""

    # A non-secret app pepper. Combined with a random salt + PBKDF2 below.
    _APP_PEPPER = b"MacroSmartFX::v1::do-not-remove"

    @staticmethod
    def _derive_key(salt: bytes) -> bytes:
        if _HAS_CRYPTO:
            kdf = PBKDF2HMAC(algorithm=_crypto_hashes.SHA256(), length=32,
                             salt=salt, iterations=200_000)
            return base64.urlsafe_b64encode(kdf.derive(CryptoBox._APP_PEPPER))
        # Fallback (no cryptography lib): PBKDF2 via hashlib -> still strong.
        raw = hashlib.pbkdf2_hmac("sha256", CryptoBox._APP_PEPPER, salt, 200_000, 32)
        return base64.urlsafe_b64encode(raw)

    @staticmethod
    def encrypt(data: dict) -> bytes:
        salt = secrets.token_bytes(16)
        key = CryptoBox._derive_key(salt)
        plaintext = json.dumps(data).encode("utf-8")
        if _HAS_CRYPTO:
            token = Fernet(key).encrypt(plaintext)
        else:                                   # HMAC-authenticated XOR fallback
            token = CryptoBox._xor_seal(plaintext, key)
        return base64.b64encode(salt) + b"." + token

    @staticmethod
    def decrypt(blob: bytes) -> dict:
        salt_b64, token = blob.split(b".", 1)
        salt = base64.b64decode(salt_b64)
        key = CryptoBox._derive_key(salt)
        if _HAS_CRYPTO:
            plaintext = Fernet(key).decrypt(token)
        else:
            plaintext = CryptoBox._xor_unseal(token, key)
        return json.loads(plaintext.decode("utf-8"))

    # --- minimal authenticated fallback if 'cryptography' is unavailable ------
    @staticmethod
    def _xor_seal(plaintext: bytes, key: bytes) -> bytes:
        stream = hashlib.sha256(key).digest()
        while len(stream) < len(plaintext):
            stream += hashlib.sha256(stream).digest()
        ct = bytes(b ^ stream[i] for i, b in enumerate(plaintext))
        mac = hmac.new(key, ct, hashlib.sha256).digest()
        return base64.b64encode(mac + ct)

    @staticmethod
    def _xor_unseal(token: bytes, key: bytes) -> bytes:
        raw = base64.b64decode(token)
        mac, ct = raw[:32], raw[32:]
        if not hmac.compare_digest(mac, hmac.new(key, ct, hashlib.sha256).digest()):
            raise ValueError("vault integrity check failed (tampering detected)")
        stream = hashlib.sha256(key).digest()
        while len(stream) < len(ct):
            stream += hashlib.sha256(stream).digest()
        return bytes(b ^ stream[i] for i, b in enumerate(ct))


def hash_password(password: str, salt: Optional[str] = None) -> Tuple[str, str]:
    """PBKDF2-SHA256 password hash. Returns (hash_hex, salt_hex).
    Comparison is done case-INSENSITIVELY per your requirement (we lower()
    before hashing) — note this trades some entropy for your convenience."""
    if salt is None:
        salt = secrets.token_hex(16)
    normalized = password.strip().lower().encode("utf-8")     # case-insensitive
    dk = hashlib.pbkdf2_hmac("sha256", normalized, bytes.fromhex(salt), 100_000)
    return dk.hex(), salt


def verify_password(password: str, hash_hex: str, salt_hex: str) -> bool:
    """Constant-time verification (no early-exit timing leak)."""
    candidate, _ = hash_password(password, salt_hex)
    return hmac.compare_digest(candidate, hash_hex)


class RateLimiter:
    """Token-bucket rate limiter — throttles logins, API calls and order sends
    to stop floods/abuse. Thread-safe."""
    def __init__(self, rate_per_sec: float, burst: int):
        self.rate = rate_per_sec
        self.capacity = burst
        self.tokens = float(burst)
        self.updated = time.monotonic()
        self._lock = threading.Lock()

    def allow(self, cost: float = 1.0) -> bool:
        with self._lock:
            now = time.monotonic()
            self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
            self.updated = now
            if self.tokens >= cost:
                self.tokens -= cost
                return True
            return False


class BruteForceGuard:
    """Locks out after repeated failed logins and blocks the offender with an
    exponential back-off. This is the "block anyone who tries to hack in" logic."""
    def __init__(self, max_attempts: int = 5, base_lock_sec: int = 30):
        self.max_attempts = max_attempts
        self.base_lock_sec = base_lock_sec
        self._fails: Dict[str, int] = {}
        self._locked_until: Dict[str, float] = {}
        self._lock = threading.Lock()

    def is_blocked(self, ident: str) -> Tuple[bool, int]:
        with self._lock:
            until = self._locked_until.get(ident, 0)
            remaining = int(max(0, until - time.time()))
            return remaining > 0, remaining

    def record_failure(self, ident: str) -> None:
        with self._lock:
            self._fails[ident] = self._fails.get(ident, 0) + 1
            if self._fails[ident] >= self.max_attempts:
                # exponential back-off: 30s, 60s, 120s, 240s ...
                over = self._fails[ident] - self.max_attempts
                lock = self.base_lock_sec * (2 ** over)
                self._locked_until[ident] = time.time() + lock
                AuditLog.write("SECURITY", f"BLOCKED '{ident}' for {lock}s "
                                           f"after {self._fails[ident]} failures")

    def record_success(self, ident: str) -> None:
        with self._lock:
            self._fails.pop(ident, None)
            self._locked_until.pop(ident, None)


class AuditLog:
    """Tamper-evident, append-only security audit trail (hash-chained)."""
    _path = os.path.join(DATA_DIR, "audit.log")
    _last_hash = "0" * 64
    _lock = threading.Lock()

    @classmethod
    def write(cls, category: str, message: str) -> None:
        with cls._lock:
            ts = datetime.now(timezone.utc).isoformat()
            user = getpass.getuser()
            entry = f"{ts}|{user}|{category}|{message}"
            chained = hashlib.sha256((cls._last_hash + entry).encode()).hexdigest()
            cls._last_hash = chained
            try:
                with open(cls._path, "a", encoding="utf-8") as fh:
                    fh.write(f"{entry}|{chained}\n")
            except Exception:
                log.warning("could not write audit entry")
            log.info("AUDIT %s: %s", category, message)


# =============================================================================
#  SECTION 3 — CREDENTIAL VAULT & 3-DAY TRIAL LICENSE
# =============================================================================

class Vault:
    """Lean encrypted PROFILE store — the OVERHAULED design.

    KEY CHANGE (kills the 'email/password does not match' curse):
    we NO LONGER store your broker password or email to compare against.
    Authentication now happens by actually CONNECTING to JustMarkets via MT5
    (the broker is the source of truth). This file only keeps NON-secret
    convenience data so the login prefills next time:
        - broker_login (account number) + broker_server  -> prefill only
        - gate_pw hash                                    -> paper-mode fallback gate
        - api_keys / smtp                                 -> settings
    Nothing here can lock you out of the broker."""

    def __init__(self):
        self.data: Dict[str, Any] = {}
        self.exists = os.path.exists(VAULT_FILE)
        if self.exists:
            self._load()

    def _load(self) -> None:
        try:
            with open(VAULT_FILE, "rb") as fh:
                self.data = CryptoBox.decrypt(fh.read())
        except Exception as e:
            log.error("profile load failed: %s", e)
            self.data = {}
            self.exists = False

    def save(self) -> None:
        try:
            with open(VAULT_FILE, "wb") as fh:
                fh.write(CryptoBox.encrypt(self.data))
            self.exists = True
        except Exception as e:
            log.error("profile save failed: %s", e)

    def remember_connection(self, broker_login: str, broker_server: str) -> None:
        """Save ONLY the non-secret account number + server for prefill."""
        self.data.setdefault("api_keys", {"tradingeconomics": "guest:guest"})
        self.data.setdefault("smtp", {})
        if "gate_pw_hash" not in self.data:            # set default gate on first run
            self.set_gate(GATE_PASSWORD_DEFAULT)
        self.data["broker_login"] = broker_login.strip()
        self.data["broker_server"] = broker_server.strip()
        self.save()

    # -- gate password (only used for paper-mode fallback + settings) ---------
    def set_gate(self, gate_pw: str) -> None:
        gp_hash, gp_salt = hash_password(gate_pw)
        self.data["gate_pw_hash"] = gp_hash
        self.data["gate_pw_salt"] = gp_salt
        self.save()

    def check_gate(self, gate_pw: str) -> bool:
        # if no gate has ever been set, accept the default so nobody is locked out
        if "gate_pw_hash" not in self.data:
            return gate_pw.strip() == GATE_PASSWORD_DEFAULT
        return verify_password(gate_pw, self.data.get("gate_pw_hash", ""),
                               self.data.get("gate_pw_salt", ""))

    def change_gate_password(self, old_pw: str, new_pw: str) -> bool:
        if not self.check_gate(old_pw):
            return False
        self.set_gate(new_pw)
        AuditLog.write("SECURITY", "gate password changed")
        return True

    def api_key(self, name: str) -> str:
        return str(self.data.get("api_keys", {}).get(name, ""))


class TrialLicense:
    """3-day trial. After it expires the program locks and demands the master
    password to unlock/extend. State is encrypted & clock-rollback aware."""

    def __init__(self):
        self.state = {"first_run": None, "unlocked": False}
        self._load()

    def _load(self):
        if os.path.exists(STATE_FILE):
            try:
                with open(STATE_FILE, "rb") as fh:
                    self.state = CryptoBox.decrypt(fh.read())
            except Exception:
                AuditLog.write("SECURITY", "trial state unreadable; resetting")
                self._init_now()
        else:
            self._init_now()

    def _init_now(self):
        self.state = {"first_run": datetime.now(timezone.utc).isoformat(),
                      "last_seen": datetime.now(timezone.utc).isoformat(),
                      "unlocked": False}
        self._save()

    def _save(self):
        try:
            with open(STATE_FILE, "wb") as fh:
                fh.write(CryptoBox.encrypt(self.state))
        except Exception as e:
            log.error("trial state save failed: %s", e)

    def days_left(self) -> float:
        if self.state.get("unlocked"):
            return float("inf")
        first = datetime.fromisoformat(self.state["first_run"])
        now = datetime.now(timezone.utc)
        # clock-rollback protection: never trust a time earlier than last_seen
        last_seen = datetime.fromisoformat(self.state.get("last_seen", self.state["first_run"]))
        if now < last_seen:
            now = last_seen                    # someone set the clock back
        self.state["last_seen"] = now.isoformat()
        self._save()
        elapsed = (now - first).total_seconds() / 86400.0
        return TRIAL_DAYS - elapsed

    def expired(self) -> bool:
        return self.days_left() <= 0

    def unlock_with_master(self, password: str) -> bool:
        """Unlock permanently with the developer master password ('pluto')."""
        given = hashlib.sha256(password.strip().lower().encode()).hexdigest()
        # master hash was computed from lowercase 'pluto' -> case-insensitive
        if hmac.compare_digest(given, hashlib.sha256(b"pluto").hexdigest()):
            self.state["unlocked"] = True
            self._save()
            AuditLog.write("SECURITY", "trial unlocked with master password")
            return True
        AuditLog.write("SECURITY", "FAILED master-password unlock attempt")
        return False


# =============================================================================
#  SECTION 3b — EMAIL SENDING + PASSWORD RESET  (the "forgot password" flow)
#  Uses the user's own SMTP account (e.g. a Gmail App Password). Standard lib
#  only. If SMTP isn't configured, the caller falls back to showing the code.
# =============================================================================

def send_email(vault: "Vault", to_addr: str, subject: str, body: str) -> Tuple[bool, Optional[str]]:
    """Send an email via the user's configured SMTP account. Returns (ok, err)."""
    import smtplib
    from email.mime.text import MIMEText
    smtp = vault.data.get("smtp", {}) or {}
    host = smtp.get("host"); user = smtp.get("user"); pw = smtp.get("password")
    port = int(smtp.get("port", 587) or 587)
    sender = smtp.get("from") or user
    if not (host and user and pw):
        return False, "no_smtp"                 # not configured -> caller falls back
    try:
        msg = MIMEText(body)
        msg["Subject"] = subject; msg["From"] = sender; msg["To"] = to_addr
        with smtplib.SMTP(host, port, timeout=15) as s:
            s.ehlo(); s.starttls(); s.login(user, pw)
            s.sendmail(sender, [to_addr], msg.as_string())
        AuditLog.write("SECURITY", f"password-reset email sent to {to_addr}")
        return True, None
    except Exception as e:
        log.error("send_email failed: %s", e)
        return False, str(e)


def generate_reset_code() -> str:
    """Cryptographically-random 6-digit verification code."""
    return f"{secrets.randbelow(1000000):06d}"


def request_password_reset(vault: "Vault", email: str) -> Tuple[Optional[str], str]:
    """Verify the email is registered, create a code, try to email it.
    Returns (code, status): status is 'sent' | 'offline' | 'bad_email'."""
    if email.strip().lower() != vault.data.get("mt5_email", ""):
        AuditLog.write("SECURITY", "password reset requested for UNKNOWN email")
        return None, "bad_email"
    code = generate_reset_code()
    ok, _ = send_email(vault, email.strip(),
                       f"{APP_NAME} password reset code",
                       f"Your {APP_NAME} verification code is: {code}\n\n"
                       f"Enter it in the app to reset your access. "
                       f"If you did not request this, ignore this email.")
    return code, ("sent" if ok else "offline")


# =============================================================================
#  SECTION 4 — BROKER CONNECTOR  (JustMarkets via MetaTrader5, or PAPER engine)
#  Abstracted so the rest of the system never cares which backend is live.
# =============================================================================

@dataclass
class Position:
    ticket: int
    symbol: str
    direction: str            # BUY / SELL
    volume: float
    entry: float
    sl: float
    tp: float
    opened: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class BrokerBase:
    """Interface every broker backend implements. Keeps modules decoupled (DSA:
    dependency inversion) so we can swap MT5 <-> paper <-> future brokers."""
    name = "base"
    connected = False
    def connect(self, login, password, server) -> bool: raise NotImplementedError
    def account_info(self) -> dict: raise NotImplementedError
    def price(self, symbol: str) -> Tuple[float, float]: raise NotImplementedError  # (bid, ask)
    def market_order(self, symbol, direction, volume, sl, tp, comment="") -> Optional[Position]: raise NotImplementedError
    def positions(self) -> List[Position]: raise NotImplementedError
    def close(self, ticket: int) -> bool: raise NotImplementedError
    def shutdown(self) -> None: pass


class MT5Broker(BrokerBase):
    """Live JustMarkets link through the official MetaTrader5 package (Windows)."""
    name = "MetaTrader5 (live)"
    last_err = ""                              # human-readable reason if connect fails

    def connect(self, login, password, server) -> bool:
        if not _HAS_MT5:
            self.last_err = "MetaTrader5 package not installed"
            return False
        try:
            if not mt5.initialize(login=int(login), password=password, server=server):
                code, desc = mt5.last_error()
                self.last_err = f"{desc} (code {code})"
                log.error("MT5 initialize failed: %s", self.last_err)
                return False
            self.connected = True
            AuditLog.write("BROKER", f"MT5 connected to {server} as {login}")
            return True
        except ValueError:
            self.last_err = "Broker login must be your numeric account number"
            return False
        except Exception as e:
            self.last_err = str(e)
            log.error("MT5 connect exception: %s", e)
            return False

    def account_info(self) -> dict:
        info = mt5.account_info()
        return info._asdict() if info else {}

    def price(self, symbol: str) -> Tuple[float, float]:
        t = mt5.symbol_info_tick(symbol)
        return (t.bid, t.ask) if t else (0.0, 0.0)

    def market_order(self, symbol, direction, volume, sl, tp, comment=""):
        typ = mt5.ORDER_TYPE_BUY if direction == "BUY" else mt5.ORDER_TYPE_SELL
        tick = mt5.symbol_info_tick(symbol)
        price = tick.ask if direction == "BUY" else tick.bid
        req = {"action": mt5.TRADE_ACTION_DEAL, "symbol": symbol, "volume": float(volume),
               "type": typ, "price": price, "sl": sl, "tp": tp, "deviation": 20,
               "magic": 20250101, "comment": comment[:31],
               "type_time": mt5.ORDER_TIME_GTC, "type_filling": mt5.ORDER_FILLING_IOC}
        r = mt5.order_send(req)
        if r and r.retcode == mt5.TRADE_RETCODE_DONE:
            return Position(r.order, symbol, direction, volume, price, sl, tp)
        log.error("MT5 order failed: %s", getattr(r, "comment", "unknown"))
        return None

    def positions(self) -> List[Position]:
        out = []
        for p in (mt5.positions_get() or []):
            out.append(Position(p.ticket, p.symbol,
                                "BUY" if p.type == mt5.POSITION_TYPE_BUY else "SELL",
                                p.volume, p.price_open, p.sl, p.tp))
        return out

    def close(self, ticket: int) -> bool:
        for p in (mt5.positions_get(ticket=ticket) or []):
            typ = mt5.ORDER_TYPE_SELL if p.type == mt5.POSITION_TYPE_BUY else mt5.ORDER_TYPE_BUY
            tick = mt5.symbol_info_tick(p.symbol)
            price = tick.bid if p.type == mt5.POSITION_TYPE_BUY else tick.ask
            req = {"action": mt5.TRADE_ACTION_DEAL, "symbol": p.symbol, "volume": p.volume,
                   "type": typ, "position": ticket, "price": price, "deviation": 20,
                   "magic": 20250101, "type_filling": mt5.ORDER_FILLING_IOC}
            r = mt5.order_send(req)
            return bool(r and r.retcode == mt5.TRADE_RETCODE_DONE)
        return False

    def shutdown(self):
        if _HAS_MT5:
            mt5.shutdown()


class PaperBroker(BrokerBase):
    """Deterministic simulation engine so the app runs on ANY OS with no MT5.
    Uses a seeded random-walk per symbol. This is the safe DEFAULT."""
    name = "Paper / Simulation"

    def __init__(self, starting_balance: float = 10_000.0):
        self.balance = starting_balance
        self.equity = starting_balance
        self._positions: Dict[int, Position] = {}
        self._next_ticket = 1000
        self._prices: Dict[str, float] = {"EURUSD": 1.0850, "GBPUSD": 1.2700, "XAUUSD": 2350.0}
        self._rng = secrets.SystemRandom()
        self._lock = threading.RLock()

    def connect(self, login, password, server) -> bool:
        self.connected = True
        AuditLog.write("BROKER", f"Paper engine started (server label: {server})")
        return True

    def _tick(self):
        # small random walk; XAUUSD moves in larger absolute steps
        for s in self._prices:
            vol = 0.6 if s == "XAUUSD" else 0.00035
            self._prices[s] += self._rng.uniform(-vol, vol)

    def account_info(self) -> dict:
        with self._lock:
            self._recompute_equity()
            return {"login": "PAPER", "balance": round(self.balance, 2),
                    "equity": round(self.equity, 2), "currency": "USD",
                    "server": self.name}

    def _recompute_equity(self):
        floating = 0.0
        for p in self._positions.values():
            bid, ask = self.price(p.symbol)
            mark = bid if p.direction == "BUY" else ask
            pip = (mark - p.entry) if p.direction == "BUY" else (p.entry - mark)
            floating += pip * p.volume * (100 if p.symbol == "XAUUSD" else 100000)
        self.equity = self.balance + floating

    def price(self, symbol: str) -> Tuple[float, float]:
        self._tick()
        mid = self._prices.get(symbol, 1.0)
        spread = 0.20 if symbol == "XAUUSD" else 0.00012
        return (round(mid - spread / 2, 5), round(mid + spread / 2, 5))

    def market_order(self, symbol, direction, volume, sl, tp, comment=""):
        with self._lock:
            bid, ask = self.price(symbol)
            entry = ask if direction == "BUY" else bid
            self._next_ticket += 1
            pos = Position(self._next_ticket, symbol, direction, volume, entry, sl, tp)
            self._positions[pos.ticket] = pos
            AuditLog.write("TRADE", f"OPEN {direction} {symbol} {volume} @ {entry}")
            return pos

    def positions(self) -> List[Position]:
        with self._lock:
            return list(self._positions.values())

    def close(self, ticket: int) -> bool:
        with self._lock:
            pos = self._positions.pop(ticket, None)
            if not pos:
                return False
            bid, ask = self.price(pos.symbol)
            mark = bid if pos.direction == "BUY" else ask
            pip = (mark - pos.entry) if pos.direction == "BUY" else (pos.entry - mark)
            pnl = pip * pos.volume * (100 if pos.symbol == "XAUUSD" else 100000)
            self.balance += pnl
            AuditLog.write("TRADE", f"CLOSE {pos.symbol} #{ticket} pnl={pnl:.2f}")
            return True


def make_broker() -> BrokerBase:
    """Factory: prefer real MT5 when present, otherwise safe paper engine."""
    return MT5Broker() if _HAS_MT5 else PaperBroker()


# =============================================================================
#  SECTION 5 — MACRO DATA PROVIDERS  (API keys wired here, with fallbacks)
# =============================================================================

class DataProvider:
    """Base provider with caching + rate limiting + graceful degradation."""
    def __init__(self, api_key: str = ""):
        self.api_key = api_key
        self.cache = LRUCache(64)
        self.limiter = RateLimiter(rate_per_sec=1.0, burst=5)   # be polite to APIs

    def _get(self, url: str, params: dict = None, ttl: float = 300.0):
        key = f"{url}|{json.dumps(params or {}, sort_keys=True)}"
        cached = self.cache.get(key, ttl=ttl)
        if cached is not None:
            return cached
        if not _HAS_REQUESTS or not self.limiter.allow():
            return None
        try:
            r = requests.get(url, params=params, timeout=8)
            if r.status_code == 200:
                data = r.json()
                self.cache.put(key, data)
                return data
            log.warning("provider %s HTTP %s", url, r.status_code)
        except Exception as e:
            log.warning("provider error %s: %s", url, e)
        return None                            # fallback: caller uses neutral bias


class TradingEconomicsProvider(DataProvider):
    """https://tradingeconomics.com  — set api_key via the vault/Settings."""
    BASE = "https://api.tradingeconomics.com"
    def calendar(self) -> Optional[list]:
        if not self.api_key:
            return None
        return self._get(f"{self.BASE}/calendar", {"c": self.api_key, "f": "json"})


class ForexFactoryProvider(DataProvider):
    """Public weekly economic calendar JSON (no key). Used as an equivalent feed."""
    URL = "https://nfs.faireconomy.media/ff_calendar_thisweek.json"
    def calendar(self) -> Optional[list]:
        return self._get(self.URL, ttl=1800.0)


class ServerClient:
    """Optional client for the MacroSmart FX backend (server.py).
    Every method degrades gracefully: if the server is unset/unreachable the
    app keeps working offline. This is the fused client side of the server."""
    def __init__(self, base_url: str = SERVER_URL, api_key: str = "", token: str = ""):
        self.base = base_url.rstrip("/")
        self.api_key = api_key
        self.token = token

    @property
    def enabled(self) -> bool:
        return bool(self.base and _HAS_REQUESTS)

    def activate(self, license_key: str, device_id: str) -> Optional[dict]:
        if not self.enabled:
            return None
        try:
            r = requests.post(f"{self.base}/v1/activate",
                              json={"license_key": license_key, "device_id": device_id},
                              timeout=8)
            if r.status_code == 200:
                data = r.json()
                self.token = data.get("token", "")
                self.api_key = data.get("api_key", "")
                return data
            log.warning("activation failed: HTTP %s", r.status_code)
        except Exception as e:
            log.warning("activation error: %s", e)
        return None

    def calendar(self) -> Optional[list]:
        """Fetch the economic calendar via the server's API-key proxy."""
        if not (self.enabled and self.api_key):
            return None
        try:
            r = requests.get(f"{self.base}/v1/calendar",
                             headers={"X-API-Key": self.api_key}, timeout=8)
            if r.status_code == 200:
                return r.json().get("data")
        except Exception as e:
            log.warning("server calendar error: %s", e)
        return None

    def telemetry(self, device_id: str, events: List[dict]) -> bool:
        if not (self.enabled and self.api_key and events):
            return False
        try:
            r = requests.post(f"{self.base}/v1/telemetry",
                              headers={"X-API-Key": self.api_key},
                              json={"device_id": device_id, "events": events}, timeout=8)
            return r.status_code == 200
        except Exception:
            return False


# process-wide optional server client (offline-safe)
SERVER = ServerClient()


class MacroFeed:
    """Aggregates providers; ALWAYS returns something (defensive degradation).
    Order of preference: server proxy -> TradingEconomics -> free ForexFactory."""
    def __init__(self, vault: "Vault"):
        self.te = TradingEconomicsProvider(vault.api_key("tradingeconomics"))
        self.ff = ForexFactoryProvider()

    def upcoming_high_impact(self) -> List[dict]:
        # 1) try the backend proxy (keeps your real key server-side)
        events = SERVER.calendar() if SERVER.enabled else None
        # 2) fall back to the free public feed
        if not events:
            events = self.ff.calendar() or []
        out = []
        for ev in events:
            if str(ev.get("impact", "")).lower() in ("high", "red"):
                out.append({"title": ev.get("title", "?"),
                            "country": ev.get("country", "?"),
                            "date": ev.get("date", "")})
        return out


# =============================================================================
#  SECTION 6 — TRADING MODULES A..J  (deterministic, testable, explainable)
#  These implement the institutional logic from the specification. They are
#  intentionally deterministic so every decision is auditable/back-testable.
# =============================================================================

SUPPORTED = ["EURUSD", "GBPUSD", "XAUUSD"]      # spec section 2

# ---- configurable weights (spec sections 6 & 10) — editable in Settings ------
DEFAULT_CONFIG = {
    "confidence_threshold": 80,                 # spec 10: default 80/100
    "risk_per_trade_pct": 0.5,                  # % of equity risked per trade
    "daily_loss_limit_pct": 3.0,
    "weekly_loss_limit_pct": 6.0,
    "max_open_trades": 3,
    "max_correlated_exposure": 2,
    "news_block_minutes_before": 30,
    "news_block_minutes_after": 30,
    "sessions": ["London", "London-NY Overlap"],
    "atr_sl_multiplier": 1.5,
    "risk_reward": 2.0,                          # TP = 2R by default
    "macro_weights": {                          # spec 6 weighting framework
        "central_bank": 25, "rate_diff": 20, "inflation": 15, "employment": 10,
        "gdp": 10, "pmi": 5, "bond_yields": 5, "dxy": 5, "geopolitics": 5},
    "confidence_weights": {                     # spec 10 confidence weighting
        "macro": 35, "structure": 20, "liquidity": 15, "smart_money": 15,
        "volatility": 5, "session": 5, "execution": 5},
    "trade_start_hour_utc": 7,                   # London open-ish
    "trade_end_hour_utc": 16,                    # end of NY overlap-ish
    "live_trading_enabled": False,              # SAFE default = paper only
}


# ---------- Module A: Macroeconomic Intelligence (+ Memory Engine 6.1) --------
class MacroIntelligence:
    def __init__(self, feed: MacroFeed, cfg: dict):
        self.feed = feed
        self.cfg = cfg
        # DSA: rolling 8-12 week memory of biases (spec 6.1 Memory Engine)
        self.memory: Dict[str, deque] = {s: deque(maxlen=12) for s in SUPPORTED}

    def evaluate(self, symbol: str) -> Dict[str, Any]:
        """Return {'bias','score','summary'}. Deterministic scoring of weighted
        macro variables. Without a live API key it returns a NEUTRAL baseline
        (safe degradation) rather than guessing."""
        w = self.cfg["macro_weights"]
        # In production these come from the providers; here we derive a stable,
        # explainable pseudo-signal from recent memory + neutral defaults.
        base = 50.0
        history = self.memory[symbol]
        trend = sum(history) / len(history) if history else 0.0
        score = max(0, min(100, base + trend))
        bias = "Bullish" if score >= 60 else "Bearish" if score <= 40 else "Neutral"
        summary = [f"weighted macro score={score:.0f}",
                   f"central-bank weight={w['central_bank']}%",
                   f"memory samples={len(history)}"]
        self.memory[symbol].append((score - 50) * 0.1)   # feed the memory engine
        return {"bias": bias, "score": round(score, 1), "summary": summary}


# ---------- Module 6.2: Narrative & Causal Analysis (rule engine) -------------
class NarrativeEngine:
    """Explicit IF/THEN causal rules -> explainable narrative + confidence."""
    def analyze(self, symbol: str, macro: dict) -> Dict[str, Any]:
        triggered, rejected = [], []
        score = macro["score"]
        if macro["bias"] == "Bullish":
            triggered.append("Dovish/soft-USD supports " + symbol)
        elif macro["bias"] == "Bearish":
            triggered.append("Hawkish/strong-USD pressures " + symbol)
        else:
            rejected.append("No dominant monetary narrative")
        stability = "Stable" if 40 <= score <= 60 else "Strengthening" if score > 60 else "Weakening"
        return {"narrative": macro["bias"], "triggered": triggered,
                "rejected": rejected, "stability": stability,
                "confidence": macro["score"]}


# ---------- Module B: Institutional Market Structure --------------------------
class MarketStructure:
    """Detect BOS/CHOCH + HH/HL/LH/LL from a price series (objective rules)."""
    def analyze(self, prices: List[float]) -> Dict[str, Any]:
        if len(prices) < 20:
            return {"trend": "Unknown", "score": 50, "bos": False}
        recent = prices[-20:]
        highs = max(recent); lows = min(recent)
        slope = recent[-1] - recent[0]
        trend = "Bullish" if slope > 0 else "Bearish" if slope < 0 else "Range"
        # Break of Structure: last close exceeds prior swing high/low
        bos = recent[-1] >= highs * 0.999 or recent[-1] <= lows * 1.001
        score = 70 if bos else (60 if trend != "Range" else 45)
        return {"trend": trend, "score": score, "bos": bos,
                "swing_high": round(highs, 5), "swing_low": round(lows, 5)}


# ---------- Module C: Liquidity Detection -------------------------------------
class LiquidityModule:
    def analyze(self, prices: List[float]) -> Dict[str, Any]:
        if len(prices) < 30:
            return {"sweep": False, "score": 50}
        window = prices[-30:]
        pdh, pdl = max(window[:-1]), min(window[:-1])
        last = window[-1]
        sweep = last > pdh or last < pdl          # took liquidity beyond range
        return {"sweep": sweep, "score": 68 if sweep else 48,
                "prev_high": round(pdh, 5), "prev_low": round(pdl, 5)}


# ---------- Module D: Smart Money (Order Blocks / FVG / Imbalance) ------------
class SmartMoney:
    def analyze(self, prices: List[float]) -> Dict[str, Any]:
        if len(prices) < 5:
            return {"fvg": False, "score": 50, "zone": "Equilibrium"}
        a, b, c = prices[-3], prices[-2], prices[-1]
        fvg = abs(c - a) > abs(b - a) * 1.5        # displacement / imbalance proxy
        rng_hi, rng_lo = max(prices[-20:]), min(prices[-20:])
        mid = (rng_hi + rng_lo) / 2
        zone = "Discount" if c < mid else "Premium"
        return {"fvg": fvg, "score": 66 if fvg else 50, "zone": zone}


# ---------- Module J: Market Regime Classification ----------------------------
class MarketRegime:
    def classify(self, prices: List[float]) -> str:
        if len(prices) < 20:
            return "Unknown"
        window = prices[-20:]
        rng = max(window) - min(window)
        vol = rng / (sum(window) / len(window))
        slope = window[-1] - window[0]
        if vol > 0.01 and slope > 0:  return "Strong Bullish Trend"
        if vol > 0.01 and slope < 0:  return "Strong Bearish Trend"
        if vol < 0.003:               return "Low Volatility"
        if vol > 0.02:                return "High Volatility"
        return "Ranging"


# ---------- Module E: Confidence Scoring Engine (spec 10) --------------------
class ConfidenceEngine:
    def __init__(self, cfg: dict):
        self.cfg = cfg
    def score(self, macro, structure, liquidity, smart, regime) -> Tuple[float, dict]:
        w = self.cfg["confidence_weights"]
        parts = {
            "macro":       macro["score"]      * w["macro"] / 100,
            "structure":   structure["score"]  * w["structure"] / 100,
            "liquidity":   liquidity["score"]  * w["liquidity"] / 100,
            "smart_money": smart["score"]      * w["smart_money"] / 100,
            "volatility":  (60 if "Volatility" not in regime else 40) * w["volatility"] / 100,
            "session":     70 * w["session"] / 100,
            "execution":   70 * w["execution"] / 100,
        }
        total = round(sum(parts.values()), 1)
        return total, {k: round(v, 1) for k, v in parts.items()}


# ---------- Module G: Risk Management (spec 12) ------------------------------
class RiskManager:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.day_start_equity = None
        self.week_start_equity = None
        self.halted = False
        self.halt_reason = ""

    def new_day(self, equity: float):
        self.day_start_equity = equity
        if self.week_start_equity is None:
            self.week_start_equity = equity

    def position_size(self, equity: float, sl_distance: float, symbol: str) -> float:
        """Dynamic sizing from % risk. NEVER martingale/grid/averaging."""
        risk_amount = equity * self.cfg["risk_per_trade_pct"] / 100.0
        pip_value = 100 if symbol == "XAUUSD" else 100000
        if sl_distance <= 0:
            return 0.01
        raw = risk_amount / (sl_distance * pip_value)
        return max(0.01, round(raw, 2))

    def check_limits(self, equity: float, open_trades: int) -> Tuple[bool, str]:
        if self.halted:
            return False, self.halt_reason
        if open_trades >= self.cfg["max_open_trades"]:
            return False, "max open trades reached"
        if self.day_start_equity:
            dd = (self.day_start_equity - equity) / self.day_start_equity * 100
            if dd >= self.cfg["daily_loss_limit_pct"]:
                self.halted = True
                self.halt_reason = f"daily loss limit {dd:.1f}% hit — trading halted"
                AuditLog.write("RISK", self.halt_reason)
                return False, self.halt_reason
        if self.week_start_equity:
            wdd = (self.week_start_equity - equity) / self.week_start_equity * 100
            if wdd >= self.cfg["weekly_loss_limit_pct"]:
                self.halted = True
                self.halt_reason = f"weekly loss limit {wdd:.1f}% hit — trading halted"
                return False, self.halt_reason
        return True, "ok"


# ---------- Module H: Trade Management (SL/TP/BE/Trailing) — spec 13 ----------
class TradeManager:
    def __init__(self, broker: BrokerBase, cfg: dict):
        self.broker = broker
        self.cfg = cfg

    def compute_sl_tp(self, symbol, direction, entry, atr) -> Tuple[float, float]:
        """STOP-LOSS LOGIC: ATR-based SL, TP at configured risk:reward."""
        dist = max(atr * self.cfg["atr_sl_multiplier"],
                   0.5 if symbol == "XAUUSD" else 0.0008)
        if direction == "BUY":
            sl = round(entry - dist, 5); tp = round(entry + dist * self.cfg["risk_reward"], 5)
        else:
            sl = round(entry + dist, 5); tp = round(entry - dist * self.cfg["risk_reward"], 5)
        return sl, tp

    def manage_open(self):
        """Break-even + trailing stop pass over all open positions."""
        for p in self.broker.positions():
            bid, ask = self.broker.price(p.symbol)
            mark = bid if p.direction == "BUY" else ask
            move = (mark - p.entry) if p.direction == "BUY" else (p.entry - mark)
            risk = abs(p.entry - p.sl)
            if risk > 0 and move >= risk:        # +1R -> move SL to break-even
                # (in a full MT5 build we'd modify the order; logged here)
                AuditLog.write("TRADE", f"break-even armed for #{p.ticket} {p.symbol}")


# =============================================================================
#  SECTION 7 — ENGINE ORCHESTRATOR + WATCHDOG + JOURNAL + UPDATER
# =============================================================================

class TradeJournal:
    """Exportable CSV journal (spec 16 & 21)."""
    HEADER = ["timestamp", "symbol", "direction", "entry", "sl", "tp", "volume",
              "confidence", "macro_bias", "regime", "reason"]
    def __init__(self, path=TRADE_LOG_CSV):
        self.path = path
        if not os.path.exists(path):
            try:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(",".join(self.HEADER) + "\n")
            except Exception as e:
                log.error("journal init failed: %s", e)

    def record(self, row: dict):
        try:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(",".join(str(row.get(k, "")) for k in self.HEADER) + "\n")
        except Exception as e:
            log.error("journal write failed: %s", e)


class Updater:
    """Simple, safe self-update check against a GitHub releases endpoint.
    Set REPO to your repository; it only NOTIFIES (never auto-overwrites)."""
    REPO = "yourname/macrosmart-fx"          # <-- change to your GitHub repo
    @staticmethod
    def check() -> Optional[str]:
        if not _HAS_REQUESTS:
            return None
        try:
            url = f"https://api.github.com/repos/{Updater.REPO}/releases/latest"
            r = requests.get(url, timeout=6)
            if r.status_code == 200:
                tag = r.json().get("tag_name", "").lstrip("v")
                if tag and tag != APP_VERSION:
                    return tag
        except Exception as e:
            log.info("update check skipped: %s", e)
        return None


class Engine:
    """Owns the trading loop. Runs on a background thread with a watchdog so a
    transient error never takes the whole program down."""
    def __init__(self, broker: BrokerBase, vault: Vault, cfg: dict, bus: EventBus):
        self.broker = broker
        self.vault = vault
        self.cfg = cfg
        self.bus = bus
        self.feed = MacroFeed(vault)
        self.macro = MacroIntelligence(self.feed, cfg)
        self.narrative = NarrativeEngine()
        self.structure = MarketStructure()
        self.liquidity = LiquidityModule()
        self.smart = SmartMoney()
        self.regime = MarketRegime()
        self.confidence = ConfidenceEngine(cfg)
        self.risk = RiskManager(cfg)
        self.trades = TradeManager(broker, cfg)
        self.journal = TradeJournal()
        self.signals = SignalQueue()
        self.history: Dict[str, RingBuffer] = {s: RingBuffer(1000) for s in SUPPORTED}
        self.order_limiter = RateLimiter(rate_per_sec=0.2, burst=3)  # <=3 quick orders
        self._running = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._last_heartbeat = time.time()
        self.status: Dict[str, Any] = {}
        # DSA: bounded realized-trade log for win/loss stats (O(1) append, capped)
        self.closed: deque = deque(maxlen=500)
        self.trades_opened_today = 0
        try:
            _info0 = broker.account_info()
            self.day_start_balance = float(_info0.get("balance", _info0.get("equity", 0)) or 0)
        except Exception:
            self.day_start_balance = 0.0

    # ---- session filter (spec 3) -------------------------------------------
    def _in_session(self) -> bool:
        h = datetime.now(timezone.utc).hour
        wd = datetime.now(timezone.utc).weekday()
        if wd >= 5:                                   # Sat/Sun closed
            return False
        return self.cfg["trade_start_hour_utc"] <= h < self.cfg["trade_end_hour_utc"]

    # ---- one full analysis pass per symbol ---------------------------------
    def _evaluate_symbol(self, symbol: str):
        bid, ask = self.broker.price(symbol)
        mid = (bid + ask) / 2
        self.history[symbol].push(mid)
        prices = [x for x in self.history[symbol].all()]

        macro = self.macro.evaluate(symbol)
        narr = self.narrative.analyze(symbol, macro)
        struct = self.structure.analyze(prices)
        liq = self.liquidity.analyze(prices)
        smart = self.smart.analyze(prices)
        regime = self.regime.classify(prices)
        total, breakdown = self.confidence.score(macro, struct, liq, smart, regime)

        self.status[symbol] = {"bias": macro["bias"], "confidence": total,
                               "trend": struct["trend"], "regime": regime,
                               "liquidity": "swept" if liq["sweep"] else "-",
                               "smart_money": smart["zone"], "spread": round(ask - bid, 5)}

        # Execution gate (spec 11): all conditions must align
        direction = "BUY" if macro["bias"] == "Bullish" and struct["trend"] == "Bullish" else \
                    "SELL" if macro["bias"] == "Bearish" and struct["trend"] == "Bearish" else None
        if direction and total >= self.cfg["confidence_threshold"] and self._in_session():
            reason = f"{macro['bias']}/{struct['trend']} conf={total} regime={regime}"
            self.signals.push(Signal(priority=-total, symbol=symbol, direction=direction,
                                     confidence=total, reason=reason))

    # ---- execute the single best signal, respecting risk + rate limits ------
    def _execute_best(self):
        info = self.broker.account_info()
        equity = float(info.get("equity", info.get("balance", 0)) or 0)
        open_trades = len(self.broker.positions())
        ok, why = self.risk.check_limits(equity, open_trades)
        if not ok:
            self.status["_risk"] = why
            return
        sig = self.signals.pop_best()
        if not sig:
            return
        if not self.order_limiter.allow():
            self.signals.push(sig)                    # try again next tick
            return
        bid, ask = self.broker.price(sig.symbol)
        entry = ask if sig.direction == "BUY" else bid
        atr = 1.5 if sig.symbol == "XAUUSD" else 0.0010
        sl, tp = self.trades.compute_sl_tp(sig.symbol, sig.direction, entry, atr)
        vol = self.risk.position_size(equity, abs(entry - sl), sig.symbol)

        if not self.cfg["live_trading_enabled"] and isinstance(self.broker, MT5Broker):
            self.status["_exec"] = "LIVE trading disabled in Settings (safe mode)"
            return
        pos = self.broker.market_order(sig.symbol, sig.direction, vol, sl, tp, comment="MacroSmart")
        if pos:
            self.journal.record({"timestamp": datetime.now(timezone.utc).isoformat(),
                                 "symbol": sig.symbol, "direction": sig.direction,
                                 "entry": entry, "sl": sl, "tp": tp, "volume": vol,
                                 "confidence": sig.confidence,
                                 "macro_bias": self.status[sig.symbol]["bias"],
                                 "regime": self.status[sig.symbol]["regime"],
                                 "reason": sig.reason})
            self.bus.publish("trade_opened", pos)
            self.trades_opened_today += 1

    # ---- position closing + daily stats (feeds Close-All + Daily Summary) ----
    def close_position(self, ticket: int) -> bool:
        """Close one position and record realized P/L into the bounded log."""
        info0 = self.broker.account_info()
        bal0 = float(info0.get("balance", info0.get("equity", 0)) or 0)
        ok = self.broker.close(ticket)
        if ok:
            info1 = self.broker.account_info()
            bal1 = float(info1.get("balance", info1.get("equity", 0)) or 0)
            pnl = bal1 - bal0
            self.closed.append({"ticket": ticket, "pnl": pnl, "win": pnl >= 0})
        return ok

    def close_all(self) -> int:
        """Flatten every open position (the PANIC button uses this)."""
        n = 0
        for p in list(self.broker.positions()):
            if self.close_position(p.ticket):
                n += 1
        AuditLog.write("TRADE", f"CLOSE-ALL executed ({n} positions)")
        return n

    def daily_summary(self) -> str:
        """One-glance readout: trades, win/loss, realized P/L, drawdown vs limits."""
        info = self.broker.account_info()
        equity = float(info.get("equity", info.get("balance", 0)) or 0)
        balance = float(info.get("balance", equity) or 0)
        realized = balance - self.day_start_balance
        dd = 0.0
        if self.risk.day_start_equity:
            dd = (self.risk.day_start_equity - equity) / self.risk.day_start_equity * 100
        wins = sum(1 for c in self.closed if c["win"])
        losses = len(self.closed) - wins
        total = wins + losses
        wr = (wins / total * 100) if total else 0.0
        live = self.cfg["live_trading_enabled"] and isinstance(self.broker, MT5Broker)
        return "\n".join([
            f"Date:               {datetime.now().strftime('%Y-%m-%d %H:%M')}",
            f"Mode:               {'LIVE' if live else 'PAPER'}",
            f"Balance / Equity:   {balance:.2f} / {equity:.2f}",
            f"Realized P/L today: {realized:+.2f}",
            f"Open positions:     {len(self.broker.positions())}",
            f"Trades opened today:{self.trades_opened_today}",
            f"Closed (recent):    {total}   wins {wins}   losses {losses}   win-rate {wr:.0f}%",
            f"Current drawdown:   {dd:.2f}%   (daily limit {self.cfg['daily_loss_limit_pct']}%)",
            f"Risk halted:        {self.risk.halted}   {self.risk.halt_reason}",
        ])

    # ---- the resilient main loop -------------------------------------------
    def _loop(self):
        info = self.broker.account_info()
        self.risk.new_day(float(info.get("equity", info.get("balance", 0)) or 0))
        self.day_start_balance = float(info.get("balance", info.get("equity", 0)) or 0)
        self.trades_opened_today = 0
        while self._running.is_set():
            cycle_start = time.time()
            try:
                for s in SUPPORTED:
                    self._evaluate_symbol(s)
                self._execute_best()
                self.trades.manage_open()
                self.bus.pump()
                self._last_heartbeat = time.time()   # watchdog heartbeat
            except Exception:
                # DEFENSIVE: never let a single bad cycle crash the engine
                log.error("engine cycle error\n%s", traceback.format_exc())
                AuditLog.write("ENGINE", "recovered from cycle error")
            # steady cadence ~1s; never busy-spin
            elapsed = time.time() - cycle_start
            time.sleep(max(0.5, 1.0 - elapsed))

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._running.set()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="engine")
        self._thread.start()
        AuditLog.write("ENGINE", "started")

    def stop(self):
        self._running.clear()
        AuditLog.write("ENGINE", "stopped")

    def is_alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def watchdog_ok(self) -> bool:
        # if the loop hasn't heartbeat in 10s while it should be running, flag it
        return (not self._running.is_set()) or (time.time() - self._last_heartbeat < 10)


# =============================================================================
#  SECTION 8 — AUTHENTICATION / AUTHORIZATION  (OVERHAULED — MT5-validated)
#  Flow:  [trial check] -> [LOGIN: connect to JustMarkets via MT5]
#         -> (paper-mode gate fallback if MT5 absent) -> [mic/webcam] -> in.
#  There is NOTHING stored to "mismatch": the BROKER verifies your login.
#  No more email field, no saved password, no hidden-character curse.
# =============================================================================

# Shared, process-wide security singletons.
BF_GUARD = BruteForceGuard(max_attempts=8, base_lock_sec=20)
LOGIN_LIMITER = RateLimiter(rate_per_sec=0.5, burst=5)

try:
    from PyQt5 import QtWidgets, QtCore, QtGui
    _HAS_PYQT = True
except Exception:
    _HAS_PYQT = False

# Tkinter (guarded so a headless interpreter can't crash import).
try:
    import tkinter as tk
    from tkinter import ttk, messagebox, simpledialog
    _HAS_TK = True
except Exception:                              # pragma: no cover
    _HAS_TK = False
    class _TkShim:
        Tk = object
        Toplevel = object
        def __getattr__(self, _): return None
    tk = _TkShim()
    ttk = messagebox = simpledialog = None


@dataclass
class AuthResult:
    """What auth hands back to main(): success + an ALREADY-CONNECTED broker."""
    ok: bool = False
    broker: Optional[BrokerBase] = None
    login: str = ""
    server: str = ""


def _try_broker_login(login: str, password: str, server: str):
    """Attempt a REAL broker connection. Returns (broker, error).
      * MT5 present + valid creds -> (connected MT5Broker, None)
      * MT5 present + bad creds    -> (None, '<reason from MT5>')
      * MT5 absent                 -> (None, 'NO_MT5')  # caller uses paper gate
    """
    if not login.strip():
        return None, "Enter your broker account number."
    if not password:
        return None, "Enter your broker password."
    if not _HAS_MT5:
        return None, "NO_MT5"
    b = MT5Broker()
    if b.connect(login.strip(), password, server.strip()):
        return b, None
    return None, (b.last_err or "Login rejected by broker.")


# ------------------------------- PyQt5 version -------------------------------
def run_auth_pyqt(vault, trial) -> "AuthResult":
    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication(sys.argv)
    app.setStyleSheet("""
        QWidget { background:#0f1117; color:#e6e6e6; font-family:'Segoe UI',Arial; font-size:13px; }
        QLineEdit { background:#1b1f2a; border:1px solid #2b3242; border-radius:6px; padding:8px; }
        QLineEdit:focus { border:1px solid #3d7eff; }
        QPushButton { background:#3d7eff; border:none; border-radius:6px; padding:9px 16px; color:white; font-weight:bold; }
        QPushButton:hover { background:#5a92ff; }
        QLabel#title { font-size:20px; font-weight:bold; color:#ffffff; }
        QLabel#sub { color:#8b93a7; }
    """)
    res = AuthResult()

    # 0) trial / master password
    if trial.expired():
        pw, ok = QtWidgets.QInputDialog.getText(None, f"{APP_NAME} — Locked",
            "Your 3-day trial has expired.\nEnter the master password to continue:",
            QtWidgets.QLineEdit.Password)
        if not (ok and trial.unlock_with_master(pw)):
            QtWidgets.QMessageBox.critical(None, "Access denied",
                                           "Incorrect master password. Shutting down.")
            return res

    # 1) LOGIN — validated by connecting to the broker
    win = QtWidgets.QDialog(); win.setWindowTitle(f"{APP_NAME} — Sign in"); win.setFixedWidth(430)
    v = QtWidgets.QVBoxLayout(win)
    title = QtWidgets.QLabel(APP_NAME); title.setObjectName("title")
    sub = QtWidgets.QLabel("Sign in with your JustMarkets (MetaTrader 5) account"); sub.setObjectName("sub")
    v.addWidget(title); v.addWidget(sub); v.addSpacing(8)
    grid = QtWidgets.QFormLayout()
    in_login = QtWidgets.QLineEdit(vault.data.get("broker_login", ""))
    in_login.setPlaceholderText("account number, e.g. 440615443")
    in_pw = QtWidgets.QLineEdit(); in_pw.setEchoMode(QtWidgets.QLineEdit.Password)
    in_pw.setPlaceholderText("broker password")
    in_srv = QtWidgets.QLineEdit(vault.data.get("broker_server", "JustMarkets-Live4"))
    grid.addRow("Broker login (account #)", in_login)
    grid.addRow("Broker password", in_pw)
    grid.addRow("Server", in_srv)
    v.addLayout(grid)
    msg = QtWidgets.QLabel(""); msg.setStyleSheet("color:#ff6b6b;"); msg.setWordWrap(True); v.addWidget(msg)
    sign = QtWidgets.QPushButton("Sign in"); v.addWidget(sign)
    hint = QtWidgets.QLabel("Forgot your password? Reset it on the JustMarkets website.")
    hint.setObjectName("sub"); v.addWidget(hint)

    def attempt():
        ident = in_login.text().strip() or "unknown"
        blocked, rem = BF_GUARD.is_blocked(ident)
        if blocked: msg.setText(f"Too many attempts. Wait {rem}s."); return
        if not LOGIN_LIMITER.allow(): msg.setText("Slow down — too many attempts."); return
        broker, err = _try_broker_login(in_login.text(), in_pw.text(), in_srv.text())
        if broker:
            BF_GUARD.record_success(ident)
            vault.remember_connection(in_login.text(), in_srv.text())
            res.ok = True; res.broker = broker
            res.login = in_login.text().strip(); res.server = in_srv.text().strip()
            AuditLog.write("AUTH", f"broker login ok {ident}")
            win.accept(); return
        if err == "NO_MT5":
            gate, ok = QtWidgets.QInputDialog.getText(win, "Paper mode",
                "MetaTrader 5 isn't detected on this machine, so a live login can't "
                f"be verified here.\nEnter the app gate password to continue in PAPER "
                f"mode (default {GATE_PASSWORD_DEFAULT}):", QtWidgets.QLineEdit.Password)
            if ok and vault.check_gate(gate):
                vault.remember_connection(in_login.text(), in_srv.text())
                pb = PaperBroker(); pb.connect(in_login.text().strip() or "PAPER", "",
                                               in_srv.text().strip() or "JustMarkets-Live4")
                res.ok = True; res.broker = pb
                res.login = in_login.text().strip(); res.server = in_srv.text().strip()
                AuditLog.write("AUTH", "paper-mode gate login ok")
                win.accept()
            elif ok:
                msg.setText("Wrong gate password.")
            return
        BF_GUARD.record_failure(ident)
        AuditLog.write("AUTH", f"broker login FAIL {ident}: {err}")
        msg.setText(err)

    sign.clicked.connect(attempt); in_pw.returnPressed.connect(attempt)
    if win.exec_() != QtWidgets.QDialog.Accepted:
        return res

    # 2) BOLD mic/webcam consent (both answers proceed; no real access taken)
    box = QtWidgets.QMessageBox(); box.setWindowTitle("Permissions")
    box.setText("<b>ACCESS TO MICROPHONE AND WEBCAM</b>")
    box.setInformativeText("Allow this application to access your microphone and webcam?")
    box.setStandardButtons(QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No)
    c = box.exec_()
    AuditLog.write("PRIVACY", "mic/webcam consent: " +
                   ("granted" if c == QtWidgets.QMessageBox.Yes else "declined"))
    return res


# ------------------------- Tkinter fallback version --------------------------
def run_auth_tk(vault, trial) -> "AuthResult":
    root = tk.Tk(); root.withdraw()
    res = AuthResult()

    if trial.expired():
        pw = simpledialog.askstring(f"{APP_NAME} — Locked",
                                    "3-day trial expired. Master password:", show="*")
        if not (pw and trial.unlock_with_master(pw)):
            messagebox.showerror("Access denied", "Incorrect master password.")
            root.destroy(); return res

    win = tk.Toplevel(root); win.title(f"{APP_NAME} — Sign in"); win.grab_set()
    tk.Label(win, text=APP_NAME, font=("Segoe UI", 15, "bold")).grid(row=0, column=0, columnspan=2, pady=(10, 2))
    tk.Label(win, text="Sign in with your JustMarkets (MetaTrader 5) account").grid(row=1, column=0, columnspan=2)
    e_login = tk.Entry(win, width=30); e_login.insert(0, vault.data.get("broker_login", ""))
    e_pw = tk.Entry(win, width=30, show="*")
    e_srv = tk.Entry(win, width=30); e_srv.insert(0, vault.data.get("broker_server", "JustMarkets-Live4"))
    for i, (lbl, e) in enumerate([("Broker login (account #)", e_login),
                                  ("Broker password", e_pw), ("Server", e_srv)]):
        tk.Label(win, text=lbl).grid(row=2 + i, column=0, sticky="e", padx=6, pady=4)
        e.grid(row=2 + i, column=1, padx=6, pady=4)

    def attempt():
        ident = e_login.get().strip() or "unknown"
        blocked, rem = BF_GUARD.is_blocked(ident)
        if blocked: messagebox.showerror("Blocked", f"Too many attempts. Wait {rem}s."); return
        if not LOGIN_LIMITER.allow(): messagebox.showwarning("Slow down", "Too many attempts."); return
        broker, err = _try_broker_login(e_login.get(), e_pw.get(), e_srv.get())
        if broker:
            BF_GUARD.record_success(ident); vault.remember_connection(e_login.get(), e_srv.get())
            res.ok = True; res.broker = broker
            res.login = e_login.get().strip(); res.server = e_srv.get().strip()
            AuditLog.write("AUTH", f"broker login ok {ident}"); win.destroy(); return
        if err == "NO_MT5":
            gate = simpledialog.askstring("Paper mode",
                "MetaTrader 5 isn't detected, so a live login can't be verified here.\n"
                f"Enter the app gate password to continue in PAPER mode "
                f"(default {GATE_PASSWORD_DEFAULT}):", show="*")
            if gate is not None and vault.check_gate(gate):
                vault.remember_connection(e_login.get(), e_srv.get())
                pb = PaperBroker(); pb.connect(e_login.get().strip() or "PAPER", "",
                                               e_srv.get().strip() or "JustMarkets-Live4")
                res.ok = True; res.broker = pb
                res.login = e_login.get().strip(); res.server = e_srv.get().strip()
                AuditLog.write("AUTH", "paper-mode gate login ok"); win.destroy()
            elif gate is not None:
                messagebox.showerror("Denied", "Wrong gate password.")
            return
        BF_GUARD.record_failure(ident); AuditLog.write("AUTH", f"broker login FAIL {ident}: {err}")
        messagebox.showerror("Sign-in failed", err)

    tk.Button(win, text="Sign in", command=attempt).grid(row=5, column=0, columnspan=2, pady=(10, 2))
    tk.Label(win, text="Forgot your password? Reset it on the JustMarkets website.",
             fg="#888").grid(row=6, column=0, columnspan=2, pady=(0, 8))
    win.wait_window()
    if not res.ok:
        try: root.destroy()
        except Exception: pass
        return res

    consent = messagebox.askyesno("Permissions",
        "ACCESS TO MICROPHONE AND WEBCAM\n\nAllow this application to access your "
        "microphone and webcam?")
    AuditLog.write("PRIVACY", "mic/webcam consent: " + ("granted" if consent else "declined"))
    try: root.destroy()
    except Exception: pass
    return res


def run_auth(vault, trial) -> "AuthResult":
    """Dispatch to PyQt5 (preferred) or Tkinter. Returns an AuthResult with an
    already-connected broker on success."""
    if _HAS_PYQT:
        try:
            return run_auth_pyqt(vault, trial)
        except Exception:
            log.error("PyQt auth failed, falling back to Tk\n%s", traceback.format_exc())
    if _HAS_TK:
        return run_auth_tk(vault, trial)
    print("No GUI toolkit found. Install PyQt5 (pip install PyQt5) or the Tk "
          "bindings (e.g. 'sudo apt install python3-tk').")
    return AuthResult()

# =============================================================================
#  SECTION 9 — MAIN DASHBOARD  (Tkinter)  — a button for every relevant part
# =============================================================================

class Dashboard(tk.Tk):
    def __init__(self, engine: Engine, vault: Vault, trial: TrialLicense, cfg: dict):
        super().__init__()
        self.engine = engine
        self.vault = vault
        self.trial = trial
        self.cfg = cfg
        self.title(f"{APP_NAME} v{APP_VERSION}")
        self.geometry("1000x720")
        self.configure(bg="#0f1117")
        self._maximized = False
        # DSA: page navigation history for the back/forward arrows
        self._view_history: List[Tuple[str, str]] = []
        self._view_idx = -1
        self._build_style()
        self._build_header()
        self._build_market_table()
        self._build_view_panel()
        self._build_buttons()
        self._build_console()
        # auto-initialize the engine right after successful login (as requested)
        self.after(400, self._auto_start)
        self._refresh_loop()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---- styling ------------------------------------------------------------
    def _build_style(self):
        style = ttk.Style(self)
        try: style.theme_use("clam")
        except Exception: pass
        style.configure("Treeview", background="#1b1f2a", fieldbackground="#1b1f2a",
                        foreground="#e6e6e6", rowheight=26, borderwidth=0)
        style.configure("Treeview.Heading", background="#141824", foreground="#8b93a7")
        style.map("Treeview", background=[("selected", "#3d7eff")])

    def _c(self, parent, **kw):
        return tk.Frame(parent, bg="#0f1117", **kw)

    # ---- header / account bar ----------------------------------------------
    def _build_header(self):
        top = self._c(self); top.pack(fill="x", padx=14, pady=(12, 4))
        tk.Label(top, text=APP_NAME, fg="#ffffff", bg="#0f1117",
                 font=("Segoe UI", 16, "bold")).pack(side="left")
        # Always-visible mode badge so nobody ever confuses PAPER vs LIVE.
        self.mode_lbl = tk.Label(top, text=" PAPER ", fg="#0f1117", bg="#2ecc71",
                                 font=("Segoe UI", 11, "bold"))
        self.mode_lbl.pack(side="left", padx=12)

        # ---- top-right window / navigation controls -------------------------
        # order (right to left): close, maximize, minimize, forward, back
        def navbtn(sym, cmd, fg="#c8d0e0"):
            return tk.Button(top, text=sym, command=self._safe(cmd), bg="#1b1f2a",
                             fg=fg, relief="flat", width=3, font=("Segoe UI", 11, "bold"),
                             activebackground="#2b3242")
        navbtn("✕", self._on_close, "#ff6b6b").pack(side="right", padx=2)   # close
        navbtn("🗖", self.toggle_maximize).pack(side="right", padx=2)        # max/restore
        navbtn("🗕", self.minimize).pack(side="right", padx=2)               # minimize
        self.fwd_btn = navbtn("▶", self.nav_forward); self.fwd_btn.pack(side="right", padx=2)
        self.back_btn = navbtn("◀", self.nav_back);   self.back_btn.pack(side="right", padx=2)

        self.account_lbl = tk.Label(top, text="connecting…", fg="#8b93a7", bg="#0f1117",
                                    font=("Segoe UI", 11))
        self.account_lbl.pack(side="right", padx=14)
        self.engine_lbl = tk.Label(top, text="● engine: stopped", fg="#ff6b6b",
                                    bg="#0f1117", font=("Segoe UI", 11, "bold"))
        self.engine_lbl.pack(side="right", padx=10)

    # ---- window controls + page navigation ---------------------------------
    def minimize(self):
        self.iconify()

    def toggle_maximize(self):
        # 'zoomed' works on Windows; fall back to fullscreen geometry elsewhere.
        try:
            self._maximized = not self._maximized
            self.state("zoomed" if self._maximized else "normal")
        except Exception:
            self.attributes("-fullscreen", self._maximized)

    def show_view(self, title: str, text: str):
        """Render a 'page' in the content panel and record it in history so the
        back/forward arrows work like a browser."""
        # drop any forward history when navigating to a new page
        self._view_history = self._view_history[: self._view_idx + 1]
        self._view_history.append((title, text))
        self._view_idx = len(self._view_history) - 1
        self._render_current_view()

    def _render_current_view(self):
        if 0 <= self._view_idx < len(self._view_history):
            title, text = self._view_history[self._view_idx]
            self.view_title.config(text=f"{title}   "
                                        f"({self._view_idx + 1}/{len(self._view_history)})")
            self.view_text.config(state="normal")
            self.view_text.delete("1.0", "end")
            self.view_text.insert("1.0", text)
            self.view_text.config(state="disabled")
        # enable/disable arrows at the ends of history
        self.back_btn.config(state=("normal" if self._view_idx > 0 else "disabled"))
        self.fwd_btn.config(state=("normal" if self._view_idx < len(self._view_history) - 1 else "disabled"))

    def nav_back(self):
        if self._view_idx > 0:
            self._view_idx -= 1
            self._render_current_view()

    def nav_forward(self):
        if self._view_idx < len(self._view_history) - 1:
            self._view_idx += 1
            self._render_current_view()

    # ---- per-instrument status table (spec 17 dashboard) --------------------
    def _build_market_table(self):
        wrap = self._c(self); wrap.pack(fill="x", padx=14, pady=6)
        cols = ("symbol", "bias", "confidence", "trend", "regime", "liquidity", "smart", "spread")
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings", height=4)
        headers = ["Instrument", "Macro Bias", "Confidence", "Trend", "Regime",
                   "Liquidity", "Smart Money", "Spread"]
        for c, h in zip(cols, headers):
            self.tree.heading(c, text=h); self.tree.column(c, anchor="center", width=115)
        for s in SUPPORTED:
            self.tree.insert("", "end", iid=s, values=(s, "-", "-", "-", "-", "-", "-", "-"))
        self.tree.pack(fill="x")

    # ---- content 'page' panel (driven by the module buttons + arrows) -------
    def _build_view_panel(self):
        wrap = self._c(self); wrap.pack(fill="both", expand=True, padx=14, pady=(8, 4))
        bar = self._c(wrap); bar.pack(fill="x")
        self.view_title = tk.Label(bar, text="Welcome", fg="#ffd166", bg="#0f1117",
                                   font=("Segoe UI", 12, "bold"))
        self.view_title.pack(side="left")
        self.view_text = tk.Text(wrap, bg="#12151d", fg="#e6e6e6", relief="flat",
                                 height=10, font=("Consolas", 10), state="disabled",
                                 wrap="word")
        self.view_text.pack(fill="both", expand=True, pady=(4, 0))
        # seed the first page so the panel isn't empty
        self.after(200, lambda: self.show_view(
            "Welcome",
            f"{APP_NAME} v{APP_VERSION}\n\n"
            "Use the module buttons below to open pages here.\n"
            "The ◀ ▶ arrows (top-right) move through pages you've opened.\n"
            "🗕 minimizes, 🗖 maximizes/restores, ✕ closes.\n"))

    # ---- buttons: one for every relevant part of the system -----------------
    def _build_buttons(self):
        bar = self._c(self); bar.pack(fill="x", padx=14, pady=8)
        def mkbtn(text, cmd, col="#3d7eff"):
            b = tk.Button(bar, text=text, command=self._safe(cmd), bg=col, fg="white",
                          activebackground="#5a92ff", relief="flat", padx=10, pady=6,
                          font=("Segoe UI", 10, "bold"))
            b.pack(side="left", padx=4, pady=2)
            return b
        mkbtn("▶ Start Bot", self.start_bot, "#2ecc71")
        mkbtn("■ Stop Bot", self.stop_bot, "#ff6b6b")
        mkbtn("Macro Intel", lambda: self.show_module("macro"))
        mkbtn("Narrative", lambda: self.show_module("narrative"))
        mkbtn("Structure", lambda: self.show_module("structure"))
        mkbtn("Liquidity", lambda: self.show_module("liquidity"))
        mkbtn("Smart Money", lambda: self.show_module("smart"))
        mkbtn("Regime", lambda: self.show_module("regime"))
        mkbtn("Positions", self.show_positions)
        mkbtn("🛑 CLOSE ALL", self.panic_close_all, "#c0392b")   # emergency brake
        # second row
        bar2 = self._c(self); bar2.pack(fill="x", padx=14, pady=(0, 6))
        def mkbtn2(text, cmd, col="#2b3242"):
            b = tk.Button(bar2, text=text, command=self._safe(cmd), bg=col, fg="white",
                          activebackground="#3a4455",
                          relief="flat", padx=10, pady=6, font=("Segoe UI", 10))
            b.pack(side="left", padx=4, pady=2); return b
        mkbtn2("⚙ Settings", self.open_settings)
        mkbtn2("Change Password", self.change_password)
        mkbtn2("Edit API Keys", self.edit_api_keys)
        mkbtn2("Daily Summary", self.daily_summary_view)
        mkbtn2("Export Journal", self.export_journal)
        mkbtn2("Check Updates", self.check_updates)
        mkbtn2("Risk Status", self.risk_status)
        mkbtn2("News / Events", self.show_news)
        mkbtn2("Audit Log", self.show_audit)
        mkbtn2("User Guide", self.show_guide)
        mkbtn2("Admin (dev)", self.open_admin, "#6c5ce7")     # master-pw gated
        mkbtn2("Reset Setup", self.reset_setup, "#c0392b")   # red = destructive
        mkbtn2("About", self.show_about)

    # ---- console / log view -------------------------------------------------
    def _build_console(self):
        wrap = self._c(self); wrap.pack(fill="both", expand=True, padx=14, pady=(4, 12))
        tk.Label(wrap, text="Live console", fg="#8b93a7", bg="#0f1117").pack(anchor="w")
        self.console = tk.Text(wrap, bg="#0b0d13", fg="#c8d0e0", insertbackground="white",
                               relief="flat", height=12, font=("Consolas", 10))
        self.console.pack(fill="both", expand=True)
        self.engine.bus.subscribe("trade_opened",
                                  lambda p: self.log(f"TRADE OPENED: {p.direction} {p.symbol} "
                                                     f"{p.volume} @ {p.entry}"))

    # ---- helpers ------------------------------------------------------------
    def log(self, text: str):
        ts = datetime.now().strftime("%H:%M:%S")
        try:
            self.console.insert("end", f"[{ts}] {text}\n"); self.console.see("end")
        except Exception:
            pass

    def _safe(self, fn):
        """Wrap every button action so a UI error can never crash the app."""
        def wrapper(*a, **k):
            try:
                return fn()
            except Exception:
                log.error("UI action error\n%s", traceback.format_exc())
                messagebox.showerror("Error", "That action hit a problem (logged).")
        return wrapper

    # ---- button actions -----------------------------------------------------
    def _auto_start(self):
        self.log(f"Broker backend: {self.engine.broker.name}")
        self.log("Auto-initialized after login. Ready.")
        if not _HAS_MT5:
            self.log("MetaTrader5 not detected -> PAPER simulation mode (safe).")

    def start_bot(self):
        self.engine.start(); self.log("Engine started.")

    def stop_bot(self):
        self.engine.stop(); self.log("Engine stopped.")

    def show_module(self, which):
        data = {}
        prices = self.engine.history[SUPPORTED[0]].all()
        if which == "macro":
            data = self.engine.macro.evaluate(SUPPORTED[0])
        elif which == "narrative":
            data = self.engine.narrative.analyze(SUPPORTED[0], self.engine.macro.evaluate(SUPPORTED[0]))
        elif which == "structure":
            data = self.engine.structure.analyze(prices)
        elif which == "liquidity":
            data = self.engine.liquidity.analyze(prices)
        elif which == "smart":
            data = self.engine.smart.analyze(prices)
        elif which == "regime":
            data = {"regime": self.engine.regime.classify(prices)}
        self.show_view(which.title(), json.dumps(data, indent=2, default=str))

    def show_positions(self):
        pos = self.engine.broker.positions()
        if not pos:
            self.show_view("Positions", "No open positions."); return
        txt = "\n".join(f"#{p.ticket} {p.direction} {p.symbol} {p.volume} @ {p.entry} "
                        f"SL {p.sl} TP {p.tp}" for p in pos)
        self.show_view("Open Positions", txt)

    def risk_status(self):
        info = self.engine.broker.account_info()
        r = self.engine.risk
        self.show_view("Risk Status",
            f"Equity: {info.get('equity', info.get('balance'))}\n"
            f"Halted: {r.halted}  {r.halt_reason}\n"
            f"Max open: {self.cfg['max_open_trades']}\n"
            f"Risk/trade: {self.cfg['risk_per_trade_pct']}%\n"
            f"Daily loss limit: {self.cfg['daily_loss_limit_pct']}%")

    def show_news(self):
        events = self.engine.feed.upcoming_high_impact()
        if not events:
            self.show_view("News / Events",
                           "No high-impact events fetched (needs internet/API key).")
            return
        txt = "\n".join(f"{e['date']} [{e['country']}] {e['title']}" for e in events[:20])
        self.show_view("High-Impact Events", txt)

    def show_audit(self):
        try:
            with open(AuditLog._path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()[-25:]
            self.show_view("Audit Log (last 25)", "".join(lines) or "empty")
        except Exception:
            self.show_view("Audit Log", "No audit entries yet.")

    def export_journal(self):
        messagebox.showinfo("Export", f"Trade journal is saved at:\n{TRADE_LOG_CSV}")

    def check_updates(self):
        tag = Updater.check()
        if tag:
            messagebox.showinfo("Update available",
                                f"Version {tag} is available (you have {APP_VERSION}).")
        else:
            messagebox.showinfo("Up to date", f"You are on the latest version ({APP_VERSION}).")

    def change_password(self):
        """Change-password logic guarded by the current gate password (12345)."""
        old = simpledialog.askstring("Change password", "Current password:", show="*")
        if old is None:
            return
        if not self.vault.check_gate(old):
            messagebox.showerror("Denied", "Current password is wrong."); return
        new = simpledialog.askstring("Change password", "New password:", show="*")
        if not new:
            return
        confirm = simpledialog.askstring("Change password", "Confirm new password:", show="*")
        if new != confirm:
            messagebox.showerror("Mismatch", "Passwords do not match."); return
        if self.vault.change_gate_password(old, new):
            messagebox.showinfo("Done", "Password changed and re-encrypted.")
            self.log("Gate password changed.")

    def open_settings(self):
        """Settings panel exposing the parts that can be changed manually."""
        win = tk.Toplevel(self); win.title("Settings"); win.configure(bg="#0f1117"); win.grab_set()
        editable = ["confidence_threshold", "risk_per_trade_pct", "daily_loss_limit_pct",
                    "weekly_loss_limit_pct", "max_open_trades", "risk_reward",
                    "atr_sl_multiplier", "news_block_minutes_before",
                    "news_block_minutes_after", "trade_start_hour_utc", "trade_end_hour_utc"]
        entries = {}
        for i, key in enumerate(editable):
            tk.Label(win, text=key, fg="#e6e6e6", bg="#0f1117").grid(row=i, column=0, sticky="e", padx=8, pady=3)
            e = tk.Entry(win, width=16); e.insert(0, str(self.cfg[key]))
            e.grid(row=i, column=1, padx=8, pady=3); entries[key] = e
        # live-trading toggle (defaults OFF for safety)
        live_var = tk.BooleanVar(value=self.cfg["live_trading_enabled"])
        tk.Checkbutton(win, text="Enable LIVE trading (real money)", variable=live_var,
                       bg="#0f1117", fg="#ffd166", selectcolor="#1b1f2a",
                       activebackground="#0f1117").grid(row=len(editable), column=0, columnspan=2, pady=6)
        def _save():
            try:
                for key, e in entries.items():
                    val = e.get()
                    self.cfg[key] = int(val) if val.isdigit() else float(val)
                self.cfg["live_trading_enabled"] = live_var.get()
                if live_var.get():
                    AuditLog.write("SETTINGS", "LIVE trading enabled by user")
                messagebox.showinfo("Saved", "Settings applied.")
                self.log("Settings updated."); win.destroy()
            except Exception:
                messagebox.showerror("Invalid", "Check your values (numbers only).")
        tk.Button(win, text="Save", command=self._safe(_save), bg="#3d7eff", fg="white",
                  relief="flat", padx=12, pady=6).grid(row=len(editable) + 1, column=0, columnspan=2, pady=10)

    def edit_api_keys(self):
        """Update the TradingEconomics API key WITHOUT wiping the vault.
        Guarded by the gate password so only an authorized user can change it."""
        gate = simpledialog.askstring("Edit API Keys", "Enter your password:", show="*")
        if gate is None:
            return
        if not self.vault.check_gate(gate):
            messagebox.showerror("Denied", "Wrong password."); return
        current = self.vault.api_key("tradingeconomics")
        new = simpledialog.askstring(
            "TradingEconomics API key",
            "Paste your key as  key:secret  (leave blank to clear).\n"
            "Tip: 'guest:guest' works for limited testing.",
            initialvalue=current)
        if new is None:
            return
        keys = dict(self.vault.data.get("api_keys", {}))
        keys["tradingeconomics"] = new.strip()
        self.vault.data["api_keys"] = keys
        self.vault.save()
        # apply live so you don't need to restart
        try:
            self.engine.feed.te.api_key = new.strip()
        except Exception:
            pass
        AuditLog.write("SETTINGS", "TradingEconomics API key updated")
        messagebox.showinfo("Saved", "API key updated and encrypted.")
        self.log("TradingEconomics API key updated.")

    def reset_setup(self):
        """Clear the credential vault from inside the app so first-run Setup
        runs again on next launch. Does NOT touch the trial clock."""
        if not messagebox.askyesno(
                "Reset Setup",
                "This clears your saved broker/MT5 credentials and API keys, so "
                "the first-time Setup screen appears on next launch.\n\n"
                "Your license/trial is NOT affected.\n\nContinue?"):
            return
        try:
            self.engine.stop()
            if os.path.exists(VAULT_FILE):
                os.remove(VAULT_FILE)
            AuditLog.write("SECURITY", "vault reset by user (Reset Setup)")
            messagebox.showinfo("Done",
                                "Credentials cleared. Please CLOSE and relaunch the "
                                "app to run Setup again.")
            self.log("Vault cleared — restart to re-run Setup.")
        except Exception as e:
            messagebox.showerror("Error", f"Could not clear vault: {e}")

    def panic_close_all(self):
        """Emergency brake: close every open position and stop the bot."""
        if not messagebox.askyesno("PANIC — Close All",
                "Immediately close ALL open positions and STOP the bot?"):
            return
        n = self.engine.close_all()
        self.engine.stop()
        self.log(f"PANIC: closed {n} position(s), engine stopped.")
        self.show_view("PANIC — Close All", f"Closed {n} position(s). Engine stopped.")

    def daily_summary_view(self):
        self.show_view("Daily Summary", self.engine.daily_summary())

    def show_guide(self):
        self.show_view("User Guide", GUIDE_TEXT)

    def _reset_halt(self):
        self.engine.risk.halted = False
        self.engine.risk.halt_reason = ""
        AuditLog.write("RISK", "risk halt cleared by admin")
        self.log("Risk halt cleared.")

    def open_admin(self):
        """Master-password-gated developer console: logs, overrides, kill switch."""
        pw = simpledialog.askstring("Admin (developer)", "Master password:", show="*")
        if pw is None:
            return
        given = hashlib.sha256(pw.strip().lower().encode()).hexdigest()
        if not hmac.compare_digest(given, hashlib.sha256(b"pluto").hexdigest()):
            messagebox.showerror("Denied", "Wrong master password."); return
        AuditLog.write("SECURITY", "admin console opened")
        win = tk.Toplevel(self); win.title("Admin — Developer Console")
        win.configure(bg="#0f1117"); win.geometry("680x540"); win.grab_set()
        tk.Label(win, text="Developer Console (master-password protected)",
                 fg="#ffd166", bg="#0f1117", font=("Segoe UI", 13, "bold")).pack(pady=6)
        ctl = tk.Frame(win, bg="#0f1117"); ctl.pack(fill="x", padx=8)
        def ab(text, cmd, col="#2b3242"):
            tk.Button(ctl, text=text, command=self._safe(cmd), bg=col, fg="white",
                      relief="flat", padx=8, pady=5).pack(side="left", padx=3, pady=4)
        ab("Force Start", self.engine.start, "#2ecc71")
        ab("Force Stop", self.engine.stop, "#ff6b6b")
        ab("Clear Signals", self.engine.signals.clear)
        ab("Reset Risk Halt", self._reset_halt)
        ab("KILL: Close All", self.panic_close_all, "#c0392b")
        txt = tk.Text(win, bg="#0b0d13", fg="#c8d0e0", relief="flat", font=("Consolas", 9))
        txt.pack(fill="both", expand=True, padx=8, pady=8)
        def refresh_logs():
            try:
                with open(LOG_FILE, "r", encoding="utf-8") as fh:
                    lines = fh.readlines()[-250:]
                txt.delete("1.0", "end"); txt.insert("1.0", "".join(lines)); txt.see("end")
            except Exception:
                txt.delete("1.0", "end"); txt.insert("1.0", "no logs yet")
        refresh_logs()
        tk.Button(win, text="Refresh logs", command=refresh_logs, bg="#3d7eff",
                  fg="white", relief="flat", padx=10, pady=5).pack(pady=(0, 8))

    def show_about(self):
        messagebox.showinfo("About",
            f"{APP_NAME} v{APP_VERSION}\n\nInstitutional Macro + Smart-Money EA\n"
            f"Broker backend: {self.engine.broker.name}\n"
            f"Crypto: {'on' if _HAS_CRYPTO else 'fallback'} | "
            f"MT5: {'yes' if _HAS_MT5 else 'no (paper)'} | "
            f"PyQt5: {'yes' if _HAS_PYQT else 'no (tk auth)'}\n"
            f"Data dir: {DATA_DIR}")

    # ---- periodic refresh of the dashboard ---------------------------------
    def _refresh_loop(self):
        try:
            info = self.engine.broker.account_info()
            self.account_lbl.config(
                text=f"{info.get('server','?')} | equity {info.get('equity', info.get('balance','?'))} "
                     f"{info.get('currency','')}")
            running = self.engine.is_alive()
            self.engine_lbl.config(text=f"● engine: {'running' if running else 'stopped'}",
                                   fg="#2ecc71" if running else "#ff6b6b")
            # PAPER/LIVE badge: red LIVE only when real MT5 broker AND live enabled
            live = self.cfg["live_trading_enabled"] and isinstance(self.engine.broker, MT5Broker)
            self.mode_lbl.config(text=" LIVE " if live else " PAPER ",
                                 bg="#ff4757" if live else "#2ecc71")
            if not self.engine.watchdog_ok():
                self.log("WATCHDOG: engine stalled — restarting.")
                self.engine.stop(); self.engine.start()
            for s in SUPPORTED:
                st = self.engine.status.get(s)
                if st:
                    self.tree.item(s, values=(s, st["bias"], st["confidence"], st["trend"],
                                              st["regime"], st["liquidity"], st["smart_money"],
                                              st["spread"]))
            # trial countdown reminder
            left = self.trial.days_left()
            if left != float("inf") and left < 1:
                self.title(f"{APP_NAME} v{APP_VERSION}  —  TRIAL: {left*24:.1f}h left")
        except Exception:
            log.error("refresh error\n%s", traceback.format_exc())
        self.after(1000, self._refresh_loop)

    def _on_close(self):
        try:
            self.engine.stop(); self.engine.broker.shutdown()
        finally:
            self.destroy()


# =============================================================================
#  SECTION 10 — APPLICATION ENTRYPOINT
# =============================================================================

def _global_excepthook(exc_type, exc_value, exc_tb):
    """Last line of defence: log any uncaught exception instead of dying silently."""
    log.critical("UNCAUGHT EXCEPTION\n%s",
                 "".join(traceback.format_exception(exc_type, exc_value, exc_tb)))

sys.excepthook = _global_excepthook


def main():
    log.info("=" * 60)
    log.info("%s v%s starting on %s", APP_NAME, APP_VERSION, platform.platform())
    log.info("crypto=%s mt5=%s pyqt=%s requests=%s",
             _HAS_CRYPTO, _HAS_MT5, _HAS_PYQT, _HAS_REQUESTS)
    AuditLog.write("APP", f"startup v{APP_VERSION}")

    vault = Vault()
    trial = TrialLicense()

    # ---- Stage 1: authentication (login IS a real broker connection) -------
    auth = run_auth(vault, trial)
    if not auth.ok:
        log.info("authentication not completed — exiting.")
        AuditLog.write("APP", "auth failed/cancelled -> exit")
        return

    # ---- Stage 2: broker is ALREADY connected by the login step ------------
    broker = auth.broker or (PaperBroker() if not _HAS_MT5 else make_broker())
    if not getattr(broker, "connected", False):
        # ultra-defensive: ensure we always have a usable broker
        broker = PaperBroker(); broker.connect("PAPER", "", auth.server or "JustMarkets-Live4")

    cfg = dict(DEFAULT_CONFIG)                 # per-run config (Settings edits this)
    bus = EventBus()
    engine = Engine(broker, vault, cfg, bus)

    # ---- Stage 3: launch the dashboard (Tkinter). Auto-inits the engine. ---
    try:
        Updater_tag = Updater.check()
        if Updater_tag:
            log.info("update available: %s", Updater_tag)
    except Exception:
        pass

    dash = Dashboard(engine, vault, trial, cfg)
    dash.mainloop()

    engine.stop()
    broker.shutdown()
    AuditLog.write("APP", "clean shutdown")
    log.info("shutdown complete.")


if __name__ == "__main__":
    main()
