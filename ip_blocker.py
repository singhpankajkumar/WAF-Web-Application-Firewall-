import json
import os
import time
import threading
from datetime import datetime

# ──────────────────────────────────────────────
# CONFIG
# ──────────────────────────────────────────────
STRIKE_THRESHOLD   = 3          # auto-ban after this many strikes
TEMP_BAN_SECONDS   = 300        # 5-minute temporary ban
PERSIST_FILE       = "blocked_ips.json"

# ──────────────────────────────────────────────
# STATE & THREAD SAFETY
# ──────────────────────────────────────────────
blocked_ips: dict  = {}
strike_count: dict = {}
_lock = threading.Lock()


# ──────────────────────────────────────────────
# PERSISTENCE
# ──────────────────────────────────────────────
def _load():
    """Load blocked IPs from persistent storage with cleanup."""
    global blocked_ips
    
    if not os.path.exists(PERSIST_FILE):
        return
    
    try:
        with open(PERSIST_FILE, "r") as f:
            data = json.load(f)
        
        if not isinstance(data, dict):
            raise ValueError("Expected dict at root level")
        
        # Clean up expired temporary bans on load
        now = time.time()
        for ip, entry in list(data.items()):
            if not entry.get("permanent"):
                ban_age = now - entry.get("banned_at", 0)
                if ban_age >= TEMP_BAN_SECONDS:
                    del data[ip]
                    continue
        
        blocked_ips = data
        print(f"[ip_blocker] Loaded {len(blocked_ips)} blocked IPs")
    
    except Exception as e:
        print(f"[ip_blocker] ERROR loading {PERSIST_FILE}: {e}")
        blocked_ips = {}


def _save():
    """Save blocked IPs to persistent storage."""
    try:
        with open(PERSIST_FILE, "w") as f:
            json.dump(blocked_ips, f, indent=2)
    except Exception as e:
        print(f"[ip_blocker] ERROR saving {PERSIST_FILE}: {e}")


# Load on startup
_load()


# ──────────────────────────────────────────────
# CORE API
# ──────────────────────────────────────────────
def is_blocked(ip: str) -> bool:
    """Return True if the IP is currently banned."""
    if ip not in blocked_ips:
        return False

    entry = blocked_ips[ip]

    # Permanent ban – never expires
    if entry.get("permanent"):
        return True

    # Temporary ban – check expiry
    ban_age = time.time() - entry.get("banned_at", 0)
    if ban_age < TEMP_BAN_SECONDS:
        return True

    # Expired – remove and reset strikes
    with _lock:
        _unblock(ip)
        strike_count.pop(ip, None)
    
    return False


def auto_block(ip: str, reason: str = "repeated_attacks") -> bool:
    """
    Record a strike for this IP.
    After STRIKE_THRESHOLD strikes → issue a temporary ban.
    Returns True if the IP was newly banned.
    
    ✓ Thread-safe
    ✓ Strikes reset on ban expiry
    """
    with _lock:
        strike_count[ip] = strike_count.get(ip, 0) + 1
        strikes = strike_count[ip]

        if strikes >= STRIKE_THRESHOLD and ip not in blocked_ips:
            blocked_ips[ip] = {
                "reason":    reason,
                "banned_at": time.time(),
                "permanent": False,
                "strikes":   strikes,
                "timestamp": datetime.utcnow().isoformat()
            }
            _save()
            print(f"[ip_blocker] AUTO-BANNED {ip} after {strikes} strikes ({reason})")
            return True

    return False


def manual_block(ip: str, reason: str = "manual") -> None:
    """Permanently ban an IP (admin action)."""
    with _lock:
        blocked_ips[ip] = {
            "reason":    reason,
            "banned_at": time.time(),
            "permanent": True,
            "strikes":   strike_count.get(ip, 0),
            "timestamp": datetime.utcnow().isoformat()
        }
        _save()
    
    print(f"[ip_blocker] PERMANENT BAN: {ip} ({reason})")


def _unblock(ip: str) -> None:
    """Remove a ban (internal use, should be called within _lock)."""
    if ip in blocked_ips:
        del blocked_ips[ip]
        _save()


def unblock(ip: str) -> None:
    """Manually unblock an IP and reset its strikes."""
    with _lock:
        _unblock(ip)
        strike_count.pop(ip, None)
    
    print(f"[ip_blocker] UNBLOCKED: {ip}")


def cleanup_expired_bans() -> int:
    """Remove expired temporary bans. Return count of removed entries."""
    now = time.time()
    expired = []
    
    with _lock:
        for ip, entry in list(blocked_ips.items()):
            if entry.get("permanent"):
                continue
            
            ban_age = now - entry.get("banned_at", 0)
            if ban_age >= TEMP_BAN_SECONDS:
                expired.append(ip)
                del blocked_ips[ip]
                strike_count.pop(ip, None)
        
        if expired:
            _save()
    
    if expired:
        print(f"[ip_blocker] Cleaned up {len(expired)} expired bans")
    
    return len(expired)


def get_blocked_list() -> dict:
    """Return all currently blocked IPs (for dashboard)."""
    with _lock:
        return dict(blocked_ips)


def get_strikes() -> dict:
    """Return current strike counts (for dashboard)."""
    with _lock:
        return dict(strike_count)


def get_status() -> dict:
    """Return comprehensive blocker status."""
    with _lock:
        permanent = sum(1 for e in blocked_ips.values() if e.get("permanent"))
        temporary = len(blocked_ips) - permanent
        
        return {
            "total_blocked": len(blocked_ips),
            "permanent_bans": permanent,
            "temporary_bans": temporary,
            "active_strikes": len(strike_count)
        }