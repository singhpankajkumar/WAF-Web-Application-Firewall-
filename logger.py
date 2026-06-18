import logging
import json
from datetime import datetime

# Configure logging
logging.basicConfig(
    filename="waf.log",
    level=logging.INFO,
    format="%(message)s"  # Custom format for JSON
)

logger = logging.getLogger(__name__)


def log_event(
    event_type: str,
    ip: str,
    path: str = "-",
    score: int = 0,
    rules: list = None,
    duration: float = 0.0,
    status_code: int = 0
):
    """
    Log WAF events in structured JSON format.
    
    Args:
        event_type: ALLOW, BLOCK, RATE_LIMITED, BLOCKED_IP, AUTO_BANNED, ERROR, etc.
        ip: Client IP address
        path: Request path
        score: Threat score
        rules: List of matched rules
        duration: Request processing duration in seconds
        status_code: HTTP response status code
    """
    if rules is None:
        rules = []
    
    log_entry = {
        "timestamp": datetime.utcnow().isoformat(),
        "type": event_type,
        "ip": ip,
        "path": path,
        "score": score,
        "rules": rules,
        "duration_ms": round(duration * 1000, 2),
        "status_code": status_code
    }
    
    logger.info(json.dumps(log_entry))