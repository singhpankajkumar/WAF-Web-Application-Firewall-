
import json
import os
import time
import asyncio
import schedule
import logging
import threading
from datetime import datetime, timedelta
from typing import Optional, Dict, Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import requests
import uvicorn

#  CORRECT IMPORTS - Core WAF modules
from core.signature import SignatureInspector
from core.rate_limiter import RateLimiter
from core.ip_blocker import (
    is_blocked, 
    auto_block, 
    cleanup_expired_bans,
    get_blocked_list,
    get_strikes,
    get_status,
    unblock  # ← ADD THIS
)
from core.logger import log_event

# NEW: ML, Sanitization, Feedback modules
from core.ml_anomaly_detector import MLAnomalyDetector
from core.response_sanitizer import ResponseSanitizer
from core.feedback_loop import FeedbackLoop

# ──────────────────────────────────────────────────────────────────────────────
# CONFIGURATION
# ──────────────────────────────────────────────────────────────────────────────
BACKEND_URL = os.getenv("BACKEND_URL", "http://127.0.0.1:8080")
RULES_FILE = os.getenv("RULES_FILE", "rules.json")
WAF_LOG_FILE = os.getenv("WAF_LOG", "waf.log")
REQUEST_TIMEOUT = int(os.getenv("REQUEST_TIMEOUT", "10"))
MAX_REQUEST_SIZE = int(os.getenv("MAX_REQUEST_SIZE", "1048576"))  # 1MB
CLEANUP_INTERVAL = int(os.getenv("CLEANUP_INTERVAL", "300"))  # 5 minutes
ENABLE_ML = os.getenv("ENABLE_ML", "true").lower() == "true"
ENABLE_FEEDBACK_LOOP = os.getenv("ENABLE_FEEDBACK_LOOP", "true").lower() == "true"
AUTO_ADD_RULES = os.getenv("AUTO_ADD_RULES", "false").lower() == "true"

# Rate limiter config
RATE_LIMIT = int(os.getenv("RATE_LIMIT", "5"))
RATE_WINDOW = int(os.getenv("RATE_WINDOW", "10"))

# ──────────────────────────────────────────────────────────────────────────────
# LOGGING SETUP
# ──────────────────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("WAF")

# ──────────────────────────────────────────────────────────────────────────────
# LOAD RULES
# ──────────────────────────────────────────────────────────────────────────────
def load_rules() -> dict:
    """Load detection rules from JSON file."""
    try:
        if not os.path.exists(RULES_FILE):
            logger.error(f"Rules file not found: {RULES_FILE}")
            return {"rules": []}
        
        with open(RULES_FILE, "r") as f:
            rules = json.load(f)
        
        logger.info(f"✅ Loaded {len(rules.get('rules', []))} security rules")
        return rules
    
    except Exception as e:
        logger.error(f"❌ Error loading rules: {e}")
        return {"rules": []}


RULES = load_rules()

# Pre-compile rules for performance
inspector = SignatureInspector(RULES)

# Initialize rate limiter
rate_limiter = RateLimiter(limit=RATE_LIMIT, window=RATE_WINDOW)

# ──────────────────────────────────────────────────────────────────────────────
# INITIALIZE ML, SANITIZER, FEEDBACK LOOP
# ──────────────────────────────────────────────────────────────────────────────
ml_detector = None
response_sanitizer = ResponseSanitizer()
feedback_loop = None

if ENABLE_ML:
    try:
        ml_detector = MLAnomalyDetector(
            model_file="ml_models/anomaly_model.pkl",
            scaler_file="ml_models/scaler.pkl",
            training_threshold=100,
            contamination=0.1,
            freq_threshold=50
        )
        logger.info("✅ ML Anomaly Detector initialized")
    except Exception as e:
        logger.warning(f"⚠️  ML detector init failed: {e}")
        ml_detector = None

if ENABLE_FEEDBACK_LOOP:
    try:
        feedback_loop = FeedbackLoop(
            rules_file=RULES_FILE,
            feedback_file="feedback_patterns.json",
            auto_add_threshold=10,
            enable_auto_add=AUTO_ADD_RULES
        )
        logger.info("✅ Feedback Loop initialized")
    except Exception as e:
        logger.warning(f"⚠️  Feedback loop init failed: {e}")
        feedback_loop = None

# ──────────────────────────────────────────────────────────────────────────────
# FASTAPI APP
# ──────────────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="WAF Proxy",
    version="3.0",
    description="Web Application Firewall with ML Detection"
)

# ──────────────────────────────────────────────────────────────────────────────
# UTILITY FUNCTIONS
# ──────────────────────────────────────────────────────────────────────────────
def validate_request_size(size: int) -> bool:
    """Check if request size is within limit."""
    return size <= MAX_REQUEST_SIZE


def sanitize_headers(headers: dict) -> dict:
    """Remove sensitive headers before forwarding."""
    sensitive_headers = {
        "host",
        "connection",
        "content-length",
        "transfer-encoding",
        "upgrade",
        "x-forwarded-for"
    }
    
    return {
        k: v for k, v in headers.items() 
        if k.lower() not in sensitive_headers
    }


async def get_client_ip(request: Request) -> str:
    """
    Extract real client IP, considering proxies.
    
    Priority:
    1. x-forwarded-for (from proxy chain)
    2. x-real-ip (from nginx/apache)
    3. request.client.host (direct connection)
    """
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip
    
    return request.client.host if request.client else "unknown"


async def collect_request_data(request: Request) -> tuple:
    """
    Collect all request data for analysis.
    
    Returns: (query, headers, body)
    """
    try:
        # Query parameters
        query = str(dict(request.query_params))
        
        # Headers
        headers = str(dict(request.headers))
        
        # Body (with size check)
        if request.method in ["POST", "PUT", "PATCH"]:
            body_bytes = await request.body()
            
            if not validate_request_size(len(body_bytes)):
                logger.warning(f"Request body exceeds max size: {len(body_bytes)}")
                return query, headers, f"[BODY_TOO_LARGE: {len(body_bytes)} bytes]"
            
            try:
                body = body_bytes.decode("utf-8", errors="ignore")
            except Exception as e:
                logger.warning(f"Error decoding body: {e}")
                body = "[BINARY_DATA]"
        else:
            body = ""
        
        return query, headers, body
    
    except Exception as e:
        logger.error(f"Error collecting request data: {e}")
        return "", "", ""


# ──────────────────────────────────────────────────────────────────────────────
# HEALTH & STATUS ENDPOINTS
# ──────────────────────────────────────────────────────────────────────────────
@app.get("/")
def home():
    """WAF status endpoint."""
    return {
        "message": "🛡️ WAF Running",
        "version": "3.0",
        "status": "operational",
        "backend": BACKEND_URL,
        "features": {
            "ml_detection": ENABLE_ML and ml_detector is not None,
            "response_sanitization": True,
            "feedback_loop": ENABLE_FEEDBACK_LOOP and feedback_loop is not None
        }
    }


@app.get("/health")
def health_check():
    """Health check endpoint for monitoring."""
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "waf_status": get_status()
    }


# ──────────────────────────────────────────────────────────────────────────────
# ADMIN ENDPOINTS
# ──────────────────────────────────────────────────────────────────────────────
@app.get("/admin/status")
def admin_status():
    """Get detailed WAF status."""
    ml_status = {
        "enabled": ENABLE_ML and ml_detector is not None,
        "trained": ml_detector.is_trained if ml_detector else False,
        "training_progress": (len(ml_detector.training_data) / ml_detector.training_threshold * 100) if ml_detector else 0
    }
    
    return {
        "timestamp": datetime.utcnow().isoformat(),
        "waf_status": get_status(),
        "blocked_count": len(get_blocked_list()),
        "strike_count": len(get_strikes()),
        "backend_url": BACKEND_URL,
        "ml_status": ml_status,
        "rules_loaded": len(RULES.get('rules', []))
    }


@app.get("/admin/blocked-ips")
def admin_blocked_ips():
    """Get list of all blocked IPs."""
    return {
        "blocked_ips": get_blocked_list(),
        "count": len(get_blocked_list())
    }


@app.get("/admin/strikes")
def admin_strikes():
    """Get current strike counts."""
    return {
        "strikes": get_strikes(),
        "total_ips_with_strikes": len(get_strikes())
    }


@app.get("/admin/ml-status")
def admin_ml_status():
    """Get ML model status and statistics."""
    if not ml_detector:
        return {"status": "disabled"}
    
    return {
        "status": "enabled",
        "model_trained": ml_detector.is_trained,
        "training_progress": len(ml_detector.training_data) / ml_detector.training_threshold,
        "request_history_size": len(ml_detector.request_history),
        "unique_ips_tracked": len(ml_detector.ip_frequency),
        "baseline_patterns": len(ml_detector.baseline_patterns)
    }


@app.get("/admin/feedback-analysis")
def admin_feedback_analysis():
    """Get feedback loop analysis and suggested rules."""
    if not feedback_loop:
        return {"status": "disabled"}
    
    stats = feedback_loop.get_statistics()
    suggested = feedback_loop.get_suggested_rules()
    
    return {
        "status": "enabled",
        "statistics": stats,
        "suggested_rules_count": len(suggested),
        "suggested_rules": suggested[:5],
        "auto_add_enabled": AUTO_ADD_RULES
    }


@app.post("/admin/approve-rule/{rule_index}")
def admin_approve_rule(rule_index: int):
    """Admin approves and adds a suggested rule from feedback loop."""
    if not feedback_loop:
        return {"success": False, "message": "Feedback loop disabled"}
    
    success = feedback_loop.add_suggested_rule(rule_index)
    return {
        "success": success,
        "message": "Rule added successfully" if success else "Failed to add rule"
    }


@app.post("/admin/reject-rule/{rule_index}")
def admin_reject_rule(rule_index: int):
    """Admin rejects a suggested rule."""
    if not feedback_loop:
        return {"success": False, "message": "Feedback loop disabled"}
    
    feedback_loop.reject_suggested_rule(rule_index)
    return {"success": True, "message": "Rule rejected"}


@app.post("/admin/unblock-ip/{ip}")
def admin_unblock_ip(ip: str):
    """✅ UNBLOCK AN IP ADDRESS - Admin endpoint"""
    try:
        unblock(ip)
        
        logger.info(f"✅ IP {ip} unblocked by admin")
        
        return {
            "success": True,
            "message": f"IP {ip} has been unblocked",
            "ip": ip,
            "timestamp": datetime.utcnow().isoformat()
        }
    except Exception as e:
        logger.error(f"Error unblocking IP: {e}")
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "message": str(e),
                "error": "Failed to unblock IP"
            }
        )


@app.get("/admin/check-ip/{ip}")
def admin_check_ip(ip: str):
    """Check if an IP is currently blocked."""
    blocked = is_blocked(ip)
    strikes = get_strikes().get(ip, 0)
    
    return {
        "ip": ip,
        "is_blocked": blocked,
        "strikes": strikes,
        "timestamp": datetime.utcnow().isoformat()
    }


# ──────────────────────────────────────────────────────────────────────────────
# MAIN WAF PROXY HANDLER
# ──────────────────────────────────────────────────────────────────────────────
@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
async def waf_proxy(request: Request, path: str):
    """
    Main WAF proxy handler with multi-layer security checks.
    
    Pipeline:
    1. Get client IP
    2. Check if IP is blocked
    3. Check rate limit
    4. ML anomaly detection
    5. Signature inspection
    6. Forward to backend
    7. Sanitize response
    8. Record for feedback loop
    """
    
    start_time = time.time()
    client_ip = await get_client_ip(request)
    ml_anomaly_score = 0
    ml_anomaly_reason = ""
    
    # ── 1. CHECK IF IP IS BLOCKED ──────────────────────────────────────────
    if is_blocked(client_ip):
        duration = time.time() - start_time
        log_event(
            event_type="BLOCKED_IP",
            ip=client_ip,
            path=path,
            score=100,
            rules=[],
            duration=duration
        )
        
        logger.warning(f"[BLOCKED_IP] {client_ip} -> /{path}")
        
        return JSONResponse(
            status_code=403,
            content={
                "error": "Access denied",
                "reason": "Your IP is currently blocked",
                "timestamp": datetime.utcnow().isoformat()
            }
        )
    
    # ── 2. CHECK RATE LIMIT ─────────────────────────────────────────────────
    if rate_limiter.is_rate_limited(client_ip):
        duration = time.time() - start_time
        log_event(
            event_type="RATE_LIMITED",
            ip=client_ip,
            path=path,
            score=50,
            rules=[],
            duration=duration
        )
        
        logger.warning(f"[RATE_LIMITED] {client_ip} -> /{path}")
        
        return JSONResponse(
            status_code=429,
            content={
                "error": "Too many requests",
                "reason": "Rate limit exceeded",
                "retry_after": 10,
                "timestamp": datetime.utcnow().isoformat()
            }
        )
    
    # ── 3. COLLECT REQUEST DATA ─────────────────────────────────────────────
    try:
        query, headers, body = await collect_request_data(request)
        combined_data = f"{query} {headers} {body}"
    except Exception as e:
        logger.error(f"Error collecting request data from {client_ip}: {e}")
        return JSONResponse(
            status_code=400,
            content={"error": "Invalid request", "details": str(e)}
        )
    
    # ── 4. ML ANOMALY DETECTION ─────────────────────────────────────────────
    if ml_detector and ENABLE_ML:
        try:
            request_data_dict = {
                "method": request.method,
                "path": path,
                "query_params": dict(request.query_params),
                "headers": dict(request.headers),
                "body": body
            }
            
            # Record for ML training
            ml_detector.record_request(client_ip, request_data_dict)
            
            # Check for ML anomaly
            ml_result = ml_detector.detect_anomaly(client_ip, request_data_dict)
            
            if ml_result.get("is_anomaly"):
                ml_anomaly_score = int(ml_result["anomaly_score"] * 10)
                ml_anomaly_reason = ml_result["reason"]
                logger.warning(f"[ML_ANOMALY] {client_ip}: {ml_anomaly_reason}")
        
        except Exception as e:
            logger.error(f"ML detection error: {e}")
    
    # ── 5. SIGNATURE INSPECTION ─────────────────────────────────────────────
    inspection_result = inspector.inspect_request(combined_data)
    
    # Combine ML and signature scores
    total_score = inspection_result["score"] + ml_anomaly_score
    
    if inspection_result["action"] == "block" or (ml_anomaly_score > 0 and total_score >= 10):
        duration = time.time() - start_time
        
        # Compile all matched rules
        all_matched_rules = inspection_result["matched_rules"].copy()
        if ml_anomaly_reason:
            all_matched_rules.append("ML_Anomaly")
        
        # Record for feedback loop
        if feedback_loop and ENABLE_FEEDBACK_LOOP:
            try:
                feedback_loop.record_block(all_matched_rules, combined_data, total_score)
            except Exception as e:
                logger.error(f"Feedback loop error: {e}")
        
        log_event(
            event_type="BLOCK",
            ip=client_ip,
            path=path,
            score=total_score,
            rules=all_matched_rules,
            duration=duration
        )
        
        # Auto-block after repeated attacks
        newly_banned = auto_block(client_ip, reason=str(all_matched_rules))
        
        if newly_banned:
            log_event(
                event_type="AUTO_BANNED",
                ip=client_ip,
                path=path,
                score=total_score,
                rules=all_matched_rules,
                duration=duration
            )
            logger.critical(f"[AUTO_BANNED] {client_ip} - Rules: {all_matched_rules}")
        else:
            logger.warning(f"[BLOCKED] {client_ip} - Score: {total_score} - Rules: {all_matched_rules}")
        
        return JSONResponse(
            status_code=403,
            content={
                "error": "Request blocked",
                "reason": "Malicious activity detected",
                "score": total_score,
                "matched_rules": all_matched_rules,
                "banned": newly_banned,
                "timestamp": datetime.utcnow().isoformat()
            }
        )
    
    # ── 6. FORWARD TO BACKEND ──────────────────────────────────────────────
    try:
        # Prepare headers for backend
        forward_headers = sanitize_headers(dict(request.headers))
        forward_headers["X-Forwarded-For"] = client_ip
        forward_headers["X-Forwarded-Proto"] = request.url.scheme
        forward_headers["X-Forwarded-Host"] = request.headers.get("host", "unknown")
        
        # Forward request
        backend_response = requests.request(
            method=request.method,
            url=f"{BACKEND_URL}/{path}",
            params=dict(request.query_params),
            data=body if request.method in ["POST", "PUT", "PATCH"] else None,
            headers=forward_headers,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False
        )
        
        # ── 7. SANITIZE RESPONSE ────────────────────────────────────────────
        try:
            response_data = backend_response.json()
        except Exception:
            response_data = {"response": backend_response.text}
        
        # Apply response sanitization
        sanitized_response = response_sanitizer.sanitize_response(
            response_data,
            sanitize_errors=True
        )
        
        # Log allowed request
        duration = time.time() - start_time
        log_event(
            event_type="ALLOW",
            ip=client_ip,
            path=path,
            score=inspection_result["score"],
            rules=inspection_result["matched_rules"],
            duration=duration,
            status_code=backend_response.status_code
        )
        
        logger.info(
            f"[ALLOW] {client_ip} {request.method} /{path} -> {backend_response.status_code} "
            f"(score: {inspection_result['score']}, duration: {duration:.2f}s)"
        )
        
        return JSONResponse(
            status_code=backend_response.status_code,
            content=sanitized_response
        )
    
    except requests.exceptions.Timeout:
        duration = time.time() - start_time
        log_event(
            event_type="BACKEND_TIMEOUT",
            ip=client_ip,
            path=path,
            score=0,
            rules=[],
            duration=duration
        )
        
        logger.error(f"[BACKEND_TIMEOUT] {client_ip} -> /{path}")
        
        return JSONResponse(
            status_code=504,
            content={
                "error": "Gateway timeout",
                "reason": "Backend server not responding",
                "timestamp": datetime.utcnow().isoformat()
            }
        )
    
    except requests.exceptions.ConnectionError:
        duration = time.time() - start_time
        log_event(
            event_type="BACKEND_ERROR",
            ip=client_ip,
            path=path,
            score=0,
            rules=[],
            duration=duration
        )
        
        logger.error(f"[BACKEND_ERROR] Cannot connect to {BACKEND_URL}")
        
        return JSONResponse(
            status_code=503,
            content={
                "error": "Service unavailable",
                "reason": "Cannot reach backend server",
                "timestamp": datetime.utcnow().isoformat()
            }
        )
    
    except Exception as e:
        duration = time.time() - start_time
        log_event(
            event_type="ERROR",
            ip=client_ip,
            path=path,
            score=0,
            rules=[],
            duration=duration
        )
        
        logger.error(f"[ERROR] {client_ip} -> /{path}: {str(e)}")
        
        return JSONResponse(
            status_code=500,
            content={
                "error": "Internal server error",
                "reason": "An unexpected error occurred",
                "timestamp": datetime.utcnow().isoformat()
            }
        )


# ──────────────────────────────────────────────────────────────────────────────
# BACKGROUND TASKS & CLEANUP SCHEDULER
# ──────────────────────────────────────────────────────────────────────────────
def run_cleanup_scheduler():
    """
    Background task to periodically clean up expired bans and analyze patterns.
    """
    def scheduler_loop():
        # Schedule cleanup tasks
        schedule.every(CLEANUP_INTERVAL).seconds.do(cleanup_expired_bans)
        
        # Analyze patterns every 5 minutes if feedback loop enabled
        if feedback_loop and ENABLE_FEEDBACK_LOOP:
            schedule.every(300).seconds.do(feedback_loop.analyze_patterns)
        
        while True:
            try:
                schedule.run_pending()
                time.sleep(1)
            except Exception as e:
                logger.error(f"Error in cleanup scheduler: {e}")
                time.sleep(5)
    
    thread = threading.Thread(target=scheduler_loop, daemon=True)
    thread.start()
    logger.info(f"✅ Cleanup scheduler started (interval: {CLEANUP_INTERVAL}s)")


# ──────────────────────────────────────────────────────────────────────────────
# STARTUP & SHUTDOWN EVENTS
# ──────────────────────────────────────────────────────────────────────────────
@app.on_event("startup")
async def startup_event():
    """Initialize WAF on startup."""
    logger.info("=" * 80)
    logger.info("🛡️  WAF PROXY STARTING - Production Build 3.0")
    logger.info("=" * 80)
    
    logger.info(f"Backend URL: {BACKEND_URL}")
    logger.info(f"Rules file: {RULES_FILE}")
    logger.info(f"Log file: {WAF_LOG_FILE}")
    logger.info(f"Max request size: {MAX_REQUEST_SIZE} bytes")
    logger.info(f"Request timeout: {REQUEST_TIMEOUT}s")
    logger.info(f"Rate limit: {RATE_LIMIT} requests per {RATE_WINDOW}s")
    logger.info(f"Cleanup interval: {CLEANUP_INTERVAL}s")
    logger.info(f"Security rules loaded: {len(RULES.get('rules', []))}")
    
    # Feature status
    logger.info("Features:")
    logger.info(f"  - ML Anomaly Detection: {'✅ ENABLED' if ENABLE_ML and ml_detector else '❌ DISABLED'}")
    logger.info(f"  - Response Sanitization: ✅ ENABLED")
    logger.info(f"  - Feedback Loop: {'✅ ENABLED' if ENABLE_FEEDBACK_LOOP and feedback_loop else '❌ DISABLED'}")
    
    if ml_detector:
        logger.info(f"  - ML Model Status: {'Trained' if ml_detector.is_trained else 'Training'}")
    
    # Start cleanup scheduler
    run_cleanup_scheduler()
    
    logger.info("=" * 80)
    logger.info("✅ WAF PROXY READY - Monitoring traffic")
    logger.info("=" * 80)


@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on shutdown."""
    logger.info("🛡️  WAF PROXY SHUTTING DOWN")
    logger.info("Performing final cleanup...")
    
    cleanup_expired_bans()
    
    if feedback_loop and ENABLE_FEEDBACK_LOOP:
        try:
            feedback_loop.analyze_patterns()
            stats = feedback_loop.get_statistics()
            logger.info(f"Feedback analysis: {stats}")
        except Exception as e:
            logger.error(f"Error in final feedback analysis: {e}")
    
    logger.info("✅ WAF PROXY STOPPED")


# ──────────────────────────────────────────────────────────────────────────────
# RUN SERVER
# ──────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    # Get host and port from environment
    HOST = os.getenv("WAF_HOST", "0.0.0.0")
    PORT = int(os.getenv("WAF_PORT", "8000"))
    WORKERS = int(os.getenv("WAF_WORKERS", "1"))

    logger.info(f"🚀 Starting WAF on {HOST}:{PORT}")
    
    uvicorn.run(
        app,
        host=HOST,
        port=PORT,
        log_level="info",
        access_log=True,
        workers=WORKERS
    )