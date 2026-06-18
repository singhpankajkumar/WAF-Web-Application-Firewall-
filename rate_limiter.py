"""
Rate Limiter Module - Track request frequency per IP
"""
import time
from collections import defaultdict

class RateLimiter:
    """Rate limiter using sliding window approach"""
    
    def __init__(self, limit: int = 5, window: int = 10):
        """
        Initialize rate limiter.
        
        Args:
            limit: Max requests allowed in the window
            window: Time window in seconds
        """
        self.limit = limit
        self.window = window
        self.request_log = defaultdict(list)
    
    def is_rate_limited(self, ip: str) -> bool:
        """
        Check if IP is rate limited.
        
        Args:
            ip: Client IP address
        
        Returns:
            True if rate limited, False otherwise
        """
        now = time.time()
        
        # Remove old timestamps outside the window
        self.request_log[ip] = [
            t for t in self.request_log[ip] 
            if now - t < self.window
        ]
        
        # Check if limit exceeded
        if len(self.request_log[ip]) >= self.limit:
            return True
        
        # Record this request
        self.request_log[ip].append(now)
        return False
    
    def reset_ip(self, ip: str) -> None:
        """Reset rate limit for specific IP."""
        if ip in self.request_log:
            del self.request_log[ip]
    
    def get_request_count(self, ip: str) -> int:
        """Get current request count for IP."""
        now = time.time()
        self.request_log[ip] = [
            t for t in self.request_log[ip] 
            if now - t < self.window
        ]
        return len(self.request_log[ip])
    
    def get_all_ips(self) -> dict:
        """Get request counts for all IPs."""
        return {
            ip: self.get_request_count(ip) 
            for ip in self.request_log.keys()
        }


# Legacy function for backward compatibility
def is_rate_limited(ip: str, limiter: RateLimiter) -> bool:
    """Legacy function wrapper"""
    return limiter.is_rate_limited(ip)