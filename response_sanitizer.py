import re
import logging
from typing import Any, Dict

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────────────
# RESPONSE SANITIZER - Remove sensitive error info & stack traces
# ──────────────────────────────────────────────────────────────────────────────

class ResponseSanitizer:
    """
    Sanitizes backend responses to prevent information leakage.
    
    Removes:
    - Stack traces
    - Database error messages
    - File paths
    - API keys / secrets
    - SQL errors
    - Internal server information
    """
    
    # Patterns to redact
    PATTERNS = {
        "stack_trace": r"(Traceback|at line|File \"|\.py:\d+|in function)",
        "file_path": r"(/[a-zA-Z0-9\-_/.]+\.py|[A-Z]:\\[a-zA-Z0-9\-_\\.]+)",
        "sql_error": r"(SQL\s+error|syntax error|database error|query failed|constraint violation)",
        "api_key": r"(api[_-]?key|apikey|secret[_-]?key|secretkey|bearer\s+[a-zA-Z0-9_\-\.]+)",
        "database_info": r"(column|table|database|schema)\s+['\"`]?\w+['\"`]?",
        "aws_arn": r"arn:aws:[a-zA-Z0-9\-:]+:\d{12}:[a-zA-Z0-9\-/]+",
        "ip_address": r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b",
        "email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        "connection_string": r"(password|pwd|user\s*id)=([^;\s\"]+)",
        "exception_class": r"(Exception|Error|Throwable|RuntimeException|IOException|SQLException):\s+\w+",
        "version_info": r"(Python|Node|Java|PHP|Apache|Nginx)\s+(\d+\.)+\d+",
        "credentials": r"(username|password|token|secret)[:=]\s*['\"]?[^'\";\s]+['\"]?"
    }
    
    # Error messages that should be hidden
    DANGEROUS_KEYWORDS = [
        "traceback",
        "stack trace",
        "exception",
        "error in",
        "failed to",
        "at line",
        "file not found",
        "permission denied",
        "connection refused",
        "syntax error",
        "invalid syntax",
        "database connection",
        "sql query",
        "execute query",
        "call stack",
        "errno"
    ]
    
    # Safe replacement
    REDACT_REPLACEMENT = "[REDACTED]"
    
    @staticmethod
    def sanitize_response(response_data: Any, sanitize_errors: bool = True) -> Any:
        """
        Sanitize response data (dict, list, or string).
        
        Args:
            response_data: Response from backend
            sanitize_errors: Whether to sanitize error messages
        
        Returns:
            Sanitized response
        """
        if isinstance(response_data, dict):
            return ResponseSanitizer._sanitize_dict(response_data, sanitize_errors)
        elif isinstance(response_data, list):
            return [ResponseSanitizer.sanitize_response(item, sanitize_errors) for item in response_data]
        elif isinstance(response_data, str):
            return ResponseSanitizer._sanitize_string(response_data, sanitize_errors)
        return response_data
    
    @staticmethod
    def _sanitize_dict(data: Dict, sanitize_errors: bool) -> Dict:
        """Recursively sanitize dictionary."""
        sanitized = {}
        
        for key, value in data.items():
            # Skip sensitive keys
            if ResponseSanitizer._is_sensitive_key(key):
                sanitized[key] = ResponseSanitizer.REDACT_REPLACEMENT
                continue
            
            # Sanitize error messages
            if sanitize_errors and ("error" in key.lower() or "message" in key.lower()):
                if isinstance(value, str):
                    sanitized[key] = ResponseSanitizer._sanitize_string(value, True)
                else:
                    sanitized[key] = ResponseSanitizer.sanitize_response(value, sanitize_errors)
            else:
                sanitized[key] = ResponseSanitizer.sanitize_response(value, sanitize_errors)
        
        return sanitized
    
    @staticmethod
    def _sanitize_string(text: str, sanitize_errors: bool) -> str:
        """Sanitize string by removing sensitive information."""
        if not isinstance(text, str):
            return text
        
        sanitized = text
        
        # Check for dangerous keywords
        if sanitize_errors:
            for keyword in ResponseSanitizer.DANGEROUS_KEYWORDS:
                if keyword.lower() in text.lower():
                    # Check context - if error-related, sanitize
                    if ResponseSanitizer._is_error_context(text):
                        return ResponseSanitizer.REDACT_REPLACEMENT
        
        # Apply regex patterns
        for pattern_name, pattern in ResponseSanitizer.PATTERNS.items():
            sanitized = re.sub(
                pattern,
                ResponseSanitizer.REDACT_REPLACEMENT,
                sanitized,
                flags=re.IGNORECASE
            )
        
        # Check for stack traces (multiline)
        if "Traceback" in sanitized or "File \"" in sanitized:
            sanitized = ResponseSanitizer._remove_stack_trace(sanitized)
        
        return sanitized
    
    @staticmethod
    def _is_sensitive_key(key: str) -> bool:
        """Check if key is sensitive."""
        sensitive_keys = {
            "password", "secret", "token", "api_key", "apikey",
            "private_key", "privatekey", "access_key", "accesskey",
            "session_id", "sessionid", "cookie", "auth", "credential",
            "database_url", "databaseurl", "connection_string"
        }
        return key.lower() in sensitive_keys
    
    @staticmethod
    def _is_error_context(text: str) -> bool:
        """Check if text is in error context."""
        error_indicators = [
            "error", "exception", "failed", "failure", "traceback",
            "stack", "at line", "import error", "syntax error"
        ]
        return any(indicator in text.lower() for indicator in error_indicators)
    
    @staticmethod
    def _remove_stack_trace(text: str) -> str:
        """Remove stack trace from text."""
        lines = text.split("\n")
        cleaned_lines = []
        in_traceback = False
        
        for line in lines:
            if "Traceback" in line:
                in_traceback = True
                continue
            
            if in_traceback:
                if line.startswith("  File") or line.startswith("    "):
                    continue
                else:
                    in_traceback = False
            
            cleaned_lines.append(line)
        
        return "\n".join(cleaned_lines).strip()
    
    @staticmethod
    def is_response_safe(response_data: Any) -> bool:
        """
        Check if response contains sensitive information.
        
        Returns:
            True if safe, False if contains sensitive info
        """
        text = str(response_data).lower()
        
        for keyword in ResponseSanitizer.DANGEROUS_KEYWORDS:
            if keyword in text:
                return False
        
        for pattern in ResponseSanitizer.PATTERNS.values():
            if re.search(pattern, str(response_data), re.IGNORECASE):
                return False
        
        return True