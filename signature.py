import re


class SignatureInspector:
    """Pre-compiles regex patterns for performance."""
    
    def __init__(self, rules):
        self.compiled_rules = []
        self.failed_rules = []
        
        for rule in rules.get("rules", []):
            try:
                compiled_pattern = re.compile(
                    rule["pattern"],
                    re.IGNORECASE | re.DOTALL
                )
                self.compiled_rules.append({
                    "name": rule["name"],
                    "pattern": compiled_pattern,
                    "weight": rule.get("weight", 1)
                })
            except re.error as e:
                self.failed_rules.append((rule["name"], str(e)))
        
        if self.failed_rules:
            print(f"⚠️  Failed to compile {len(self.failed_rules)} rules:")
            for name, error in self.failed_rules:
                print(f"   - {name}: {error}")
    
    def inspect_request(self, data: str) -> dict:
        """
        Analyze request data against compiled rules.
        
        Returns: {
            "score": int,
            "action": "block" | "alert" | "allow",
            "matched_rules": list
        }
        """
        if not data:
            return {
                "score": 0,
                "action": "allow",
                "matched_rules": []
            }
        
        data = data.lower()
        score = 0
        matched = []
        
        for rule in self.compiled_rules:
            try:
                if rule["pattern"].search(data):
                    score += rule["weight"]
                    matched.append(rule["name"])
            except Exception:
                continue
        
        # Decision thresholds
        if score >= 10:
            action = "block"
        elif score >= 5:
            action = "alert"
        else:
            action = "allow"
        
        return {
            "score": score,
            "action": action,
            "matched_rules": matched
        }


def normalize(data: str) -> str:
    """Normalize data for analysis (deprecated - use SignatureInspector instead)."""
    if not data:
        return ""
    return data.lower()


def inspect_request(data: str, rules: dict) -> dict:
    """Legacy function - use SignatureInspector class instead."""
    inspector = SignatureInspector(rules)
    return inspector.inspect_request(data)