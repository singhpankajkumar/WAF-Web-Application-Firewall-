import json
import os
from datetime import datetime
from collections import defaultdict
import logging

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────────────
# FEEDBACK LOOP - Auto-generate rules from triggered patterns
# ──────────────────────────────────────────────────────────────────────────────

class FeedbackLoop:
    """
    Learns from blocked requests and automatically suggests/adds new rules.
    
    Process:
    1. Track patterns that trigger blocks
    2. Extract common characteristics
    3. Suggest new rules with appropriate weights
    4. Optional: Auto-add rules after N occurrences
    """
    
    def __init__(
        self,
        rules_file="rules.json",
        feedback_file="feedback_patterns.json",
        auto_add_threshold=10,
        enable_auto_add=False
    ):
        self.rules_file = rules_file
        self.feedback_file = feedback_file
        self.auto_add_threshold = auto_add_threshold
        self.enable_auto_add = enable_auto_add
        
        self.pattern_occurrences = defaultdict(int)
        self.pattern_details = {}
        self.suggested_rules = []
        
        self._load_feedback()
    
    def record_block(self, matched_rules: list, request_data: str, score: int):
        """
        Record a blocked request for pattern analysis.
        
        Args:
            matched_rules: List of rule names that matched
            request_data: Combined request data
            score: Total threat score
        """
        for rule_name in matched_rules:
            self.pattern_occurrences[rule_name] += 1
            
            if rule_name not in self.pattern_details:
                self.pattern_details[rule_name] = {
                    "first_blocked": datetime.now().isoformat(),
                    "block_count": 0,
                    "sample_data": [],
                    "patterns_extracted": []
                }
            
            details = self.pattern_details[rule_name]
            details["block_count"] += 1
            details["last_blocked"] = datetime.now().isoformat()
            
            # Store sample (limited size to avoid bloat)
            if len(details["sample_data"]) < 5:
                details["sample_data"].append(request_data[:200])
    
    def analyze_patterns(self) -> list:
        """
        Analyze blocked patterns and suggest new rules.
        
        Returns:
            List of suggested new rules
        """
        suggested_rules = []
        
        for pattern, count in self.pattern_occurrences.items():
            if count >= self.auto_add_threshold:
                # Extract common characteristics
                samples = self.pattern_details[pattern]["sample_data"]
                extracted_patterns = self._extract_common_patterns(samples)
                
                for extracted_pattern in extracted_patterns:
                    rule = self._create_suggested_rule(
                        pattern_string=extracted_pattern,
                        triggered_by_rule=pattern,
                        occurrences=count
                    )
                    suggested_rules.append(rule)
                    self.suggested_rules.append(rule)
        
        self._save_feedback()
        return suggested_rules
    
    def _extract_common_patterns(self, samples: list) -> list:
        """
        Extract common patterns from blocked request samples.
        
        Analyzes samples to find:
        - Common substrings
        - Common character sequences
        - Protocol patterns
        """
        if not samples or len(samples) < 2:
            return []
        
        patterns = []
        
        # Find common substrings (minimum 3 chars, max 20)
        for length in range(5, 21):
            common_substring = self._find_common_substring(samples, length)
            if common_substring and len(common_substring) >= 3:
                patterns.append(common_substring)
        
        # Find common prefixes/suffixes
        common_prefix = self._find_common_prefix(samples)
        if len(common_prefix) >= 3:
            patterns.append(f"^{self._escape_regex(common_prefix)}")
        
        common_suffix = self._find_common_suffix(samples)
        if len(common_suffix) >= 3:
            patterns.append(f"{self._escape_regex(common_suffix)}$")
        
        return patterns[:3]  # Limit to top 3 patterns
    
    def _find_common_substring(self, samples: list, length: int) -> str:
        """Find common substring of given length."""
        if not samples or not samples[0]:
            return ""
        
        first = samples[0]
        for i in range(len(first) - length + 1):
            substring = first[i:i+length]
            if all(substring in sample for sample in samples[1:]):
                return substring
        
        return ""
    
    def _find_common_prefix(self, samples: list) -> str:
        """Find common prefix across samples."""
        if not samples:
            return ""
        
        prefix = ""
        for i in range(min(len(s) for s in samples)):
            chars = set(s[i] for s in samples)
            if len(chars) == 1:
                prefix += chars.pop()
            else:
                break
        
        return prefix
    
    def _find_common_suffix(self, samples: list) -> str:
        """Find common suffix across samples."""
        if not samples:
            return ""
        
        suffix = ""
        for i in range(1, min(len(s) for s in samples) + 1):
            chars = set(s[-i] for s in samples)
            if len(chars) == 1:
                suffix = chars.pop() + suffix
            else:
                break
        
        return suffix
    
    def _escape_regex(self, text: str) -> str:
        """Escape special regex characters."""
        special_chars = r".^$*+?{}[]|()\\"
        return "".join(f"\\{c}" if c in special_chars else c for c in text)
    
    def _create_suggested_rule(
        self,
        pattern_string: str,
        triggered_by_rule: str,
        occurrences: int
    ) -> dict:
        """Create a suggested rule based on pattern analysis."""
        # Calculate weight based on occurrences
        base_weight = 5
        weight = min(base_weight + (occurrences // 5), 10)
        
        return {
            "name": f"Auto-Generated: {triggered_by_rule[:30]}",
            "pattern": pattern_string,
            "weight": weight,
            "auto_generated": True,
            "triggered_by_rule": triggered_by_rule,
            "occurrences": occurrences,
            "suggested_at": datetime.now().isoformat(),
            "enabled": False,  # Disabled by default - admin must verify
            "confidence": min(0.95, 0.5 + (occurrences / 100))
        }
    
    def add_suggested_rule(self, rule_index: int) -> bool:
        """
        Add a suggested rule to the main rules.json.
        
        Args:
            rule_index: Index of suggested rule
        
        Returns:
            True if added successfully
        """
        if rule_index >= len(self.suggested_rules):
            logger.error(f"Invalid rule index: {rule_index}")
            return False
        
        rule = self.suggested_rules[rule_index]
        rule["enabled"] = True
        
        try:
            # Load existing rules
            with open(self.rules_file, "r") as f:
                rules_data = json.load(f)
            
            # Add new rule
            rules_data["rules"].append(rule)
            
            # Save updated rules
            with open(self.rules_file, "w") as f:
                json.dump(rules_data, f, indent=2)
            
            logger.info(f"✅ Rule added: {rule['name']}")
            return True
        
        except Exception as e:
            logger.error(f"Error adding rule: {e}")
            return False
    
    def reject_suggested_rule(self, rule_index: int):
        """Mark a suggested rule as rejected."""
        if rule_index < len(self.suggested_rules):
            self.suggested_rules[rule_index]["rejected"] = True
            self._save_feedback()
    
    def get_suggested_rules(self) -> list:
        """Get all suggested rules pending review."""
        return [r for r in self.suggested_rules if not r.get("rejected")]
    
    def get_statistics(self) -> dict:
        """Get feedback loop statistics."""
        return {
            "total_blocked_patterns": len(self.pattern_occurrences),
            "total_blocks": sum(self.pattern_occurrences.values()),
            "patterns_ready_for_rule": sum(
                1 for count in self.pattern_occurrences.values()
                if count >= self.auto_add_threshold
            ),
            "suggested_rules_pending": len(self.get_suggested_rules()),
            "most_common_blocks": dict(sorted(
                self.pattern_occurrences.items(),
                key=lambda x: x[1],
                reverse=True
            )[:10])
        }
    
    def _load_feedback(self):
        """Load previous feedback data."""
        try:
            if os.path.exists(self.feedback_file):
                with open(self.feedback_file, "r") as f:
                    data = json.load(f)
                    self.pattern_occurrences = defaultdict(int, data.get("occurrences", {}))
                    self.pattern_details = data.get("details", {})
                    self.suggested_rules = data.get("suggested_rules", [])
                    logger.info(f"Loaded feedback from {self.feedback_file}")
        except Exception as e:
            logger.error(f"Error loading feedback: {e}")
    
    def _save_feedback(self):
        """Save feedback data to file."""
        try:
            data = {
                "last_updated": datetime.now().isoformat(),
                "occurrences": dict(self.pattern_occurrences),
                "details": self.pattern_details,
                "suggested_rules": self.suggested_rules
            }
            
            with open(self.feedback_file, "w") as f:
                json.dump(data, f, indent=2)
        
        except Exception as e:
            logger.error(f"Error saving feedback: {e}")