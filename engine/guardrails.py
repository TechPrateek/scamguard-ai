from typing import List, Set
from .models import Transaction, GuardrailResult

class DeterministicPolicyGuardrails:
    """
    Pillar 3: Deterministic Policy Guardrails.
    
    Hard constraints that immediately block or flag transactions regardless
    of ML score, preventing regulatory, velocity, and sanction violations.
    """
    def __init__(self):
        # Known blacklists and hard constraints
        self.blacklisted_devices: Set[str] = {
            "dev_malicious_99",
            "dev_emulator_root_01"
        }
        self.sanctioned_ips: Set[str] = {
            "198.51.100.44",
            "203.0.113.88"
        }
        self.single_tx_hard_limit = 10000.00 # Instant compliance block

    def evaluate(self, tx: Transaction, user_tx_count_last_minute: int) -> GuardrailResult:
        violations: List[str] = []
        applied_rules: List[str] = []

        # Rule 1: Sanctioned IP
        applied_rules.append("SANCTIONED_IP_CHECK")
        if tx.ip_address in self.sanctioned_ips:
            violations.append(f"Transaction originated from sanctioned IP: {tx.ip_address}")

        # Rule 2: Blacklisted Hardware Fingerprint
        applied_rules.append("DEVICE_INTEGRITY_CHECK")
        if tx.device_fingerprint in self.blacklisted_devices:
            violations.append(f"Compromised device fingerprint detected: {tx.device_fingerprint}")

        # Rule 3: Single Transfer Regulatory Cap
        applied_rules.append("SINGLE_TX_CAP_CHECK")
        if tx.amount > self.single_tx_hard_limit:
            violations.append(f"Transaction amount (${tx.amount:,.2f}) exceeds hard limit (${self.single_tx_hard_limit:,.2f}) without verified KYC")

        # Rule 4: Velocity Flood (e.g. > 4 transactions in 60 seconds)
        applied_rules.append("VELOCITY_FLOOD_CHECK")
        if user_tx_count_last_minute >= 5:
            violations.append(f"High-frequency velocity flood detected ({user_tx_count_last_minute} tx/min)")

        is_blocked = len(violations) > 0
        return GuardrailResult(
            is_blocked=is_blocked,
            violations=violations,
            applied_rules=applied_rules
        )
