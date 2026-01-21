"""
Fast Pair CVE-2025-36911 Vulnerability Scanner
Data models for Fast Pair device detection and testing.
"""

import struct
from dataclasses import dataclass
from enum import Enum
from typing import Optional, Dict, Any


# Fast Pair GATT UUIDs
FAST_PAIR_SERVICE_UUID = "0000fe2c-0000-1000-8000-00805f9b34fb"
MODEL_ID_UUID = "fe2c1233-8366-4814-8eb0-01de32100bea"
KEY_BASED_PAIRING_UUID = "fe2c1234-8366-4814-8eb0-01de32100bea"


class VulnerabilityStatus(Enum):
    """Vulnerability test result status."""
    NOT_TESTED = "not_tested"
    TESTING = "testing"
    VULNERABLE = "vulnerable"
    PATCHED = "patched"
    ERROR = "error"
    

@dataclass
class FastPairDevice:
    """Represents a discovered Fast Pair device."""
    address: str
    name: str
    model_id: Optional[str] = None
    rssi: int = 0
    is_pairing_mode: bool = False
    has_account_key_filter: bool = False
    status: VulnerabilityStatus = VulnerabilityStatus.NOT_TESTED
    raw_service_data: Optional[bytes] = None
    
    @property
    def display_name(self) -> str:
        """Get display name with model info."""
        if self.name:
            return self.name
        if self.model_id:
            return KNOWN_DEVICES.get(self.model_id, {}).get("name", f"FP-{self.model_id}")
        return f"Unknown ({self.address})"
    
    @property
    def status_icon(self) -> str:
        """Get status icon for display."""
        return {
            VulnerabilityStatus.NOT_TESTED: "⚪",
            VulnerabilityStatus.TESTING: "🔄",
            VulnerabilityStatus.VULNERABLE: "🔴",
            VulnerabilityStatus.PATCHED: "🟢",
            VulnerabilityStatus.ERROR: "⚠️",
        }.get(self.status, "❓")


# Known Fast Pair devices (Model ID -> Device Info)
KNOWN_DEVICES: Dict[str, Dict[str, Any]] = {
    "347C9F": {"name": "OnePlus Buds 3", "manufacturer": "OnePlus"},
    "9F7C34": {"name": "OnePlus Buds 3", "manufacturer": "OnePlus"},
    "006014": {"name": "OnePlus Buds Pro 2", "manufacturer": "OnePlus"},
    "0060E8": {"name": "OnePlus Buds 3", "manufacturer": "OnePlus"},
    "CD8256": {"name": "Pixel Buds Pro", "manufacturer": "Google"},
    "C14E59": {"name": "Pixel Buds A-Series", "manufacturer": "Google"},
    "00B727": {"name": "Samsung Galaxy Buds2 Pro", "manufacturer": "Samsung"},
    "00B7F9": {"name": "Samsung Galaxy Buds FE", "manufacturer": "Samsung"},
}


def parse_service_data(data: bytes) -> Dict[str, Any]:
    """Parse Fast Pair service data from advertisement."""
    result = {
        "is_pairing_mode": False,
        "model_id": None,
        "has_account_key_filter": False,
    }
    
    if not data or len(data) < 3:
        return result
    
    # Check for pairing mode (3-byte model ID)
    if len(data) == 3:
        result["is_pairing_mode"] = True
        result["model_id"] = data.hex().upper()
        return result
    
    # Extended format with account key filter
    if len(data) >= 4:
        # First byte is flags/length
        if data[0] in (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06):
            if len(data) > 3:
                result["model_id"] = data[1:4].hex().upper()
                result["has_account_key_filter"] = len(data) > 4
        else:
            # Direct model ID
            result["model_id"] = data[:3].hex().upper()
            result["is_pairing_mode"] = True
    
    return result
