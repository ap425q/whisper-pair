"""
Fast Pair CVE-2025-36911 Vulnerability Tester
Tests devices for the Key-Based Pairing vulnerability.
"""

import asyncio
import logging
import os
import secrets
from typing import Optional, Callable

from bleak import BleakClient
from bleak.exc import BleakError

from models import (
    FastPairDevice,
    VulnerabilityStatus,
    FAST_PAIR_SERVICE_UUID,
    KEY_BASED_PAIRING_UUID,
)

logger = logging.getLogger(__name__)


# GATT status codes that indicate rejection (device is patched)
REJECTION_STATUSES = {
    0x03,  # Invalid PDU
    0x05,  # Insufficient Authentication
    0x06,  # Request Not Supported
    0x0E,  # Unlikely Error (Fast Pair rejection)
}


def build_test_kbp_request(target_address: str) -> bytes:
    """
    Build a minimal Key-Based Pairing request for vulnerability testing.
    
    The KBP request format:
    - Byte 0: Message type (0x00)
    - Byte 1: Flags (0x11 = initiate bonding + request response)
    - Bytes 2-7: Provider address (6 bytes)
    - Bytes 8-15: Random salt (8 bytes)
    
    For vulnerability testing, we don't need encryption - we just need
    to see if the device accepts or rejects the request.
    """
    # Parse target address
    addr_bytes = bytes.fromhex(target_address.replace(":", ""))
    
    # Build request
    request = bytearray(16)
    request[0] = 0x00  # Message type
    request[1] = 0x11  # Flags: initiate bonding + request response
    request[2:8] = addr_bytes  # Provider address
    request[8:16] = secrets.token_bytes(8)  # Random salt
    
    return bytes(request)


class VulnerabilityTester:
    """Tests Fast Pair devices for CVE-2025-36911 vulnerability."""
    
    def __init__(
        self,
        progress_callback: Optional[Callable[[str], None]] = None,
        timeout: float = 15.0
    ):
        self.progress_callback = progress_callback
        self.timeout = timeout
    
    def _report(self, message: str):
        """Report progress."""
        logger.info(f"Tester: {message}")
        if self.progress_callback:
            self.progress_callback(message)
    
    async def test_device(self, device: FastPairDevice) -> VulnerabilityStatus:
        """
        Test a device for CVE-2025-36911 vulnerability.
        
        The vulnerability allows attackers to bypass Key-Based Pairing
        authentication by writing unencrypted KBP requests.
        
        Returns:
            VULNERABLE: Device accepts unencrypted KBP requests
            PATCHED: Device rejects unencrypted KBP requests
            ERROR: Test encountered an error
        """
        device.status = VulnerabilityStatus.TESTING
        self._report(f"Testing {device.display_name} ({device.address})...")
        
        try:
            async with BleakClient(device.address, timeout=self.timeout) as client:
                if not client.is_connected:
                    self._report("Failed to connect")
                    device.status = VulnerabilityStatus.ERROR
                    return VulnerabilityStatus.ERROR
                
                self._report("Connected, discovering services...")
                
                # Find Fast Pair service
                fp_service = None
                kbp_char = None
                
                for service in client.services:
                    if FAST_PAIR_SERVICE_UUID.lower() in service.uuid.lower():
                        fp_service = service
                        break
                
                if not fp_service:
                    self._report("Fast Pair service not found")
                    device.status = VulnerabilityStatus.ERROR
                    return VulnerabilityStatus.ERROR
                
                # Find KBP characteristic
                for char in fp_service.characteristics:
                    if "1234" in char.uuid.lower():
                        kbp_char = char
                        break
                
                if not kbp_char:
                    self._report("KBP characteristic not found")
                    device.status = VulnerabilityStatus.ERROR
                    return VulnerabilityStatus.ERROR
                
                self._report("Found KBP characteristic, sending test request...")
                
                # Build and send test KBP request
                kbp_request = build_test_kbp_request(device.address)
                
                try:
                    await asyncio.wait_for(
                        client.write_gatt_char(kbp_char.uuid, kbp_request, response=True),
                        timeout=10.0
                    )
                    # Write succeeded = VULNERABLE
                    self._report("🔴 VULNERABLE! Device accepted unencrypted KBP request")
                    device.status = VulnerabilityStatus.VULNERABLE
                    return VulnerabilityStatus.VULNERABLE
                    
                except BleakError as e:
                    error_str = str(e).lower()
                    
                    # Check for rejection errors
                    if "not permitted" in error_str or "insufficient" in error_str:
                        self._report("🟢 PATCHED - Device rejected the request")
                        device.status = VulnerabilityStatus.PATCHED
                        return VulnerabilityStatus.PATCHED
                    
                    # Disconnect during write might mean processing (vulnerable)
                    if "disconnect" in error_str:
                        self._report("🔴 LIKELY VULNERABLE - Device disconnected while processing")
                        device.status = VulnerabilityStatus.VULNERABLE
                        return VulnerabilityStatus.VULNERABLE
                    
                    # Other errors
                    self._report(f"⚠️ Error: {e}")
                    device.status = VulnerabilityStatus.ERROR
                    return VulnerabilityStatus.ERROR
                    
                except asyncio.TimeoutError:
                    # Timeout might mean device is processing (vulnerable)
                    self._report("🔴 LIKELY VULNERABLE - Device timed out (possibly processing)")
                    device.status = VulnerabilityStatus.VULNERABLE
                    return VulnerabilityStatus.VULNERABLE
                    
        except Exception as e:
            self._report(f"⚠️ Test error: {e}")
            device.status = VulnerabilityStatus.ERROR
            return VulnerabilityStatus.ERROR


async def test_vulnerability(
    device: FastPairDevice,
    progress_callback: Optional[Callable[[str], None]] = None
) -> VulnerabilityStatus:
    """
    Convenience function to test a device for vulnerability.
    
    Args:
        device: The Fast Pair device to test
        progress_callback: Optional callback for progress updates
        
    Returns:
        Vulnerability status
    """
    tester = VulnerabilityTester(progress_callback=progress_callback)
    return await tester.test_device(device)
