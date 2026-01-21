"""
Fast Pair CVE-2025-36911 Vulnerability Scanner
BLE scanning and device discovery.
"""

import asyncio
import logging
from typing import List, Optional, Callable, Dict, Any

from bleak import BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData

from models import (
    FastPairDevice,
    VulnerabilityStatus,
    FAST_PAIR_SERVICE_UUID,
    KNOWN_DEVICES,
    parse_service_data,
)

logger = logging.getLogger(__name__)


class FastPairScanner:
    """BLE scanner for Fast Pair devices."""
    
    def __init__(self, callback: Optional[Callable[[FastPairDevice], None]] = None):
        self.callback = callback
        self.devices: Dict[str, FastPairDevice] = {}
        self._scanner: Optional[BleakScanner] = None
    
    def _detection_callback(self, device: BLEDevice, adv_data: AdvertisementData):
        """Handle device detection."""
        # Check for Fast Pair service data
        service_data = adv_data.service_data.get(FAST_PAIR_SERVICE_UUID)
        if not service_data:
            return
        
        # Parse service data
        parsed = parse_service_data(service_data)
        
        # Get or create device entry
        if device.address in self.devices:
            fp_device = self.devices[device.address]
            fp_device.rssi = adv_data.rssi or 0
            # Update name if we get a better one
            if adv_data.local_name and not fp_device.name:
                fp_device.name = adv_data.local_name
        else:
            # Create new device
            name = adv_data.local_name or ""
            model_id = parsed.get("model_id")
            
            # Try to get name from known devices
            if not name and model_id:
                known = KNOWN_DEVICES.get(model_id, {})
                name = known.get("name", "")
            
            fp_device = FastPairDevice(
                address=device.address,
                name=name,
                model_id=model_id,
                rssi=adv_data.rssi or 0,
                is_pairing_mode=parsed.get("is_pairing_mode", False),
                has_account_key_filter=parsed.get("has_account_key_filter", False),
                raw_service_data=service_data,
            )
            self.devices[device.address] = fp_device
            
            # Notify callback
            if self.callback:
                self.callback(fp_device)
    
    async def scan(self, duration: float = 10.0) -> List[FastPairDevice]:
        """
        Scan for Fast Pair devices.
        
        Args:
            duration: Scan duration in seconds
            
        Returns:
            List of discovered Fast Pair devices
        """
        self.devices.clear()
        
        self._scanner = BleakScanner(
            detection_callback=self._detection_callback,
            service_uuids=[FAST_PAIR_SERVICE_UUID],
        )
        
        try:
            await self._scanner.start()
            await asyncio.sleep(duration)
        finally:
            await self._scanner.stop()
        
        return list(self.devices.values())
    
    async def stop(self):
        """Stop scanning."""
        if self._scanner:
            await self._scanner.stop()


async def scan_for_devices(
    duration: float = 10.0,
    callback: Optional[Callable[[FastPairDevice], None]] = None
) -> List[FastPairDevice]:
    """
    Convenience function to scan for Fast Pair devices.
    
    Args:
        duration: Scan duration in seconds
        callback: Optional callback for device discovery
        
    Returns:
        List of discovered devices
    """
    scanner = FastPairScanner(callback=callback)
    return await scanner.scan(duration=duration)
