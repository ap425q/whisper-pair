#!/usr/bin/env python3
"""
Fast Pair CVE-2025-36911 Vulnerability Scanner

A security research tool for detecting Fast Pair devices vulnerable to
the Key-Based Pairing bypass vulnerability (CVE-2025-36911).

Usage:
    python main.py scan                    # Scan for Fast Pair devices
    python main.py scan --mass-test        # Scan and test all found devices
    python main.py test <ADDRESS>          # Test a specific device
"""

import argparse
import asyncio
import logging
import sys
from typing import List

from models import FastPairDevice, VulnerabilityStatus, KNOWN_DEVICES
from scanner import scan_for_devices
from tester import VulnerabilityTester

# Terminal colors
class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    DIM = "\033[2m"


def print_banner():
    """Print tool banner."""
    print(f"""
{Colors.CYAN}╔══════════════════════════════════════════════════════════════╗
║{Colors.BOLD}           Fast Pair Vulnerability Scanner                    {Colors.RESET}{Colors.CYAN}║
║{Colors.DIM}              CVE-2025-36911 Detection Tool                    {Colors.RESET}{Colors.CYAN}║
╚══════════════════════════════════════════════════════════════╝{Colors.RESET}
{Colors.DIM}For security research and testing on your own devices only.{Colors.RESET}
""")


def print_device(device: FastPairDevice, index: int = 0):
    """Print device information."""
    # Status indicator
    status_colors = {
        VulnerabilityStatus.NOT_TESTED: Colors.DIM,
        VulnerabilityStatus.TESTING: Colors.YELLOW,
        VulnerabilityStatus.VULNERABLE: Colors.RED,
        VulnerabilityStatus.PATCHED: Colors.GREEN,
        VulnerabilityStatus.ERROR: Colors.YELLOW,
    }
    color = status_colors.get(device.status, Colors.WHITE)
    
    # RSSI bar
    rssi_normalized = min(4, max(0, (device.rssi + 100) // 10))
    rssi_bar = "█" * rssi_normalized + "░" * (4 - rssi_normalized)
    
    # Mode indicator
    mode = "[PAIRING]" if device.is_pairing_mode else "[NEARBY]" if device.has_account_key_filter else ""
    mode_color = Colors.GREEN if device.is_pairing_mode else Colors.DIM
    
    # Status text
    status_text = {
        VulnerabilityStatus.NOT_TESTED: "",
        VulnerabilityStatus.TESTING: "TESTING...",
        VulnerabilityStatus.VULNERABLE: "🔴 VULNERABLE",
        VulnerabilityStatus.PATCHED: "🟢 PATCHED",
        VulnerabilityStatus.ERROR: "⚠️ ERROR",
    }.get(device.status, "")
    
    print(f"{color}{rssi_bar} {device.address} - {device.display_name} {mode_color}{mode}{Colors.RESET}")
    
    if device.model_id:
        print(f"          {Colors.DIM}Model ID: {device.model_id}{Colors.RESET}")
    
    if status_text:
        print(f"          {color}{status_text}{Colors.RESET}")


def print_summary(devices: List[FastPairDevice]):
    """Print scan/test summary."""
    total = len(devices)
    vulnerable = sum(1 for d in devices if d.status == VulnerabilityStatus.VULNERABLE)
    patched = sum(1 for d in devices if d.status == VulnerabilityStatus.PATCHED)
    errors = sum(1 for d in devices if d.status == VulnerabilityStatus.ERROR)
    
    print(f"\n{Colors.CYAN}{'─' * 60}{Colors.RESET}")
    print(f"{Colors.BOLD}Summary:{Colors.RESET}")
    print(f"  Total devices: {total}")
    
    if vulnerable > 0:
        print(f"  {Colors.RED}Vulnerable: {vulnerable}{Colors.RESET}")
    if patched > 0:
        print(f"  {Colors.GREEN}Patched: {patched}{Colors.RESET}")
    if errors > 0:
        print(f"  {Colors.YELLOW}Errors: {errors}{Colors.RESET}")


async def cmd_scan(args):
    """Scan for Fast Pair devices."""
    print(f"\n{Colors.CYAN}Scanning for Fast Pair devices ({args.duration}s)...{Colors.RESET}")
    print(f"{Colors.DIM}{'─' * 60}{Colors.RESET}")
    
    discovered = []
    
    def on_device(device: FastPairDevice):
        discovered.append(device)
        print_device(device, len(discovered))
    
    devices = await scan_for_devices(
        duration=args.duration,
        callback=on_device if not args.quiet else None
    )
    
    if not devices:
        print(f"{Colors.YELLOW}No Fast Pair devices found.{Colors.RESET}")
        return
    
    # Mass test if requested
    if args.mass_test:
        print(f"\n{Colors.CYAN}{'─' * 60}{Colors.RESET}")
        print(f"{Colors.BOLD}Testing {len(devices)} device(s) for CVE-2025-36911...{Colors.RESET}")
        print()
        
        tester = VulnerabilityTester()
        
        for i, device in enumerate(devices, 1):
            print(f"\n{Colors.CYAN}[{i}/{len(devices)}] Testing {device.display_name}{Colors.RESET}")
            
            def progress(msg):
                print(f"  {Colors.DIM}{msg}{Colors.RESET}")
            
            tester.progress_callback = progress
            await tester.test_device(device)
            print_device(device)
            
            # Small delay between tests
            if i < len(devices):
                await asyncio.sleep(2.0)
    
    print_summary(devices)


async def cmd_test(args):
    """Test a specific device for vulnerability."""
    print(f"\n{Colors.CYAN}Testing device: {args.address}{Colors.RESET}")
    print(f"{Colors.DIM}{'─' * 60}{Colors.RESET}")
    
    # Create device object
    device = FastPairDevice(
        address=args.address,
        name="",
        model_id=None,
    )
    
    def progress(msg):
        print(f"  {Colors.DIM}{msg}{Colors.RESET}")
    
    tester = VulnerabilityTester(progress_callback=progress)
    status = await tester.test_device(device)
    
    print()
    if status == VulnerabilityStatus.VULNERABLE:
        print(f"{Colors.RED}{Colors.BOLD}╔══════════════════════════════════════════╗{Colors.RESET}")
        print(f"{Colors.RED}{Colors.BOLD}║      🔴 DEVICE IS VULNERABLE!            ║{Colors.RESET}")
        print(f"{Colors.RED}{Colors.BOLD}╚══════════════════════════════════════════╝{Colors.RESET}")
        print(f"\n{Colors.RED}This device is affected by CVE-2025-36911.{Colors.RESET}")
        print(f"{Colors.DIM}An attacker could bypass authentication and pair with this device.{Colors.RESET}")
    elif status == VulnerabilityStatus.PATCHED:
        print(f"{Colors.GREEN}{Colors.BOLD}╔══════════════════════════════════════════╗{Colors.RESET}")
        print(f"{Colors.GREEN}{Colors.BOLD}║        🟢 DEVICE IS PATCHED              ║{Colors.RESET}")
        print(f"{Colors.GREEN}{Colors.BOLD}╚══════════════════════════════════════════╝{Colors.RESET}")
        print(f"\n{Colors.GREEN}This device has mitigations for CVE-2025-36911.{Colors.RESET}")
    else:
        print(f"{Colors.YELLOW}⚠️ Test inconclusive - check manually.{Colors.RESET}")


def main():
    parser = argparse.ArgumentParser(
        description="Fast Pair CVE-2025-36911 Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s scan                   Scan for nearby Fast Pair devices
  %(prog)s scan --mass-test       Scan and test all devices for vulnerability
  %(prog)s scan -d 30             Scan for 30 seconds
  %(prog)s test AA:BB:CC:DD:EE:FF Test a specific device

For more information about CVE-2025-36911, see the README.
        """
    )
    
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose logging"
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Command to run")
    
    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Scan for Fast Pair devices")
    scan_parser.add_argument(
        "-d", "--duration",
        type=float,
        default=10.0,
        help="Scan duration in seconds (default: 10)"
    )
    scan_parser.add_argument(
        "-m", "--mass-test",
        action="store_true",
        help="Test all discovered devices for vulnerability"
    )
    scan_parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Quiet mode - only show results"
    )
    
    # Test command
    test_parser = subparsers.add_parser("test", help="Test a specific device")
    test_parser.add_argument(
        "address",
        help="Bluetooth address of the device to test"
    )
    
    args = parser.parse_args()
    
    # Configure logging
    if args.verbose:
        logging.basicConfig(
            level=logging.DEBUG,
            format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
        )
    else:
        logging.basicConfig(level=logging.WARNING)
    
    print_banner()
    
    if args.command == "scan":
        asyncio.run(cmd_scan(args))
    elif args.command == "test":
        asyncio.run(cmd_test(args))
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
