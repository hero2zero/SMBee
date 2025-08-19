#!/usr/bin/env python3
import socket
import argparse
import sys
import json
import csv
import time
import os
import struct
import binascii
from io import StringIO

# ASCII Art of a bumblebee
BUMBLEBEE_ASCII = r"""
    .--.            .--.
   ( ('\\          // ) )
    '. \        / .'
     '.':      :.'
      )|\      /|(
     / | '._..' | \
    / /|        |\ \
   ( ( |        | ) )
    \ \ \      / / /
     \ \ \    / / /
      \ \ \  / / /
       \ \ -- / /
        \  --  /
         \    /
          \  /
           \/
       SMBee Detector
"""

# SMB Protocol Constants
SMB1_NEGOTIATE = (
    b'\x00\x00\x00\x54'  # NetBIOS Session Service
    b'\xff\x53\x4d\x42'  # SMB Header: Server Component: SMB
    b'\x72'              # SMB Command: Negotiate Protocol
    b'\x00\x00\x00\x00'  # NT Status: STATUS_SUCCESS
    b'\x18'              # Flags: (0x18) Canonicalized Pathnames, Case Sensitivity
    b'\x01\x28'          # Flags2: (0x2801) Unicode, Error Code Type, Execute-only Reads
    b'\x00\x00'          # Process ID High
    b'\x00\x00\x00\x00\x00\x00\x00\x00'  # Signature
    b'\x00\x00'          # Reserved
    b'\xff\xff'          # Tree ID
    b'\x00\x00'          # Process ID
    b'\x00\x00'          # User ID
    b'\x00\x00'          # Multiplex ID
    b'\x00'              # Word Count
    b'\x31\x00'          # Byte Count: 49
    b'\x02'              # Format: Dialect
    b'\x4c\x41\x4e\x4d\x41\x4e\x31\x2e\x30\x00'  # LANMAN1.0
    b'\x02'              # Format: Dialect
    b'\x4c\x4d\x31\x2e\x32\x58\x30\x30\x32\x00'  # LM1.2X002
    b'\x02'              # Format: Dialect
    b'\x4e\x54\x20\x4c\x41\x4e\x4d\x41\x4e\x20\x31\x2e\x30\x00'  # NT LANMAN 1.0
    b'\x02'              # Format: Dialect
    b'\x4e\x54\x20\x4c\x4d\x20\x30\x2e\x31\x32\x00'  # NT LM 0.12
)

# SMB2 Negotiate Protocol Request
SMB2_NEGOTIATE = (
    b'\x00\x00\x00\x9e'  # NetBIOS Session Service
    b'\xfe\x53\x4d\x42'  # ProtocolId: SMB2
    b'\x40\x00'          # StructureSize: 64
    b'\x00\x00'          # CreditCharge: 0
    b'\x00\x00\x00\x00'  # ChannelSequence/Reserved: 0
    b'\x00\x00'          # Command: NEGOTIATE
    b'\x00\x00'          # Credits: 0
    b'\x00\x00\x00\x00'  # Flags: 0x00000000
    b'\x00\x00\x00\x00'  # NextCommand: 0
    b'\x01\x00\x00\x00\x00\x00\x00\x00'  # MessageId: 1
    b'\x00\x00\x00\x00\x00\x00\x00\x00'  # Reserved: 0
    b'\xff\xfe\x00\x00'  # TreeId: 0
    b'\x00\x00\x00\x00\x00\x00\x00\x00'  # SessionId: 0
    b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'  # Signature: 0
    b'\x24\x00'          # StructureSize: 36
    b'\x05\x00'          # DialectCount: 5
    b'\x01'              # SecurityMode: 0x01
    b'\x00'              # Reserved: 0
    b'\x7f\x00\x00\x00'  # Capabilities: 0x0000007f
    b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10'  # ClientGuid
    b'\x78\x00\x00\x00'  # NegotiateContextOffset: 0x00000078
    b'\x02\x00'          # NegotiateContextCount: 2
    b'\x00\x00'          # Reserved2: 0
    b'\x02\x02'          # Dialect 0x0202: SMB 2.0.2
    b'\x10\x02'          # Dialect 0x0210: SMB 2.1
    b'\x22\x02'          # Dialect 0x0222: SMB 2.2
    b'\x24\x02'          # Dialect 0x0224: SMB 2.2.1
    b'\x00\x03'          # Dialect 0x0300: SMB 3.0
    b'\x01\x00'          # ContextType: 1 (SMB2_PREAUTH_INTEGRITY_CAPABILITIES)
    b'\x26\x00'          # DataLength: 38
    b'\x00\x00\x00\x00'  # Reserved: 0
    b'\x01\x00'          # HashAlgorithmCount: 1
    b'\x20\x00'          # SaltLength: 32
    b'\x01\x00'          # HashAlgorithm: SHA-512
    b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'  # Salt
    b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'  # Salt
    b'\x03\x00'          # ContextType: 3 (SMB2_COMPRESSION_CAPABILITIES)
    b'\x0e\x00'          # DataLength: 14
    b'\x00\x00\x00\x00'  # Reserved: 0
    b'\x02\x00'          # CompressionAlgorithmCount: 2
    b'\x01\x00\x00\x00'  # LZ77
    b'\x02\x00\x00\x00'  # LZ77+Huffman
)

def test_smb(host, port=445, timeout=3):
    """
    Test if a remote host has SMB service running on the specified port.
    
    Args:
        host (str): The hostname or IP address to test
        port (int): The port to test, default is 445 for direct SMB
        timeout (int): Connection timeout in seconds
        
    Returns:
        bool: True if SMB appears to be available, False otherwise
    """
    try:
        # Create a TCP socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        
        # Try to connect to the remote host on the SMB port
        result = sock.connect_ex((host, port))
        
        # Close the socket
        sock.close()
        
        # If result is 0, the port is open
        return result == 0
    
    except socket.gaierror:
        print(f"Error: Hostname {host} could not be resolved")
        return False
    except socket.error as e:
        print(f"Error: {e}")
        return False

def detect_smb_version(host, port=445, timeout=3, debug=False):
    """
    Detect SMB version of a remote host.
    
    Args:
        host (str): The hostname or IP address to test
        port (int): The port to test, default is 445 for direct SMB
        timeout (int): Connection timeout in seconds
        debug (bool): Whether to print debug information
        
    Returns:
        dict: Dictionary with version information or None if detection failed
              The dictionary can contain a 'status' field with the following values:
              - 'detected': Successfully detected the SMB version
              - 'timeout': Connection was established but SMB protocol negotiation timed out
              - 'filtered': Port is open but appears to be filtered or firewalled
              - 'error': An error occurred during detection
    """
    sock = None
    try:
        # Create a TCP socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        
        # Try to connect to the remote host on the SMB port
        if debug:
            print(f"[DEBUG] Connecting to {host}:{port}")
            
        conn_result = sock.connect_ex((host, port))
        if conn_result != 0:
            if debug:
                print(f"[DEBUG] Connection failed: error code {conn_result}")
            if sock:
                sock.close()
            return None
        
        if debug:
            print(f"[DEBUG] Connected to {host}:{port}, sending SMB2 negotiate")
            
        # Try SMB2/3 protocol negotiation first
        try:
            sock.sendall(SMB2_NEGOTIATE)
            data = sock.recv(4096)
            
            if debug and data:
                print(f"[DEBUG] Received {len(data)} bytes")
                print(f"[DEBUG] First 16 bytes: {data[:16].hex()}")
            
            # Check if we got a valid SMB2/3 response
            if len(data) > 8 and data[4:8] == b'\xfe\x53\x4d\x42':  # SMB2 signature
                if debug:
                    print(f"[DEBUG] SMB2 signature detected")
                # Parse SMB2 response
                if len(data) >= 72:  # Ensure we have enough data to parse
                    dialect = struct.unpack("<H", data[70:72])[0]
                    if debug:
                        print(f"[DEBUG] SMB dialect: 0x{dialect:04x}")
                        
                    versions = {
                        0x0202: "SMB 2.0.2",
                        0x0210: "SMB 2.1",
                        0x0222: "SMB 2.2",
                        0x0224: "SMB 2.2.1",
                        0x0300: "SMB 3.0.0",
                        0x0302: "SMB 3.0.2",
                        0x0311: "SMB 3.1.1"
                    }
                    
                    version = versions.get(dialect, f"SMB 2/3 (0x{dialect:04x})")
                    if sock:
                        sock.close()
                        sock = None
                    
                    return {
                        "protocol": "SMB",
                        "major_version": 2 if dialect < 0x0300 else 3,
                        "dialect": version,
                        "dialect_hex": f"0x{dialect:04x}"
                    }
        except socket.error as e:
            if debug:
                print(f"[DEBUG] Error during SMB2 negotiation: {e}")
        
        # If SMB2 failed, try SMB1
        if sock:
            sock.close()
            sock = None
            
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        
        if debug:
            print(f"[DEBUG] Reconnecting for SMB1 test")
            
        if sock.connect_ex((host, port)) != 0:
            if debug:
                print(f"[DEBUG] Reconnection failed")
            if sock:
                sock.close()
                sock = None
            return None
        
        if debug:
            print(f"[DEBUG] Sending SMB1 negotiate")
            
        try:    
            sock.sendall(SMB1_NEGOTIATE)
            data = sock.recv(4096)
            
            if debug and data:
                print(f"[DEBUG] Received {len(data)} bytes")
                print(f"[DEBUG] First 16 bytes: {data[:16].hex()}")
            
            # Check if we got a valid SMB1 response
            if len(data) > 8 and data[4:8] == b'\xff\x53\x4d\x42':  # SMB1 signature
                if debug:
                    print(f"[DEBUG] SMB1 signature detected")
                    
                if sock:
                    sock.close()
                    sock = None
                    
                return {
                    "protocol": "SMB",
                    "major_version": 1,
                    "dialect": "SMB 1.0",
                    "dialect_hex": "0x0100"
                }
        except socket.error as e:
            if debug:
                print(f"[DEBUG] Error during SMB1 negotiation: {e}")
            
        if sock:
            sock.close()
            sock = None
            
        # If we got here, we couldn't determine the version but service is likely SMB
        return {
            "protocol": "SMB",
            "major_version": "Unknown",
            "dialect": "Unknown",
            "dialect_hex": "Unknown",
            "status": "filtered",
            "message": "Port is open but no SMB protocol response received. The service may be firewalled or filtered."
        }
            
    except socket.error as e:
        if debug:
            print(f"[DEBUG] Socket error: {e}")
        if sock:
            sock.close()
            sock = None
        return {
            "protocol": "SMB", 
            "major_version": "Unknown",
            "dialect": "Unknown",
            "dialect_hex": "Unknown",
            "status": "error",
            "message": f"Error during detection: {str(e)}"
        }
    finally:
        if sock:
            sock.close()

def test_both_smb_ports_with_version(host, timeout=3, show_progress=False, detect_version=False, debug=False):
    """
    Test if a remote host has SMB service running on either port 445 (direct) or 139 (NetBIOS)
    and optionally detect the SMB version.
    
    Args:
        host (str): The hostname or IP address to test
        timeout (int): Connection timeout in seconds
        show_progress (bool): Whether to show a progress indicator
        detect_version (bool): Whether to detect SMB version
        
    Returns:
        dict: Dictionary with port numbers as keys and results as values
    """
    results = {}
    for i, port in enumerate([139, 445]):
        if show_progress:
            progress = "." * (i + 1)
            print(f"\rTesting {host} {progress}", end="")
            sys.stdout.flush()
            
        is_available = test_smb(host, port, timeout)
        
        # Only detect version if port is open and version detection is enabled
        version_info = None
        if is_available and detect_version:
            if show_progress:
                print(f"\rDetecting SMB version on {host}:{port}...", end="")
                sys.stdout.flush()
            version_info = detect_smb_version(host, port, timeout, debug)
        
        results[port] = {
            "available": is_available,
            "version": version_info
        }
    
    if show_progress:
        print()  # New line after progress indicator
        
    return results

def export_results(results, hosts, format_type, output_file=None, detect_version=False):
    """
    Export results in the specified format (CSV or JSON).
    
    Args:
        results (dict): Dictionary with hosts as keys and port results as values
        hosts (list): List of hosts that were tested
        format_type (str): Format type ('csv' or 'json')
        output_file (str, optional): File to write results to
        detect_version (bool): Whether version detection was enabled
        
    Returns:
        str: Formatted output as a string if no output file is specified
    """
    if format_type == 'json':
        output = json.dumps(results, indent=4)
        if output_file:
            with open(output_file, 'w') as f:
                f.write(output)
            return f"Results written to {output_file}"
        return output
        
    elif format_type == 'csv':
        output = StringIO()
        writer = csv.writer(output)
        
        # Write header
        if detect_version:
            writer.writerow(['Host', 'Port', 'Available', 'SMB Version', 'Dialect'])
        else:
            writer.writerow(['Host', 'Port', 'Available'])
        
        # Write data
        for host in hosts:
            for port, info in results[host].items():
                if detect_version:
                    available = info["available"]
                    if available and info["version"]:
                        version = info["version"]["major_version"]
                        dialect = info["version"]["dialect"]
                    else:
                        version = "N/A"
                        dialect = "N/A"
                    writer.writerow([host, port, "Yes" if available else "No", version, dialect])
                else:
                    writer.writerow([host, port, "Yes" if info["available"] else "No"])
                
        if output_file:
            with open(output_file, 'w') as f:
                f.write(output.getvalue())
            return f"Results written to {output_file}"
            
        return output.getvalue()
    
    return "Invalid format type"

def print_examples():
    """Print usage examples for the tool."""
    examples = """
Examples:
    # Basic scan of a single host
    python SMBee.py 192.168.1.1
    
    # Scan with SMB version detection
    python SMBee.py 192.168.1.1 --detect-version
    
    # Scan a specific port with custom timeout
    python SMBee.py 192.168.1.1 -p 445 -t 5
    
    # Export results to JSON
    python SMBee.py 192.168.1.1 --format json --output results.json
    
    # Export results to CSV with version detection
    python SMBee.py 192.168.1.1 --format csv --output results.csv --detect-version
    
    # Scan multiple hosts
    python SMBee.py 192.168.1.1 192.168.1.2 192.168.1.3
    
    # Debug version detection issues
    python SMBee.py 192.168.1.1 --detect-version --debug
    """
    print(examples)

def main():
    # Set up command-line arguments
    parser = argparse.ArgumentParser(
        description='Test remote hosts for SMB service and detect SMB version',
        epilog='Run with --examples to see usage examples'
    )
    parser.add_argument('hosts', nargs='+', help='Hostname(s) or IP address(es) to test')
    parser.add_argument('-p', '--port', type=int, help='Specific port to test (default: check both 139 and 445)')
    parser.add_argument('-t', '--timeout', type=int, default=3, help='Connection timeout in seconds (default: 3)')
    parser.add_argument('--detect-version', action='store_true', help='Detect SMB protocol version')
    parser.add_argument('--format', choices=['text', 'json', 'csv'], default='text', help='Output format (default: text)')
    parser.add_argument('--output', help='Output file for JSON or CSV formats')
    parser.add_argument('--examples', action='store_true', help='Show usage examples')
    parser.add_argument('--progress', action='store_true', help='Show progress during scanning')
    parser.add_argument('--no-ascii', action='store_true', help='Disable ASCII art display')
    parser.add_argument('--debug', action='store_true', help='Enable debug output for troubleshooting')
    
    args = parser.parse_args()
    
    if args.examples:
        print_examples()
        return 0
        
    # Show ASCII art unless disabled
    if not args.no_ascii:
        print(BUMBLEBEE_ASCII)
    
    # Display header
    if args.format == 'text':
        scan_type = "and SMB version detection " if args.detect_version else ""
        print(f"SMBee Detector - Scanning {len(args.hosts)} host(s) for SMB {scan_type}...")
        
    all_results = {}
    available_found = False
    
    for host in args.hosts:
        if args.port:
            # Test specific port if provided
            if args.format == 'text' and args.progress:
                print(f"Testing {host} for SMB on port {args.port}...")
                
            is_available = test_smb(host, args.port, args.timeout)
            
            # Get version info if required
            version_info = None
            if is_available and args.detect_version:
                if args.format == 'text' and args.progress:
                    print(f"Detecting SMB version on {host}:{args.port}...")
                version_info = detect_smb_version(host, args.port, args.timeout, args.debug)
                
            all_results[host] = {
                args.port: {
                    "available": is_available,
                    "version": version_info
                }
            }
            
            if is_available:
                available_found = True
                if args.format == 'text':
                    print(f"SMB service appears to be available on {host}:{args.port}")
                    if args.detect_version and version_info:
                        if version_info.get('status') in ['filtered', 'error']:
                            print(f"  SMB Version: Unknown (Detection failed)")
                            print(f"  Note: {version_info.get('message', 'Detection failed')}")
                            if version_info.get('status') == 'filtered' and args.timeout < 10:
                                print(f"  Tip: Try increasing timeout with -t 10")
                        else:
                            print(f"  SMB Version: {version_info['major_version']}")
                            print(f"  Dialect: {version_info['dialect']}")
            else:
                if args.format == 'text':
                    print(f"SMB service does not appear to be available on {host}:{args.port}")
                    
        else:
            # Test both SMB ports
            if args.format == 'text' and not args.progress:
                print(f"Testing {host} for SMB on ports 139 and 445...")
                
            results = test_both_smb_ports_with_version(host, args.timeout, args.progress, args.detect_version, args.debug)
            all_results[host] = results
            
            if any(info["available"] for port, info in results.items()):
                available_found = True
                if args.format == 'text':
                    print(f"SMB service detection results for {host}:")
                    for port, info in results.items():
                        status = "AVAILABLE" if info["available"] else "not available"
                        print(f"  Port {port}: {status}")
                        
                        if args.detect_version and info["available"] and info["version"]:
                            if info['version'].get('status') in ['filtered', 'error']:
                                print(f"    SMB Version: Unknown (Detection failed)")
                                print(f"    Note: {info['version'].get('message', 'Detection failed')}")
                                if info['version'].get('status') == 'filtered' and args.timeout < 10:
                                    print(f"    Tip: Try increasing timeout with -t 10")
                            else:
                                print(f"    SMB Version: {info['version']['major_version']}")
                                print(f"    Dialect: {info['version']['dialect']}")
            else:
                if args.format == 'text':
                    print(f"SMB service does not appear to be available on {host} (ports 139 and 445)")
    
    # Export results if format is specified
    if args.format in ['json', 'csv']:
        output = export_results(all_results, args.hosts, args.format, args.output, args.detect_version)
        if not args.output:
            print(output)
    
    return 0 if available_found else 1

if __name__ == "__main__":
    sys.exit(main())