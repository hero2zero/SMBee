# SMBee
SMBee is a lightweight Python tool for detecting and analyzing SMB services on network hosts
# SMBee

SMBee is a lightweight Python tool for detecting and analyzing SMB services on network hosts.

## Features

- Scan for SMB services on ports 139 and 445
- Detect SMB protocol versions (SMB1, SMB2, SMB3)
- Export results in multiple formats (text, CSV, JSON)
- Customizable connection timeouts
- Debug mode for troubleshooting

## Requirements

- Python 3.x
- Standard library modules only (no external dependencies)

## Installation

Simply download the SMBee.py script:

```bash
git clone https://github.com/hero2zero/SMBee.git
cd SMBee
```

## Usage

```bash
python SMBee.py [hosts] [options]
```

### Basic Examples

```bash
# Basic scan of a single host
python SMBee.py 192.168.1.1

# Scan with SMB version detection
python SMBee.py 192.168.1.1 --detect-version

# Scan multiple hosts
python SMBee.py 192.168.1.1 192.168.1.2 192.168.1.3
```

### Advanced Options

```bash
# Scan a specific port with custom timeout
python SMBee.py 192.168.1.1 -p 445 -t 5

# Export results to JSON
python SMBee.py 192.168.1.1 --format json --output results.json

# Export results to CSV with version detection
python SMBee.py 192.168.1.1 --format csv --output results.csv --detect-version

# Debug version detection issues
python SMBee.py 192.168.1.1 --detect-version --debug
```

### Command Line Arguments

- `hosts`: One or more hostnames or IP addresses to scan
- `-p, --port`: Specific port to test (default: check both 139 and 445)
- `-t, --timeout`: Connection timeout in seconds (default: 3)
- `--detect-version`: Detect SMB protocol version
- `--format`: Output format (text, json, csv)
- `--output`: Output file for JSON or CSV formats
- `--examples`: Show usage examples
- `--progress`: Show progress during scanning
- `--no-ascii`: Disable ASCII art display
- `--debug`: Enable debug output for troubleshooting

## Output Example

```
    .--.            .--.
   ( ('\          // ) )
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

SMBee Detector - Scanning 1 host(s) for SMB and SMB version detection...
Testing 192.168.1.1 for SMB on ports 139 and 445...
SMB service detection results for 192.168.1.1:
  Port 139: not available
  Port 445: AVAILABLE
    SMB Version: 3
    Dialect: SMB 3.1.1
```

## License

[MIT License](LICENSE)

## Author
