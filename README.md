# Network-Sniffer

A lightweight, extensible, and professional network packet sniffer built with Python and Scapy. Designed with a cybersecurity perspective, this tool captures, parses, and displays network traffic telemetry directly in your terminal.

## Features

- **Protocol Parsing**: Identifies and parses IPv4, TCP, UDP, and ICMP packets.
- **Port Resolution**: Automatically resolves common port numbers to their service names (e.g., `80` to `HTTP`, `443` to `HTTPS`).
- **BPF Filtering**: Supports native Berkeley Packet Filter (BPF) syntax to capture only the traffic you care about at the kernel level for maximum efficiency.
- **Defensive Payload Display**: Safely truncates and formats raw packet payloads, protecting your terminal from malicious escape sequences and keeping the output readable.
- **Graceful Execution**: Handles permission errors and keyboard interrupts cleanly without dumping stack traces.
- **Memory Efficient**: Uses zero-retention sniffing (`store=0`) ensuring the tool can run continuously without eating up system RAM.

## Prerequisites

- **Python 3.x**
- **Scapy** library (Install via `pip install scapy`)
- **Root/Administrator Privileges**: Required to bind to raw network sockets for packet capture.

## Installation

1. Clone or download the repository.
2. Ensure you have a virtual environment set up (optional but recommended):
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```
3. Install dependencies:
   ```bash
   pip install scapy
   ```

## Usage

Because capturing packets requires elevated privileges, you must run the script with `sudo` (on Linux/macOS) or as an Administrator on Windows.

### Basic Usage

To start sniffing on all available interfaces indefinitely:

```bash
sudo python3 main.py
```

### Advanced Usage (CLI Flags)

The sniffer supports several command-line arguments to tailor your capture:

- `-i`, `--interface`: Specify the network interface to listen on (e.g., `eth0`, `wlan0`, `lo`).
- `-f`, `--filter`: Apply a BPF filter (e.g., `"tcp port 80"` or `"icmp"`).
- `-c`, `--count`: Number of packets to capture before stopping (default is 0, which means infinite).

### Examples

Capture exactly 10 packets on interface `eth0`:

```bash
sudo python main.py -i eth0 -c 10
```

Capture only HTTP (port 80) traffic:

```bash
sudo python main.py -f "tcp port 80"
```

Capture 50 packets of DNS (port 53) traffic on interface `wlan0`:

```bash
sudo python main.py -i wlan0 -f "udp port 53" -c 50
```

## Example Output

```text
[*] Senior Sniffer Active on interface: eth0 | Filter: 'tcp port 80'...
[TCP] 192.168.1.100:54321 -> 93.184.216.34:HTTP | Size: 74 bytes
  └─ Payload Snippet: b'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n'
```
