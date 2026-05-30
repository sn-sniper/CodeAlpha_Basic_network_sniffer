import sys
import argparse
from core.engine import SnifferEngine

def main():
    parser = argparse.ArgumentParser(
        description="Advanced Network Sniffer", 
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("-i", "--interface", type=str, help="Network interface to sniff on (e.g., eth0, wlan0)")
    parser.add_argument("-f", "--filter", type=str, help="BPF filter for capture (e.g., 'tcp port 80')")
    parser.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (0 = infinite)")
    
    args = parser.parse_args()

    sniffer = SnifferEngine(
        interface=args.interface,
        bpf_filter=args.filter,
        count=args.count
    )
    
    try:
        sniffer.run()
    except KeyboardInterrupt:
        print("\n[!] Shutting down gracefully...")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Engine Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()