from scapy.all import sniff
from core.parser import PacketParser

class SnifferEngine:
    def __init__(self, interface: str = None, bpf_filter: str = None, count: int = 0):
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.count = count

    def _packet_handler(self, packet):
        """Callback triggered for every captured packet."""
        extracted_data = PacketParser.parse(packet)
        if extracted_data:
            self.display_telemetry(extracted_data)

    def display_telemetry(self, data: dict):
        """Standardized, safe console output formatting."""
        src_port_display = data.get("src_port_name") or data.get("src_port", "")
        dst_port_display = data.get("dst_port_name") or data.get("dst_port", "")
        
        src_disp = f"{data['src']}:{src_port_display}" if src_port_display else data['src']
        dst_disp = f"{data['dst']}:{dst_port_display}" if dst_port_display else data['dst']

        print(f"[{data['proto']}] {src_disp} -> {dst_disp} | Size: {data['size']} bytes")
        
        if data.get("payload"):
            # Use repr() to safely print raw/binary bytes avoiding terminal escapes
            safe_payload = repr(data['payload'][:80])
            print(f"  └─ Payload Snippet: {safe_payload}")

    def run(self):
        msg = f"[*] Senior Sniffer Active on interface: {self.interface or 'ALL'}"
        if self.bpf_filter:
            msg += f" | Filter: '{self.bpf_filter}'"
        print(msg + "...")
        
        sniff(
            iface=self.interface, 
            filter=self.bpf_filter,
            prn=self._packet_handler, 
            store=0,
            count=self.count
            # Setting store=0 is crucial for memory management in continuous sniffing
        )