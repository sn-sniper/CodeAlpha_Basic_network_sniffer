from scapy.all import IP, TCP, UDP, Raw
from utils.constants import PROTOCOL_MAP, PORT_MAP

class PacketParser:
    @staticmethod
    def parse(packet) -> dict:
        if not packet.haslayer(IP):
            return {}
        ip_layer = packet[IP]
        data = {
            "src" : ip_layer.src,
            "dst" : ip_layer.dst,
            "proto": PROTOCOL_MAP.get(ip_layer.proto, f"OTHER({ip_layer.proto})"),
            "size" : len(packet),
            "payload": None
        }

        if packet.haslayer(TCP):
            data["src_port"] = packet[TCP].sport
            data["dst_port"] = packet[TCP].dport
        elif packet.haslayer(UDP):
            data["src_port"] = packet[UDP].sport
            data["dst_port"] = packet[UDP].dport
            
        if "src_port" in data:
            data["src_port_name"] = PORT_MAP.get(data["src_port"])
            data["dst_port_name"] = PORT_MAP.get(data["dst_port"])
        
        if packet.haslayer(Raw):
            try:
                # Store bytes safely instead of the raw scapy object
                data["payload"] = bytes(packet[Raw].load)
            except Exception:
                pass

        return data