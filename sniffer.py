from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP

def packet_callback(packet):
    # Check if the packet has an IP layer
    if IP in packet:
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        proto = packet[IP].proto
        
        # Determine protocol name
        protocol_map = {1: "ICMP", 6: "TCP", 17: "UDP"}
        protocol_name = protocol_map.get(proto, "Other")

        print(f"\n[+] New Packet: {ip_src} -> {ip_dst} | Protocol: {protocol_name}")

        # Display payload snippet if it exists
        if packet.haslayer(TCP) or packet.haslayer(UDP):
            payload = bytes(packet.payload)
            if payload:
                print(f"    Payload Snippet: {payload[:50].hex()}")

def main():
    print("--- CodeAlpha Network Sniffer Starting ---")
    print("Monitoring live traffic... (Press Ctrl+C to stop)")
    # 'sniff' will capture and pass each packet to 'packet_callback'
    sniff(prn=packet_callback, store=False)

if __name__ == "__main__":
    main()