import datetime
from scapy.all import sniff, IP, TCP, UDP, conf

def analyze_packet(packet):
    """
    Processes and parses the structure of captured network packets.
    Extracts Layer 3 (IP) and Layer 4 (TCP/UDP) protocol headers and payloads.
    """
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # 1. Inspect the Internet Layer (IP Layer)
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto_code = ip_layer.proto
        
        # Determine Transport Layer Protocol & Ports
        protocol_name = "UNKNOWN"
        ports_info = ""
        
        if packet.haslayer(TCP):
            protocol_name = "TCP"
            ports_info = f" | Src Port: {packet[TCP].sport} -> Dst Port: {packet[TCP].dport}"
        elif packet.haslayer(UDP):
            protocol_name = "UDP"
            ports_info = f" | Src Port: {packet[UDP].sport} -> Dst Port: {packet[UDP].dport}"
        else:
            protocol_name = f"PROTOCOL-CODE: {proto_code}"

        # 2. Extract Raw Payload Data (Application Layer Content)
        payload_preview = "None"
        if packet.haslayer(TCP) or packet.haslayer(UDP):
            raw_payload = bytes(packet.lastlayer()) # Fetch the bottom layer containing raw data
            if raw_payload:
                # Clean the payload string to make it safe to display in the terminal
                payload_preview = ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw_payload[:60])
                if len(raw_payload) > 60:
                    payload_preview += "..."

        # 3. Output Structured Packet Telemetry to Terminal
        print(f"[{timestamp}] {protocol_name} Packet")
        print(f"    Route:   {src_ip} -> {dst_ip}{ports_info}")
        print(f"    Size:    {len(packet)} bytes")
        print(f"    Payload: {payload_preview}")
        print("-" * 65)

def main():
    print("=" * 65)
    print("         DECODELABS PACKET DISSECTOR ENGINE (TASK 1)         ")
    print("=" * 65)
    
    # Critical Windows Workaround: Forces Scapy to listen directly at Layer 3 sockets
    conf.L3socket = conf.L3socket6 
    
    print("[+] Initializing Layer 3 Socket Listener...")
    print("[+] Sniffer Status: ACTIVE (Monitoring Live Traffic Flows)")
    print("[!] Security Note: Ensure your terminal is running as Administrator.")
    print("[+] Press Ctrl+C to stop sniffing and generate your log export.\n")
    
    try:
        # Capture traffic continuously. store=0 drops processed packets from RAM instantly.
        sniff(prn=analyze_packet, store=0)
    except PermissionError:
        print("\n[X] CRITICAL ERROR: Access Denied. Please re-run your VS Code terminal as Administrator.")
    except KeyboardInterrupt:
        print("\n[-] Sniffer engine successfully terminated by network analyst.")

if __name__ == "__main__":
    main()