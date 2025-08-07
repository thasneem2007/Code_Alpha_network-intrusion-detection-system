from scapy.all import sniff, IP, TCP

# Suspicious port list — commonly used for attacks
suspicious_ports = [21, 23, 80, 443, 3389]  # FTP, Telnet, HTTP, HTTPS, RDP

def detect_packet(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        ip_layer = packet[IP]
        tcp_layer = packet[TCP]
        src = ip_layer.src
        dst = ip_layer.dst
        sport = tcp_layer.sport
        dport = tcp_layer.dport

        # Simple rule: alert on suspicious destination ports
        if dport in suspicious_ports:
            print(f"[ALERT] Suspicious traffic detected → Src: {src}, Dst: {dst}, Port: {dport}")

print("👀 Monitoring network traffic... Press Ctrl+C to stop.")
sniff(prn=detect_packet, store=0)
