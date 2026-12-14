from scapy.all import sniff, IP, TCP

def packet_callback(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        dst_port = packet[TCP].dport
        tcp_flags = packet[TCP].flags
        print(f"[플래그: {tcp_flags}] {src_ip}  --->  {dst_ip}:{dst_port}")

print("네트워크 패킷 캡처를 시작합니다... (종료하려면 Ctrl+C)")
sniff(filter="dst host 192.168.10.122 and tcp dst port 80", 
      prn=packet_callback, 
      store=0)
