from scapy.all import sniff, IP, ICMP

def analyze_icmp(packet):
    # IP와 ICMP 계층이 포함된 패킷인지 확인
    if packet.haslayer(IP) and packet.haslayer(ICMP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        icmp_type = packet[ICMP].type
        
        # ICMP Type 8은 Ping 요청(Echo Request)
        if icmp_type == 8:
            print(f"[탐지] Ping 요청 들어옴: 출발지 {src_ip} -> 내 서버 {dst_ip}")
        # ICMP Type 0은 Ping 응답(Echo Reply)
        elif icmp_type == 0:
            print(f"[탐지] Ping 응답 나감: 내 서버 {src_ip} -> 목적지 {dst_ip}")

# 인터페이스를 ens160으로 지정하고 icmp 트래픽만 필터링
print("Ping 트래픽 모니터링을 시작합니다... (종료: Ctrl+C)")
sniff(iface="ens160", filter="icmp", prn=analyze_icmp, store=0)