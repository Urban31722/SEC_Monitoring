from scapy.all import sniff, IP, TCP

def packet_callback(packet):
    # 패킷에 IP와 TCP 계층이 모두 있는지 확인
    if packet.haslayer(IP) and packet.haslayer(TCP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        dst_port = packet[TCP].dport
        tcp_flags = packet[TCP].flags
        print(f"[플래그: {tcp_flags}] {src_ip}  --->  {dst_ip}:{dst_port}")

print("네트워크 패킷 캡처를 시작합니다... (종료하려면 Ctrl+C)")

# BPF(Berkeley Packet Filter) 문법을 사용해 원하는 패킷만 필터링
# 현재 공격 타겟인 192.168.10.124의 80번 포트로 가는 패킷만 잡도록 설정
sniff(filter="dst host 192.168.10.122 and tcp dst port 80", 
      prn=packet_callback, 
      store=0) # store=0은 패킷을 메모리에 저장하지 않아 메모리 과부하를 막습니다.