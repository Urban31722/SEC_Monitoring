from scapy.all import sniff, IP, TCP
from collections import defaultdict
import time

scanned_ports = defaultdict(set)
last_packet_time = defaultdict(float)

# 탐지 기준 설정
TIME_WINDOW = 10  # 10초 이내에
PORT_THRESHOLD = 15  # 15개 이상의 서로 다른 포트에 접근하면 스캔으로 간주

def detect_port_scan(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        src_ip = packet[IP].src
        dst_port = packet[TCP].dport
        tcp_flags = packet[TCP].flags

        # SYN(S) 패킷만 추적
        if tcp_flags == 'S':
            current_time = time.time()
            
            # 시간 초기화 로직
            if current_time - last_packet_time[src_ip] > TIME_WINDOW:
                scanned_ports[src_ip].clear()
            
            scanned_ports[src_ip].add(dst_port)
            last_packet_time[src_ip] = current_time

            unique_ports_count = len(scanned_ports[src_ip])
            
            # 🚨 불필요한 중간 출력(print) 삭제됨 🚨
            
            # 설정한 임계치(15개)에 도달하는 딱 그 순간에만 경고 출력!
            if unique_ports_count == PORT_THRESHOLD:
                print(f"\n[🚨 강력 경고 🚨] {src_ip}로부터 포트 스캔 공격이 의심됩니다!")
                print(f"사유: {TIME_WINDOW}초 내에 {PORT_THRESHOLD}개 이상의 서로 다른 포트 스캔\n")

print("포트 스캔 탐지를 시작합니다... (위험한 공격 발생 시에만 출력됩니다. 종료하려면 Ctrl+C)")

# TCP 패킷만 잡도록 필터링
sniff(filter="tcp", prn=detect_port_scan, store=0)