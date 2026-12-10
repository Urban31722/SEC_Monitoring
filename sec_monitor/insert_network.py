from scapy.all import sniff, IP, TCP
from collections import defaultdict
import time
import threading
import json
import pymysql

# ==========================================
# 1. MariaDB 연결 정보 설정
# ==========================================
DB_HOST = '192.168.10.118'
DB_USER = 'genius'
DB_PASS = 'genius'
DB_NAME = 'babodb'

# ==========================================
# 2. 탐지 정책 (임계치) 설정
# ==========================================
# 포트 스캔 설정
PORT_SCAN_WINDOW = 10       # 10초 이내에
PORT_SCAN_THRESHOLD = 15    # 15개 이상의 서로 다른 포트 찌르면 탐지

# SYN 플러딩 설정
SYN_FLOOD_INTERVAL = 5      # 5초 단위로 묶어서 (배치 처리)
SYN_FLOOD_THRESHOLD = 3000   # 목적지당 SYN 패킷이 3000개 이상 쏟아지면 탐지

# ==========================================
# 3. 인메모리 데이터 저장소
# ==========================================
# 포트 스캔 추적용 (출발지 IP 기준)
scanned_ports = defaultdict(set)
last_packet_time = defaultdict(float)

# SYN 플러딩 추적용 (목적지 IP 기준)
syn_flood_counts = defaultdict(int)

# ==========================================
# 4. DB 저장 공통 함수
# ==========================================
def insert_alert_to_db(attack_type, severity, src_ip, dst_ip, details_dict):
    try:
        # 딕셔너리를 JSON 문자열로 변환
        details_json = json.dumps(details_dict)
        
        # DB 연결 (데이터를 넣을 때마다 연결하고 닫아서 안정성 확보)
        conn = pymysql.connect(
            host=DB_HOST, user=DB_USER, password=DB_PASS, database=DB_NAME, charset='utf8mb4'
        )
        cursor = conn.cursor()
        
        sql = """INSERT INTO security_alerts 
                 (attack_type, severity, src_ip, dst_ip, details) 
                 VALUES (%s, %s, %s, %s, %s)"""
        
        cursor.execute(sql, (attack_type, severity, src_ip, dst_ip, details_json))
        conn.commit()
        conn.close()
        
        print(f"[{attack_type}] DB 저장 완료 -> 피해자: {dst_ip}")
        
    except Exception as e:
        print(f"DB 저장 중 에러 발생: {e}")

# ==========================================
# 5. SYN 플러딩 주기적(Batch) 처리 스레드
# ==========================================
def flush_syn_flood_data():
    while True:
        time.sleep(SYN_FLOOD_INTERVAL)
        
        # 현재까지 쌓인 데이터를 복사하고 원본은 즉시 초기화
        current_counts = dict(syn_flood_counts)
        syn_flood_counts.clear()
        
        # 복사된 데이터를 분석
        for dst_ip, count in current_counts.items():
            if count >= SYN_FLOOD_THRESHOLD:
                details = {
                    "packet_count": count,
                    "duration_seconds": SYN_FLOOD_INTERVAL
                }
                # DB 저장 호출
                insert_alert_to_db("SYN_FLOOD", "HIGH", "Multiple (Spoofed)", dst_ip, details)

# ==========================================
# 6. 실시간 패킷 분석 콜백 (Scapy)
# ==========================================
def analyze_packet(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        dst_port = packet[TCP].dport
        tcp_flags = packet[TCP].flags

        # 오직 SYN(S) 패킷만 감시
        if tcp_flags == 'S':
            
            # --- [1] SYN 플러딩 로직 (목적지 기준 카운트 증가) ---
            syn_flood_counts[dst_ip] += 1
            
            # --- [2] 포트 스캔 로직 (출발지 기준 포트 추적) ---
            current_time = time.time()
            
            if current_time - last_packet_time[src_ip] > PORT_SCAN_WINDOW:
                scanned_ports[src_ip].clear()
                
            scanned_ports[src_ip].add(dst_port)
            last_packet_time[src_ip] = current_time
            
            # 딱 임계치에 도달하는 순간에만 DB에 1회 저장 (도배 방지)
            if len(scanned_ports[src_ip]) == PORT_SCAN_THRESHOLD:
                details = {
                    "total_ports_scanned": PORT_SCAN_THRESHOLD,
                    "scanned_ports": list(scanned_ports[src_ip]) # set은 JSON 직렬화가 안 되므로 list로 변환
                }
                insert_alert_to_db("PORT_SCAN", "MEDIUM", src_ip, dst_ip, details)

# ==========================================
# 7. 메인 실행부
# ==========================================
if __name__ == "__main__":
    print("🚀 네트워크 보안 위협(SYN_FLOOD, PORT_SCAN) 탐지 시스템을 시작합니다...")
    
    # SYN 플러딩 배치 처리를 위한 백그라운드 스레드 시작 (데몬 스레드로 설정하여 메인 종료 시 함께 종료)
    flusher_thread = threading.Thread(target=flush_syn_flood_data, daemon=True)
    flusher_thread.start()
    
    # 패킷 스니핑 시작 (TCP 패킷만 필터링)
    sniff(filter="tcp", prn=analyze_packet, store=0)