import pymysql
import re
import os
import time
import subprocess
from datetime import datetime

# DB 설정
DB_HOST = '192.168.10.118'
DB_USER = 'genius'
DB_PASS = 'genius'
DB_NAME = 'babodb'
LOG_FILE = '/var/log/secure'

WHITELIST_IPS = [
    '192.168.10.123',  # ADMIN PC (절대 차단되면 안 됨)
    '192.168.10.103',  # 웹 대시보드 서버
    '192.168.10.118',  # DB 서버
    '192.168.10.115',  # 동동컴퓨터
    '127.0.0.1',       # 로컬 루프백
    'Local'            # su, sudo 명령어 등 로컬 접근
]

def parse_log_line(line):
    current_year = datetime.now().year
    data = {'raw_log': line.strip(), 'port': 0}
    time_str = None
    
    # 1. SSH 접속 로그 파싱
    if "sshd" in line:
        data['service_type'] = 'sshd'
        data['port'] = 22
        
        if "Accepted password" in line:
            match = re.search(r'^([A-Z][a-z]{2}\s+\d+\s\d{2}:\d{2}:\d{2}).*Accepted.*?for\s+(.*?)\s+from\s+([0-9.]+)', line)
            if match:
                time_str, user, ip = match.groups()
                data['status'] = '성공'
                data['fail_reason'] = None
                data['username'] = user
                data['ip_address'] = ip
                
        elif "Failed password" in line:
            match = re.search(r'^([A-Z][a-z]{2}\s+\d+\s\d{2}:\d{2}:\d{2}).*Failed.*?for\s+(.*?)\s+from\s+([0-9.]+)', line)
            if match:
                time_str, user, ip = match.groups()
                data['status'] = '실패'
                data['fail_reason'] = '잘못된 비밀번호'
                data['username'] = user
                data['ip_address'] = ip
                
        elif "Invalid user" in line:
            match = re.search(r'^([A-Z][a-z]{2}\s+\d+\s\d{2}:\d{2}:\d{2}).*Invalid user\s+(.*?)\s+from\s+([0-9.]+)', line)
            if match:
                time_str, user, ip = match.groups()
                data['status'] = '실패'
                data['fail_reason'] = '존재하지 않는 계정'
                data['username'] = user
                data['ip_address'] = ip

    # 2. SU (계정 전환) 로그 파싱
    elif "su:" in line or "su[" in line:
        data['service_type'] = 'su'
        data['ip_address'] = 'Local'
        
        if "session opened for user" in line:
            match = re.search(r'^([A-Z][a-z]{2}\s+\d+\s\d{2}:\d{2}:\d{2}).*session opened for user (.*?) by (.*?)\(', line)
            if match:
                time_str, target_user, src_user = match.groups()
                data['status'] = '성공'
                data['fail_reason'] = None
                data['username'] = f"{src_user}->{target_user}"
                
        elif "authentication failure" in line:
            match = re.search(r'^([A-Z][a-z]{2}\s+\d+\s\d{2}:\d{2}:\d{2}).*ruser=(.*?)\s+.*user=(.*?)$', line)
            if match:
                time_str, src_user, target_user = match.groups()
                data['status'] = '실패'
                data['fail_reason'] = '인증 실패'
                data['username'] = f"{src_user}->{target_user}"

    # 3. SUDO (관리자 권한 실행) 로그 파싱
    elif "sudo:" in line or "sudo[" in line:
        data['service_type'] = 'sudo'
        data['ip_address'] = 'Local'
        
        if "COMMAND=" in line and "authentication failure" not in line:
            match = re.search(r'^([A-Z][a-z]{2}\s+\d+\s\d{2}:\d{2}:\d{2}).*sudo:\s+(.*?)\s+:.*USER=(.*?)\s+;.*COMMAND=(.*)', line)
            if match:
                time_str, src_user, target_user, cmd = match.groups()
                data['status'] = '성공'
                data['fail_reason'] = None
                # 명령어 내용도 원하면 볼 수 있도록 아이디 뒤에 짧게 추가
                data['username'] = f"{src_user}->{target_user}" 
                
        elif "authentication failure" in line:
            match = re.search(r'^([A-Z][a-z]{2}\s+\d+\s\d{2}:\d{2}:\d{2}).*ruser=(.*?)\s+.*user=(.*?)$', line)
            if match:
                time_str, src_user, target_user = match.groups()
                data['status'] = '실패'
                data['fail_reason'] = '인증 실패'
                data['username'] = src_user

    # 시간 포맷 변환 및 리턴
    if 'status' in data and time_str:
        date_obj = datetime.strptime(f"{current_year} {time_str}", "%Y %b %d %H:%M:%S")
        data['access_time'] = date_obj.strftime("%Y-%m-%d %H:%M:%S")
        return data
        
    return None

def block_ip(ip_address):
    """firewalld를 이용해 특정 IP를 차단하는 함수"""
    try:
        # 1. 방화벽 규칙 추가 (해당 IP의 모든 접근을 Drop)
        block_cmd = f"firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"{ip_address}\" drop' && firewall-cmd --reload"
        subprocess.run(block_cmd, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        print(f"🚫 [보안 조치] 방화벽 차단 완료: {ip_address} (5회 이상 실패)")
    except subprocess.CalledProcessError:
        print(f"❌ [오류] 방화벽 차단 실패: {ip_address} (권한 문제이거나 이미 차단된 IP일 수 있습니다.)")

def insert_to_db(data):
    try:
        conn = pymysql.connect(
            host=DB_HOST,
            user=DB_USER,
            password=DB_PASS,
            db=DB_NAME,
            charset='utf8mb4'
        )
        cursor = conn.cursor()
        
        # 1. 기본 접속 로그 저장 (방명록 작성)
        sql_log = """
            INSERT INTO connection_logs 
            (access_time, username, ip_address, service_type, port, status, fail_reason, raw_log) 
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """
        cursor.execute(sql_log, (
            data['access_time'], data['username'], data['ip_address'], 
            data['service_type'], data['port'], data['status'], 
            data['fail_reason'], data['raw_log']
        ))

        if data['ip_address'] in WHITELIST_IPS:
            # 화이트리스트에 있는 IP라면 여기서 함수 실행을 끝냅니다(return).
            print(f"🛡️ [화이트리스트 예외] {data['ip_address']}는 관리자/안전 IP이므로 위협 로직을 건너뜁니다.")
            conn.commit()
            return
        
        # 2. 접속 상태가 '실패'일 경우 위협 IP 장부 갱신 (UPSERT)
        if data['status'] == '성공':
            # 성공 시: 해당 IP의 누적 실패 횟수를 0으로 리셋
            sql_reset = "UPDATE threat_ips SET fail_count = 0 WHERE ip_address = %s"
            cursor.execute(sql_reset, (data['ip_address'],))
            
        elif data['status'] == '실패':
            # 실패 시: UPSERT로 실패 횟수 1 증가
            detect_reason = f"{data['service_type']} 로그인 실패 반복"
            sql_threat = """
                INSERT INTO threat_ips 
                (ip_address, fail_count, first_detected_at, last_detected_at, risk_level, detect_reason)
                VALUES (%s, 1, %s, %s, '주의', %s)
                ON DUPLICATE KEY UPDATE
                    fail_count = fail_count + 1,
                    last_detected_at = VALUES(last_detected_at),
                    risk_level = CASE 
                        WHEN fail_count >= 5 THEN '심각'
                        ELSE '주의'
                    END
            """
            cursor.execute(sql_threat, (
                data['ip_address'], data['access_time'], data['access_time'], detect_reason
            ))
            
            # DB에 반영한 후, 현재 실패 횟수가 몇 번인지 조회
            cursor.execute("SELECT fail_count FROM threat_ips WHERE ip_address = %s", (data['ip_address'],))
            result = cursor.fetchone()
            
            # 5번 이상 실패했다면 차단 함수 호출
            if result and result[0] >= 5:
                block_ip(data['ip_address'])

        conn.commit()
        print(f"✅ DB INSERT 완료: [{data['service_type']} / {data['status']}] {data['username']} @ {data['ip_address']}")
        
    except Exception as e:
        print(f"❌ DB 저장 오류: {e}")
        if 'conn' in locals() and conn.open:
            conn.rollback() 
    finally:
        if 'conn' in locals() and conn.open:
            conn.close()

def main():
    if not os.path.exists(LOG_FILE):
        print(f"파일을 찾을 수 없습니다: {LOG_FILE}")
        return

    print("🚀 실시간 로그 모니터링 시작... (종료하려면 Ctrl+C를 누르세요)")
    
    try:
        with open(LOG_FILE, 'r') as file:
            file.seek(0, os.SEEK_END)
            
            while True:
                line = file.readline()
                if not line:
                    time.sleep(1)
                    continue
                
                parsed_data = parse_log_line(line)
                if parsed_data:
                    insert_to_db(parsed_data)
                    
    except PermissionError:
        print("읽기 권한이 없습니다. 관리자 권한(sudo)으로 실행해 보세요.")
    except KeyboardInterrupt:
        print("\n모니터링을 종료합니다.")

if __name__ == "__main__":
    main()