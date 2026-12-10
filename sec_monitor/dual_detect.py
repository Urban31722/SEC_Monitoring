import pymysql
import re
import os
import time
import threading
from datetime import datetime

# DB 설정
DB_HOST = '192.168.10.118'
DB_USER = 'genius'
DB_PASS = 'genius'
DB_NAME = 'babodb'

# 모니터링할 로그 파일 경로
SECURE_LOG = '/var/log/secure'
CRON_LOG = '/var/log/cron'

def parse_secure_log(line):
    """기존 SSH, SU, SUDO 로그 파싱"""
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

def parse_cron_log(line):
    """새로 추가된 크론(스케줄러) 로그 파싱"""
    current_year = datetime.now().year
    data = {'raw_log': line.strip(), 'port': 0, 'ip_address': 'Local'}
    time_str = None

    # 누군가 crontab을 열어서 수정 시도를 할 때 감지 (백도어 방지)
    if "crontab" in line and ("BEGIN EDIT" in line or "REPLACE" in line):
        match = re.search(r'^([A-Z][a-z]{2}\s+\d+\s\d{2}:\d{2}:\d{2}).*crontab\[\d+\]:\s+\((.*?)\)\s+(.*?)\s+\((.*?)\)', line)
        if match:
            time_str, src_user, action, target_user = match.groups()
            data['service_type'] = 'cron_edit'
            data['status'] = '경고' 
            data['fail_reason'] = f"스케줄러 편집 감지 ({action})"
            data['username'] = f"{src_user}->{target_user}"

    # 시간 포맷 변환 및 리턴
    if 'status' in data and time_str:
        date_obj = datetime.strptime(f"{current_year} {time_str}", "%Y %b %d %H:%M:%S")
        data['access_time'] = date_obj.strftime("%Y-%m-%d %H:%M:%S")
        return data
        
    return None

def insert_to_db(data):
    """DB에 데이터 저장"""
    try:
        conn = pymysql.connect(
            host=DB_HOST,
            user=DB_USER,
            password=DB_PASS,
            db=DB_NAME,
            charset='utf8mb4'
        )
        cursor = conn.cursor()
        
        sql = """
            INSERT INTO connection_logs 
            (access_time, username, ip_address, service_type, port, status, fail_reason, raw_log) 
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """
        cursor.execute(sql, (
            data['access_time'], data['username'], data['ip_address'], 
            data['service_type'], data['port'], data['status'], 
            data['fail_reason'], data['raw_log']
        ))
        
        conn.commit()
        print(f"✅ DB INSERT 성공: [{data['service_type']} / {data['status']}] {data['username']} @ {data['ip_address']}")
        
    except Exception as e:
        print(f"❌ DB 저장 오류: {e}")
    finally:
        if 'conn' in locals() and conn.open:
            conn.close()

def monitor_file(file_path, parser_func, log_type):
    """지정된 파일을 실시간으로 읽고 파싱하는 함수 (독립 스레드)"""
    if not os.path.exists(file_path):
        print(f"❌ 파일을 찾을 수 없습니다: {file_path}")
        return

    print(f"👀 {log_type} 감시 스레드 시작됨 ({file_path})")
    
    try:
        with open(file_path, 'r') as file:
            file.seek(0, os.SEEK_END)
            
            while True:
                line = file.readline()
                if not line:
                    time.sleep(1)
                    continue
                
                parsed_data = parser_func(line)
                if parsed_data:
                    insert_to_db(parsed_data)
                    
    except PermissionError:
        print(f"❌ {file_path} 읽기 권한이 없습니다. 관리자 권한(sudo)으로 실행해 보세요.")

def main():
    print("🚀 다중 로그(Secure & Cron) 실시간 모니터링 시작... (종료하려면 Ctrl+C를 누르세요)")

    # 1. 스레드 생성 (Secure, Cron 각각)
    t1 = threading.Thread(target=monitor_file, args=(SECURE_LOG, parse_secure_log, "보안(Secure)"))
    t2 = threading.Thread(target=monitor_file, args=(CRON_LOG, parse_cron_log, "스케줄러(Cron)"))

    # 2. 데몬 스레드 설정 (메인 스레드 종료 시 같이 종료되도록)
    t1.daemon = True
    t2.daemon = True

    # 3. 스레드 시작
    t1.start()
    t2.start()

    # 4. 메인 스레드 무한 대기 (종료 방지)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n모니터링을 종료합니다.")

if __name__ == "__main__":
    main()