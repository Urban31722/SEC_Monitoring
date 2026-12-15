# SEC_Monitoring
#### 정보시스템 구축 Semi project
프로젝트 목표: 리눅스 메인 서버의 로그를 DB에 저장해서 WEB 대시보드에 보여줄 수 있는 로그감시 인프라를 구축한다. <br>
작업 기간: 1주

<hr>

| 팀원 | 담당 업무 | GitHub |
|:---:|:---|:---:|
| 김동현 (팀장) | 인프라 설계/기술문서/DB | [GitHub 바로가기](https://github.com/링크) |
| 김윤정 | 리눅스 서버 구축/로그 프로그램 제작/네트워크 설계 | [GitHub 바로가기](https://github.com/Urban31722) |
| 강병주 | 웹사이트 제작 | [GitHub 바로가기](https://github.com/bjorol4061-del) |

- 병렬 진행
1. 웹사이트 디자인
2. Database 테이블 설계
3. log수집 python code 테스트

- 순차 진행
1. Database에 임시 test data 삽입
2. Web 에서 test data 출력 가능한 지 확인
3. log수집 python code에서 database로 insert test
4. python code에서 insert한 데이터 Web에서 볼 수 있는지 확인

#### Database Table

![테이블 설계](images/tables.png) <br>

1. connection_logs table <br>
모든 사용자의 접속 기록을 관리하는 테이블

2. security_alerts table <br>
네트워크 공격 로그를 insert 하기 위한 테이블

3. threat_ips table <br>
악성 사용자의 접속 기록을 따로 관리하기 위한 테이블

<hr>

#### log program

제일 기초가 되는 코드. 순차적 테스트를 위해서 제일 처음 만든 코드이다. <br>
테스트 내용: / 디렉터리 안에 있는 파일을 출력할 수 있는지 테스트 <br>
file name: log.py
```
import os

# 로그 파일 경로
LOG_FILE = "/var/log/secure" 

def test_read_log():
    if not os.path.exists(LOG_FILE):
        print(f"파일을 찾을 수 없습니다: {LOG_FILE}")
        return

    try:
        with open(LOG_FILE, 'r') as file:
            lines = file.readlines()[-10:] # 테스트를 위해 파일의 마지막 10줄만 읽어오기
            for line in lines:
                print(line.strip())
                
    except PermissionError:
        print("읽기 권한이 없습니다. 터미널에서 관리자 권한(sudo)으로 실행해 보세요.")

if __name__ == "__main__":
    test_read_log()

```
<br><br>
log 파일을 기반으로 DB에 로그 내용을 파싱해서 넣을 수 있는지 테스트 하는 코드이다. <br>
file name: insert_log.py

```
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
```
<hr>
<br>

간단한 네트워크 공격 감지를 해서 프롬프트에 결과를 띄울 수 있는지 테스트 하는 코드이다. <br>
file name: port_scan.py <br>
```
TIME_WINDOW = 10  # 10초 이내에
PORT_THRESHOLD = 15  # 15개 이상의 서로 다른 포트에 접근하면 스캔으로 간주

#임계치 설정 부분
            if unique_ports_count == PORT_THRESHOLD:
                print(f"\n[🚨 강력 경고 🚨] {src_ip}로부터 포트 스캔 공격이 의심됩니다!")
                print(f"사유: {TIME_WINDOW}초 내에 {PORT_THRESHOLD}개 이상의 서로 다른 포트

```
결과 (kail linux 수행 명령: sudo nmap -sS 192.168.10.122) <br>
```
[root@LOG122 sec_monitor]# python3 port_scan
포트 스캔 탐지를 시작합니다... (위험한 공격 발생 시에만 출력됩니다. 종료하려면 Ctrl+C)

[🚨 강력 경고 🚨] 192.168.10.221로부터 포트 스캔 공격이 의심됩니다!
사유: 10초 내에 15개 이상의 서로 다른 포트 스캔
```

file name: syn_flooding.py <br>

```
from scapy.all import sniff, IP, TCP

def packet_callback(packet):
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
      store=0)
```
결과 (kail linux 수행명령: sudo hping3 -S -p 80 --flood --rand-source 192.168.10.122) <br>
```
[플래그: S] 70.111.186.176  --->  192.168.10.122:80
[플래그: S] 228.30.178.214  --->  192.168.10.122:80
[플래그: S] 3.141.141.77  --->  192.168.10.122:80
[플래그: S] 156.76.82.255  --->  192.168.10.122:80
[플래그: S] 217.182.219.22  --->  192.168.10.122:80
```

<hr>

완성된 파일을 백그라운드에 자동으로 실행시킬 수 있게 하기 위해 몇가지 절차가 필요하다. <br>
아래는 데몬으로 실행시키고 싶은 파일을 만드는 과정이다.
```
vi /etc/systemd/system/insert_log.service
```
```
[Unit]
Description=Insert Log Security Monitor
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/root/sec_monitor
ExecStart=/usr/bin/python3 /root/sec_monitor/insert_log
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target

```
```
systemctl daemon-reload
systemctl enable insert_log.service
systemctl start insert_log.service

systemctl daemon-reload
systemctl enable insert_network.service
systemctl start insert_network.service
```
<br>

<h2>위험 ip 차단 기능 구현</h2> 
방화벽 차단을 하기 위해서 import subprocess <br><br>

주요 코드
```
def block_ip(ip_address):
    try:
        # 1. 방화벽 규칙 추가 (해당 IP의 모든 접근을 Drop)
        block_cmd = f"firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"{ip_address}\" drop' && firewall-cmd --reload"
        subprocess.run(block_cmd, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        print(f"[보안 조치] 방화벽 차단 완료: {ip_address} (5회 이상 실패)")
    except subprocess.CalledProcessError:
        print(f"[오류] 방화벽 차단 실패: {ip_address} (권한 문제이거나 이미 차단된 IP일 수 있습니다.)")
```

결과 (터미널/방화벽 설정 파일)
1. 터미널
```
DB INSERT 완료: [sshd / 실패] root @ 192.168.10.115
[보안 조치] 방화벽 차단 완료: 192.168.10.115 (5회 이상 실패)
```
2. 방화벽 설정 파일
```
[root@log122 sec_monitor]# cat /etc/firewalld/zones/public.xml
<?xml version="1.0" encoding="utf-8"?>
<zone>
  <short>Public</short>
  <description>For use in public areas. You do not trust the other computers on networks to not harm your computer. Only selected incoming connections are accepted.</description>
  <service name="ssh"/>
  <service name="dhcpv6-client"/>
  <service name="cockpit"/>
  <port port="3306" protocol="tcp"/>
  <rule family="ipv4">
    <source address="192.168.10.115"/>
    <drop/>
  </rule>
</zone>
```
