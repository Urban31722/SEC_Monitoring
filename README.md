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
