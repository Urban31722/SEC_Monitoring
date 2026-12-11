# SEC_Monitoring
#### 정보시스템 구축 Semi project
프로젝트 목표: 리눅스 메인 서버의 로그를 DB에 저장해서 WEB 대시보드에 보여줄 수 있는 로그감시 웹페이지를 만든다.

작업 기간: 1주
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

![테이블 설계](images/tables.png)


1. connection_logs table <br>
![connection logs](images/connection_logs.png)

3. security_alerts table <br>
![security_alerts](images/security_alerts.png)

5. threat_ips table <br>
![threat_ips](images/threat_ips.png)
