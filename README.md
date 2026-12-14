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
