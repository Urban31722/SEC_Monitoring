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
