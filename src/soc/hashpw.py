"""비밀번호 해시 만들기 도구.

    python -m soc.hashpw
    python -m soc.hashpw eldi admin
    echo "비밀번호" | python -m soc.hashpw eldi admin --stdin   # 설치 스크립트용

아이디와 역할을 함께 주면 SOC_USERS에 바로 붙여넣을 한 줄을 만들어 준다.
비밀번호는 입력할 때 화면에 보이지 않으며, 명령줄 인자로는 받지 않는다
(명령 기록·프로세스 목록에 평문이 남지 않게 한다).
"""

from __future__ import annotations

import getpass
import sys

from .dashboard import ROLE_PERMISSIONS, hash_password


def main(argv: list[str]) -> int:
    from_stdin = "--stdin" in argv
    args = [a for a in argv if a != "--stdin"]
    name = args[0] if args else ""
    role = args[1] if len(args) > 1 else ""
    if role and role not in ROLE_PERMISSIONS:
        print(f"역할 '{role}'을 알 수 없습니다. {sorted(ROLE_PERMISSIONS)} 중 하나를 쓰세요.", file=sys.stderr)
        return 2

    if from_stdin:
        pw = sys.stdin.readline().rstrip("\r\n")
    else:
        pw = getpass.getpass("비밀번호: ")
    if len(pw) < 12:
        print("비밀번호가 12자보다 짧습니다. 더 길게 정하세요.", file=sys.stderr)
        return 2
    if not from_stdin and pw != getpass.getpass("비밀번호 확인: "):
        print("두 입력이 다릅니다.", file=sys.stderr)
        return 2

    digest = hash_password(pw)
    if name and role:
        print(f"{name}:{role}:{digest}")
    else:
        print(digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
