"""대시보드 계정 3개를 한 번에 정하고 루트 .env를 고쳐 준다.

    cd src && python -m soc.setup_users

하는 일
  1) 계정마다 비밀번호를 묻는다(화면에 보이지 않음, 12자 이상, 두 번 확인)
  2) 되돌릴 수 없는 해시로 바꿔 .env의 SOC_USERS 한 줄을 만든다
  3) 자동 검증 스크립트용 SOC_TEST_USER·SOC_TEST_PASSWORD를 넣는다
  4) 더 쓰지 않는 SOC_OPERATOR_USER·SOC_OPERATOR_PASSWORD·SOC_ADMIN_USERS 줄을 지운다
  5) 팀원에게 전달할 SOC_USERS 한 줄을 보여 준다(해시만 들어 있어 비밀번호가 아니다)

고치기 전 .env를 .env.bak 으로 복사한다. 비밀번호는 화면에 출력하지 않는다.
"""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

from .dashboard import ROLE_LABELS, ROLE_PERMISSIONS, hash_password

ACCOUNTS = [("eldi", "admin"), ("sangjun", "approver"), ("mg", "analyst")]
DROP_KEYS = ("SOC_OPERATOR_USER", "SOC_OPERATOR_PASSWORD", "SOC_ADMIN_USERS")
MIN_LENGTH = 12


def ask_password(name: str, role: str) -> str:
    label = ROLE_LABELS.get(role, role)
    while True:
        pw = getpass.getpass(f"  {name} ({label}) 비밀번호: ")
        if len(pw) < MIN_LENGTH:
            print(f"  → {MIN_LENGTH}자 이상으로 다시 정하세요.")
            continue
        if pw != getpass.getpass(f"  {name} ({label}) 비밀번호 확인: "):
            print("  → 두 입력이 다릅니다. 다시 하세요.")
            continue
        return pw


def put(lines: list[str], key: str, value: str) -> list[str]:
    """키가 있으면 그 줄을 바꾸고, 없으면 끝에 붙인다."""
    out, done = [], False
    for line in lines:
        if line.split("=", 1)[0].strip() == key:
            if not done:
                out.append(f"{key}={value}")
                done = True
        else:
            out.append(line)
    if not done:
        out.append(f"{key}={value}")
    return out


def main() -> int:
    env_path = Path(__file__).resolve().parents[2] / ".env"
    if not env_path.exists():
        print(f"{env_path} 가 없습니다. 먼저 'bash testbed/scripts/setup_all.sh' 로 만드세요.", file=sys.stderr)
        return 1

    for _, role in ACCOUNTS:
        if role not in ROLE_PERMISSIONS:
            print(f"알 수 없는 역할: {role}", file=sys.stderr)
            return 2

    print(f"대시보드 계정 {len(ACCOUNTS)}개의 비밀번호를 정합니다. 화면에는 보이지 않습니다.")
    print("팀원과 같은 비밀번호를 쓰려면 모두 같은 값을 입력하기로 미리 정하세요.\n")

    entries, admin_pw, admin_name = [], "", ""
    for name, role in ACCOUNTS:
        pw = ask_password(name, role)
        entries.append(f"{name}:{role}:{hash_password(pw)}")
        if role == "admin" and not admin_name:
            admin_name, admin_pw = name, pw

    spec = ",".join(entries)
    lines = env_path.read_text(encoding="utf-8").splitlines()
    before = len(lines)
    lines = [ln for ln in lines if ln.split("=", 1)[0].strip() not in DROP_KEYS]
    removed = before - len(lines)
    lines = put(lines, "SOC_USERS", spec)
    if admin_name:
        lines = put(lines, "SOC_TEST_USER", admin_name)
        lines = put(lines, "SOC_TEST_PASSWORD", admin_pw)

    backup = env_path.parent / (env_path.name + ".bak")
    backup.write_text(env_path.read_text(encoding="utf-8"), encoding="utf-8")
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"\n.env 를 고쳤습니다(이전 내용은 {backup.name} 에 복사).")
    print(f"  - SOC_USERS: 계정 {len(entries)}개")
    print(f"  - SOC_TEST_USER·SOC_TEST_PASSWORD: {admin_name} (자동 검증 스크립트 로그인용)")
    print(f"  - 지운 옛 설정 {removed}줄: {', '.join(DROP_KEYS)}")
    print("\n팀원에게 보낼 한 줄(해시만 들어 있어 비밀번호가 아닙니다). 받은 사람은 자기 .env 에 붙여넣습니다:\n")
    print(f"SOC_USERS={spec}\n")
    print("다음: docker compose -f docker-compose.soc.yml --profile live up -d --build soc-dashboard")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
