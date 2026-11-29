"""대시보드 계정 3개를 한 번에 정하고 루트 .env를 고쳐 준다.

    cd src && python -m soc.setup_users

하는 일
  1) 계정마다 비밀번호를 묻는다(화면에 보이지 않음, 12자 이상, 두 번 확인)
  2) 되돌릴 수 없는 해시로 바꿔 .env의 SOC_USERS 한 줄을 만든다
  3) 자동 검증 스크립트용 SOC_TEST_USER·SOC_TEST_PASSWORD를 넣는다
     (관리자가 아니라 승인자 계정을 쓴다. 이 한 줄만 평문이므로 권한이 낮은 쪽이 안전하다)
  4) 더 쓰지 않는 SOC_OPERATOR_USER·SOC_OPERATOR_PASSWORD·SOC_ADMIN_USERS 줄을 지운다
  5) 팀원에게 전달할 SOC_USERS 한 줄을 보여 준다(해시만 들어 있어 비밀번호가 아니다)

고치기 전 .env를 .env.bak 으로 복사한다. 비밀번호는 화면에 출력하지 않는다.
.env와 .env.bak은 주인만 읽을 수 있게(0600) 바꾼다.
"""

from __future__ import annotations

import getpass
import os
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


def _write_private(path: Path, text: str) -> None:
    """주인만 읽고 쓸 수 있는 파일로 저장한다(Windows에서는 chmod가 제한적으로만 적용된다)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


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

    entries, plain = [], {}
    for name, role in ACCOUNTS:
        pw = ask_password(name, role)
        entries.append(f"{name}:{role}:{hash_password(pw)}")
        plain[role] = (name, pw)

    # 자동 검증 스크립트는 승인·해제까지만 하면 되므로 승인자 계정을 쓴다(관리자 평문 보관을 피한다).
    test_name, test_pw = plain.get("approver") or plain.get("admin") or ("", "")

    spec = ",".join(entries)
    lines = env_path.read_text(encoding="utf-8").splitlines()
    before = len(lines)
    lines = [ln for ln in lines if ln.split("=", 1)[0].strip() not in DROP_KEYS]
    removed = before - len(lines)
    lines = put(lines, "SOC_USERS", spec)
    if test_name:
        lines = put(lines, "SOC_TEST_USER", test_name)
        lines = put(lines, "SOC_TEST_PASSWORD", test_pw)

    # 백업과 .env 모두 주인만 읽게 만든다(비밀값이 들어 있으므로).
    backup = env_path.parent / (env_path.name + ".bak")
    _write_private(backup, env_path.read_text(encoding="utf-8"))
    _write_private(env_path, "\n".join(lines) + "\n")

    print(f"\n.env 를 고쳤습니다(이전 내용은 {backup.name} 에 복사).")
    print(f"  - SOC_USERS: 계정 {len(entries)}개")
    print(f"  - SOC_TEST_USER·SOC_TEST_PASSWORD: {test_name} (자동 검증 스크립트 로그인용, 승인자 권한)")
    print(f"  - 지운 옛 설정 {removed}줄: {', '.join(DROP_KEYS)}")
    print("\n팀원에게 보낼 한 줄(해시만 들어 있어 비밀번호가 아닙니다). 받은 사람은 자기 .env 에 붙여넣습니다:\n")
    print(f"SOC_USERS={spec}\n")
    print("다음: docker compose -f docker-compose.soc.yml --profile live up -d --build soc-dashboard")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
