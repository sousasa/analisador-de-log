#!/usr/bin/env python3
"""Resume falhas de login em um arquivo de log local.

Uso:
  python3 analyzer.py exemplo.log
"""

import argparse
import re
from collections import Counter
from pathlib import Path

FAILED = re.compile(
    r"(failed password|authentication failure|login failed|falha de login)",
    re.IGNORECASE,
)
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
USER = re.compile(r"(?:invalid user|for user|user=|usu[aá]rio)\s*([A-Za-z0-9._-]+)|Failed password for (?!invalid\b)([A-Za-z0-9._-]+)", re.IGNORECASE)


def analyze(path: Path) -> None:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    failures = [line for line in lines if FAILED.search(line)]
    ips = Counter()
    users = Counter()

    for line in failures:
        found_ip = IP.search(line)
        if found_ip:
            ips[found_ip.group(0)] += 1
        found_user = USER.search(line)
        if found_user:
            name = found_user.group(1) or found_user.group(2)
            if name and name.lower() not in {"invalid", "user"}:
                users[name] += 1

    print(f"Linhas lidas: {len(lines)}")
    print(f"Falhas de login: {len(failures)}")

    print("Endereços com mais falhas:")
    if ips:
        for ip, count in ips.most_common(10):
            print(f"- {ip}: {count}")
    else:
        print("- nenhum endereço encontrado")

    print("Usuários com mais falhas:")
    if users:
        for user, count in users.most_common(10):
            print(f"- {user}: {count}")
    else:
        print("- nenhum usuário encontrado")


def main() -> int:
    parser = argparse.ArgumentParser(description="Resume falhas de login em um log local.")
    parser.add_argument("arquivo")
    args = parser.parse_args()

    path = Path(args.arquivo).expanduser()
    if not path.is_file():
        print(f"Arquivo não encontrado: {path}")
        return 1

    analyze(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
