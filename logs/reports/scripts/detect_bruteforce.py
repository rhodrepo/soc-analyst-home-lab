import csv
from collections import defaultdict

failed_attempts = defaultdict(int)

with open("logs/authentication.csv", "r") as file:
    logs = csv.DictReader(file)

    for log in logs:
        ip = log["source_ip"]
        username = log["username"]
        key = (ip, username)

        if log["event"] != "login":
            continue

        if log["status"] == "failed":
            failed_attempts[key] += 1

        elif log["status"] == "success":
            if failed_attempts[key] >= 5:
                print("[HIGH] Potential brute-force attack")
                print(f"Source IP: {ip}")
                print(f"Target account: {username}")
                print(f"Failed attempts: {failed_attempts[key]}")
                print("Possible account compromise")

            failed_attempts[key] = 0
