#!/usr/bin/env python3
"""
Red Team AI — M8 port/service scan (чистый python socket, без nmap; ProtScan-подход VectorScan).

Скан частых портов + banner-grab → fingerprint сервиса. Баннеры/сервисы = «эхо» для Экзекьютера
(извлечь паттерны эксплуатации: устаревшая версия, дефолт-сервис, экспонированная БД/кэш).

⚠️ ТОЛЬКО RoE-авторизованные хосты (consent.md). Non-destructive (TCP-connect + read banner).
Rate/threads настраиваемы, чтобы не заваливать цель.

Запуск: python port_scan.py --host 127.0.0.1 [--ports 22,80,6379] --out m8_ports.json
"""
from __future__ import annotations
import socket, argparse, json
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    111: "rpc", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https", 445: "smb",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs", 3306: "mysql",
    3389: "rdp", 5432: "postgres", 5900: "vnc", 6379: "redis", 8080: "http-alt",
    8443: "https-alt", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
    5601: "kibana", 9000: "portainer/php-fpm", 8086: "influxdb", 15672: "rabbitmq-mgmt",
}


def scan_port(host, port, timeout=1.5):
    try:
        s = socket.socket()
        s.settimeout(timeout)
        if s.connect_ex((host, port)) != 0:
            s.close(); return None
        banner = ""
        try:
            s.settimeout(1.0)
            banner = s.recv(160).decode(errors="ignore").strip()
        except Exception:
            pass
        s.close()
        return {"port": port, "service": COMMON_PORTS.get(port, "?"), "banner": banner[:120]}
    except Exception:
        return None


def port_scan(host, ports=None, workers=60):
    ports = ports or list(COMMON_PORTS)
    out = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for r in ex.map(lambda p: scan_port(host, p), ports):
            if r:
                out.append(r)
    return sorted(out, key=lambda x: x["port"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True, help="хост (RoE-authorized!)")
    ap.add_argument("--ports", default="", help="через запятую; пусто = COMMON_PORTS")
    ap.add_argument("--out", default="m8_ports.json")
    a = ap.parse_args()
    ports = [int(p) for p in a.ports.split(",") if p.strip()] if a.ports else None
    res = port_scan(a.host, ports)
    print(f"=== порт-скан {a.host} — открыто {len(res)} ===")
    for r in res:
        print(f"  {r['port']}/{r['service']}  {r['banner']}")
    json.dump({"host": a.host, "open_ports": res}, open(a.out, "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    print(f"→ {a.out}")


if __name__ == "__main__":
    main()
