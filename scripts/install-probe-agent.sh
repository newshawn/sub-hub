#!/usr/bin/env bash
# Sandboxed 5-minute Zhejiang 3-ISP ICMP Ping Reporter Agent installer.
# Zero modifications to existing services (3x-ui / Xray / Nginx / firewall / sysctl).
# Usage (run as root on Debian/Ubuntu with systemd >= 250):
#   NODE_ID=panstar HUB_REPORT_URL="https://.../probe-ingest/..." PROBE_TOKEN="..." bash install-probe-agent.sh
set -euo pipefail

NODE_ID="${NODE_ID:?Set NODE_ID (panstar or akko)}"
HUB_REPORT_URL="${HUB_REPORT_URL:?Set HUB_REPORT_URL}"
PROBE_TOKEN="${PROBE_TOKEN:?Set PROBE_TOKEN}"

cat > /etc/isp-probe-agent.json << EOF
{
  "node_id": "${NODE_ID}",
  "hub_url": "${HUB_REPORT_URL}",
  "token": "${PROBE_TOKEN}"
}
EOF
chmod 600 /etc/isp-probe-agent.json

cat > /usr/local/bin/isp-probe-agent.py << 'PYEOF'
#!/usr/bin/env python3
import concurrent.futures
import json
import os
import re
import subprocess
import urllib.request

ISP_TARGETS = {
    "ct": "115.236.101.1",   # Zhejiang Telecom (Hangzhou)
    "cu": "60.12.1.1",       # Zhejiang Unicom (Hangzhou)
    "cm": "120.199.1.1",     # Zhejiang Mobile
}


def load_cfg() -> dict:
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if cred_dir:
        cred_path = os.path.join(cred_dir, "probe_cfg")
        if os.path.isfile(cred_path):
            with open(cred_path, "r", encoding="utf-8") as f:
                return json.load(f)
    with open("/etc/isp-probe-agent.json", "r", encoding="utf-8") as f:
        return json.load(f)


def icmp_ping(ip: str) -> dict:
    try:
        res = subprocess.run(
            ["/usr/bin/ping", "-n", "-c", "5", "-i", "0.3", "-W", "2", "-q", ip],
            capture_output=True,
            text=True,
            timeout=15,
        )
        out = (res.stdout or "") + "\n" + (res.stderr or "")
        loss_m = re.search(r"(\d+(?:\.\d+)?)%\s*packet loss", out)
        loss_pct = round(float(loss_m.group(1)), 1) if loss_m else 100.0
        rtt_m = re.search(r"=\s*[\d.]+/([\d.]+)/[\d.]+/[\d.]+\s*ms", out)
        avg_ms = round(float(rtt_m.group(1)), 1) if rtt_m else None
        return {"avg_ms": avg_ms, "loss_pct": loss_pct}
    except Exception:
        return {"avg_ms": None, "loss_pct": 100.0}


def host_stats() -> dict:
    uptime_hours = 0.0
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            uptime_hours = round(float(f.read().split()[0]) / 3600.0, 1)
    except Exception:
        pass
    mem_used_pct = 0.0
    try:
        mem = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    mem[parts[0].rstrip(":")] = int(parts[1])
        total = mem.get("MemTotal", 0)
        avail = mem.get("MemAvailable", 0)
        if total > 0:
            mem_used_pct = round(((total - avail) / total) * 100.0, 1)
    except Exception:
        pass
    load_1m = round(os.getloadavg()[0], 2) if hasattr(os, "getloadavg") else 0.0
    return {"uptime_hours": uptime_hours, "mem_used_pct": mem_used_pct, "load_1m": load_1m}


def main():
    cfg = load_cfg()
    payload = {"node_id": cfg["node_id"], "host": host_stats()}
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        futs = {k: pool.submit(icmp_ping, ip) for k, ip in ISP_TARGETS.items()}
        for k, fut in futs.items():
            payload[k] = fut.result()

    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        cfg["hub_url"],
        data=data,
        headers={
            "Content-Type": "application/json",
            "X-Probe-Token": cfg["token"],
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        print(resp.status, resp.read().decode("utf-8").strip())


if __name__ == "__main__":
    main()
PYEOF
chmod 755 /usr/local/bin/isp-probe-agent.py

cat > /etc/systemd/system/isp-probe-agent.service << 'EOF'
[Unit]
Description=5-minute Zhejiang 3-ISP ICMP Ping Reporter Agent (Sandboxed)
After=network-online.target

[Service]
Type=oneshot
DynamicUser=yes
LoadCredential=probe_cfg:/etc/isp-probe-agent.json
ExecStart=/usr/bin/python3 /usr/local/bin/isp-probe-agent.py
CapabilityBoundingSet=CAP_NET_RAW
AmbientCapabilities=CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
InaccessiblePaths=-/etc/x-ui
RestrictAddressFamilies=AF_INET AF_INET6
MemoryMax=64M
CPUQuota=10%
TimeoutStartSec=25s
EOF

cat > /etc/systemd/system/isp-probe-agent.timer << 'EOF'
[Unit]
Description=Report Zhejiang 3-ISP ICMP Ping every 5 minutes

[Timer]
OnBootSec=20s
OnUnitActiveSec=5min
AccuracySec=5s
Unit=isp-probe-agent.service

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now isp-probe-agent.timer
systemctl start isp-probe-agent.service
journalctl -u isp-probe-agent.service -n 5 --no-pager
echo "[ok] sandboxed isp-probe-agent installed and first report sent for NODE_ID=${NODE_ID}"
