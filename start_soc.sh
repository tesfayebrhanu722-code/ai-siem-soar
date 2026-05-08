#!/bin/bash

echo "🛡️ AI Blue Team SOC - Master Initialization..."

# 1. Clean the Slate
echo "[+] Flushing old firewall rules..."
iptables -t nat -F PREROUTING
iptables -F INPUT

# 2. Arm the Tripwires
echo "[+] Arming Linux Kernel Port 23 & 445 Tripwires..."
iptables -A INPUT -p tcp -m multiport --dports 23,445 -j LOG --log-prefix "AI-SOC-TRIPWIRE: "
iptables -A INPUT -p tcp -m multiport --dports 23,445 -j DROP

# 3. Kill any old collector terminals running in the background
echo "[+] Terminating old agents..."
pkill -f "log_collector.py"
pkill -f "fim_monitor.py"

# 4. Launch the Agents Silently in the Background (nohup)
echo "[+] Launching Auth Log Agent..."
nohup venv/bin/python collector/log_collector.py /var/log/auth.log > /dev/null 2>&1 &

echo "[+] Launching Syslog/Kernel Agent..."
# Some Linux distros use syslog, some use kern.log. We will watch syslog as standard.
nohup venv/bin/python collector/log_collector.py /var/log/kern.log > /dev/null 2>&1 &

echo "[+] Launching YARA FIM Agent..."
cd collector && nohup ../venv/bin/python fim_monitor.py > /dev/null 2>&1 &
cd ..

echo ""
echo "✅ ALL SYSTEMS ACTIVE AND RUNNING IN THE BACKGROUND."
echo "🌍 You may now close your terminal. Monitor the network purely from the Dashboard:"
echo "👉 https://127.0.0.1:8443/ui/dashboard.html"
