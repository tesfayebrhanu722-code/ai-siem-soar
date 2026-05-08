import subprocess
from datetime import datetime

class ModernBlocker:
    def __init__(self):
        self.blocked = set()

    def block_ip(self, ip: str, minutes: int = 30):
        """Temporary block using nftables (auto-unbans after timeout)"""
        if not ip or ip in self.blocked:
            return

        cmd = [
            "sudo", "nft", "add", "element", "inet", "filter", "blocked_ips",
            f"{{ {ip} timeout {minutes}m }}"
        ]

        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            self.blocked.add(ip)
            print(f"🔒 TEMPORARY BLOCK → {ip} for {minutes} minutes")
            print(f"   Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} (International best practice)")
        except Exception as e:
            print(f"❌ Failed to block {ip}: {e}")

    def list_blocked_ips(self):
        """Show currently blocked IPs"""
        try:
            result = subprocess.run(
                ["sudo", "nft", "list", "set", "inet", "filter", "blocked_ips"],
                capture_output=True, text=True
            )
            print("📋 Currently blocked IPs (auto-expire in 30m):")
            print(result.stdout.strip() or "   No IPs currently blocked")
        except Exception as e:
            print(f"Could not list blocked IPs: {e}")

# Global instance - This is what we import
modern_blocker = ModernBlocker()
