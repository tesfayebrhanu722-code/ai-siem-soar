#!/usr/bin/env python3
import sys
import os
from response.unban_ip import list_blocked_ips, unban_ip, unban_all
from response.block_ip import block_ip

def show_menu():
    print("\n" + "="*50)
    print("🔧 AI Blue Team - Ban Management Tool")
    print("="*50)
    print("1. List currently blocked IPs")
    print("2. Manually unban an IP")
    print("3. Unban ALL IPs (emergency)")
    print("4. Manually block an IP")
    print("5. Exit")
    print("="*50)

def main():
    while True:
        show_menu()
        choice = input("\nEnter your choice (1-5): ").strip()

        if choice == "1":
            list_blocked_ips()

        elif choice == "2":
            ip = input("Enter IP to unban: ").strip()
            if ip:
                unban_ip(ip)

        elif choice == "3":
            confirm = input("⚠️  Are you sure you want to unban ALL IPs? (yes/no): ").strip().lower()
            if confirm == "yes":
                unban_all()

        elif choice == "4":
            ip = input("Enter IP to block: ").strip()
            if ip:
                block_ip(ip)

        elif choice == "5":
            print("👋 Goodbye!")
            break

        else:
            print("Invalid choice. Please try again.")

        input("\nPress Enter to continue...")

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("⚠️  Warning: Some functions require sudo. Run with sudo if needed.")
    main()
