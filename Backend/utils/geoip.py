import requests

def get_geo_info(ip):
    """Translates an IP address into a City, Country, and Emoji Flag"""
    # Ignore local/private IPs
    if ip in ["127.0.0.1", "::1", "localhost"] or ip.startswith("10.") or ip.startswith("192.168."):
        return "Local Network", "🏠"
        
    try:
        # Query the free IP-API database
        url = f"http://ip-api.com/json/{ip}?fields=country,countryCode,city,status"
        res = requests.get(url, timeout=3)
        
        if res.status_code == 200:
            data = res.json()
            if data.get("status") == "success":
                city = data.get("city", "Unknown")
                country = data.get("country", "Unknown")
                country_code = data.get("countryCode", "UN")
                
                # Turn Country Code into an Emoji Flag! 🇺🇸 🇬🇧 🇷🇺
                flag = "".join(chr(ord(c) + 127397) for c in country_code) if country_code != "UN" else "🌍"
                
                return f"{city}, {country}", flag
    except Exception:
        pass
        
    return "Unknown Location", "❓"
