import asyncio
import random

async def tarpit_connection(reader, writer):
    addr = writer.get_extra_info('peername')
    ip = addr[0] if addr else "Unknown"
    print(f"\n🕸️ TARPIT CAUGHT: Hacker {ip} is now stuck in the trap!")
    
    try:
        while True:
            # Send a fake fragment of data every 10 seconds to keep their TCP window open
            # This makes the hacker's tool think the server is just "lagging"
            fake_data = [b"SSH-2.0-OpenSSH_8.4p1\r\n", b"HTTP/1.1 200 OK\r\n", b"Content-Length: 99999\r\n", b"\0"]
            writer.write(random.choice(fake_data))
            await writer.drain()
            
            # Hold them frozen for 10 seconds, then repeat forever
            await asyncio.sleep(10) 
    except Exception:
        pass # They finally gave up and closed their terminal
    finally:
        print(f"🕸️ TARPIT RELEASED: Hacker {ip} finally gave up and disconnected.")
        writer.close()

async def start_tarpit_server(port=9999):
    server = await asyncio.start_server(tarpit_connection, '0.0.0.0', port)
    print(f"🕳️ Endless Tarpit Server running silently on port {port}...")
    async with server:
        await server.serve_forever()

def run_tarpit():
    """Wrapper to run the async tarpit in a standard background thread"""
    asyncio.run(start_tarpit_server())
