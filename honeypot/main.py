# honeypot/main.py: entry point, starts all services concurrently
import asyncio
import yaml
from honeypot.db import init_db, log_event

with open("config.yaml") as f:
    CFG = yaml.safe_load(f)          # safe_load: never use yaml.load on config files

DB = CFG["database"]["path"]

async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    """Called once per attacker connection. Many run at the same time."""
    ip, port = writer.get_extra_info("peername")[:2]
    log_event(DB, ip, port, "test", "connect")
    print(f"[+] Connection from {ip}:{port}")

    writer.write(b"login: ")          # fake prompt (placeholder for Phase 2)
    await writer.drain()              # flush the buffer to the socket

    try:
        while True:
            line = await reader.readline()      # waits without blocking other attackers
            if not line:                        # empty = attacker disconnected
                break
            text = line.decode(errors="ignore").strip()
            log_event(DB, ip, port, "test", "input", text)
            writer.write(b"echo: " + line)      # placeholder reply
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()
        print(f"[-] {ip}:{port} disconnected")

async def main():
    init_db(DB)
    server = await asyncio.start_server(
        handle_client, CFG["network"]["bind_ip"], CFG["network"]["telnet_port"]
    )
    print(f"Listening on port {CFG['network']['telnet_port']}")
    async with server:
        await server.serve_forever()   # later: asyncio.gather() for SSH + Telnet + HTTP

if __name__ == "__main__":
    asyncio.run(main())
