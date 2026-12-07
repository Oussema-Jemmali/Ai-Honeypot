# honeypot/main.py: starts Telnet + HTTP (asyncio) and SSH (thread) at the same time
import asyncio
from honeypot.config import CFG, DB
from honeypot.db import init_db
from honeypot.services.telnet_service import handle_telnet
from honeypot.services.http_service import handle_http
from honeypot.services.ssh_service import run_ssh_server


async def main():
    init_db(DB)
    ip = CFG["network"]["bind_ip"]

    telnet_srv = await asyncio.start_server(handle_telnet, ip, CFG["network"]["telnet_port"])
    http_srv = await asyncio.start_server(handle_http, ip, CFG["network"]["http_port"])
    print(f"Telnet on {CFG['network']['telnet_port']}, HTTP on {CFG['network']['http_port']}")

    async with telnet_srv, http_srv:
        # gather = run all of these at the same time.
        # to_thread = run the blocking SSH accept loop in a separate thread.
        await asyncio.gather(
            telnet_srv.serve_forever(),
            http_srv.serve_forever(),
            asyncio.to_thread(run_ssh_server),
        )


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nHoneypot stopped.")
