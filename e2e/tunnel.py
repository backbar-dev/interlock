"""What the browser tests share: the way to the stack's Caddy."""

import re
import select
import socket
import threading


def tunnel(client, port, domain):
    """Send a browser's CONNECT for any host to the stack's Caddy."""
    with client, socket.create_connection(("127.0.0.1", port)) as caddy:
        ask = b""
        while b"\r\n\r\n" not in ask:
            more = client.recv(4096)
            if not more:
                return
            ask += more
        if not re.match(rb"CONNECT [a-z]+\." + re.escape(domain.encode()) + rb":443 ", ask):
            client.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            return
        client.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        ends = {client: caddy, caddy: client}
        while True:
            for end in select.select(list(ends), [], [])[0]:
                data = end.recv(65536)
                if not data:
                    return
                ends[end].sendall(data)


def proxy(port, domain):
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            client, _ = listener.accept()
            threading.Thread(target=lambda: quietly(tunnel, client, port, domain), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return {"server": "http://127.0.0.1:%d" % listener.getsockname()[1]}


def quietly(f, *args):
    try:
        f(*args)
    except OSError:
        pass
