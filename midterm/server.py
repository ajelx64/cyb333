"""TCP server for the CYB 333 midterm, Part 1 (socket connection).

The server listens on a host and port, accepts one client at a time, and
replies to every message with an acknowledgment. A client ends its own
session by sending "quit"; pressing Ctrl+C shuts the whole server down.

Messages are newline-terminated text. TCP is a byte stream with no built-in
message boundaries, so one send() can arrive split across several recv()
calls or merged with the next one. Reading line by line restores the
boundaries the client intended.

Usage:
    python server.py                     # listen on 127.0.0.1:55555
    python server.py --port 58008        # choose another port
"""

import argparse
import socket
import sys
from datetime import datetime

DEFAULT_HOST = "127.0.0.1"   # loopback only, so nothing outside this machine can connect
DEFAULT_PORT = 55555         # unprivileged port; ports below 1024 need root on Linux
QUIT_COMMAND = "quit"
ACCEPT_POLL_SECONDS = 1.0    # how often accept() wakes up to notice Ctrl+C
CLIENT_IDLE_TIMEOUT = 120.0  # drop a client that goes silent, so it cannot hold the server forever


def log(message: str) -> None:
    """Print a timestamped line, so every screenshot carries its own verification time."""
    print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] SERVER  {message}", flush=True)


def valid_port(text: str) -> int:
    """argparse type: accept only integers in the TCP port range 1-65535."""
    try:
        port = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"port must be a number, got {text!r}") from None
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port must be between 1 and 65535, got {port}")
    return port


def handle_client(conn: socket.socket, address: tuple) -> None:
    """Serve one connected client until it sends quit, disconnects, or goes idle."""
    peer = f"{address[0]}:{address[1]}"
    log(f"Client connected from {peer}")
    conn.settimeout(CLIENT_IDLE_TIMEOUT)

    # makefile() wraps the socket in a file-like reader, so we can iterate line by line.
    with conn, conn.makefile("r", encoding="utf-8", newline="\n") as reader:
        for line in reader:
            message = line.rstrip("\n")
            log(f"Received from {peer}: {message!r}")

            if message.strip().lower() == QUIT_COMMAND:
                conn.sendall(b"Goodbye\n")
                log(f"{peer} requested disconnect; session closed")
                return

            reply = f"ACK: {message}"
            conn.sendall((reply + "\n").encode("utf-8"))
            log(f"Sent to {peer}: {reply!r}")

    # The for loop ends without "quit" when the client closes its side first.
    log(f"{peer} closed the connection")


def serve(host: str, port: int) -> int:
    """Bind, listen, and accept clients until interrupted. Returns a process exit code."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        # SO_REUSEADDR lets a restarted server rebind right away instead of waiting
        # out the TIME_WAIT period left by the previous run.
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            server.bind((host, port))
        except OSError as exc:
            log(f"ERROR: cannot bind to {host}:{port} ({exc.strerror}). Is another server running?")
            return 1

        server.listen()
        # A timeout on the listening socket makes accept() return regularly,
        # so Ctrl+C is handled promptly instead of waiting for the next client.
        server.settimeout(ACCEPT_POLL_SECONDS)
        log(f"Listening on {host}:{port} (press Ctrl+C to stop)")

        try:
            while True:
                try:
                    conn, address = server.accept()
                except TimeoutError:
                    continue  # no client yet; loop back so Ctrl+C can be noticed
                try:
                    handle_client(conn, address)
                except TimeoutError:
                    log(f"Client {address[0]}:{address[1]} idle too long; disconnected")
                except (ConnectionResetError, BrokenPipeError):
                    log(f"Client {address[0]}:{address[1]} dropped the connection unexpectedly")
                log("Waiting for the next client")
        except KeyboardInterrupt:
            log("Ctrl+C received; shutting down")
    log("Server socket closed")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="CYB 333 midterm TCP server")
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"address to bind (default {DEFAULT_HOST})")
    parser.add_argument("--port", type=valid_port, default=DEFAULT_PORT,
                        help=f"port to listen on (default {DEFAULT_PORT})")
    args = parser.parse_args()
    return serve(args.host, args.port)


# Run only when executed directly, so the functions can be imported without starting a server.
if __name__ == "__main__":
    sys.exit(main())
