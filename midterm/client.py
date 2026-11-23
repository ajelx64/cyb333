"""TCP client for the CYB 333 midterm, Part 1 (socket connection).

Connects to server.py, sends newline-terminated messages, prints each reply,
and finishes with "quit" so the server closes the session cleanly. Messages
come from --message arguments, or from the keyboard when none are given.

Usage:
    python client.py                                  # interactive; type quit to leave
    python client.py -m "Hello server" -m "It me"     # send fixed messages, then quit
    python client.py --port 58008                     # match a server on another port
"""

import argparse
import socket
import sys
from collections.abc import Iterable, Iterator
from datetime import datetime

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 55555
QUIT_COMMAND = "quit"
CONNECT_TIMEOUT = 5.0  # seconds to wait for the server before giving up


def log(message: str) -> None:
    """Print a timestamped line, so every screenshot carries its own verification time."""
    print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] CLIENT  {message}", flush=True)


def valid_port(text: str) -> int:
    """argparse type: accept only integers in the TCP port range 1-65535."""
    try:
        port = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"port must be a number, got {text!r}") from None
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port must be between 1 and 65535, got {port}")
    return port


def interactive_messages() -> Iterator[str]:
    """Yield lines typed by the user until quit, Ctrl+D, or Ctrl+C."""
    while True:
        try:
            text = input("message> ")
        except (EOFError, KeyboardInterrupt):
            print()
            return  # end of input still triggers a clean quit below
        if text.strip().lower() == QUIT_COMMAND:
            return
        if text:
            yield text


def connect(host: str, port: int) -> socket.socket | None:
    """Open a TCP connection, or log a specific reason and return None."""
    try:
        # create_connection resolves the host, tries each address, and applies the timeout.
        return socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    except ConnectionRefusedError:
        log(f"ERROR: connection refused by {host}:{port}. Is the server running?")
    except TimeoutError:
        log(f"ERROR: no response from {host}:{port} within {CONNECT_TIMEOUT:.0f} seconds")
    except socket.gaierror:
        log(f"ERROR: cannot resolve host {host!r}")
    except OSError as exc:
        log(f"ERROR: cannot connect to {host}:{port} ({exc.strerror})")
    return None


def exchange(sock: socket.socket, messages: Iterable[str]) -> int:
    """Send each message, print each reply, then send quit. Returns an exit code."""
    with sock, sock.makefile("r", encoding="utf-8", newline="\n") as reader:
        for message in _with_quit(messages):
            sock.sendall((message + "\n").encode("utf-8"))
            log(f"Sent: {message!r}")

            reply = reader.readline()  # blocks until a full line (or the timeout) arrives
            if not reply:
                log("ERROR: server closed the connection unexpectedly")
                return 1
            log(f"Received: {reply.rstrip(chr(10))!r}")
    log("Disconnected cleanly")
    return 0


def _with_quit(messages: Iterable[str]) -> Iterator[str]:
    """Pass messages through, then always finish with quit for a graceful close."""
    yield from messages
    yield QUIT_COMMAND


def main() -> int:
    parser = argparse.ArgumentParser(description="CYB 333 midterm TCP client")
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"server address (default {DEFAULT_HOST})")
    parser.add_argument("--port", type=valid_port, default=DEFAULT_PORT,
                        help=f"server port (default {DEFAULT_PORT})")
    parser.add_argument("-m", "--message", action="append",
                        help="message to send (repeatable); omit for interactive mode")
    args = parser.parse_args()

    sock = connect(args.host, args.port)
    if sock is None:
        return 1
    log(f"Connected to server at {args.host}:{args.port}")

    messages = args.message if args.message else interactive_messages()
    try:
        return exchange(sock, messages)
    except TimeoutError:
        log("ERROR: server stopped responding")
    except (ConnectionResetError, BrokenPipeError):
        log("ERROR: connection lost (server shut down?)")
    return 1


# Run only when executed directly, so the functions can be imported without connecting.
if __name__ == "__main__":
    sys.exit(main())
