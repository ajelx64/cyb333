# CYB 333 Midterm: Socket Connection and Port Scanner

Python 3.12 standard library only. Run everything from this folder with the
`cyb333` conda environment active (`conda activate cyb333`).

| File | Part | Purpose |
|------|------|---------|
| `server.py` | 1 | TCP server: listens, acknowledges each message, handles `quit` and Ctrl+C |
| `client.py` | 1 | TCP client: connects, sends messages, prints replies, disconnects cleanly |
| `port_scanner.py` | 2 | TCP connect scanner with input validation and an authorized-target allowlist |

Every line of output starts with a timestamp, so screenshots carry their own verification time.

## Scope

The scanner refuses every target except `localhost`, `127.0.0.1` (any loopback
address), and `scanme.nmap.org`. Scans of scanme.nmap.org are capped at 100
ports and paced with at least 0.5 seconds between attempts.

## Environment note: WSL mirrored networking

These scripts were tested in WSL Ubuntu with `networkingMode=mirrored`. In that
mode, loopback traffic to a port that nothing in Linux is listening on is handed
to the Windows host. Two visible effects:

- Closed ports on `127.0.0.1` report as **filtered** (the connection times out)
  instead of **closed**, except inside WSL's own port range (44620-48715 here).
  scanme.nmap.org shows true closed ports.
- Scanning `127.0.0.1` from WSL also finds Windows services: 135 (RPC),
  445 (SMB), and 902/912 (VMware authentication) were open on the test machine.

For the same reason, the client's "server not running" test may report a
5-second timeout instead of an immediate "connection refused." Both are handled.

## Part 1 test sequence (two terminals)

| # | Test case | Terminal | Command |
|---|-----------|----------|---------|
| 1 | Server listening | A | `python server.py` |
| 2 | Connection and message exchange | B | `python client.py -m "Hello server" -m "Test message 2"` |
| 3 | Interactive exchange | B | `python client.py` then type messages, then `quit` |
| 4 | Clean disconnection | A | read the `requested disconnect; session closed` line |
| 5 | Server shutdown | A | press Ctrl+C |
| 6 | Error: server not running | B | `python client.py -m "anyone there?"` |
| 7 | Error: invalid port | B | `python client.py --port 70000` |

## Part 2 test sequence

| # | Test case | Command |
|---|-----------|---------|
| 1 | Common ports on localhost (start `server.py` first so one port is open) | `python port_scanner.py 127.0.0.1 --ports 21,22,80,443,55555` |
| 2 | Default common-port list | `python port_scanner.py localhost` |
| 3 | Custom range on localhost | `python port_scanner.py localhost --ports 55500-55600` |
| 4 | Selected ports on scanme.nmap.org | `python port_scanner.py scanme.nmap.org --ports 22,80,443,9929,31337` |
| 5 | Invalid port number | `python port_scanner.py localhost --ports 70000` |
| 6 | Invalid range and text | `python port_scanner.py localhost --ports 100-20` and `--ports abc` |
| 7 | Unreachable host | `python port_scanner.py nosuchhost.invalid` |
| 8 | Unauthorized target refused | `python port_scanner.py example.com` |
| 9 | Remote scan size limit | `python port_scanner.py scanme.nmap.org --ports 1-1000` |
| 10 | Performance, small vs. large range | `python port_scanner.py localhost --ports 1-100` vs. `--ports 1-1024` vs. `--ports 1-1024 --delay 0` |

`.invalid` is a reserved top-level domain that never resolves, so test 7 sends no traffic to any real host.
