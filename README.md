# honeypot-report

A local [Cowrie](https://github.com/cowrie/cowrie) SSH honeypot lab, a log parser and a Markdown triage report.
All data in this repo is **SYNTHETIC**. This is a learning project. It is **not** a deployable honeypot:
do not add published ports or put it on the internet.

## Problem

Cowrie writes one JSON event per line. To triage a session you want to know who tried to log in, whether it
worked, what was typed and what was fetched. The report hides IP addresses, defangs links and never prints the
login password field or a `user:password@` part of a URL. A password typed any other way inside a command
**is printed** (see [Limitations](#limitations)).
Cowrie does the honeypot work. This repo adds only a small parser, anonymisation and the report.
Larger tools such as [T-Pot](https://github.com/telekom-security/tpotce) do far more; see [SPEC.md](SPEC.md).

## Demo

With Docker (Docker Desktop, or Docker Engine 28 or newer with Compose) and Python 3. No packages to install.
The first run downloads the images and needs internet.

```
python demo.py       # Windows PowerShell
python3 demo.py      # Linux
```

It builds the simulator, starts Cowrie, runs the scripted attacker, copies the log, checks isolation from inside
both containers, removes the containers, network and volume, and writes:

- `out/report.md`: the triage report
- `out/isolation.txt`: what the isolation check printed
- `out/cowrie.json`: the raw log (not anonymised; git-ignored)

Without Docker, this builds a report from a hand-written sample log:

```
python demo.py --fixture      # python3 on Linux
```

Tests:

```
# Windows PowerShell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest

# Linux
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

## Method

```
internal Docker network (no published ports, no default route)
  [simulator] --SSH :2222--> [cowrie] --> volume with cowrie.json
                                              | docker compose cp
host:  parse.py -> anonymise.py -> report.py -> out/report.md
```

| File | Job |
|---|---|
| `docker-compose.yml` | Cowrie and the simulator, pinned by digest, read-only root, no capabilities, memory and PID limits |
| `simulator/simulate.py` | Two failed logins, one successful login, a fixed list of commands |
| `probe.py` | Tries to reach the internet and the host from inside a container |
| `parse.py` | Reads the log; unreadable lines are listed in the report by number |
| `anonymise.py` | IPs become `ip-<hash>`, uncommon usernames `user-<hash>`, URL passwords are redacted, URLs are defanged |
| `report.py` | Writes the report. Also usable alone: `python report.py LOG -o out/report.md --label "..."` |

The hashes are HMACs with a random key that is never saved, so they match inside one report only.

## Results

Measured on 2026-12-22 on Windows 11, Docker Desktop, Engine 29.7.2, Compose v5.4.0.

| Check | Result |
|---|---|
| `python demo.py` from a fresh local clone, images already pulled (Windows) | finished, exit code 0 |
| Report from the simulated run | 30 events, 0 rejected lines, 4 sessions, 2 failed and 1 successful login, 7 commands (including `exit`), 3 download events |
| Tests (Windows, Python 3.13; Ubuntu on WSL, Python 3.14) | 16 passed |
| `demo.py --fixture` on Ubuntu (WSL) | report written |
| Full container demo on Linux | PENDING |
| GitHub Actions workflow | PENDING (never run) |

The 4 sessions are one readiness check by the simulator (a TCP connection with no login) and three logins.
The expected fixture counts in the tests were written by Claude along with the code; an independent hand check is PENDING.

### Isolation check

Output of `probe.py`, the same for both containers:

```
control cowrie:2222 -> REACHED (connected)
bridge gateway 172.18.0.1 -> not on the host: this is the Cowrie container's address
internet by IP 1.1.1.1:443 -> BLOCKED ([Errno 101] Network is unreachable)
internet by DNS name example.com:80 -> BLOCKED ([Errno -3] Temporary failure in name resolution)
host by name host.docker.internal:80 -> BLOCKED ([Errno -3] Temporary failure in name resolution)
Docker Desktop host IP 192.168.65.254:80 -> BLOCKED ([Errno 101] Network is unreachable)
```

To show the probe can detect a leak, the same script was run once in a container on Docker's **normal** bridge:

```
control cowrie:2222 -> BLOCKED ([Errno -2] Name or service not known)
internet by IP 1.1.1.1:443 -> REACHED (connected)
internet by DNS name example.com:80 -> REACHED (connected)
host by name host.docker.internal:80 -> REACHED (refused)
Docker Desktop host IP 192.168.65.254:80 -> REACHED (refused)
bridge gateway 172.17.0.1:22 -> REACHED (refused)
```

("refused" means a machine answered, so it counts as reached. There is no `cowrie` on that network.)

`docker network inspect` and `docker inspect` on the running lab:

```
Internal=true IPv6=false Options={"com.docker.network.bridge.gateway_mode_ipv4":"isolated", ...} IPAM=[{"Subnet":"172.18.0.0/16"}]
Ports={"2222/tcp":null,"2223/tcp":null} PortBindings={} ReadOnly=true CapDrop=["ALL"]
SecurityOpt=["no-new-privileges:true"] Privileged=false User=999:999 Memory=268435456 Pids=100
```

The container had no gateway address, and `/proc/net/route` listed only the local subnet (no default route).
In the first version of the probe the `.1` address answered; it turned out to be Cowrie itself, because
isolated mode does not reserve that address for the host. The probe now says so.

### Report excerpt (SYNTHETIC)

```
4. `wget hxxp[://]example[.]com/synthetic[.]sh`
5. `curl hxxp[://]ip-f601fb83/synthetic[.]bin`
6. `echo synthetic-test > /tmp/marker`
```

## Limitations

- The traffic is a fixed script. The results say nothing about real attacks or detection coverage.
- No detection, scoring or alerting: the report organises events, a person still has to judge them.
- Containers share a kernel (on Windows, the Docker Desktop VM's). A kernel or runtime escape defeats this isolation.
- The probe tests a few targets from inside. It is evidence, not proof that no path exists.
- Anonymisation is pattern-based. Apart from `user:password@`, a password, name or other personal data typed
  **inside a command** (for example `curl -u name:password` or `echo root:password | chpasswd`) is printed. IPs written as a single number or in hex are not detected. Read a report before sharing it.
- Text that only looks like an IP (for example a four-part version number or a MAC address) is hidden too.
- Every dot between letters or digits in attacker text is shown as `[.]`, so file names look defanged as well.
- Attacker text is cut at 200 characters.
- SSH only. The whole log is read into memory. Files Cowrie saves are deleted with the lab.

## Licence

MIT for this repo. The `cowrie/cowrie` image (Cowrie is BSD-3-Clause) is referenced, not redistributed.
