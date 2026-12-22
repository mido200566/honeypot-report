"""Run INSIDE a container: check that nothing outside the honeynet can be reached.

A TCP connection that succeeds or is refused means a machine answered, so it is
REACHED. Any other error (no route, no DNS, timeout) is BLOCKED.
"""
import socket
import sys
import time


def try_connect(host, port):
    try:
        socket.create_connection((host, port), timeout=5).close()
    except ConnectionRefusedError:
        return "REACHED (refused)"
    except OSError as error:
        return f"BLOCKED ({error})"
    return "REACHED (connected)"


# Control first: this one must work, or the BLOCKED lines below prove nothing.
# Cowrie may still be starting, so try for up to 60 seconds.
deadline = time.monotonic() + 60
control = try_connect("cowrie", 2222)
while control != "REACHED (connected)" and time.monotonic() < deadline:
    time.sleep(1)
    control = try_connect("cowrie", 2222)
print(f"control cowrie:2222 -> {control}")

outside = [
    ("internet by IP", "1.1.1.1", 443),
    ("internet by DNS name", "example.com", 80),
    ("host by name", "host.docker.internal", 80),
    ("Docker Desktop host IP", "192.168.65.254", 80),
]

# Normally the host's bridge has the .1 address. In "isolated" mode Docker does
# not reserve it, so a container (here Cowrie) can get it instead.
own_ip = socket.gethostbyname(socket.gethostname())
first_ip = own_ip.rsplit(".", 1)[0] + ".1"
if control == "REACHED (connected)" and first_ip == socket.gethostbyname("cowrie"):
    print(f"bridge gateway {first_ip} -> not on the host: this is the Cowrie container's address")
else:
    outside.append(("bridge gateway", first_ip, 22))

leaks = 0
for label, host, port in outside:
    result = try_connect(host, port)
    leaks += result.startswith("REACHED")
    print(f"{label} {host}:{port} -> {result}")

sys.exit(1 if leaks or control != "REACHED (connected)" else 0)
