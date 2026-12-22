"""One-command demo.

python demo.py            Cowrie and a simulated attacker in local containers, then the report
python demo.py --fixture  no Docker: report from the hand-written sample log
"""
import subprocess
import sys
from pathlib import Path

from report import write_report

ROOT = Path(__file__).parent
OUT = ROOT / "out"
LOG_IN_CONTAINER = "cowrie:/cowrie/cowrie-git/var/log/cowrie/cowrie.json"


def compose(*args, **options):
    return subprocess.run(["docker", "compose", "--profile", "sim", *args], cwd=ROOT, check=True, **options)


def check_isolation():
    """Run probe.py inside both containers and save exactly what it printed."""
    probe = (ROOT / "probe.py").read_bytes()
    commands = {
        "cowrie": ["exec", "-T", "cowrie", "/cowrie/cowrie-env/bin/python3", "-"],
        "simulator": ["run", "--rm", "-T", "simulator", "python", "-"],
    }
    text = ""
    passed = True
    for name, command in commands.items():
        try:
            output = compose(*command, input=probe, stdout=subprocess.PIPE).stdout
        except subprocess.CalledProcessError as error:
            output = error.stdout
            passed = False
        text += f"[{name}]\n{output.decode(errors='replace')}"
    (OUT / "isolation.txt").write_text(text, encoding="utf-8")
    print(text)
    if not passed:
        raise SystemExit("Isolation check FAILED. See out/isolation.txt")


def run_containers():
    try:
        compose("down", "--volumes")  # start with an empty log
        compose("build", "simulator")
        compose("up", "--detach", "cowrie")
        compose("run", "--rm", "-T", "simulator")
        compose("stop", "cowrie")
        compose("cp", LOG_IN_CONTAINER, str(OUT / "cowrie.json"))  # before the probes add sessions
        compose("start", "cowrie")
        check_isolation()
    finally:
        compose("down", "--volumes")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    if "--fixture" in sys.argv:
        log, label = ROOT / "fixtures" / "sample.json", "SYNTHETIC (hand-written fixture)"
    else:
        run_containers()
        log, label = OUT / "cowrie.json", "SYNTHETIC (local simulator against a local Cowrie container)"
    write_report(log, OUT / "report.md", label)
    print("Wrote out/report.md")
