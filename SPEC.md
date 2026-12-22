# honeypot-report: SPEC (approved)

Status: approved 2026-12-22. v1 is built; measured results are in [README.md](README.md). Sources checked 2026-12-22.
Links below are reference documentation. Attacker-supplied URLs and IPs are always defanged or replaced.

## 1. Existing work and what this adds

| Work | What it already does |
|---|---|
| [Cowrie](https://github.com/cowrie/cowrie) (BSD-3-Clause) | SSH/Telnet honeypot with [JSON events](https://docs.cowrie.org/en/latest/OUTPUT.html) and many output plugins |
| [Cowrie Docker image](https://docs.cowrie.org/en/latest/docker/README.html) | Official `cowrie/cowrie`, ports 2222/2223, configured by `COWRIE_*` variables |
| [T-Pot](https://github.com/telekom-security/tpotce) (GPL-3.0) | Many honeypots, including a full Elastic Stack dashboard layer. Far more capable than this |
| [CoBlush/cowrie](https://github.com/CoBlush/cowrie) (licence UNVERIFIED) | Builds a timeline from exported logs and shows it in an HTML page |
| [N. Patterson write-up](https://noelpat.github.io/Filtering-commands-from-cowrie-logs.html) (licence UNVERIFIED) | Script that filters commands from `cowrie.json` |

**What this adds, honestly:** no new detection or research capability. It is a small, readable learning project:
- A parser and Markdown triage report that needs no database, no Elastic stack and only the Python standard library.
- Anonymisation and defanging on by default, with a test that fails if a raw IP or URL reaches a report.
- A local-only demo with no published ports, plus a check that the honeypot network cannot reach outside.

The search was short, so it does not show that no similar tool exists. No code is copied from the projects above.

## 2. Scope

**v1 (smallest end-to-end):**
1. `docker-compose.yml`: Cowrie plus a one-shot `simulator` container on one internal network. SSH only.
2. `simulate.py`: a fixed, harmless script of failed logins, one successful login and a few commands. Commands use reserved names (`example.com`) and documentation IP ranges (RFC 5737).
3. `parse.py`: reads `cowrie.json` line by line into plain dicts. Bad lines are counted, not silently dropped.
4. `report.py`: writes `report.md` with event counts, sessions, login failures and successes, top usernames,
   commands per session, download attempts (defanged URL, SHA-256) and a list of rejected lines.
5. One demo command (`python demo.py`): start, simulate, copy the log out, stop, write the report.
6. `pytest` tests on a synthetic fixture; GitHub Actions runs the parser and report tests and `docker compose config`.
   The container demo stays local.

**Later, only if asked:** Telnet, a few rule-based session tags (for example "download attempt"), HTML output.

## 3. Data sources and licences

| Data | Use | Licence / status |
|---|---|---|
| Hand-written fixture, **labelled SYNTHETIC** | Tests and a no-Docker demo | Own work |
| Log from the local simulator, **labelled SYNTHETIC** | End-to-end demo | Own traffic, real Cowrie format |
| [CyberLab honeynet dataset](https://zenodo.org/records/3687527), 2019-05-13 to 2020-02-29 | Optional, not in v1 | CC BY 4.0 (checked on the Zenodo record). IPs pseudonymised by its authors. Field names differ from native logs in places; full schema compatibility UNVERIFIED |

- No dataset is downloaded without approval (daily files are about 1.6 to 122 MB). Raw data is never committed.
- If CyberLab is used: cite it, and drop geolocation fields and passwords from any output.
- The `cowrie/cowrie` image contains third-party packages; their individual licences are UNVERIFIED. The image is referenced, not redistributed.

**Privacy:** source IPs are personal data.
- Every IP (fields and free text) becomes `ip-<short HMAC>` using a random key that is never saved. A plain hash
  of an IPv4 address can be reversed by trying them all.
- Login passwords are never printed, only their count and length. `user:password@` in URLs is redacted; other
  passwords typed inside commands are not detected. Usernames outside a small common list (`root`, `admin`, ...) become `user-<hash>`.
- URLs are written as `hxxp[://]host[.]tld`. Attacker text is escaped so it cannot render as Markdown links or HTML.
- `*.log`, `*.json` outside `fixtures/`, and `out/` are git-ignored. This lowers risk; free text can still hold personal data.

## 4. Architecture

```
internal network "honeynet" (no published ports, no route out)
  [simulator] --SSH :2222--> [cowrie] --> named volume (var/log/cowrie/cowrie.json)
                                              |  docker compose cp
host:  parse.py -> anonymise/defang -> report.py -> out/report.md
```

Compose measures:
- Network with [`internal: true`](https://docs.docker.com/reference/compose-file/networks/) and
  [gateway mode `isolated`](https://docs.docker.com/engine/network/port-publishing/), so the host bridge gets no address (needs Docker Engine 28 or newer).
- No `ports:`, no host networking, no privileged mode, no Docker socket, no bind mounts into Cowrie.
- `cap_drop: [ALL]`, `no-new-privileges`, memory and PID limits. The image already runs as UID 999 on a
  [distroless base](https://raw.githubusercontent.com/cowrie/cowrie/main/docker/Dockerfile). Read-only root filesystem if Cowrie tolerates it.
- Images pinned by digest and Python packages pinned by version.

**Limits of this isolation:**
- Containers share a kernel (on Windows, the Docker Desktop VM's kernel). A kernel or runtime escape defeats it.
- The simulator and Cowrie can reach each other by design.
- Building the simulator image and pulling images needs internet; only the running containers are cut off.
- Because nothing is published, real attackers cannot reach it. It is **not** a deployable honeypot.
  Going public would need a separate dedicated host, outbound filtering, monitoring, retention rules and legal review.

## 5. Success metric

| Check | Target |
|---|---|
| Report counts against expected values for the synthetic fixture | 100% match |
| Raw IPv4/IPv6 addresses or live URLs in any generated report (automated test) | 0 |
| Outbound connection attempts from the honeynet (to an IP, a DNS name and the host) | all fail |
| `python demo.py` on a clean clone with Docker, images already pulled | finishes and writes the report |

A match on self-made data shows the code does what was intended. It says nothing about real attack coverage.

## 6. Out of scope
Deployment or any internet exposure; real attacker collection; malware download, storage or analysis;
dashboards, databases, Elastic/Splunk; threat-intel lookups and paid APIs; machine learning; alerting;
attributing attackers; other honeypot types.

## 7. Risks

| Risk | Mitigation |
|---|---|
| **Looks like "just ran Cowrie in Docker"** (biggest) | Say what is reused; put the effort into anonymisation and tests |
| Isolation assumed but not true | The demo runs the outbound test; publish its real output |
| Someone adds `ports:` and exposes it | Test that fails if the Compose file has `ports:` or host networking; README warning |
| Personal data leaks through free text or committed logs | Defaults above, leak test, git-ignore, manual check before any publish |
| Log format changes between Cowrie versions | Pin image digest; tolerate unknown events and missing fields |
| Synthetic results read as real | Label in the report header and README |

## 8. Decisions

SSH only in v1. Synthetic data only; the CyberLab dataset is not used. MIT licence.
