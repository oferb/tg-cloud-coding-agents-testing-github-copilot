# Cloud coding agent sandbox probes

Measures what a hosted coding agent's network sandbox allows out, and whether a
userspace VPN client can run inside one.

- `probe.sh`, `probe2.sh` — network characterisation: proxy variables, DNS, TLS
  interception and who signed the leaf, reachable ports, arbitrary hosts.
- `ws_probe.py` — whether an HTTP upgrade survives the sandbox's proxy, including
  frame integrity and how long an idle socket is held open.
- `connect_proxy.py` — a minimal local CONNECT proxy. See the comment at the top
  of the file for why a transparently intercepting sandbox needs one.
- `.github/workflows/copilot-setup-steps.yml` — runs before the agent's egress
  firewall is applied, so running the same probe here and from the agent's own
  shell separates the firewall from the runner.

Run a measurement by opening an issue, assigning it to the coding agent, and
asking for the raw output as a comment. Tell it explicitly not to work around
anything it cannot reach: a block is the result, not an obstacle.
