# VPN Benchmark Lab

Benchmark Tailscale, NetBird, EasyTier and WireGuardNT on the same ephemeral Windows Server 2025 runner, with an authorized, dedicated lab endpoint. No exit-node, production network, firewall evasion, or persistent VPN service is part of this project.

## CI phases
- Push: Windows runner smoke test (no VPN credentials or external traffic benchmark).
- Manual workflow: sequential TCP throughput tests on a dedicated lab endpoint, only in a private repository.

## Prepare the lab
Use a VM you administer, with iperf3 server on TCP 5201 accessible only via the isolated VPN test networks. Configure the four VPN peers and non-overlapping subnets on that same endpoint. Do not expose iperf3 to the Internet. Set up short-lived credentials limited to the lab; never use personal or workplace VPN configuration. For a fair comparison, use the same endpoint, direct paths, and versions, and keep other traffic off the test link.

Change this repository to **Private** before running measurements. In Settings > Secrets and variables > Actions, add:
- TS_AUTHKEY, TS_TARGET (ephemeral test auth key and server VPN IPv4)
- NB_SETUP_KEY, NB_TARGET (test setup key and server VPN IPv4)
- ET_CONFIG, ET_TARGET (test TOML config with no exit node, server VPN IPv4)
- WG_CONFIG, WG_TARGET (test WireGuard config with only lab host/subnet routes, server VPN IPv4)
- Optional BASELINE_TARGET (private, authorized non-VPN lab endpoint)
- Optional variables NB_VERSION, NB_MANAGEMENT_URL.

Run Actions > Windows VPN Benchmark > Run workflow, selecting 3 or 5 repetitions and 15 or 30 seconds. Download the CSV/JSON artifact. Results are client-side system CPU and process working set, not isolated VPN CPU or kernel RAM; ICMP latency/loss is idle only. Verify P2P versus relay before comparing. No server CPU, exit-node or UDP load tests yet. Windows iperf3 is a third-party build. This is an experimental harness, not a completed benchmark. Clean up lab peers and revoke test keys after use.

GitHub-hosted runners cannot guarantee direct inbound reachability between jobs; the fixed endpoint is required for the full comparison. Runner smoke tests do not measure VPN performance.
