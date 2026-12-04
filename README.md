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

## v0.2: independent Linux lab (no external endpoint)

The **Isolated Linux VPN benchmark** workflow automatically runs on push to its script/workflow or on manual dispatch. It uses two Linux network namespaces joined by a veth pair on one ubuntu-24.04 runner, no default routes, no production accounts or network secrets. All test traffic is confined to the two namespaces. Public repository use is supported for this finite software test.

- Baseline veth, WireGuard Linux kernel, EasyTier v2.6.4 UDP with encryption.
- TCP 1/4 streams, forward/reverse, three 8-second trials per combination; 36 planned measurements total. MTU 1360 requested on each tested interface.
- Whole-VM CPU, VPN user-process RSS (not kernel memory), idle RTT p95, ICMP loss, retransmissions. CPU is shared by both endpoints and the test tools.
- CSV, JSON, HTML and individual iperf results; status identifies failures and partial samples. Download the artifact or read the job summary.
- This is **not** a two-VM or Windows test, a WAN/NAT test or a test of enterprise filtering. WireGuard Linux is not WireGuardNT. Tailscale, NetBird, VNT and Firezone are not yet included in the independent Linux workflow. The existing Windows workflow is unchanged and still needs a dedicated authorized endpoint.
