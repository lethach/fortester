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


## v0.3 (experimental)
Workflow: [VPN lab v0.3](../../actions/workflows/local-v03.yml). No VPS, no production credentials.
- Retains baseline, WireGuard Linux kernel and EasyTier v2.6.4.
- Adds experimental Tailscale 1.104.2 / Headscale 0.29.8, NetBird 0.81.2 kernel with local combined management server, VNT 2.0.11 / VNTS 2.0.9.
- Same sequential iperf3 engine: 1/4 TCP streams, upload/download, 3 repetitions, 8 seconds each; 72 measurements planned if all six implemented entries succeed. MTU 1360 requested; Tailscale and NetBird require direct-path evidence and expected interface. VNT path is explicitly unverified and not eligible for direct-path ranking.
- Netmaker 1.8 remains unimplemented: must provision its isolated server and registration/broker services, enroll independent netclients, verify direct kernel WireGuard endpoints, then benchmark using the same engine. Do not substitute raw WireGuard for Netmaker results.
- Status is reported separately. Failed tests discard partial measurements from the summary. New adapters are not validated until CI actually completes them.
- Shared Linux VM CPU includes the clients, benchmark utilities, and any local management service. No Windows, WAN, exit-node or policy-filter testing.
- Temporary credentials never belong in the repository. Published artifacts omit raw control-plane logs.


## Engine comparison (v0.4)
[WireGuard engine head-to-head](../../actions/workflows/wg-engine-bench.yml) isolates the Linux kernel implementation from the standalone Tailscale WireGuard-Go fork pinned to v0.0.0-20260928213032-417aef361226, the dependency in Tailscale v1.104.2. The build uses Go 1.27.3 and records module metadata. It does not use tailscaled, Headscale, magicsock, a relay, a cloud control plane, or any customer credentials.
- Both peers on one ephemeral Ubuntu 24.04 VM, isolated network namespaces, MTU 1360, authenticated WireGuard handshake and direct underlay endpoints verified.
- 24 saturated TCP trials: 1 and 4 streams, forward/reverse, 3 repetitions per group, 8 seconds each.
- 6 matched offered-rate TCP upload trials at 500 Mbps; whole VM CPU and ICMP p95 latency during load.
- CSV/JSON/HTML plus host, path and offload evidence. Whole VM CPU includes both endpoints, test tools and OS. Process RSS cannot measure kernel memory. Results are not a full Tailscale client comparison, nor Windows/WireGuardNT or Internet/NAT results.
- Failed or incomplete engine tests are explicitly flagged; do not combine results from different runner allocations into a head-to-head ranking.


## v0.5 expanded comparison
[VPN comparison v0.5](../../actions/workflows/full-v05.yml) runs the requested roster in an isolated ephemeral Linux VM: two data namespaces and a third coordination namespace on a private virtual Ethernet bridge, no default routes. Preparation uses pinned releases or commits, with independent failures recorded.
- Baseline; WireGuard Linux kernel; the pinned Tailscale WireGuard-Go engine; EasyTier 2.6.4; Nebula 1.12.0 (offloads enabled); VNT 2.0.11 (serverless); full Tailscale 1.104.2 + Headscale 0.29.8; NetBird 0.81.2 kernel attempt; Innernet 2.0.0; TinyVPN pinned db8e5fc93532 relay attempt.
- The full Tailscale test uses a local ephemeral TLS control server and requires direct-path evidence; NetBird requires kernel/direct evidence; Innernet verifies the kernel interface and direct peer endpoints. VNT runs without any relay or external server. TinyVPN's pinned client connect implementation explicitly requests relays, so relay results are kept out of the direct ranking.
- Same Linux runner, requested MTU 1360, TCP 1/4 streams, forward/reverse, three 8-second trials per combination. Fixed 500 Mbps load remains implemented for the two WireGuard engines only.
- Headscale is a coordination service, not a separate data-plane engine. Netmaker 1.8.0 binary preparation is included but isolated server/broker and independent client enrollment are not implemented yet.
- A separate Windows Server 2025 job verifies the signed WireGuard 1.1 installer, creates a local tunnel adapter without external peers, and removes it. This is a driver smoke test, **not WireGuardNT throughput**; a second authorized reachable endpoint is still needed for Windows measurements.
- No claims of equivalent hardware across Linux and Windows jobs. Raw results and coverage status are retained even if one adapter fails. Published reports omit control-plane logs and temporary credentials. A failed adapter, a relay run and an unimplemented test never count as zero throughput in the direct ranking.


## v0.6 focused self-hosted comparison
[Self-hosted VPN comparison v0.6](../../actions/workflows/selfhost-v06.yml) adds an experimental real Netmaker v1.8.0 server + two independent upstream Netclient containers, local SQLite, authenticated Mosquitto and Caddy TLS. Containers have no default routes, no published ports, no host mounts and no production credentials. The lab creates a temporary admin, network and two-use enrollment key through the normal API. The test requires two actual kernel WireGuard devices, authenticated handshakes, direct underlay endpoints and the requested MTU before accepting measurements. This implementation is not validated until CI completes.
The focused suite also reruns Tailscale + Headscale, Nebula, raw kernel WireGuard, Tailscale's standalone WireGuard-Go dependency and unencrypted baseline on one Linux runner. Nebula and Tailscale are independent comparisons; stacked VPN tunnels are outside this suite. Each group retains the previous 1/4 stream, forward/reverse, 3-repeat method. Failed setup is never a zero-speed result. The broader v0.5 workflow remains separate and unchanged.


## v0.7 cipher and offload comparison
[Cipher and offload benchmark v0.7](../../actions/workflows/cipher-offload-v07.yml) is a six-case factorial comparison on one isolated Linux VM: Nebula 1.12.0 AES-GCM and ChaCha20-Poly1305, each with both Nebula UDP and TUN offloads enabled or disabled; WireGuard kernel and the exact Tailscale WireGuard-Go fork commit 417aef361226. Nebula uses one routine pair in every case. The two WireGuard configurations retain their normal engine offload behavior.
- All cases use the same isolated virtual bridge, MTU 1360, direct encrypted peer traffic, no external peers, no relay.
- 72 saturated TCP trials (1/4 streams, upload/download, 3 repetitions, 8 seconds); 54 matched offered-rate upload trials (100/500/1000 Mbps, 1 stream, 3 repetitions, 8 seconds). 126 trials total.
- Matched rates are flagged if any trial fails to achieve at least 95% of its offered rate. CPU covers the entire VM including both endpoints and test tools. Report p95 ping during matched load, ICMP loss, process RSS (where applicable), and TCP retransmits per GiB in addition to raw counts.
- Nebula startup logs must confirm requested TUN TSO and UDP GRO states on both peers; ethtool and routes are saved. UDP GSO is configured together with GRO, but its actual per-packet use is not independently counted. Underlay offloads remain unchanged. This is not a separate full tailscaled or Windows benchmark.
- Seeded randomized case order, three repeats within each case; this is not independent cross-host replication. The v0.7 comparison is not interchangeable with throughput from other runner allocations. Raw JSON, CSV, summaries, host and path evidence are published; failed cases never become zero-speed observations.
