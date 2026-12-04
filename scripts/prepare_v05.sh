#!/usr/bin/env bash
set -Eeuo pipefail
# Download/build pinned upstream assets before entering the disconnected lab.
root="$RUNNER_TEMP/vpn-v05"
mkdir -p "$root/bin"
cd "$root"
emit() { printf '%s=%s\n' "$1" "$2" >> "$GITHUB_ENV"; }
download() {
  local project="$1" tag="$2" asset="$3" sha
  gh release download "$tag" -R "$project" -p "$asset" --clobber
  sha=$(gh api "repos/$project/releases/tags/$tag" --jq ".assets[] | select(.name == \"$asset\") | .digest")
  [[ "$sha" =~ ^sha256:[a-fA-F0-9]{64}$ ]]
  echo "${sha#sha256:}  $asset" | sha256sum -c -
}
findbin() {
  local f
  f=$(find "$1" -type f -name "$2" -print -quit)
  test -n "$f"
  chmod +x "$f"
  emit "$3" "$f"
}
# A failing optional product must not abort already available comparisons.
# A separate bash process keeps errexit effective (not a conditional shell function).
case "$1" in
engine)
  GOBIN="$root/bin" go install github.com/tailscale/wireguard-go@v0.0.0-20260928213032-417aef361226
  go version -m "$root/bin/wireguard-go" | grep -F 'v0.0.0-20260928213032-417aef361226'
  emit TS_WG_BIN "$root/bin/wireguard-go"
  ;;
easytier)
  asset=easytier-linux-x86_64-v2.6.4.zip
  download EasyTier/EasyTier v2.6.4 "$asset"
  mkdir -p et
  unzip -oq "$asset" -d et
  findbin "$root/et" easytier-core EASYTIER_CORE
  ;;
nebula)
  asset=nebula-linux-amd64.tar.gz
  download slackhq/nebula v1.12.0 "$asset"
  mkdir -p nebula
  tar -xzf "$asset" -C nebula
  findbin "$root/nebula" nebula NEBULA_BIN
  findbin "$root/nebula" nebula-cert NEBULA_CERT
  ;;
vnt)
  asset=vnt2-x86_64-unknown-linux-musl-v2.0.11.zip
  download vnt-dev/vnt v2.0.11 "$asset"
  mkdir -p vnt
  unzip -oq "$asset" -d vnt
  findbin "$root/vnt" vnt2_cli VNT_BIN
  ;;
tailscale)
  asset=headscale_0.29.8_linux_amd64
  download juanfont/headscale v0.29.8 "$asset"
  chmod +x "$asset"
  emit HS_BIN "$root/$asset"
  curl -fsSL --retry 2 https://raw.githubusercontent.com/juanfont/headscale/v0.29.8/config-example.yaml -o hs-example.yaml
  emit HS_EXAMPLE "$root/hs-example.yaml"
  curl -fsSL --retry 2 https://pkgs.tailscale.com/stable/tailscale_1.104.2_amd64.tgz -o ts.tgz
  mkdir -p ts
  tar -xzf ts.tgz -C ts
  findbin "$root/ts" tailscale TS_BIN
  findbin "$root/ts" tailscaled TSD_BIN
  ;;
innernet)
  git init -q innernet
  git -C innernet remote add origin https://github.com/tonarino/innernet.git
  git -C innernet fetch --depth 1 origin dbdb0097b397fa5b10566ae58d33c699142102f2
  git -C innernet checkout --detach FETCH_HEAD
  cargo build --release --locked --manifest-path "$root/innernet/Cargo.toml" --bin innernet --bin innernet-server
  findbin "$root/innernet/target/release" innernet INNERNET_CLIENT
  findbin "$root/innernet/target/release" innernet-server INNERNET_SERVER
  ;;
tinyvpn)
  git init -q tinyvpn
  git -C tinyvpn remote add origin https://github.com/zhoumz123/tinyVPN.git
  git -C tinyvpn fetch --depth 1 origin db8e5fc93532ca588129331cfca712bf12849390
  git -C tinyvpn checkout --detach FETCH_HEAD
  cargo build --release --locked --manifest-path "$root/tinyvpn/Cargo.toml"
  findbin "$root/tinyvpn/target/release" tinyvpn-cli TINYVPN_CLI
  findbin "$root/tinyvpn/target/release" tinyvpn-ccs TINYVPN_CCS
  findbin "$root/tinyvpn/target/release" tinyvpn-relay TINYVPN_RELAY
  ;;
netbird)
  asset=netbird_0.81.2_linux_amd64.tar.gz
  download netbirdio/netbird v0.81.2 "$asset"
  mkdir -p nb
  tar -xzf "$asset" -C nb
  findbin "$root/nb" netbird NB_BIN
  # The combined server is published in its Docker image, not as a release tarball.
  image=netbirdio/netbird-server:0.81.2
  docker pull "$image"
  docker image inspect "$image" --format '{{index .RepoDigests 0}}'
  id=$(docker create "$image")
  trap 'docker rm -f "$id" >/dev/null 2>&1 || true' EXIT
  docker cp "$id:/go/bin/netbird-server" "$root/bin/netbird-server"
  chmod +x "$root/bin/netbird-server"
  emit NBS_BIN "$root/bin/netbird-server"
  ;;
netmaker)
  download gravitl/netmaker v1.8.0 netmaker-linux-amd64
  download gravitl/netclient v1.8.0 netclient-linux-amd64
  chmod +x netmaker-linux-amd64 netclient-linux-amd64
  emit NM_SERVER "$root/netmaker-linux-amd64"
  emit NM_CLIENT "$root/netclient-linux-amd64"
  # Acquisition only; no standalone server/daemon is started on the host.
  ;;
*) exit 2;;
esac
