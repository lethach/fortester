param([Parameter(Mandatory=$true)][string]$PeerExe,[ValidateSet('upstream','tailscale')][string]$Engine,[ValidateSet('std','rio')][string]$Bind,[ValidateSet(1,8,16,32,64)][int]$Batch)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows'){throw 'Ephemeral Windows CI only'}
$caseId="$Engine-$Bind-b$Batch"
$root=Join-Path $PWD "results-rio-v11/$caseId"
$env:FORTESTER_BIND=$Bind
$env:FORTESTER_BATCH="$Batch"
$tmp=Join-Path $env:RUNNER_TEMP ('ftnt-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $root,$tmp|Out-Null
$PeerExe=(Resolve-Path $PeerExe).Path
$wg=Join-Path $env:ProgramFiles 'WireGuard/wg.exe'
$wireguard=Join-Path $env:ProgramFiles 'WireGuard/wireguard.exe'
$adapterName='FortesterNT'
$target='198.18.77.2'
$source='198.18.77.1'
$rows=[Collections.Generic.List[object]]::new()
$trialId=0
$firewallRule='FortesterRaw-'+[guid]::NewGuid().ToString('N')
$status='failed';$stage='initialization';$peer=$null;$installed=$false
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class FortesterCpu {
 [DllImport("kernel32.dll", SetLastError=true)]
 static extern bool GetSystemTimes(out long idle, out long kernel, out long user);
 public static long[] Read() {
  long i,k,u;
  if(!GetSystemTimes(out i,out k,out u)) throw new System.ComponentModel.Win32Exception();
  return new long[] { k+u,i };
 }
}
'@
function CpuPct($a,$b){
 $total=$b[0]-$a[0];$idle=$b[1]-$a[1]
 if($total -le 0){return $null}
 [math]::Round(100*(1-$idle/$total),3)
}
function HostRetrans {
 try{[uint64](Get-CimInstance Win32_PerfRawData_Tcpip_TCPv4 -ErrorAction Stop).SegmentsRetransmittedPersec}catch{return $null}
}
function Transfer {
 $s=(& $wg show $adapterName transfer|Select-Object -First 1)
 if($LASTEXITCODE -or !$s){throw 'No peer transfer counters'}
 $a=$s.Trim() -split '\s+'
 if($a.Count -ne 3){throw 'Invalid transfer counters'}
 return [pscustomobject]@{rx=[uint64]$a[1];tx=[uint64]$a[2]}
}
function CheckPath {
 $a=Get-NetAdapter -Name $adapterName
 if($a.InterfaceDescription -notmatch 'WireGuard'){throw 'Expected WireGuardNT adapter'}
 if(Get-NetIPAddress -IPAddress $target -ErrorAction SilentlyContinue){throw 'Remote tunnel IP is local to Windows: invalid lab'}
 $r=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "$target/32" -ErrorAction Stop)
 if(!($r|Where-Object InterfaceIndex -eq $a.ifIndex)){throw 'Target not routed via WireGuardNT'}
 if(!(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4|Where-Object IPAddress -eq $source)){throw 'Tunnel source missing'}
 $ipif=Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4
 # NlMtuBytes is the cmdlet parameter; MSFT_NetIPInterface exposes NlMtu.
 $actualMtu=$ipif.NlMtu
 if($null -eq $actualMtu){$actualMtu=$ipif.CimInstanceProperties['NlMtu'].Value}
 if($null -eq $actualMtu){throw 'Cannot read actual interface MTU'}
 Write-Host "WINDOWS_MTU actual=$actualMtu expected=1360"
 if([int]$actualMtu -ne 1360){throw "MTU mismatch actual=$actualMtu expected=1360"}
 $ep=(& $wg show $adapterName endpoints|Select-Object -First 1)
 if($LASTEXITCODE -or $ep -notmatch '127\.0\.0\.1:51821\s*$'){throw 'Unexpected peer endpoint'}
 return $a
}
function CheckHandshake {
 $line=(& $wg show $adapterName latest-handshakes|Select-Object -First 1)
 if($LASTEXITCODE -or !$line -or [long](($line.Trim() -split '\s+')[-1]) -le 0){throw 'No authenticated handshake'}
}
function Median($a) {
 $x=@($a|Sort-Object)
 if(!$x.Count){return $null}
 $i=[int][math]::Floor($x.Count/2)
 if($x.Count%2){return $x[$i]}
 return ($x[$i-1]+$x[$i])/2
}
function P95($a) {
 $x=@($a|Sort-Object)
 if(!$x.Count){return $null}
 return $x[[int][math]::Ceiling(.95*$x.Count)-1]
}
function RunRaw([int]$streams,[int]$seconds,[int]$rate,[int]$rep,[bool]$warm=$false){
 $script:trialId++
 $id=$script:trialId
 $before=if(!$warm){Transfer}else{$null}
 $cpu0=[FortesterCpu]::Read()
 $json=(& $PeerExe sink $tmp $id $seconds $rate $streams)-join ''
 if($LASTEXITCODE){throw 'Raw UDP sink failed'}
 $cpu1=[FortesterCpu]::Read()
 $o=$json|ConvertFrom-Json
 if($o.received_bytes -le 0){throw 'No authenticated UDP payload received'}
 CheckHandshake
 $after=Transfer
 if($warm){Write-Host "RAW_WARMUP $json";return}
 $delta=$after.rx-$before.rx
 if($delta -lt $o.received_bytes){throw 'Tunnel counter delta does not account for received bytes'}
 $row=[pscustomobject]@{
  vpn='wireguardnt';case_id=$caseId;peer_engine=$Engine;bind=$Bind;requested_batch=$Batch;direction='download';streams=$streams;repeat=$rep
  target_mbps=$rate;seconds=$o.seconds;offered_mbps=[math]::Round($o.offered_mbps,3)
  received_mbps=[math]::Round($o.received_mbps,3)
  offered_packets=$o.offered_packets;received_packets=$o.received_packets
  mean_packets_per_read=[math]::Round($o.mean_packets_per_read,3);read_calls=$o.read_calls
  loss_pct=[math]::Round($o.loss_pct,4);duplicates=$o.duplicates;reordered_within_stream=$o.reordered_within_stream
  system_cpu_pct=CpuPct $cpu0 $cpu1
  received_bytes=$o.received_bytes;tunnel_counter_delta_bytes=$delta
  target_met=if($rate){$o.received_mbps -ge .95*$rate}else{$null}
 }
 $rows.Add($row)
 $rows|Export-Csv "$root/measurements.csv" -NoTypeInformation
 Write-Host ("RIO_TRIAL "+($row|ConvertTo-Json -Compress))
 Start-Sleep -Seconds 1
}

try{
 $stage='record host'
 Get-CimInstance Win32_Processor|Select-Object Name,NumberOfLogicalProcessors|ConvertTo-Json|Set-Content "$root/cpu.json"
 Get-CimInstance Win32_OperatingSystem|Select-Object Caption,Version,TotalVisibleMemorySize|ConvertTo-Json|Set-Content "$root/os.json"
 $stage='validate preinstalled signed WireGuard'
 if(!(Test-Path $wg) -or !(Test-Path $wireguard)){throw 'WireGuard signed MSI prerequisite missing'}
 if(Get-NetIPAddress -IPAddress $source -ErrorAction SilentlyContinue){throw 'Previous lab tunnel not cleaned up'}
 if(!(Test-Path "$PWD/results-rio-v11/msi.json")){throw 'MSI verification evidence missing'}
 Copy-Item "$PWD/results-rio-v11/msi.json" "$root/msi.json"
 $stage='create isolated peer'
 $localPrivate=(& $wg genkey).Trim()
 $localPublic=($localPrivate|& $wg pubkey).Trim()
 $remotePrivate=(& $wg genkey).Trim()
 $remotePublic=($remotePrivate|& $wg pubkey).Trim()
 $remoteHex=[Convert]::ToHexString([Convert]::FromBase64String($remotePrivate)).ToLowerInvariant()
 $localPubHex=[Convert]::ToHexString([Convert]::FromBase64String($localPublic)).ToLowerInvariant()
 $remoteConf=Join-Path $tmp 'peer.uapi'
 $remoteData=@"
private_key=$remoteHex
listen_port=51821
public_key=$localPubHex
allowed_ip=$source/32
endpoint=127.0.0.1:51820

"@
 [IO.File]::WriteAllText($remoteConf,$remoteData.Replace([string][char]13,'')+[char]10)
 $peer=Start-Process $PeerExe -ArgumentList @('peer',('"{0}"' -f $remoteConf),('"{0}"' -f $tmp)) -RedirectStandardOutput "$tmp/peer.log" -RedirectStandardError "$tmp/peer-error.log" -PassThru -WindowStyle Hidden
 $ready=$false
 for($i=0;$i -lt 30;$i++){
  if($peer.HasExited){throw 'Peer exited before ready'}
  if((Get-Content "$tmp/peer.log" -Raw -ErrorAction SilentlyContinue) -match 'PEER_READY'){$ready=$true;break}
  Start-Sleep -Seconds 1
 }
 if(!$ready){throw 'Peer not ready'}
 $peerConfig=(Get-Content "$tmp/peer.log"|Where-Object {$_ -match '^PEER_CONFIG '}|Select-Object -Last 1)
 if(!$peerConfig -or $peerConfig -notmatch "requested=$Bind tun_batch=$Batch bind_batch="){throw 'Missing peer bind/batch evidence'}
 if($Bind -eq 'rio' -and $peerConfig -notmatch 'WinRingBind'){throw 'RIO backend not active'}
 if($Bind -eq 'std' -and $peerConfig -notmatch 'StdNetBind'){throw 'Standard UDP backend not active'}
 Write-Host "RIO_CASE $caseId $peerConfig"
 $peerConfig|Set-Content "$root/peer-config.txt"
 $stage='install WireGuardNT tunnel'
 $conf=Join-Path $tmp "$adapterName.conf"
 $config=@"
[Interface]
PrivateKey = $localPrivate
Address = $source/32
ListenPort = 51820
MTU = 1360

[Peer]
PublicKey = $remotePublic
AllowedIPs = $target/32
Endpoint = 127.0.0.1:51821
"@
 [IO.File]::WriteAllText($conf,$config+[char]10)
 $p=Start-Process $wireguard -ArgumentList @('/installtunnelservice',('"{0}"' -f $conf)) -Wait -PassThru
 if($p.ExitCode){throw 'WireGuardNT tunnel installation failed'}
 $installed=$true
 $a=$null
 for($i=0;$i -lt 20;$i++){
  $a=Get-NetAdapter -Name $adapterName -ErrorAction SilentlyContinue
  if($a){break}
  Start-Sleep -Seconds 1
 }
 if(!$a){throw 'WireGuardNT adapter not found'}
 # Wait for the tunnel service to finish network configuration; never skip validation.
 $pathReady=$false
 for($i=0;$i -lt 20;$i++){
  try{$a=CheckPath;$pathReady=$true;break}
  catch{if($i -eq 19){throw};Start-Sleep -Seconds 1}
 }
 if(!$pathReady){throw 'Tunnel path not ready'}
 $a|Select-Object Name,InterfaceDescription,DriverVersion,Status,ifIndex|ConvertTo-Json|Set-Content "$root/driver.json"
 Get-CimInstance Win32_SystemDriver|Where-Object Name -Match 'WireGuard'|Select-Object Name,State,PathName|ConvertTo-Json|Set-Content "$root/system-driver.json"
 $stage='scoped UDP receiver firewall rule and authenticated raw warmup'
 New-NetFirewallRule -Name $firewallRule -DisplayName $firewallRule -Direction Inbound -Action Allow -Protocol UDP -LocalAddress $source -RemoteAddress $target -LocalPort '5202-5205' -InterfaceAlias $adapterName -Program $PeerExe|Out-Null
 RunRaw 1 2 100 0 $true
 Write-Host ('WINDOWS_PATH_VERIFIED '+($a|Select-Object Name,InterfaceDescription,DriverVersion|ConvertTo-Json -Compress))
 $stage='raw IPv4 UDP download throughput'
 foreach($rep in 1..3){RunRaw 4 8 0 $rep}
 $stage='matched offered 1 Gbps UDP'
 foreach($rep in 1..3){RunRaw 1 8 1000 $rep}
 if($rows.Count -ne 6){throw 'Incomplete trial count'}
 $null=CheckPath
 CheckHandshake
 $status='completed'
} catch {
 Write-Host "WINDOWS_FAILED stage=$stage type=$($_.Exception.GetType().Name)"
 Write-Host $_.Exception.Message
} finally {
 Remove-NetFirewallRule -Name $firewallRule -ErrorAction SilentlyContinue
 if($installed){Start-Process $wireguard -ArgumentList @('/uninstalltunnelservice',$adapterName) -Wait}
 if($peer -and !$peer.HasExited){Stop-Process -Id $peer.Id -Force -ErrorAction SilentlyContinue}
 if($status -ne 'completed' -and (Test-Path "$tmp/peer-error.log")){Get-Content "$tmp/peer-error.log" -Tail 6|ForEach-Object{$_ -replace '(?i)(private.?key|pki\.key).*','$1 [redacted]'}}
 Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
 ConvertTo-Json -InputObject @($rows.ToArray()) -Depth 5|Set-Content "$root/measurements.json"
 $summary=@(foreach($g in ($rows|Group-Object streams,target_mbps)){
  [pscustomobject]@{
   vpn='wireguardnt';case_id=$caseId;peer_engine=$Engine;bind=$Bind;requested_batch=$Batch;direction='download';streams=$g.Group[0].streams;target_mbps=$g.Group[0].target_mbps;runs=$g.Count
   median_packets_per_read=Median $g.Group.mean_packets_per_read
   median_offered_mbps=Median $g.Group.offered_mbps
   median_received_mbps=Median $g.Group.received_mbps
   median_loss_pct=Median $g.Group.loss_pct
   median_duplicates=Median $g.Group.duplicates
   median_reordered_within_stream=Median $g.Group.reordered_within_stream
   mean_system_cpu_pct=[math]::Round(($g.Group|Measure-Object system_cpu_pct -Average).Average,3)
   all_trials_met_target=if($g.Group[0].target_mbps){@($g.Group|Where-Object target_met -ne $true).Count -eq 0}else{$null}
  }
 })
 ConvertTo-Json -InputObject $summary -Depth 5|Set-Content "$root/summary.json"
 $summary|Export-Csv "$root/summary.csv" -NoTypeInformation
 [pscustomobject]@{status=$status;stage=$stage;completed_trials=$rows.Count;planned_trials=6;topology='Same Windows VM; raw IPv4/UDP synthetic peer without gVisor TCP/IP; authenticated encrypted loopback tunnel to native Windows UDP socket';cpu_scope='whole VM including sender and receiver, startup and drain';mtu=1360;udp_payload_bytes=1332;benchmark='raw UDP; offered versus unique received; not TCP goodput';loss_scope='end-to-end including generator-to-engine queue, tunnel and native sink; not isolated network packet loss'}|ConvertTo-Json|Set-Content "$root/status.json"
 Write-Host ("RIO_SUMMARY "+(ConvertTo-Json -InputObject $summary -Compress))
 Write-Host "RIO_STATUS $caseId $status $($rows.Count)/6"
 if($env:GITHUB_STEP_SUMMARY){
  "### Raw UDP download - $caseId - $status ($($rows.Count)/6)" >> $env:GITHUB_STEP_SUMMARY
  'No gVisor; native Windows UDP receiver. Not directly comparable with TCP.' >> $env:GITHUB_STEP_SUMMARY
  ($summary|ConvertTo-Json -Depth 5) >> $env:GITHUB_STEP_SUMMARY
 }
}
if($status -ne 'completed'){exit 1}
