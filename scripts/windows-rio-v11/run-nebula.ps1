param([Parameter(Mandatory=$true)][string]$PeerExe,[Parameter(Mandatory=$true)][string]$NebulaExe,[Parameter(Mandatory=$true)][string]$CertExe)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows'){throw 'Ephemeral Windows CI only'}
$root=Join-Path $PWD 'results-rio-v11/nebula-aes-rio-b1'
$tmp=Join-Path $env:RUNNER_TEMP ('ftnebula-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $root,$tmp|Out-Null
$PeerExe=(Resolve-Path $PeerExe).Path
$NebulaExe=(Resolve-Path $NebulaExe).Path
$CertExe=(Resolve-Path $CertExe).Path
$adapterName='FortesterNebula'
$target='198.18.77.2'
$source='198.18.77.1'
$rows=[Collections.Generic.List[object]]::new()
$trialId=0
$firewallRule='FortesterRaw-'+[guid]::NewGuid().ToString('N')
$status='failed';$stage='initialization';$peer=$null;$native=$null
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
 $line=Get-Content "$tmp/peer.log" -Tail 20 -ErrorAction Stop|Where-Object {$_ -match '^PEER_PATH '}|Select-Object -Last 1
 if(!$line){throw 'No authenticated peer counters'}
 $s=$line.Substring(10)|ConvertFrom-Json
 if(!$s.authenticated -or $s.endpoint -ne '127.0.0.1:42421'){throw 'Unexpected peer endpoint'}
 # Peer virtual-device RX is host TX; peer TX is host RX.
 return [pscustomobject]@{tx=[uint64]$s.tx;counter=[uint64]$s.counter}
}
function CheckPath {
 $a=Get-NetAdapter -Name $adapterName
 if($a.InterfaceDescription -notmatch 'Nebula|Wintun'){throw 'Expected native Nebula Wintun adapter'}
 if(Get-NetIPAddress -IPAddress $target -ErrorAction SilentlyContinue){throw 'Remote tunnel IP is local to Windows: invalid lab'}
 $route=Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $a.ifIndex -DestinationPrefix '198.18.77.0/24' -ErrorAction Stop
 if(!$route){throw 'Expected Nebula subnet route missing'}
 if(!(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4|Where-Object IPAddress -eq $source)){throw 'Tunnel source missing'}
 if(Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue){throw 'Unexpected default route'}
 $ipif=Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4
 $actualMtu=$ipif.NlMtu
 if($null -eq $actualMtu){$actualMtu=$ipif.CimInstanceProperties['NlMtu'].Value}
 if([int]$actualMtu -ne 1360){throw "MTU mismatch actual=$actualMtu expected=1360"}
 Write-Host "WINDOWS_MTU actual=$actualMtu expected=1360"
 return $a
}
function CheckHandshake {
 $null=Transfer
 if($native.HasExited -or $peer.HasExited){throw 'Nebula process exited'}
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
 $delta=$after.tx-$before.tx
 if($delta -lt $o.received_bytes){throw 'Tunnel counter delta does not account for received bytes'}
 $row=[pscustomobject]@{
  vpn='nebula-aes-windows-rio';case_id='nebula-aes-rio-b1';peer_engine='nebula';bind='rio';requested_batch=1;direction='download';streams=$streams;repeat=$rep
  target_mbps=$rate;seconds=$o.seconds;offered_mbps=[math]::Round($o.offered_mbps,3)
  received_mbps=[math]::Round($o.received_mbps,3)
  offered_packets=$o.offered_packets;received_packets=$o.received_packets
  mean_packets_per_read=1;read_calls=$o.offered_packets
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
 $stage='verify Nebula release'
 & $NebulaExe -version | Set-Content "$root/nebula-version.txt"
 if($LASTEXITCODE){throw 'Nebula version failed'}
 $dll=Join-Path (Split-Path $NebulaExe) 'dist/windows/wintun/bin/amd64/wintun.dll'
 if(!(Test-Path $dll)){throw 'Official Wintun DLL not found in release layout'}
 Get-FileHash $dll -Algorithm SHA256|ConvertTo-Json|Set-Content "$root/wintun-hash.json"
 $stage='generate ephemeral CA and peer certificates'
 & $CertExe ca -name 'Fortester ephemeral CI' -out-crt "$tmp/ca.crt" -out-key "$tmp/ca.key"
 if($LASTEXITCODE){throw 'CA generation failed'}
 foreach($i in 1,2){
  & $CertExe sign -name "peer$i" -ca-crt "$tmp/ca.crt" -ca-key "$tmp/ca.key" -out-crt "$tmp/n$i.crt" -out-key "$tmp/n$i.key" -networks "198.18.77.$i/24"
  if($LASTEXITCODE){
   & $CertExe sign -name "peer$i" -ca-crt "$tmp/ca.crt" -ca-key "$tmp/ca.key" -out-crt "$tmp/n$i.crt" -out-key "$tmp/n$i.key" -ip "198.18.77.$i/24"
   if($LASTEXITCODE){throw 'Certificate generation failed'}
  }
 }
 $yamlDir=$tmp.Replace('\','/')
 foreach($i in 1,2){
  $other=3-$i
  $port=42420+$i
  $otherPort=42420+$other
  $isLight=if($i -eq 2){'true'}else{'false'}
  $hosts=if($i -eq 2){'[]'}else{'["198.18.77.2"]'}
  $cfg=@"
pki:
  ca: "$yamlDir/ca.crt"
  cert: "$yamlDir/n$i.crt"
  key: "$yamlDir/n$i.key"
cipher: aes
routines: 1
static_host_map:
  "198.18.77.$other": ["127.0.0.1:$otherPort"]
lighthouse:
  am_lighthouse: $isLight
  hosts: $hosts
listen:
  host: 127.0.0.1
  port: $port
  windows_bypass_wdf: false
tun:
  dev: $adapterName
  mtu: 1360
  windows_bypass_wdf: false
relay:
  am_relay: false
  use_relays: false
firewall:
  outbound:
    - port: any
      proto: any
      host: any
  inbound:
    - port: any
      proto: any
      host: any
logging:
  level: info
  format: text
"@
  [IO.File]::WriteAllText("$tmp/n$i.yml",$cfg)
 }
 $stage='start independent Nebula peer'
 $peer=Start-Process $PeerExe -ArgumentList @('peer',('"{0}"' -f "$tmp/n2.yml"),('"{0}"' -f $tmp)) -RedirectStandardOutput "$tmp/peer.log" -RedirectStandardError "$tmp/peer-error.log" -PassThru -WindowStyle Hidden
 $ready=$false
 for($i=0;$i -lt 30;$i++){
  if($peer.HasExited){throw 'Peer exited before ready'}
  if((Get-Content "$tmp/peer.log" -Raw -ErrorAction SilentlyContinue) -match 'PEER_READY'){$ready=$true;break}
  Start-Sleep -Seconds 1
 }
 if(!$ready){throw 'Peer not ready'}
 $stage='start native Nebula Wintun'
 $native=Start-Process $NebulaExe -ArgumentList @('-config',('"{0}"' -f "$tmp/n1.yml")) -WorkingDirectory (Split-Path $NebulaExe) -RedirectStandardOutput "$tmp/native.log" -RedirectStandardError "$tmp/native-error.log" -PassThru -WindowStyle Hidden
 $pathReady=$false
 for($i=0;$i -lt 30;$i++){
  if($native.HasExited){throw 'Native Nebula exited before ready'}
  try{$a=CheckPath;$pathReady=$true;break}
  catch{if($i -eq 29){throw};Start-Sleep -Seconds 1}
 }
 if(!$pathReady){throw 'Tunnel path not ready'}
 $a|Select-Object Name,InterfaceDescription,DriverVersion,Status,ifIndex|ConvertTo-Json|Set-Content "$root/driver.json"
 $stage='scoped UDP receiver firewall rule and authenticated raw warmup'
 New-NetFirewallRule -Name $firewallRule -DisplayName $firewallRule -Direction Inbound -Action Allow -Protocol UDP -LocalAddress $source -RemoteAddress $target -LocalPort '5202-5205' -InterfaceAlias $adapterName -Program $PeerExe|Out-Null
 RunRaw 1 2 100 0 $true
 $logs=(Get-Content "$tmp/native.log","$tmp/native-error.log","$tmp/peer-error.log" -Raw -ErrorAction SilentlyContinue)-join ' '
 if($logs -match 'Falling back to standard udp sockets'){throw 'RIO unavailable: fallback observed; no RIO benchmark accepted'}
 # v1.12.0 NewListener always attempts RIO first and logs an error on fallback.
 if($logs -notmatch 'listening'){throw 'Missing listener startup evidence'}
 Write-Host 'NEBULA_WINDOWS_RIO: upstream RIO-first listener started without logged fallback; Linux GSO/GRO unavailable'
 [pscustomobject]@{version='1.12.0';cipher='aes';windows_io='RIO-first, no fallback observed';linux_gso_gro='not supported on Windows';routines=1;driver=$a.InterfaceDescription;mtu=1360;authenticated_peer=(Transfer).counter}|ConvertTo-Json|Set-Content "$root/path.json"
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
 if($native -and !$native.HasExited){Stop-Process -Id $native.Id -Force -ErrorAction SilentlyContinue}
 if($peer -and !$peer.HasExited){Stop-Process -Id $peer.Id -Force -ErrorAction SilentlyContinue}
 Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
 ConvertTo-Json -InputObject @($rows.ToArray()) -Depth 5|Set-Content "$root/measurements.json"
 $summary=@(foreach($g in ($rows|Group-Object streams,target_mbps)){
  [pscustomobject]@{
   vpn='nebula-aes-windows-rio';case_id='nebula-aes-rio-b1';peer_engine='nebula';bind='rio';requested_batch=1;direction='download';streams=$g.Group[0].streams;target_mbps=$g.Group[0].target_mbps;runs=$g.Count
   median_packets_per_read=1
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
 Write-Host "RIO_STATUS nebula-aes-rio-b1 $status $($rows.Count)/6"
 if($env:GITHUB_STEP_SUMMARY){
  "### Raw UDP download - Nebula AES RIO - $status ($($rows.Count)/6)" >> $env:GITHUB_STEP_SUMMARY
  'No gVisor; native Windows UDP receiver. Not directly comparable with TCP.' >> $env:GITHUB_STEP_SUMMARY
  ($summary|ConvertTo-Json -Depth 5) >> $env:GITHUB_STEP_SUMMARY
 }
}
if($status -ne 'completed'){exit 1}
