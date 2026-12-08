param([Parameter(Mandatory=$true)][string]$PeerExe,[Parameter(Mandatory=$true)][string]$NebulaExe,[Parameter(Mandatory=$true)][string]$CertExe)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows'){throw 'Ephemeral Windows CI only'}
$root=Join-Path $PWD 'results-windows-nebula'
$tmp=Join-Path $env:RUNNER_TEMP ('ftnebula-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $root,$tmp|Out-Null
$PeerExe=(Resolve-Path $PeerExe).Path
$NebulaExe=(Resolve-Path $NebulaExe).Path
$CertExe=(Resolve-Path $CertExe).Path
$adapterName='FortesterNebula'
$target='198.18.77.2'
$source='198.18.77.1'
$rows=[Collections.Generic.List[object]]::new()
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
 return [pscustomobject]@{rx=[uint64]$s.tx;tx=[uint64]$s.rx;counter=[uint64]$s.counter}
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
function RunTrial([string]$direction,[int]$streams,[int]$seconds,[int]$rate,[int]$rep){
 $before=Transfer
 $rt0=HostRetrans
 $cpu0=[FortesterCpu]::Read()
 $file=Join-Path $root "trial-$direction-$streams-$rate-$rep.json"
 $errfile=Join-Path $tmp 'client-error.log'
 $proc=Start-Process $PeerExe -ArgumentList @('client',$direction,"$streams","$seconds","$rate") -RedirectStandardOutput $file -RedirectStandardError $errfile -PassThru -WindowStyle Hidden
 $pings=[Collections.Generic.List[double]]::new()
 $ping=[Net.NetworkInformation.Ping]::new()
 $sent=0;$peak=0
 $timer=[Diagnostics.Stopwatch]::StartNew()
 try{
   Start-Sleep -Milliseconds 1000
   while(!$proc.HasExited){
     if($timer.Elapsed.TotalSeconds -gt 45){throw 'TCP benchmark timed out'}
     if($sent -lt 20){
       $sent++
       try{
         $sw=[Diagnostics.Stopwatch]::StartNew()
         $reply=$ping.Send($target,300)
         if($reply.Status -eq 'Success'){$pings.Add($sw.Elapsed.TotalMilliseconds)}
       }catch{}
     }
     try{$peak=[math]::Max($peak,(Get-Process -Id $peer.Id).WorkingSet64/1MB)}catch{}
     Start-Sleep -Milliseconds 200
     $proc.Refresh()
   }
   $proc.WaitForExit()
   $cpu1=[FortesterCpu]::Read()
   if($proc.ExitCode -ne 0){
     Write-Host ('TCP client error: '+(Get-Content $errfile -Raw).Trim())
     throw 'TCP benchmark process failed'
   }
 }finally{
   $ping.Dispose()
   if(!$proc.HasExited){Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue}
 }
 $obj=Get-Content $file -Raw|ConvertFrom-Json
 if($obj.received_bytes -le 0 -or $obj.mbps -le 0){throw 'No TCP payload received'}
 Start-Sleep -Milliseconds 750
 $after=Transfer
 CheckHandshake
 $rx=$after.rx-$before.rx;$tx=$after.tx-$before.tx
 if(($direction -eq 'upload' -and $tx -lt $obj.received_bytes) -or ($direction -eq 'download' -and $rx -lt $obj.received_bytes)){throw 'Authenticated peer plaintext packet counters do not account for measured TCP payload'}
 $rt1=HostRetrans
 $row=[pscustomobject]@{
   vpn='nebula-aes-windows-rio';direction=$direction;streams=$streams;repeat=$rep
   target_mbps=$rate;target_met=if($rate){$obj.mbps -ge .95*$rate}else{$null}
   seconds=$obj.seconds;mbps=[math]::Round($obj.mbps,3);received_bytes=$obj.received_bytes
   system_cpu_pct=CpuPct $cpu0 $cpu1
   loaded_ping_elapsed_p95_ms=if($pings.Count){[math]::Round((P95 $pings),3)}else{$null}
   ping_samples=$sent;icmp_loss_pct=if($sent){[math]::Round(100*(1-$pings.Count/$sent),2)}else{$null}
   windows_host_tcp_retrans_delta=if($null -ne $rt0 -and $null -ne $rt1 -and $rt1 -ge $rt0){$rt1-$rt0}else{$null}
   peer_process_peak_mib=[math]::Round($peak,2)
   peer_rx_delta_bytes=$rx;peer_tx_delta_bytes=$tx
 }
 $rows.Add($row)
 $rows|Export-Csv "$root/measurements.csv" -NoTypeInformation
 Write-Host ("WINDOWS_TRIAL "+($row|ConvertTo-Json -Compress))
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
 $peer=Start-Process $PeerExe -ArgumentList @('peer',('"{0}"' -f "$tmp/n2.yml")) -RedirectStandardOutput "$tmp/peer.log" -RedirectStandardError "$tmp/peer-error.log" -PassThru -WindowStyle Hidden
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
 $stage='verify authenticated direct TCP warmup and RIO'
 $warm=(& $PeerExe client upload 1 2 100)-join ''
 if($LASTEXITCODE){throw 'TCP warmup failed'}
 Start-Sleep -Seconds 1
 CheckHandshake
 $logs=(Get-Content "$tmp/native.log","$tmp/native-error.log","$tmp/peer-error.log" -Raw -ErrorAction SilentlyContinue)-join ' '
 if($logs -match 'Falling back to standard udp sockets'){throw 'RIO unavailable: fallback observed; no RIO benchmark accepted'}
 # v1.12.0 NewListener always attempts RIO first and logs an error on fallback.
 if($logs -notmatch 'listening'){throw 'Missing listener startup evidence'}
 Write-Host 'NEBULA_WINDOWS_RIO: upstream RIO-first listener started without logged fallback; Linux GSO/GRO unavailable'
 [pscustomobject]@{version='1.12.0';cipher='aes';windows_io='RIO-first, no fallback observed';linux_gso_gro='not supported on Windows';routines=1;driver=$a.InterfaceDescription;mtu=1360;authenticated_peer=(Transfer).counter}|ConvertTo-Json|Set-Content "$root/path.json"
 Write-Host ('WINDOWS_PATH_VERIFIED '+($a|Select-Object Name,InterfaceDescription,DriverVersion|ConvertTo-Json -Compress))
 $stage='run TCP throughput'
 foreach($streams in 1,4){foreach($direction in 'upload','download'){foreach($rep in 1..3){RunTrial $direction $streams 8 0 $rep}}}
 $stage='run matched-rate TCP upload'
 foreach($rate in 100,500,1000){foreach($rep in 1..3){RunTrial 'upload' 1 8 $rate $rep}}
 if($rows.Count -ne 21){throw 'Incomplete trial count'}
 $null=CheckPath
 CheckHandshake
 $status='completed'
} catch {
 Write-Host "WINDOWS_FAILED stage=$stage type=$($_.Exception.GetType().Name)"
 Write-Host $_.Exception.Message
} finally {
 if($native -and !$native.HasExited){Stop-Process -Id $native.Id -Force -ErrorAction SilentlyContinue}
 if($peer -and !$peer.HasExited){Stop-Process -Id $peer.Id -Force -ErrorAction SilentlyContinue}
 # Print limited diagnostics; certificates and private keys are never artifacts.
 if($status -ne 'completed'){
  foreach($f in 'native.log','native-error.log','peer-error.log'){
   if(Test-Path "$tmp/$f"){
    Get-Content "$tmp/$f" -Tail 12|ForEach-Object{$_ -replace '(?i)(private.?key|pki\.key).*','$1 [redacted]'}
   }
  }
 }
 Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
 ConvertTo-Json -InputObject @($rows.ToArray()) -Depth 5|Set-Content "$root/measurements.json"
 $summary=@(foreach($g in ($rows|Group-Object direction,streams,target_mbps)){
  [pscustomobject]@{
   vpn='nebula-aes-windows-rio';direction=$g.Group[0].direction;streams=$g.Group[0].streams;target_mbps=$g.Group[0].target_mbps
   runs=$g.Count;median_mbps=[math]::Round((Median $g.Group.mbps),3)
   mean_system_cpu_pct=[math]::Round(($g.Group|Measure-Object system_cpu_pct -Average).Average,3)
   median_loaded_ping_elapsed_p95_ms=Median @($g.Group.loaded_ping_elapsed_p95_ms|Where-Object {$null -ne $_})
   median_windows_host_tcp_retrans_delta=Median @($g.Group.windows_host_tcp_retrans_delta|Where-Object {$null -ne $_})
   all_trials_met_target=if($g.Group[0].target_mbps){@($g.Group|Where-Object target_met -ne $true).Count -eq 0}else{$null}
  }
 })
 ConvertTo-Json -InputObject $summary -Depth 5|Set-Content "$root/summary.json"
 $summary|Export-Csv "$root/summary.csv" -NoTypeInformation
 [pscustomobject]@{status=$status;stage=$stage;completed_trials=$rows.Count;planned_trials=21;topology='Windows native Nebula AES/Wintun plus same-version Nebula/gVisor peer on same VM; loopback UDP underlay; remote TCP IP absent from host';cpu_scope='whole Windows VM, both peers';retrans_scope='host-wide Windows TCPv4 counters only, not netstack or flow-specific';ping_scope='Windows stopwatch elapsed ICMP RTT including API overhead';benchmark='custom receiver-confirmed TCP byte count, not iperf3'}|ConvertTo-Json|Set-Content "$root/status.json"
 Write-Host ("WINDOWS_SUMMARY "+(ConvertTo-Json -InputObject $summary -Compress))
 Write-Host "WINDOWS_STATUS $status $($rows.Count)/21"
 if($env:GITHUB_STEP_SUMMARY){
  "### Nebula AES Windows v0.9 - $status ($($rows.Count)/21 trials)" >> $env:GITHUB_STEP_SUMMARY
  "Same VM; native Wintun and Windows RIO-first sockets, authenticated local UDP to independent userspace stack. Linux GSO/GRO unsupported; not WAN or Linux iperf3 comparable." >> $env:GITHUB_STEP_SUMMARY
  ($summary|ConvertTo-Json -Depth 5) >> $env:GITHUB_STEP_SUMMARY
 }
}
if($status -ne 'completed'){exit 1}
