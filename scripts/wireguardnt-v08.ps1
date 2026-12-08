param([Parameter(Mandatory=$true)][string]$PeerExe)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows'){throw 'Ephemeral Windows CI only'}
$root=Join-Path $PWD 'results-windows-nt'
$tmp=Join-Path $env:RUNNER_TEMP ('ftnt-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $root,$tmp|Out-Null
$PeerExe=(Resolve-Path $PeerExe).Path
$wg=Join-Path $env:ProgramFiles 'WireGuard/wg.exe'
$wireguard=Join-Path $env:ProgramFiles 'WireGuard/wireguard.exe'
$adapterName='FortesterNT'
$target='198.18.77.2'
$source='198.18.77.1'
$rows=[Collections.Generic.List[object]]::new()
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
 $after=Transfer
 CheckHandshake
 $rx=$after.rx-$before.rx;$tx=$after.tx-$before.tx
 if(($direction -eq 'upload' -and $tx -lt $obj.received_bytes) -or ($direction -eq 'download' -and $rx -lt $obj.received_bytes)){throw 'Encrypted tunnel counters do not account for measured TCP payload'}
 $rt1=HostRetrans
 $row=[pscustomobject]@{
   vpn='wireguardnt';direction=$direction;streams=$streams;repeat=$rep
   target_mbps=$rate;target_met=if($rate){$obj.mbps -ge .95*$rate}else{$null}
   seconds=$obj.seconds;mbps=[math]::Round($obj.mbps,3);received_bytes=$obj.received_bytes
   system_cpu_pct=CpuPct $cpu0 $cpu1
   loaded_ping_elapsed_p95_ms=if($pings.Count){[math]::Round((P95 $pings),3)}else{$null}
   ping_samples=$sent;icmp_loss_pct=if($sent){[math]::Round(100*(1-$pings.Count/$sent),2)}else{$null}
   windows_host_tcp_retrans_delta=if($null -ne $rt0 -and $null -ne $rt1 -and $rt1 -ge $rt0){$rt1-$rt0}else{$null}
   peer_process_peak_mib=[math]::Round($peak,2)
   wg_rx_delta_bytes=$rx;wg_tx_delta_bytes=$tx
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
 $stage='signed MSI installation'
 $msi=Join-Path $tmp 'wireguard-amd64-1.1.msi'
 Invoke-WebRequest 'https://download.wireguard.com/windows-client/wireguard-amd64-1.1.msi' -OutFile $msi
 $sig=Get-AuthenticodeSignature $msi
 if($sig.Status -ne 'Valid'){throw 'MSI signature invalid'}
 [pscustomobject]@{status="$($sig.Status)";signer=$sig.SignerCertificate.Subject;sha256=(Get-FileHash $msi -Algorithm SHA256).Hash}|ConvertTo-Json|Set-Content "$root/msi.json"
 $p=Start-Process msiexec.exe -ArgumentList @('/i',('"{0}"' -f $msi),'/qn','/norestart','DO_NOT_LAUNCH=1') -Wait -PassThru
 if($p.ExitCode -notin @(0,1641,3010)){throw 'MSI installation failed'}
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
 $peer=Start-Process $PeerExe -ArgumentList @('peer',('"{0}"' -f $remoteConf)) -RedirectStandardOutput "$tmp/peer.log" -RedirectStandardError "$tmp/peer-error.log" -PassThru -WindowStyle Hidden
 $ready=$false
 for($i=0;$i -lt 30;$i++){
  if($peer.HasExited){throw 'Peer exited before ready'}
  if((Get-Content "$tmp/peer.log" -Raw -ErrorAction SilentlyContinue) -match 'PEER_READY'){$ready=$true;break}
  Start-Sleep -Seconds 1
 }
 if(!$ready){throw 'Peer not ready'}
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
 $stage='validate encrypted TCP warmup'
 $warm=(& $PeerExe client upload 1 2 100)-join ''
 if($LASTEXITCODE){throw 'TCP warmup failed'}
 CheckHandshake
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
 if($installed){Start-Process $wireguard -ArgumentList @('/uninstalltunnelservice',$adapterName) -Wait}
 if($peer -and !$peer.HasExited){Stop-Process -Id $peer.Id -Force -ErrorAction SilentlyContinue}
 Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
 ConvertTo-Json -InputObject @($rows.ToArray()) -Depth 5|Set-Content "$root/measurements.json"
 $summary=@(foreach($g in ($rows|Group-Object direction,streams,target_mbps)){
  [pscustomobject]@{
   vpn='wireguardnt';direction=$g.Group[0].direction;streams=$g.Group[0].streams;target_mbps=$g.Group[0].target_mbps
   runs=$g.Count;median_mbps=[math]::Round((Median $g.Group.mbps),3)
   mean_system_cpu_pct=[math]::Round(($g.Group|Measure-Object system_cpu_pct -Average).Average,3)
   median_loaded_ping_elapsed_p95_ms=Median @($g.Group.loaded_ping_elapsed_p95_ms|Where-Object {$null -ne $_})
   median_windows_host_tcp_retrans_delta=Median @($g.Group.windows_host_tcp_retrans_delta|Where-Object {$null -ne $_})
   all_trials_met_target=if($g.Group[0].target_mbps){@($g.Group|Where-Object target_met -ne $true).Count -eq 0}else{$null}
  }
 })
 ConvertTo-Json -InputObject $summary -Depth 5|Set-Content "$root/summary.json"
 $summary|Export-Csv "$root/summary.csv" -NoTypeInformation
 [pscustomobject]@{status=$status;stage=$stage;completed_trials=$rows.Count;planned_trials=21;topology='Windows native WireGuardNT + upstream WireGuard-Go/gVisor peer on same VM; loopback UDP underlay; TCP peer IP not assigned to host';cpu_scope='whole Windows VM, both peers';retrans_scope='host-wide Windows TCPv4 counters only, not netstack or flow-specific';ping_scope='Windows stopwatch elapsed ICMP RTT including API overhead';benchmark='custom receiver-confirmed TCP byte count, not iperf3'}|ConvertTo-Json|Set-Content "$root/status.json"
 Write-Host ("WINDOWS_SUMMARY "+(ConvertTo-Json -InputObject $summary -Compress))
 Write-Host "WINDOWS_STATUS $status $($rows.Count)/21"
 if($env:GITHUB_STEP_SUMMARY){
  "### WireGuardNT Windows v0.8 - $status ($($rows.Count)/21 trials)" >> $env:GITHUB_STEP_SUMMARY
  "Same VM, encrypted local UDP to independent userspace TCP/IP stack; not two hosts or WAN, not Linux iperf3 comparable." >> $env:GITHUB_STEP_SUMMARY
  ($summary|ConvertTo-Json -Depth 5) >> $env:GITHUB_STEP_SUMMARY
 }
}
if($status -ne 'completed'){exit 1}
