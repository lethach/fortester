param([ValidateSet(3,5)][int]$Repetitions=3,[ValidateSet(15,30)][int]$Seconds=15)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if($env:GITHUB_ACTIONS -ne 'true'){throw 'Use ephemeral CI runner only'}
$root=Join-Path $PWD 'results'
$temp=Join-Path $env:RUNNER_TEMP ('vpnlab-'+[guid]::NewGuid())
New-Item -ItemType Directory -Force $root,$temp|Out-Null
$rows=[System.Collections.Generic.List[object]]::new()
$states=[System.Collections.Generic.List[object]]::new()
$iperf=(Get-Command iperf3.exe -ErrorAction Stop).Source
Get-CimInstance Win32_Processor|Select-Object Name,NumberOfLogicalProcessors|ConvertTo-Json|Set-Content "$root/cpu.json"
Get-CimInstance Win32_OperatingSystem|Select-Object Caption,Version,TotalVisibleMemorySize|ConvertTo-Json|Set-Content "$root/os.json"
function Msi($url,$name){
  $file=Join-Path $temp "$name.msi"
  Invoke-WebRequest $url -OutFile $file
  $p=Start-Process msiexec.exe -ArgumentList @('/i',('"{0}"' -f $file),'/qn','/norestart') -Wait -PassThru
  if($p.ExitCode -notin @(0,1641,3010)){throw 'Installer failed'}
}
function PrivateCommand($exe,$arguments){
  & $exe @arguments *> (Join-Path $temp 'private.log')
  if($LASTEXITCODE -ne 0){throw 'VPN command failed'}
}
function MeasureLab($name,$target,$pattern){
  $address=$null
  if(![Net.IPAddress]::TryParse($target,[ref]$address) -or $address.AddressFamily -ne 'InterNetwork'){throw 'Expected lab IPv4'}
  $ready=$false
  for($i=0;$i -lt 30;$i++){
    $c=[Net.Sockets.TcpClient]::new()
    try{if($c.ConnectAsync($target,5201).Wait(1500) -and $c.Connected){$ready=$true;break}}catch{}finally{$c.Dispose()}
    Start-Sleep 2
  }
  if(!$ready){throw 'Lab endpoint unreachable'}
  & $iperf -c $target -t 3 -J 2>$null|Out-Null
  if($LASTEXITCODE){throw 'Warmup failed'}
  $ping=[Net.NetworkInformation.Ping]::new()
  $rtt=@(1..20|ForEach-Object{try{$p=$ping.Send($target,1000);if($p.Status -eq 'Success'){$p.RoundtripTime}}catch{};Start-Sleep -Milliseconds 100}|Sort-Object)
  $ping.Dispose()
  $p95=if($rtt.Count){$rtt[[math]::Ceiling(.95*$rtt.Count)-1]}else{$null}
  foreach($n in 1,4,8){foreach($direction in 'upload','download'){foreach($rep in 1..$Repetitions){
    $a=@('-c',$target,'-P',"$n",'-t',"$Seconds",'-J')
    if($direction -eq 'download'){$a+='-R'}
    $job=Start-Job -ArgumentList $pattern -ScriptBlock {
      param($pattern)
      while($true){
        $cpu=(Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'").PercentProcessorTime
        $mem=(Get-Process|Where-Object ProcessName -Match $pattern|Measure-Object WorkingSet64 -Sum).Sum
        [pscustomobject]@{cpu=$cpu;ram=[math]::Round($mem/1MB,2)}
        Start-Sleep 1
      }
    }
    try{
      $json=(& $iperf @a 2>$null)-join "`n"
      if($LASTEXITCODE){throw 'iperf failed'}
      $obj=$json|ConvertFrom-Json
      if($obj.error -or !$obj.end.sum_received){throw 'Invalid result'}
    }finally{
      Stop-Job $job
      $samples=@(Receive-Job $job)
      Remove-Job $job -Force
    }
    $cpu=$samples|Measure-Object cpu -Average -Maximum
    $ram=$samples|Measure-Object ram -Maximum
    $rows.Add([pscustomobject]@{vpn=$name;direction=$direction;streams=$n;repeat=$rep;mbps=[math]::Round($obj.end.sum_received.bits_per_second/1e6,2);retransmits=$obj.end.sum_sent.retransmits;system_cpu_avg_pct=$cpu.Average;system_cpu_peak_pct=$cpu.Maximum;vpn_working_set_peak_mib=$ram.Maximum;idle_rtt_p95_ms=$p95;icmp_loss_pct=(20-$rtt.Count)*5;sample_count=$samples.Count})
    $rows|Export-Csv "$root/measurements.csv" -NoTypeInformation
    Start-Sleep 2
  }}}
}
try{
foreach($name in @('baseline')+@('tailscale','netbird','easytier','wireguardnt'|Sort-Object {Get-Random})){
  $target=$null;$ts=$null;$nb=$null;$et=$null;$wg=$null;$pattern='^$'
  try{
    switch($name){
      baseline{$target=$env:BASELINE_TARGET}
      tailscale{
        if(!$env:TS_AUTHKEY -or !$env:TS_TARGET){break}
        $target=$env:TS_TARGET;$pattern='^tailscale'
        Msi 'https://pkgs.tailscale.com/stable/tailscale-setup-1.104.7-amd64.msi' ts
        $ts="$env:ProgramFiles/Tailscale/tailscale.exe"
        PrivateCommand $ts @('up',"--auth-key=$env:TS_AUTHKEY",'--accept-dns=false','--accept-routes=false',"--hostname=bench-$env:GITHUB_RUN_ID")
        & $ts version|Set-Content "$root/tailscale-version.txt"
      }
      netbird{
        if(!$env:NB_SETUP_KEY -or !$env:NB_TARGET){break}
        $target=$env:NB_TARGET;$pattern='^netbird'
        $api='https://api.github.com/repos/netbirdio/netbird/releases/'
        $release=if($env:NB_VERSION){Invoke-RestMethod ($api+'tags/'+$env:NB_VERSION)}else{Invoke-RestMethod ($api+'latest')}
        $asset=$release.assets|Where-Object name -Match '^netbird_installer_.*_windows_amd64\.msi$'|Select-Object -First 1
        if(!$asset){throw 'MSI missing'}
        Msi $asset.browser_download_url nb
        $nb="$env:ProgramFiles/NetBird/netbird.exe"
        $a=@('up','--setup-key',$env:NB_SETUP_KEY)
        if($env:NB_MANAGEMENT_URL){$a+=@('--management-url',$env:NB_MANAGEMENT_URL)}
        PrivateCommand $nb $a
        $release.tag_name|Set-Content "$root/netbird-version.txt"
      }
      easytier{
        if(!$env:ET_CONFIG -or !$env:ET_TARGET){break}
        $target=$env:ET_TARGET;$pattern='^easytier-core$'
        $zip="$temp/et.zip"
        Invoke-WebRequest 'https://github.com/EasyTier/EasyTier/releases/download/v2.6.4/easytier-windows-x86_64-v2.6.4.zip' -OutFile $zip
        if((Get-FileHash $zip).Hash -ne '27af91e270e554709b048bd32327fefd2dfce5062ae1e8701af7550c6f525f84'){throw 'Checksum mismatch'}
        Expand-Archive $zip "$temp/et"
        $core=Get-ChildItem "$temp/et" -Filter easytier-core.exe -Recurse|Select-Object -First 1
        $conf="$temp/et.toml"
        [IO.File]::WriteAllText($conf,$env:ET_CONFIG)
        $et=Start-Process $core.FullName -WorkingDirectory $core.DirectoryName -ArgumentList @('-c',('"{0}"' -f $conf)) -PassThru -RedirectStandardOutput "$temp/et-out.log" -RedirectStandardError "$temp/et-err.log"
        '2.6.4'|Set-Content "$root/easytier-version.txt"
      }
      wireguardnt{
        if(!$env:WG_CONFIG -or !$env:WG_TARGET){break}
        if($env:WG_CONFIG -match '0\.0\.0\.0/0|::/0'){throw 'Default routes forbidden'}
        $target=$env:WG_TARGET;$pattern='^wireguard$'
        Msi 'https://download.wireguard.com/windows-client/wireguard-amd64-1.1.1.msi' wg
        $wg="$env:ProgramFiles/WireGuard/wireguard.exe"
        $conf="$temp/bench.conf"
        [IO.File]::WriteAllText($conf,$env:WG_CONFIG)
        $p=Start-Process $wg -ArgumentList @('/installtunnelservice',('"{0}"' -f $conf)) -Wait -PassThru
        if($p.ExitCode){throw 'Tunnel install failed'}
        '1.1.1'|Set-Content "$root/wireguardnt-version.txt"
      }
    }
    if(!$target){$states.Add([pscustomobject]@{vpn=$name;status='skipped'});continue}
    MeasureLab $name $target $pattern
    $states.Add([pscustomobject]@{vpn=$name;status='completed'})
  }catch{
    $states.Add([pscustomobject]@{vpn=$name;status='failed'})
    Write-Warning "$name failed; check lab settings"
  }finally{
    if($ts){& $ts logout *> $null;Stop-Service Tailscale -ErrorAction SilentlyContinue}
    if($nb){& $nb down *> $null;Stop-Service NetBird -ErrorAction SilentlyContinue}
    if($et){Stop-Process -Id $et.Id -Force -ErrorAction SilentlyContinue}
    if($wg){Start-Process $wg -ArgumentList '/uninstalltunnelservice bench' -Wait}
    $states|Export-Csv "$root/status.csv" -NoTypeInformation
  }
}
}finally{Remove-Item $temp -Recurse -Force -ErrorAction SilentlyContinue}
if(!$rows.Count){throw 'No measurements; configure dedicated lab first'}
$summary=foreach($g in ($rows|Group-Object vpn,direction,streams)){
  $a=@($g.Group.mbps|Sort-Object)
  $k=[int][math]::Floor($a.Count/2)
  $median=if($a.Count%2){$a[$k]}else{($a[$k-1]+$a[$k])/2}
  [pscustomobject]@{vpn=$g.Group[0].vpn;direction=$g.Group[0].direction;streams=$g.Group[0].streams;median_mbps=$median;min_mbps=$a[0];max_mbps=$a[-1];runs=$a.Count;mean_system_cpu_pct=($g.Group|Measure-Object system_cpu_avg_pct -Average).Average}
}
$summary|Export-Csv "$root/summary.csv" -NoTypeInformation
$rows|ConvertTo-Json -Depth 4|Set-Content "$root/measurements.json"
$summary|Format-Table|Out-String|Write-Host
if(@($states|Where-Object status -eq 'failed').Count){throw 'Partial results retained'}
