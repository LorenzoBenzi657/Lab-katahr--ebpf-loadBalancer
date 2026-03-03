# run_experiment.ps1
# Script PowerShell per lanciare esperimenti Kathara e raccogliere:
# - docker_stats.csv (CPU/MEM/NET dei container)
# - backend_conn_cn.txt (connessioni per backend 0/1/2)

$ResultsDir = Join-Path (Split-Path -Parent $PSScriptRoot) "results"
if (-not (Test-Path $ResultsDir)) {
    New-Item -ItemType Directory -Path $ResultsDir | Out-Null
}

# Input utente
$flows    = Read-Host "Quanti flussi vuoi (es. 10, 100, 1000, 10000)?"
$pps      = Read-Host "Quanti pacchetti al secondo totali (PPS)?"
$duration = Read-Host "Durata esperimento in secondi (es. 30)?"

$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$expName   = "exp_{0}flows_{1}pps_{2}s_{3}" -f $flows, $pps, $duration, $timestamp
$expDir    = Join-Path $ResultsDir $expName

New-Item -ItemType Directory -Path $expDir | Out-Null

Write-Host "Cartella esperimento: $expDir"

# File di output
$dockerStatsFile   = Join-Path $expDir "docker_stats.csv"
$backendConnsFile  = Join-Path $expDir "backend_conn_cn.txt"

############################################
# 0) Trova l'ID della mappa backend_conn_cn
############################################
Write-Host "[*] Cerco l'ID della mappa backend_conn_cn..."

# Prendo l'output di 'bpftool map show' dentro il load balancer
$mapShow = kathara exec loadbalancer -- bpftool map show

if (-not $mapShow) {
    Write-Error "Impossibile ottenere l'elenco delle mappe eBPF dal load balancer."
    exit 1
}

# Ogni riga che contiene il nome della mappa
$lines = $mapShow -split "`n"
$backendLines = $lines | Where-Object { $_ -match "backend_conn_cn" }

if (-not $backendLines -or $backendLines.Count -eq 0) {
    Write-Error "Impossibile trovare una mappa chiamata backend_conn_cn nel load balancer."
    exit 1
}

# Prendo l'ULTIMA riga (ID più alto = versione più recente)
$lastLine = $backendLines[-1]

# Formato tipico: "23: array  name backend_conn_cn  flags 0x0"
if ($lastLine -match '^\s*([0-9]+):') {
    $mapId = $matches[1]
} else {
    Write-Error "Non riesco a estrarre l'ID della mappa backend_conn_cn dalla riga: $lastLine"
    exit 1
}

Write-Host "[*] Userò la mappa con ID = $mapId"

############################################
# 0bis) RESET mappa backend_conn_cn (array a 3 entry)
############################################
Write-Host "[*] Reset mappa backend_conn_cn (id=$mapId) nel load balancer..."

kathara exec loadbalancer -- bpftool map update id $mapId key 0 0 0 0 value 0 0 0 0 0 0 0 0
kathara exec loadbalancer -- bpftool map update id $mapId key 1 0 0 0 value 0 0 0 0 0 0 0 0
kathara exec loadbalancer -- bpftool map update id $mapId key 2 0 0 0 value 0 0 0 0 0 0 0 0

############################################
# 1) Logger risorse (docker stats) in background
############################################

"timestamp,container,cpu_perc,mem_usage,mem_perc,net_io,block_io,pids" | Out-File -FilePath $dockerStatsFile -Encoding utf8

$scriptBlock = {
    param($dockerStatsFileInner)

    while ($true) {
        # timestamp unix
        $ts = [int][double]::Parse((Get-Date -UFormat %s))

        docker stats --no-stream `
          --format '{{.Name}},{{.CPUPerc}},{{.MemUsage}},{{.MemPerc}},{{.NetIO}},{{.BlockIO}},{{.PIDs}}' |
          Select-String -Pattern 'r1|switch|pc[0-3]|loadbalancer' |
          ForEach-Object {
              "$ts,$($_.Line)"
          } | Out-File -Append -FilePath $dockerStatsFileInner -Encoding utf8

        Start-Sleep -Seconds 1
    }
}

$dockerJob = Start-Job -ScriptBlock $scriptBlock -ArgumentList $dockerStatsFile
Write-Host "[*] Logger risorse avviato. JobId = $($dockerJob.Id)"

############################################
# 2) Avvio traffico su pc3
############################################
Write-Host "[*] Avvio traffico su pc3: flows=$flows, pps=$pps, duration=${duration}s"

# sender_flows.py è in /shared dentro pc3
kathara exec pc3 -- python3 /shared/sender_flows.py `
  --flows $flows `
  --pps $pps `
  --duration $duration `
  --dest-ip 192.168.2.4 `
  --dest-port 8887

Write-Host "[*] Traffico terminato, fermo il logger..."

############################################
# 3) Stop logger
############################################
Stop-Job $dockerJob | Out-Null
Receive-Job $dockerJob | Out-Null
Remove-Job $dockerJob | Out-Null

############################################
# 4) Lettura mappa eBPF backend_conn_cn (solo quella con id scelto)
############################################
Write-Host "[*] Dump mappa backend_conn_cn (id=$mapId) dal load balancer..."

kathara exec loadbalancer -- bpftool map dump id $mapId |
    Out-File -FilePath $backendConnsFile -Encoding utf8

Write-Host ""
Write-Host "===== RISULTATI ESPERIMENTO ====="
Write-Host "  Flussi        : $flows"
Write-Host "  PPS           : $pps"
Write-Host "  Durata        : $duration s"
Write-Host "  Risorse (CSV) : $dockerStatsFile"
Write-Host "  Connessioni   : $backendConnsFile"
Write-Host "================================="