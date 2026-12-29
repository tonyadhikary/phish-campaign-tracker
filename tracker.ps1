# Controls the tracker: setup, start, stop, status, clean
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('setup', 'start', 'stop', 'status', 'clean')]
    [string]$Command
)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$label = 'label=org.phish-tracker.project=phish-campaign-tracker'
$limitMb = 2000

function Assert-Success([string]$Step) {
    if ($LASTEXITCODE -ne 0) { Write-Host "$Step failed."; exit 1 }
}

function New-Password {
    $bytes = New-Object byte[] 24
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $random.GetBytes($bytes)
    $random.Dispose()
    return -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

function Invoke-Setup {
    $file = Join-Path $PSScriptRoot '.env'
    $old = @()
    if (Test-Path $file) { $old = @([IO.File]::ReadAllLines($file)) }
    else {
        $saved = docker volume ls -q --filter name=^phish-tracker_data$
        Assert-Success 'Checking for saved data (is Docker Desktop running?)'
        if ($saved) {
            Write-Host 'Saved data exists but .env is missing. Restore .env, because new passwords would not open the old database.'
            exit 1
        }
    }
    # Lines already there are never changed. Only missing ones are added.
    $wanted = [ordered]@{
        POSTGRES_PASSWORD        = { New-Password }
        COLLECTOR_DB_PASSWORD    = { New-Password }
        WEB_DB_PASSWORD          = { New-Password }
        INVESTIGATOR_DB_PASSWORD = { New-Password }
        LOG_FAMILIES             = { 'Sycamore,Gouda' }
        INVESTIGATE              = { 'off' }
        URLSCAN_API_KEY          = { '' }
        SAFE_BROWSING_API_KEY    = { '' }
        DISCORD_WEBHOOK_URL      = { '' }
    }
    $new = @(foreach ($name in $wanted.Keys) {
        if (-not ($old -match "^\s*$name\s*=")) { "$name=$(& $wanted[$name])" }
    })
    if (-not $new) { return }
    [IO.File]::WriteAllText($file, (($old + $new) -join "`n") + "`n")
    Write-Host "Added $($new.Count) settings to .env. Keep it private."
}

function Show-Status {
    docker compose ps -a --format 'table {{.Service}}\t{{.Status}}'
    Assert-Success 'Reading container status'
    # Shared layers are counted once per image, so the real use is a little lower.
    $images = 0
    foreach ($id in (docker images -q --filter $label | Sort-Object -Unique)) {
        $images += [double](docker image inspect $id --format '{{.Size}}')
    }
    Write-Host ('Images (download size): {0:N0} MB' -f ($images / 1e6))
    docker system df -v --format '{{range .Images}}{{.Repository}} {{.Size}}{{println}}{{end}}{{range .Volumes}}{{.Name}} {{.Size}}{{println}}{{end}}' |
        Where-Object { $_ -like 'phish-tracker*' }
    Write-Host "Target: $limitMb MB in total"
}

switch ($Command) {
    'setup' { Invoke-Setup }
    'start' {
        Invoke-Setup
        docker compose build
        Assert-Success 'Building'
        docker compose up -d --wait db
        Assert-Success 'Starting the database'
        docker compose exec -T db sh /docker-entrypoint-initdb.d/03-investigation.sh
        Assert-Success 'Updating the database'
        docker compose up -d --wait
        Assert-Success 'Starting'
        Write-Host 'Running at http://127.0.0.1:8080'
    }
    'stop' {
        docker compose stop
        Assert-Success 'Stopping'
        Write-Host 'Stopped. Your data is kept.'
    }
    'status' { Show-Status }
    'clean' {
        # Only untagged images with this project's label. Data and other projects are not touched.
        docker image prune -f --filter $label
        Assert-Success 'Cleaning'
    }
}
