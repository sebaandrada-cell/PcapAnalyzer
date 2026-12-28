# PcapAnalyzer: one-command start for Windows. Same steps as start.sh.
#
#   Double-click start.cmd, or run it from a terminal:   .\start.cmd
#
# What it does:
#   1. Checks that Docker Desktop is installed, open and using Linux containers.
#   2. Makes sure .env has a random API_TOKENS value. It is generated the first
#      time and never overwritten; your other .env lines are left alone.
#   3. Runs `docker compose up --build`.
#   4. When the app answers, opens the browser already signed in.
#
# Works with Windows PowerShell 5.1 (included in Windows) and PowerShell 7.
# Keep the UTF-8 BOM of this file: 5.1 needs it to read the accents.
# Set PCAPANALYZER_NO_BROWSER=1 to get the link in the terminal instead.

# Not 'Stop': 5.1 would turn any line docker writes to stderr into an error.
$ErrorActionPreference = 'Continue'
$root = $PSScriptRoot
Set-Location -LiteralPath $root
$envFile = Join-Path $root '.env'
$exampleFile = Join-Path $root '.env.example'
# Value that older versions of .env.example shipped; it is public, so never use it.
$placeholder = 'replace-with-a-long-random-token'
$utf8 = New-Object System.Text.UTF8Encoding($false)   # no BOM: docker compose reads .env

function Say([string]$text) { Write-Host $text }
function Die([string]$text) {
    Write-Host "ERROR: $text" -ForegroundColor Red
    exit 1
}

# -- 1. Docker ---------------------------------------------------------------
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Die @'
Docker no está instalado / Docker is not installed.
  Instala Docker Desktop, ábrelo y vuelve a ejecutar start.cmd
  Install Docker Desktop, open it and run start.cmd again.
  https://docs.docker.com/desktop/setup/install/windows-install/
'@
}
& docker compose version *> $null
if ($LASTEXITCODE -ne 0) {
    Die @'
Falta Docker Compose / Docker Compose is missing.
  Actualiza Docker Desktop / Update Docker Desktop.
'@
}
$serverOs = "$(& docker version --format '{{.Server.Os}}' 2> $null)".Trim()
if ($LASTEXITCODE -ne 0 -or -not $serverOs) {
    Die @'
Docker está instalado, pero no está abierto / Docker is installed but not open.
  Abre Docker Desktop, espera a que abajo a la izquierda ponga «Engine running» y vuelve a ejecutar start.cmd
  Open Docker Desktop, wait for "Engine running" (bottom left) and run start.cmd again.
'@
}
if ($serverOs -eq 'windows') {
    Die @'
Docker está usando contenedores de Windows / Docker is using Windows containers.
  Clic derecho en el icono de Docker (junto al reloj) > «Switch to Linux containers...» y vuelve a ejecutar start.cmd
  Right-click the Docker icon (next to the clock) > "Switch to Linux containers..." and run start.cmd again.
'@
}

# -- 2. Token ----------------------------------------------------------------
function Read-EnvLines {
    if (Test-Path -LiteralPath $envFile) { return @([IO.File]::ReadAllLines($envFile, $utf8)) }
    return @()
}

function Get-EnvValue([string]$key) {
    # Last KEY= line of .env, value only; empty if the file or the key is missing.
    $value = ''
    foreach ($line in (Read-EnvLines)) {
        if ($line.StartsWith("$key=", [StringComparison]::Ordinal)) { $value = $line.Substring($key.Length + 1) }
    }
    return ($value -replace '["'' \r]', '')
}

function Set-EnvValue([string]$key, [string]$value) {
    # Replace the KEY= line in place (or append it), keeping everything else.
    $done = $false
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($line in (Read-EnvLines)) {
        if ($line.StartsWith("$key=", [StringComparison]::Ordinal)) {
            if (-not $done) { $lines.Add("$key=$value"); $done = $true }
        } else { $lines.Add($line) }
    }
    if (-not $done) { $lines.Add("$key=$value") }
    [IO.File]::WriteAllText($envFile, (($lines -join "`n") + "`n"), $utf8)
}

function New-Token {
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    return -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

function Protect-EnvFile {
    # Only you, SYSTEM and administrators, like the 600 permissions of start.sh.
    if ($env:OS -ne 'Windows_NT') { & chmod 600 $envFile; return }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls $envFile /inheritance:r /grant:r "*${me}:F" '*S-1-5-18:F' '*S-1-5-32-544:F' *> $null
    if ($LASTEXITCODE -ne 0) {
        Say 'AVISO: no se han podido limitar los permisos de .env / NOTE: could not restrict the permissions of .env'
    }
}

try {
    if (-not (Test-Path -LiteralPath $envFile)) {
        $initial = ''
        if (Test-Path -LiteralPath $exampleFile) { $initial = [IO.File]::ReadAllText($exampleFile, $utf8) }
        [IO.File]::WriteAllText($envFile, $initial, $utf8)
    }
    Protect-EnvFile
    $token = Get-EnvValue 'API_TOKENS'
    if (-not $token -or $token -eq $placeholder) {
        Set-EnvValue 'API_TOKENS' (New-Token)
        Say 'Token de acceso creado y guardado en .env / Access token created and saved in .env'
    }

    # -- 3. AI mode ----------------------------------------------------------
    # No Anthropic key and no explicit choice: demo mode (simulated, no cost).
    $aiKey = Get-EnvValue 'ANTHROPIC_API_KEY'
    $aiDemo = Get-EnvValue 'LLM_DEMO'
    if (-not $aiKey -and -not $aiDemo) {
        Set-EnvValue 'LLM_DEMO' '1'
    } elseif ($aiKey -and $aiDemo -match '^(1|true|yes)$') {
        Say 'AVISO: tienes ANTHROPIC_API_KEY, pero LLM_DEMO=1 sigue activo: se usará el modo demo. Pon LLM_DEMO=0 en .env para la IA real.'
        Say 'NOTE: ANTHROPIC_API_KEY is set but LLM_DEMO=1 is still on: demo mode is used. Set LLM_DEMO=0 in .env for the real model.'
    }
} catch {
    Die "No se puede escribir en $envFile / Cannot write to ${envFile}:`n  $($_.Exception.Message)"
}

# -- 4. Run ------------------------------------------------------------------
# As in docker compose, the environment wins over .env.
$port = $env:PCAPANALYZER_PORT
if (-not $port) { $port = Get-EnvValue 'PCAPANALYZER_PORT' }
if (-not $port) { $port = '8080' }

Say 'Arrancando PcapAnalyzer. La primera vez tarda unos minutos; el navegador se abrirá solo.'
Say 'Starting PcapAnalyzer. The first time takes a few minutes; the browser will open by itself.'
Say 'Para parar / To stop: Ctrl+C'

# Waits in the background until the app answers, gets a one-time login code and
# opens the browser with it. The token itself never goes in the address (see
# backend/app/login_link.py). It ends with this process.
$opener = [PowerShell]::Create()
[void]$opener.AddScript({
    param($root, $port)
    Set-Location -LiteralPath $root
    $ProgressPreference = 'SilentlyContinue'
    $web = New-Object Net.WebClient
    $web.Proxy = $null   # localhost must not go through the company proxy
    while ($true) {
        try { if ($web.DownloadString("http://127.0.0.1:$port/health").Contains('"tshark"')) { break } } catch { }
        Start-Sleep -Seconds 2
    }
    $base = "http://localhost:$port"
    $code = "$('' | & docker compose exec -T backend python -m app.login_link 2> $null)".Trim()
    if ($code -notmatch '^[0-9a-f]{64}$') {
        $message = @(
            "PcapAnalyzer está listo / is ready: $base",
            '  Si te pide el token, está en el archivo .env (línea API_TOKENS).',
            '  If it asks for the token, it is in the .env file (API_TOKENS line).')
    } else {
        $opened = $false
        if (-not $env:PCAPANALYZER_NO_BROWSER) {
            try { Start-Process "$base/#login=$code" -ErrorAction Stop; $opened = $true } catch { }
        }
        if ($opened) {
            $message = @(
                "PcapAnalyzer está listo: se ha abierto en tu navegador ($base).",
                "PcapAnalyzer is ready: it opened in your browser ($base).")
        } else {
            $message = @(
                'PcapAnalyzer está listo. Abre este enlace (sirve una sola vez, durante 5 minutos).',
                'PcapAnalyzer is ready. Open this link (it works once, for 5 minutes).',
                "  $base/#login=$code")
        }
    }
    [Console]::WriteLine("`n" + ($message -join "`n") + "`n")
}).AddArgument($root).AddArgument($port)
[void]$opener.BeginInvoke()

& docker compose up --build
$status = $LASTEXITCODE
if ($status -ne 0 -and $status -ne 130) {
    Say ''
    Say "Docker ha terminado con un error ($status); el motivo está unas líneas más arriba."
    Say "Docker ended with an error ($status); the reason is a few lines above."
    Say '  QUICKSTART.md: «Si algo falla» / "Troubleshooting"'
}
# Not `exit`: it would wait for the background script if the app never answered.
[Environment]::Exit($status)
