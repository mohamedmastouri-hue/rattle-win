# End-to-end differential test suite for rattle-win
# Compares stdout, stderr, and exit codes between native WSL Linux and Windows
# (both rattle-win.exe and standalone rattle2exe.exe bundled executables).
param(
    [switch]$SkipWsl
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$build = Join-Path $root "build"
$progs = Join-Path $root "tests\rattle_progs"
$rattleWin = Join-Path $build "rattle-win.exe"
$bundler = Join-Path $build "rattle2exe.exe"
$wslProgs = "/mnt/" + $progs.Substring(0,1).ToLower() + ($progs.Substring(2) -replace '\\', '/')

$passed = 0
$failed = 0

function Check($name, $cond, $detail = "") {
    if ($cond) {
        Write-Host "PASS: $name"
        $script:passed++
    } else {
        Write-Host "FAIL: $name -- $detail"
        $script:failed++
    }
}

# Helper to run a native executable with exact byte capture of stdout/stderr.
function Run-Capture($exe, [string[]]$exeArgs, $stdinFile = $null, $envMap = $null) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $quoted = $exeArgs | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"','\"') + '"' } else { $_ }
    }
    $psi.Arguments = ($quoted -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = ($null -ne $stdinFile)
    if ($envMap) {
        foreach ($k in $envMap.Keys) {
            if ($null -eq $envMap[$k]) {
                [void]$psi.EnvironmentVariables.Remove($k)
            } else {
                $psi.EnvironmentVariables[$k] = $envMap[$k]
            }
        }
    }
    $p = [System.Diagnostics.Process]::Start($psi)
    if ($null -ne $stdinFile) {
        $bytes = [System.IO.File]::ReadAllBytes($stdinFile)
        $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
        $p.StandardInput.BaseStream.Close()
    }
    $msOut = New-Object System.IO.MemoryStream
    $msErr = New-Object System.IO.MemoryStream
    $tOut = $p.StandardOutput.BaseStream.CopyToAsync($msOut)
    $tErr = $p.StandardError.BaseStream.CopyToAsync($msErr)
    $p.WaitForExit()
    $tOut.Wait()
    $tErr.Wait()
    return [pscustomobject]@{
        ExitCode = $p.ExitCode
        Stdout = $msOut.ToArray()
        Stderr = $msErr.ToArray()
        StdoutText = [System.Text.Encoding]::UTF8.GetString($msOut.ToArray())
        StderrText = [System.Text.Encoding]::UTF8.GetString($msErr.ToArray())
    }
}

function Sha256Bytes([byte[]]$b) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($b)).Replace("-","") }
    finally { $sha.Dispose() }
}

# 1. Unit tests
$m1 = Run-Capture (Join-Path $build "test_m1.exe") @((Join-Path $progs "hello.elf"))
Check "test_m1 (with hello.elf)" ($m1.ExitCode -eq 0 -and $m1.StdoutText -match "syscalls=324") "rc=$($m1.ExitCode)"

$m1x = Run-Capture (Join-Path $build "test_m1_extra.exe") @()
Check "test_m1_extra (adversarial)" ($m1x.ExitCode -eq 0 -and $m1x.StdoutText -match "0 failed") "rc=$($m1x.ExitCode) out=$($m1x.StdoutText)"

$wh = Run-Capture (Join-Path $build "test_win_helpers.exe") @()
Check "test_win_helpers (syscalls/ABI/helpers)" ($wh.ExitCode -eq 0 -and $wh.StdoutText -match "0 failed") "rc=$($wh.ExitCode) out=$($wh.StdoutText)"

$wr = Run-Capture (Join-Path $build "test_win_regressions.exe") @()
Check "test_win_regressions (R1+M6 regressions)" ($wr.ExitCode -eq 0 -and $wr.StdoutText -match "0 failed") "rc=$($wr.ExitCode) out=$($wr.StdoutText)"

# 2. Bundle and test standalone executables (NO WSL involved in execution!)
$bundleDir = Join-Path $build "_bundles"
New-Item -ItemType Directory -Force -Path $bundleDir | Out-Null

foreach ($name in @("hello","width","rattle_core","args_env","stdin_echo","heap_stress","fs_roundtrip","exit_codes","threads_test")) {
    $elf = Join-Path $progs "$name.elf"
    $exe = Join-Path $bundleDir "$name.exe"
    $b = Run-Capture $bundler @($elf, $exe)
    Check "bundle $name.exe" ($b.ExitCode -eq 0 -and (Test-Path $exe)) "rc=$($b.ExitCode) err=$($b.StderrText)"
}

# 3. hello (proved)
$rHello = Run-Capture (Join-Path $bundleDir "hello.exe") @()
Check "standalone hello.exe" ($rHello.ExitCode -eq 0 -and $rHello.StdoutText -eq "hello`n") "rc=$($rHello.ExitCode) out=[$($rHello.StdoutText)]"
if (-not $SkipWsl) {
    $wHello = Run-Capture "wsl.exe" @("-d","Ubuntu","--","$wslProgs/hello.elf")
    Check "diff hello WSL==WIN" ($wHello.ExitCode -eq $rHello.ExitCode -and (Sha256Bytes $wHello.Stdout) -eq (Sha256Bytes $rHello.Stdout)) "wsl=$($wHello.ExitCode) win=$($rHello.ExitCode)"
}

# 4. width (proved #![total])
$rWidth = Run-Capture (Join-Path $bundleDir "width.exe") @()
Check "standalone width.exe (proved)" ($rWidth.ExitCode -eq 6) "rc=$($rWidth.ExitCode)"

# 5. rattle_core (proved #![total] ELF64 validator written IN Rattle)
$rCore = Run-Capture (Join-Path $bundleDir "rattle_core.exe") @()
Check "standalone rattle_core.exe (proved)" ($rCore.ExitCode -eq 0) "rc=$($rCore.ExitCode)"

# 6. args_env (spaces, quotes, env var, missing env)
$rArgs = Run-Capture (Join-Path $bundleDir "args_env.exe") @("alpha", "beta gamma", 'q"uote', "delta") $null @{ "RATTLE_TEST_VAR" = "win-env-ok-99" }
Check "standalone args_env.exe (set env + spaces + quote)" (
    $rArgs.ExitCode -eq 0 -and
    $rArgs.StdoutText -match "(?m)^argc=5\r?$" -and
    $rArgs.StdoutText -match "(?m)^arg\[1\]=alpha\r?$" -and
    $rArgs.StdoutText -match "(?m)^arg\[2\]=beta gamma\r?$" -and
    $rArgs.StdoutText -match '(?m)^arg\[3\]=q"uote\r?$' -and
    $rArgs.StdoutText -match "(?m)^arg\[4\]=delta\r?$" -and
    $rArgs.StdoutText -match "(?m)^env=win-env-ok-99\r?$"
) "rc=$($rArgs.ExitCode) out=[$($rArgs.StdoutText)]"

$rArgsMissing = Run-Capture (Join-Path $bundleDir "args_env.exe") @("--", "--flag") $null @{ "RATTLE_TEST_VAR" = $null }
Check "standalone args_env.exe (missing env)" (
    $rArgsMissing.ExitCode -eq 0 -and
    $rArgsMissing.StdoutText -match "(?m)^env=<missing>\r?$"
) "rc=$($rArgsMissing.ExitCode) out=[$($rArgsMissing.StdoutText)]"

# 7. stdin_echo (binary bytes including NULs, >64 KiB pipe; use cmd.exe raw redirection to avoid PS5.1 BOM)
$binIn = Join-Path $bundleDir "_stdin.bin"
$rng = New-Object System.Random 1337
$payload = New-Object byte[] 70001
$rng.NextBytes($payload)
[System.IO.File]::WriteAllBytes($binIn, $payload)
$inSha = Sha256Bytes $payload
$echoOut = Join-Path $bundleDir "_echo.out"
$echoErr = Join-Path $bundleDir "_echo.err"
$echoExe = Join-Path $bundleDir "stdin_echo.exe"
$rcEcho = (Start-Process -FilePath "cmd.exe" -ArgumentList "/C `"`"$echoExe`" < `"$binIn`" > `"$echoOut`" 2> `"$echoErr`"`"" -Wait -NoNewWindow -PassThru).ExitCode
$echoOutBytes = [System.IO.File]::ReadAllBytes($echoOut)
$echoErrText = [System.IO.File]::ReadAllText($echoErr)
Check "standalone stdin_echo.exe (70001 binary bytes)" (
    $rcEcho -eq 0 -and (Sha256Bytes $echoOutBytes) -eq $inSha -and $echoErrText -match "len=70001"
) "rc=$rcEcho in=$inSha out=$(Sha256Bytes $echoOutBytes) err=$echoErrText"
if (-not $SkipWsl) {
    $wEchoOut = Join-Path $bundleDir "_wecho.out"
    $wEchoErr = Join-Path $bundleDir "_wecho.err"
    $rcWEcho = (Start-Process -FilePath "cmd.exe" -ArgumentList "/C `"wsl.exe -d Ubuntu -- $wslProgs/stdin_echo.elf < `"$binIn`" > `"$wEchoOut`" 2> `"$wEchoErr`"`"" -Wait -NoNewWindow -PassThru).ExitCode
    $wEchoOutBytes = [System.IO.File]::ReadAllBytes($wEchoOut)
    $wEchoErrText = [System.IO.File]::ReadAllText($wEchoErr)
    Check "diff stdin_echo WSL==WIN (stdout+stderr)" (
        $rcWEcho -eq $rcEcho -and
        (Sha256Bytes $wEchoOutBytes) -eq (Sha256Bytes $echoOutBytes) -and
        $wEchoErrText -eq $echoErrText
    ) "wErr=[$wEchoErrText] rErr=[$echoErrText]"
}

# 8. heap_stress (cross-boundary alloc/free/mmap/munmap/madvise)
$rHeap = Run-Capture (Join-Path $bundleDir "heap_stress.exe") @()
Check "standalone heap_stress.exe" ($rHeap.ExitCode -eq 5 -and $rHeap.StdoutText -eq "hash=ed1568bd68246005 remaining=148888`n") "rc=$($rHeap.ExitCode) out=[$($rHeap.StdoutText)]"
if (-not $SkipWsl) {
    $wHeap = Run-Capture "wsl.exe" @("-d","Ubuntu","--","$wslProgs/heap_stress.elf")
    Check "diff heap_stress WSL==WIN" ($wHeap.ExitCode -eq $rHeap.ExitCode -and $wHeap.StdoutText -eq $rHeap.StdoutText) "wsl=[$($wHeap.StdoutText)] win=[$($rHeap.StdoutText)]"
}

# 9. fs_roundtrip
$fsDir = Join-Path $bundleDir "_fs"
New-Item -ItemType Directory -Force -Path $fsDir | Out-Null
$rFs = Run-Capture (Join-Path $bundleDir "fs_roundtrip.exe") @($fsDir)
Check "standalone fs_roundtrip.exe" ($rFs.ExitCode -eq 0 -and $rFs.StdoutText -eq "size=16 text=alpha-BETA-gamma missing_err=true same=true`n") "rc=$($rFs.ExitCode) out=[$($rFs.StdoutText)] err=[$($rFs.StderrText)]"

# 10. exit_codes
foreach ($c in 0, 1, 7, 42, 125, 255) {
    $re = Run-Capture (Join-Path $bundleDir "exit_codes.exe") @("$c")
    Check "standalone exit_codes.exe $c" ($re.ExitCode -eq $c) "got=$($re.ExitCode)"
}

# 10b. threads_test (multi-threaded clone + futex + join)
$rThr = Run-Capture (Join-Path $bundleDir "threads_test.exe") @()
Check "standalone threads_test.exe (4 threads)" ($rThr.ExitCode -eq 0 -and $rThr.StdoutText -eq "sum=5005000`n") "rc=$($rThr.ExitCode) out=[$($rThr.StdoutText)] err=[$($rThr.StderrText)]"
if (-not $SkipWsl) {
    $wThr = Run-Capture "wsl.exe" @("-d","Ubuntu","--","$wslProgs/threads_test.elf")
    Check "diff threads_test WSL==WIN" ($wThr.ExitCode -eq $rThr.ExitCode -and $wThr.StdoutText -eq $rThr.StdoutText) "wsl=[$($wThr.StdoutText)] win=[$($rThr.StdoutText)]"
}

# 11. Adversarial bundle tests: corrupted payload (with AND without args) & double-bundling rejected
$corrupt = Join-Path $bundleDir "_corrupt.exe"
$cb = [System.IO.File]::ReadAllBytes((Join-Path $bundleDir "hello.exe"))
$cb[$cb.Length - 60] = $cb[$cb.Length - 60] -bxor 0x55
[System.IO.File]::WriteAllBytes($corrupt, $cb)
$rCorrupt = Run-Capture $corrupt @()
Check "corrupt bundle checksum rejected" ($rCorrupt.ExitCode -ne 0 -and $rCorrupt.StderrText -match "checksum") "rc=$($rCorrupt.ExitCode) err=$($rCorrupt.StderrText)"

$rCorruptArg = Run-Capture $corrupt @((Join-Path $progs "hello.elf"))
Check "corrupt bundle does not fall through to CLI runner" ($rCorruptArg.ExitCode -eq 127 -and $rCorruptArg.StdoutText -eq "" -and $rCorruptArg.StderrText -match "checksum") "rc=$($rCorruptArg.ExitCode) out=[$($rCorruptArg.StdoutText)] err=$($rCorruptArg.StderrText)"

$dbl = Run-Capture $bundler @((Join-Path $progs "hello.elf"), (Join-Path $bundleDir "_dbl.exe"), (Join-Path $bundleDir "hello.exe"))
Check "double-bundling rejected" ($dbl.ExitCode -ne 0 -and $dbl.StderrText -match "already contains") "rc=$($dbl.ExitCode) err=$($dbl.StderrText)"

# 12. Verify standalone hello.exe has zero MSYS2/MinGW DLL dependencies (actual MatchInfo lines!)
$dllLines = (objdump -p (Join-Path $bundleDir "hello.exe") | Select-String "DLL Name:" | ForEach-Object { $_.Line }) -join "`n"
Check "zero MSYS2/MinGW DLL deps" ($dllLines -match "KERNEL32\.dll" -and $dllLines -notmatch "libgcc|libwinpthread|msys|msvcrt") "dlls=$dllLines"

Remove-Item $bundleDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ""
Write-Host "TOTAL: $passed passed, $failed failed"
if ($failed -gt 0) { exit 1 }
