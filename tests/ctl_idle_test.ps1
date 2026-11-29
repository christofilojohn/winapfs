# winapfs - an idle control-pipe client must not stop the service from shutting down
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The control pipe serves each client on its own thread, and service stop waits
# for those threads before it unmounts the volumes. A client that connects and
# then sends nothing (a hung tray, or any local program) used to block every
# read forever, so the service never stopped and its disks were never unmounted
# cleanly (Windows then kills the service at shutdown). Pipe I/O now has a
# timeout and is cancelled when the service stops.
#
# Runs `winapfs service debug --seconds 4` on an image copy, holds an idle
# client on its pipe, and requires the service to exit (having unmounted the
# volume) within 20 s while the client is still connected.

param(
	[Parameter(Mandatory)] [string]$Winapfs,
	[Parameter(Mandatory)] [string]$Testdata,
	[Parameter(Mandatory)] [string]$WorkDir
)

$ErrorActionPreference = 'Stop'
$work = Join-Path $WorkDir 'ctl-idle-basic.img'
$log = Join-Path $WorkDir 'ctl-idle.log'
Copy-Item (Join-Path $Testdata 'basic.img') $work -Force
Remove-Item $log -ErrorAction SilentlyContinue

$env:WINAPFS_CONFIG_HKCU = '1'
$p = Start-Process $Winapfs -ArgumentList 'service', 'debug', '--image', "`"$work`"", '--seconds', '4' `
	-NoNewWindow -PassThru -RedirectStandardError $log
$client = $null
try {
	# connect an idle client as soon as the pipe exists, and send nothing
	$deadline = (Get-Date).AddSeconds(10)
	while (-not $client -and (Get-Date) -lt $deadline) {
		try {
			$c = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'winapfs-debug', [System.IO.Pipes.PipeDirection]::InOut)
			$c.Connect(500)
			$client = $c
		} catch { Start-Sleep -Milliseconds 200 }
	}
	if (-not $client) { Write-Output "FAIL: could not connect to the debug control pipe"; exit 1 }

	$sw = [Diagnostics.Stopwatch]::StartNew()
	if (-not $p.WaitForExit(20000)) {
		Write-Output "FAIL: the service did not stop within 20 s while an idle client was connected"
		$p.Kill()
		exit 1
	}
	$text = Get-Content $log -Raw
	if ($text -notmatch 'unmounted Basic') { $text; Write-Output "FAIL: the volume was not unmounted at stop"; exit 1 }
	Write-Output ("OK: idle client: service stopped and unmounted after {0:N1} s" -f $sw.Elapsed.TotalSeconds)
	exit 0
} finally {
	if ($client) { $client.Dispose() }
	if (-not $p.HasExited) { $p.Kill() }
}
