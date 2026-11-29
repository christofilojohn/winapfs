# winapfs - permissions on a read-write mount
# SPDX-License-Identifier: GPL-2.0-or-later
#
# APFS owners don't map to Windows accounts, so a writable mount gives
# everyone read/write/delete, but nobody WRITE_DAC/WRITE_OWNER: permissions
# can't be stored on APFS, so Explorer's Security tab shouldn't offer edits.
# Checks the ACL Windows reports, that ordinary file work still succeeds, and
# that changing permissions is refused.

param(
	[Parameter(Mandatory)] [string]$Winapfs,
	[Parameter(Mandatory)] [string]$Image,
	[Parameter(Mandatory)] [string]$Work,
	[string]$Volume = '',
	[string]$Mount = '',     # internal: the phase run under --run
	[string]$Phase = ''
)

$ErrorActionPreference = 'Stop'
function Fail([string]$m) { Write-Output "FAIL: $m"; exit 1 }

if ($Phase -eq 'run') {
	$d = "$Mount\acl-test"
	New-Item -ItemType Directory $d | Out-Null
	[IO.File]::WriteAllText("$d\a.txt", 'hello')
	[IO.File]::AppendAllText("$d\a.txt", ' world')
	Rename-Item "$d\a.txt" 'b.txt'
	(Get-Item "$d\b.txt").LastWriteTime = [datetime]'2020-01-02'
	if ([IO.File]::ReadAllText("$d\b.txt") -ne 'hello world') { Fail "write/append/rename/read" }

	# .NET, not Get-Acl/Set-Acl: launched from pwsh (CI), Windows PowerShell may
	# fail to autoload Microsoft.PowerShell.Security
	function AclOf([string]$p) {
		if (Test-Path $p -PathType Container) { return [IO.Directory]::GetAccessControl($p) }
		return [IO.File]::GetAccessControl($p)
	}
	foreach ($p in "$d\b.txt", $d, "$Mount\") {
		$acl = AclOf $p
		$acl = [pscustomobject]@{ Access = $acl.GetAccessRules($true, $true, [Security.Principal.NTAccount]) }
		foreach ($r in $acl.Access) {
			$rights = [int]$r.FileSystemRights
			if ($rights -band 0x40000) { Fail "$p grants WRITE_DAC (ChangePermissions) to $($r.IdentityReference)" }
			if ($rights -band 0x80000) { Fail "$p grants WRITE_OWNER (TakeOwnership) to $($r.IdentityReference)" }
		}
		$everyone = @($acl.Access | Where-Object { $_.IdentityReference -match 'Everyone' -and $_.AccessControlType -eq 'Allow' })
		if (-not $everyone) { Fail "$p has no Allow entry for Everyone" }
		$e = [int]$everyone[0].FileSystemRights
		foreach ($need in 0x1, 0x2, 0x4, 0x20, 0x100, 0x10000) {
			if (-not ($e -band $need)) { Fail ("${p}: Everyone lacks right 0x{0:x}" -f $need) }
		}
	}

	# changing permissions is refused (nothing to store them in)
	$acl = [IO.File]::GetAccessControl("$d\b.txt")
	$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule('Everyone', 'FullControl', 'Allow')))
	$refused = $false
	try { [IO.File]::SetAccessControl("$d\b.txt", $acl) } catch { $refused = $true }
	if (-not $refused) { Fail "changing the ACL was accepted" }

	Remove-Item "$d\b.txt"
	Remove-Item $d
	if (Test-Path $d) { Fail "delete" }
	exit 0
}

# driver (Continue: winapfs's messages on stderr are not errors)
$ErrorActionPreference = 'Continue'
$self = $MyInvocation.MyCommand.Path
$vol = @()
if ($Volume) { $vol = @('--volume', $Volume) }
Copy-Item $Image $Work -Force
$run = "powershell -NoProfile -ExecutionPolicy Bypass -File `"$self`" -Winapfs x -Image x -Work x -Mount %MOUNT% -Phase run"
$out = & $Winapfs mount $Work * @vol --rw --run $run 2>&1 | ForEach-Object { "$_" }
if ($LASTEXITCODE -ne 0) { $out; Write-Output "FAIL: mount phase (exit $LASTEXITCODE)"; exit 1 }
Write-Output "OK: writable mount: everyone may read/write/delete, nobody may change permissions"
exit 0
