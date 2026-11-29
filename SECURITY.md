# Security policy

## Reporting a vulnerability

Please **don't open a public issue** for a security problem. Report it
privately through GitHub instead:
**Security → Report a vulnerability**
(<https://github.com/christofilojohn/winapfs/security/advisories/new>).

Include what you found, the winapfs version (`winapfs --help` or the tray's
About box), your Windows version and, if you can, steps to reproduce it. You
should get a first reply within a week. Once a fix is released, the advisory
is published and you are credited if you like.

## Supported versions

winapfs is pre-1.0. Only the **latest release** gets security fixes; please
check that the problem still happens there.

| Version | Supported |
| ------- | --------- |
| latest 0.x release | yes |
| older releases | no |

## What counts

winapfs runs a LocalSystem service, reads raw disks and parses untrusted
on-disk data, so these are in scope:

- a local user getting more than the service is meant to give them: reaching
  another user's unlocked encrypted volume, getting the service to act with
  SYSTEM rights beyond mounting, unmounting and the documented settings, or
  intercepting requests to the control pipe (`\\.\pipe\winapfs`), which can
  carry passwords
- passwords or recovery keys leaking (to other users, logs, files, other
  processes)
- a crafted APFS image or disk that makes winapfs, the service or
  `winapfs-fsck` run code, or crash in a way that looks exploitable
- the updater installing something that isn't a genuine winapfs release
- anything that silently writes to a disk that was mounted read-only

Data loss from write bugs on a `--rw` mount is a serious bug, but not a
security issue: please report it as a normal issue (see the README's
*Contributing* section), without disk images that contain private data.

Out of scope: problems that need administrator rights already, problems in
WinFsp itself (report those to
[WinFsp](https://github.com/winfsp/winfsp/security)), and denial of service
by a user who can already unplug the disk.

## How passwords are handled

- The tray app and `winapfs ctl mount --ask` send a password to the service
  over the local control pipe. Only SYSTEM and Administrators can serve that
  pipe, and clients check that the process serving it is the running winapfs
  service before sending anything.
- An encrypted volume unlocked through the service or the command line is
  accessible only to the account that unlocked it (plus SYSTEM and
  Administrators), not to every user of the PC.
- Passwords are wiped from memory after use. A password remembered by the
  tray is stored in the Windows Credential Manager of that user.
- `--password` on a command line can be read by other programs running on
  the PC; use `--ask` instead.
