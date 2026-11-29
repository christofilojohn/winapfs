# winapfs — notes for working on this repo

APFS driver for Windows (read-write in progress). Licence: the distributed
whole is **GPL-2.0-only**, because linux-apfs-rw is GPL-2.0-only (apfs-fuse
is GPL-2.0-or-later, apfsprogs GPLv2; zlib, bzip2, lzfse (BSD-3) and
nlohmann/json (MIT) are permissive and compatible, keep their notices).
C++17, MSVC (VS 2022 Build Tools), CMake ≥ 3.20, WinFsp 2.1 native API.

## Build and test

```
build.cmd [Release|Debug]          # vcvars64 + cmake -G "Visual Studio 17 2022" -A x64 + build
"C:\Program Files\CMake\bin\ctest.exe" --test-dir build -C Release --output-on-failure
```

`cmake`/`ctest` are not on PATH in this environment; use the full path. Run
`build.cmd` with an absolute path from PowerShell (the shell's cwd drifts).

Tests (all in `tests/CMakeLists.txt`):
- `image.*` — `winapfs-verify --image`: walks each volume through the core
  library and compares **every** manifest field (`--fields all`).
- `mount.*` — `winapfs mount <img> * --run "winapfs-verify --dir %MOUNT% ..."`:
  mounts through WinFsp at a free drive letter and walks it with Win32
  (FindFirstFile / CreateFile / ReadFile), comparing against the manifest.
  `MOUNT_FIELDS` lists what is checked through the mount; grow it as features land.
- `cli.*` — smoke tests for `winapfs-cli`.

Mount tests share `RESOURCE_LOCK winfsp_mount`. Mounting a drive letter does
not need admin. Windows Defender scans each file opened on the mount
(~3 ms/file), so `mount.basic*` (3000+ files) takes ~12 s. That's environmental.

## Test data

`testdata/` = images + manifests from the user's macOS generator
(`testdata/generator/`, see its README). `*.img` are gitignored (2.7 GB);
manifests and `SHA256SUMS` are tracked. **Never mount them `--rw` or write to
them in place** (even a no-op rw mount rewrites the checkpoint): tests copy
them to `build/tests`. Pristine originals: `%USERPROFILE%\Downloads\winapfs-testdata\images`
(restore from there and check `SHA256SUMS` if one changes). Encrypted volume passphrase:
`winapfs-test`. Manifest quirks handled in the verifier:
- skips `.fseventsd`, `.Spotlight-V100`, `.Trashes`, `.TemporaryItems`
- stored uid/gid 99 (macOS `_unknown`, shown as the viewing user) matches anything
- `nlink` is not compared for directories (APFS stores child count instead)

## Layout

```
third_party/apfs-fuse/   ApfsLib + Crypto + lzfse, vendored from sgan81/apfs-fuse
                         @ 66b86bd (2023-03-12), trimmed; patches listed below
third_party/zlib/        zlib 1.3.1 (gz* files dropped)
third_party/bzip2/       bzip2 1.0.8 (DMG images only)
third_party/nlohmann/    json.hpp 3.11.3 (tests only)
src/core/winapfs/        winapfs_core: thread-safe layer over ApfsLib
  Apfs.h/.cpp            Container (image/GPT/raw disk), Volume (stat, lookup,
                         readdir, xattrs, readlink), FileReader
  Compression.*          chunked decmpfs reader (64 KiB blocks on demand, LRU 8)
  Gpt.*                  own GPT parser: all APFS partitions, 512/4096 sectors, CRCs
  Names.*                APFS UTF-8 <-> Windows UTF-16 name mapping
src/cli/                 winapfs-cli: info | list | cat | xattr
src/mount/               winapfs: WinFsp front-end (ApfsFs), `mount`, Mount.cpp
                         (shared volume opening), Service.cpp (`service`)
tests/verify.cpp         winapfs-verify: manifest checker (image or mounted dir)
```

## Architecture

- **Device** (ApfsLib): `DeviceWinFile` (image files) and `DeviceWinPhys`
  (raw disks) were rewritten: UTF-8 paths, positional `ReadFile` with an
  OVERLAPPED offset (thread-safe), raw disk reads go through an aligned
  bounce buffer (sector alignment), size via IOCTL_DISK_GET_LENGTH_INFO.
- **Thread safety**: WinFsp calls in from several threads. ApfsLib's B-tree
  node cache is mutex-guarded, AES-XTS only reads its key schedule, and
  `ApfsDir` holds a scratch buffer, so the core makes a fresh `ApfsDir` per
  call. `Container::OpenVolume` is serialized (GetVolume stores the
  passphrase in the container).
- **Names**: Windows-illegal characters (0x01–0x1F `" * : < > ? \ |`) map to
  U+F000+c, and a trailing space or dot maps to U+F020/U+F02E (the Cygwin/WSL
  convention, so it round-trips). Invalid UTF-8 bytes map to U+DC80+b. Unicode
  normalization is not changed: Windows sees the stored bytes, and lookups use
  APFS's own hashing (case/normalization-insensitive per volume flags).
- **Case**: `CaseSensitiveSearch` follows the volume. On case-insensitive
  volumes, Open returns the stored name as the NormalizedName.
- **Mount**: `ApfsFs` caches directory path → inode. Read-only: metadata is
  cached forever (`FileInfoTimeout = ~0`), SD
  `O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;WD)`, `ReadOnlyVolume = 1`,
  and the write callbacks return STATUS_MEDIA_WRITE_PROTECTED. With `--rw`
  (see W3): `FileInfoTimeout = 1000`, everyone (incl. SY/BA) gets 0x1301FF
  (full control minus WRITE_DAC/WRITE_OWNER: there is no SetSecurity, so the
  Security tab shouldn't offer edits; `mount_acl.*`), the cache is
  invalidated on rename/delete. winfsp-x64.dll is delay-loaded via `FspLoad`.
  `NamedStreams` (xattrs) and `ReparsePoints` (symlinks etc.) are on (W4).
  `MaxComponentLength` is 255+1+127+6, because WinFsp checks `name:stream:$DATA`
  as one component; ResolveParent refuses names over 255.
- **Drive letters when elevated**: a plain `X:` created by an elevated process
  lives in the admin token's DOS-device namespace, invisible to the user's
  Explorer. Elevated, `ApfsFs::Start` mounts at `\\.\X:` (WinFsp's Mount
  Manager form: a global letter) and falls back to the session letter;
  `MountPoint()` strips the prefix. Found by the user's first physical-disk
  `mount-all` (2026-11-08); with `\\.\X:` the drives showed in Explorer (confirmed).
- **Timestamps**: APFS ns since 1970 (pre-1970 stored as negative int64) →
  FILETIME with floor division.

## Patches to vendored ApfsLib (all marked `// winapfs:`)

- DeviceWinFile/DeviceWinPhys: rewritten (see above).
- Util.h: `__attribute__((format))` → `APFS_PRINTF_ATTR` (MSVC).
- Util.cpp: Windows no-echo `GetPassword`.
- ApfsVolume.cpp: `Init`/`MountSnapshot` never prompt for a password on
  stdin; they fail and the caller asks.
- ApfsContainer: keeps block zero's xid (`GetBlock0Xid`, `GetXid`,
  `GetIncompatFeatures`) for the clean-unmount check (W5).
- ApfsDir.cpp: `ReadFile` treats offsets with no covering extent as sparse
  holes (upstream returned false for a leading hole and underflowed `cur_size`
  past the last extent). `LookupName` returns the stored name and the drec
  flags (type). Defined the missing `XAttr` constructors.
- CMake: SYSTEM includes; WIN32_LEAN_AND_MEAN is not exported (WinFsp needs
  bcrypt.h's PNTSTATUS).

## Direction change: read-write (decided 2026-11-07)

The user changed the goal from read-only to proper read-write. Decisions:
- **Engine**: port linux-apfs-rw (`fs/apfs`, GPL-2) to user mode on MSVC
  over a small Linux-kernel-API shim. It becomes the one engine for both
  reading and writing. ApfsLib stays only as an independent reader in the
  tests (an oracle that cross-checks what the new engine wrote).
- **Checkers**: port apfsprogs' `apfsck` as `winapfs-fsck`. Every write test
  ends with a clean fsck plus an ApfsLib re-read. The user runs macOS
  `fsck_apfs` on images written by winapfs; that is the gate before physical
  disk writes are enabled by default.
- **Safety**: writes only with an explicit `--rw`. Refuse to write when the
  container is unclean, the Mac is hibernated, or the volume is sealed,
  encrypted (until W6) or a Fusion drive. Raw disks opened for write only when
  `--rw` is given.

Read-write milestones (after M1–M3):
- W1 engine port, with all current read tests passing on it
- W2 winapfs-fsck
- W3 basic writes on images (create/write/truncate/delete/rename/mkdir, times,
  attributes) and a crash test (kill mid-write → previous checkpoint is clean)
- W4 writing the fidelity features (xattrs/ADS, symlinks, hard links, names)
- W5 opt-in physical-disk writes with the refusals above
- W6 encrypted RW (engine decryption, then encrypted writes), snapshots
- W7 installer and native-like behaviour (user request, 2026-11-07): one
  `winapfs-setup.exe` (WiX Burn bundle) that installs WinFsp and a winapfs MSI,
  after which APFS disks behave almost like NTFS ones:
  - auto-mount service (LocalSystem): mounts every APFS volume on disk arrival
    at a drive letter visible to all users, unmounts cleanly on removal,
    shutdown and "Safely remove"; remembers drive letters per volume UUID
  - encrypted volumes: a per-user tray helper asks for the password or
    recovery key (a service can't prompt), optional remembering in the
    Windows Credential Manager
  - Explorer: label, capacity, icon, This PC entry, Eject; change
    notifications so windows refresh after writes
  - NTFS-like semantics on the mount: read-write by default once W5 is proven
    (per-volume read-only switch), hard links, symlinks as reparse points,
    xattrs as alternate data streams, sparse files, file IDs, timestamps,
    sensible ACLs derived from POSIX owner/mode
  - settings UI (per volume: read-only, drive letter, hide dotfiles), event log
  - clean uninstall; MSI upgrades in place
  - signing: WinFsp's kernel driver is already signed by its author, so
    winapfs needs no driver signing; the installer itself should be
    Authenticode-signed to avoid SmartScreen warnings (needs a certificate)
  - licensing (checked 2026-11-07 against C:\Program Files (x86)\WinFsp\License.txt):
    WinFsp is GPLv3 with a FLOSS exception that lets free software under any
    FSF/OSI licence (GPL-2.0 qualifies) link winfsp-x64.dll and redistribute
    the unmodified WinFsp installer, on condition that (a) winapfs shows
    "WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos"
    plus a link to github.com/winfsp/winfsp in its UI and user-facing docs
    (done: `winapfs` usage text and README.md; TODO: installer UI), and (b) nothing proprietary
    is linked or bundled with it. Source must be published (GPL); file
    headers that say GPL-2.0-or-later can stay, the combination is GPL-2.0.

### W1 status: engine reads, not yet behind the mount

linux-apfs-rw @ 949677e (2026-11-06) is vendored in `third_party/linux-apfs-rw`
(its bundled lzfse removed: the engine uses Apple's lzfse from apfs-fuse, which
is MSVC-clean). It builds with MSVC as C23 (`/std:clatest`, for `__typeof__`)
on the kernel shim in `src/kshim/`:

```
src/kshim/include/kshim.h     types, byte order, bitops, atomics, locks (SRWLOCK),
                              lists, printk (%pV/%pg), memory, time, crc32c
src/kshim/include/kshim_fs.h  VFS/bdev/buffer-head/page-cache structs, 6.12 op tables
src/kshim/include/linux/*.h   one-line stubs that include kshim.h
kshim_core.c      primitives, zlib_inflate_blob (raw deflate!), mount-option parser
kshim_work.c      one worker thread for (delayed) work: transaction commits, orphans
kshim_bdev.c      device registry "kshim:N" -> Win32 handle + partition range,
                  positional overlapped I/O, FlushFileBuffers as the barrier
kshim_pagecache.c folios (one 4 KiB page, page-aligned), per-mapping hash, buffer
                  heads on folios, synchronous submit_bh, mpage read, block_write_*
                  writeback, truncation, reclaim of clean folios above 64K folios;
                  mpage_readahead batches runs of pages into one device read per
                  extent piece (≤ 1 MiB); apfsrw_read reads ahead the request plus
                  1 MiB for sequential readers. Before that, every 4 KiB was its own
                  device read: fine on image files (OS cache), very slow on raw
                  USB disks (user report 2026-11-08). 20 MiB file: 5429 → 58 reads.
                  `KSHIM_IOSTATS=1` prints device read/write counts at unmount.
                  The bounce buffer is page-aligned (raw disks need sector-aligned
                  buffers; a plain malloc made batched reads fail and fall back to
                  4 KiB pages: ~40 MB/s on the user's USB SSD), and physically
                  adjacent extent pieces are merged into one read.
                  Writes: see "Performance" below.
kshim_vfs.c       inode cache (iget5_locked & co), transient dentries, sget/super
                  lifecycle, sync_filesystem (write_inode, sync_fs 0, flush, sync_fs 1)
apfsrw_api.c      C API (src/kshim/api/apfsrw.h): mount/unmount/sync/statfs, lookup,
                  getattr (+ BSD flags from APFS_I), readdir, open/read, readlink, xattrs
```

We present Linux 6.12 (`LINUX_VERSION_CODE`), so the driver uses its old mount
API (`apfs_mount` + `sget`), folio aops and `mnt_idmap` signatures. Crash-safety
contract: `filemap_write_and_wait(bd_mapping)` writes every dirty block-device
buffer and then flushes, and the checkpoint superblock is written between two of
those barriers (`apfs_checkpoint_end`).

Tests: `rwengine.*` runs `winapfs-verify --engine rw --fields all` on every
volume; all pass. Secret is refused (the engine has no encryption, WILL_FAIL).
`apfsrw-smoke` mounts and lists a volume.

Patches to vendored linux-apfs-rw (all marked `winapfs:`), mostly for MSVC (the
xattr inode-flag fix in xattr.c is a real bug fix, see W4):
- spaceman.c: next-fit block allocation (2026-11-29). Upstream searched from the
  first chunk (metadata: the last) for every 4 KiB block, so each allocation
  examined every full chunk before the free space (~1,400 on the user's 1 TB
  disk with 177 GB used). `sm_hint_{fwd,bwd}_{cib,chunk}` in `struct
  apfs_spaceman` keep where the last allocation in each direction landed; the
  search starts there and wraps once. Measured on multivol (12 chunks) filled
  in three 500 MiB files: chunks examined per allocation 2.5 / 6.4 / 10.3 →
  1.0 / 1.0 / 1.0. `apfsrw_debug_stats` shows "block allocations N, chunks
  examined M"; `WINAPFS_ALLOC_FIRST_FIT=1` (compile time) restores upstream's
  search for A/B runs.
- apfs.h: `#pragma pack(1)` around `#include "apfs_raw.h"` (no `__packed` suffix).
- apfs_raw.h: `kl_entries` is `u8[]` on MSVC (array of structs ending in a
  flexible array; unused by the driver).
- unicode.c: explicit sizes for the forward-declared static tables (4016, 3404,
  2944, 1521, 3520; verified exact: N-1 fails with "too many initializers").
- ~60 lines of `void *` arithmetic rewritten as `(void *)((char *)p + off)` in
  btree.c, extents.c, inode.c, node.c, spaceman.c, super.c, xattr.c, xfield.c.
  Regenerate the list with `git diff` against upstream before syncing.

### W1b done: the mount runs on linux-apfs-rw

`winapfs::Volume` (src/core/winapfs/Apfs.h) is now an interface:
- `LibVolume`: ApfsLib, read-only, the only engine that decrypts.
- `RwVolume` (RwVolume.cpp): linux-apfs-rw via the apfsrw API. Keeps an
  inode -> node map (the engine works on looked-up dentries); `ListDir` looks
  every child up so the following `GetStat` finds it. Stored names come from
  `apfsrw_lookup_stored` (driver helper `apfs_stored_name_by_name`, a winapfs
  addition in dir.c).
- `winapfs mount|mount-all --engine auto|rw|lib`; auto = linux-apfs-rw, or
  ApfsLib for encrypted volumes. The mount message names the engine.
- Tests: `mount.*` now run on linux-apfs-rw; `mount_lib.basic.img` keeps the
  ApfsLib mount covered; `mount_case.{rw,lib}.{insensitive,sensitive}` and
  `cli.cat_case` check name matching. 44 tests.

Found on the way: ApfsLib's drec comparator compared names byte-for-byte after
a folded hash match, so no case-insensitive lookup ever worked through it
(open of `HELLO.TXT` failed; `dir` worked only because WinFsp matches patterns
itself). Fixed with `StrCmpUtf8NormalizedFolded` (marked `winapfs:`).

### W2 done: winapfs-fsck

apfsprogs' apfsck @ 1bd1c1c built with MSVC (`src/fsck/`):
- `compat/` shadows POSIX headers for the C sources only (per-source include
  paths; the VS generator can't do `$<COMPILE_LANGUAGE>` include dirs):
  mmap = aligned buffer + positional read (apfsck only maps private,
  read-only), pread/open/fstat/ioctl on Win32 handles with a page-aligned
  bounce buffer (raw disks work), getopt, zlib_inflate_blob on real zlib,
  `apfs/raw.h` wrapper adding `#pragma pack(1)`, 64-bit `off_t`.
- `main.cpp` finds the APFS GPT partition (core library) and gives apfsck a
  bare container; apfsck's `main` is renamed `apfsck_main`.
- MSVC patches like the engine's (void* arithmetic, unicode table sizes,
  kl_entries).

apfsck bugs found against macOS-made images, fixed and marked
`winapfs (upstream candidate)` (worth sending to apfsprogs):
1. keybag entries are padded to 16 bytes, and kl_nbytes counts the 16-byte
   locker header: the unpadded walk misread every macOS keybag whose first
   key length isn't a multiple of 16.
2. no LZVN/LZFSE support at all (constants, decmpfs parsing, decoding; now via
   Apple's lzfse), and LZVN/LZFSE resource forks were parsed with the zlib
   resource-fork header, so every ditto-compressed file was "corrupt".
3. macOS leaves both resource-fork inode flags clear on files ditto found
   incompressible (empty ResourceFork xattr): now a -w "weird" report, not
   corruption.
4. container keybag volume-key entries from macOS are DER blobs (0x7c), not
   bare 0x28 key wraps: now report_unknown.

Tests: `fsck.*` and `fsck_crash.*` (-c) on every unencrypted image are clean;
`fsck_detects.*` builds damaged copies with `apfs-corrupt` (a flipped byte in
the omap root; a misdirected omap record with a fixed-up checksum) and
requires fsck to fail. Encrypted containers aren't checked: apfsck can't
decrypt, so Secret's encrypted metadata fails checksums (presumably block
0x324 is Secret's; W6). `winapfs-cli list -l --flags` shows BSD/internal flags.

### W3 done: writes on images (engine, WinFsp `--rw`, crash safety)

apfsrw write API (`src/kshim/apfsrw_write.c`, declared in `apfsrw.h`): create,
mkdir, symlink, link, unlink, rmdir, rename (NOREPLACE), write, fsync,
setattr (mode/uid/gid/size/atime/mtime; ctime = now). It plays the VFS:
namespace ops take (dir, name) and build fresh dentries (never a cached node:
hard links have several names, renames change them), hold a global namespace
lock then the directory inode locks; write = generic_perform_write (page at a
time through the driver's write_begin/write_end under the inode lock, after
file_update_time); setattr fills times like notify_change. Rename refuses to
move a directory into its own subtree (walks i_parent_id).

`apfsrw-writetest <manifest> <src.img> <work.img> [vol]` copies an image,
mirrors ~640 operations into a model built from the manifest (new files,
misaligned writes, CoW of macOS-written files, appends, truncation both ways,
mkdir, renames incl. replace and moving a full directory, 100 deletions in a
multi-level catalog, chmod/mtime, symlink, hard link, 500 files in one dir,
NFD and astral-plane names), unmounts, then walks the whole tree through
ApfsLib and a fresh read-only linux-apfs-rw mount and compares every entry.
CTest: `write.*` on basic (bare and GPT), casesensitive, multivol VolB, each
followed by `write_fsck.*` and `write_fsck_crash.*` (-c). 72 tests pass.
Debug knobs: `WRITETEST_TRACE=1` (print ops, validate heap after each),
`WRITETEST_SKIP=mac,renames,links,many,gone,nfd`, `WRITETEST_NAMES=a|b`
(%XX bytes); a crash prints a symbolized stack (DbgHelp). Debug builds route
kmalloc & co. through `_malloc_dbg` with the driver's file/line.

Shim bugs the write tests found (all fixed):
1. buffers attached to a folio must hold a folio reference
   (folio_attach_private); truncation/eviction only remove the folio from the
   mapping and busy (in-transaction) buffers keep it alive. Freeing them with
   the folio left dangling pointers on the transaction list (use-after-free
   at commit; showed up as heap corruption on small-catalog volumes and as
   the odd "exit 127" under Git Bash).
2. closing the last handle to a block device must write back dirty buffers
   (blkdev_put): the driver only marks the block-zero superblock copy dirty
   at unmount, so "unmounted cleanly" was lost nondeterministically.
3. __block_write_begin marks a new block dirty when the folio is uptodate.

**Mount write side.** `winapfs::Volume` has write virtuals (Create, Remove,
Rename, Write, SetSize, SetTimes, SetMode, Sync; default -EROFS), implemented
by RwVolume (Remove/Rename drop map nodes of inodes whose nlink hits 0, so
they can be evicted and their orphans cleaned). `winapfs mount|mount-all
--rw` opens the volume read-write on linux-apfs-rw; it is refused for `\\.\`
paths (physical disks wait for W5), `--engine lib` and encrypted volumes.
ApfsFs implements Create (file/dir, mode 0644/0755, 0444 with
FILE_ATTRIBUTE_READONLY), Overwrite, Write (constrained I/O never extends),
SetFileSize (allocation size only shrinks), SetBasicInfo (READONLY ↔ write
bits, atime/mtime), CanDelete, Cleanup-delete, Rename (with replace), Flush
(= sync); errno → NTSTATUS in one table. Not yet: setting creation time, the
hidden attribute, writing to compressed files (EOPNOTSUPP), symlinks and hard
links from Windows (W4).

writetest backends: the same operations run on the engine (RwBackend) or
through a mounted drive with plain Win32 calls (Win32Backend: CreateFileW,
WriteFile, MoveFileExW, SetFileInformationByHandle, SetFileTime,
SetFileAttributesW; no chmod/links, so it skips those). Modes:
- `--win32 <X:> <manifest> <work.img> <model.json> [vol]`, run under `winapfs
  mount <work> * --rw --run ...`, saves the model; `--verify <manifest>
  <work.img> <model.json> [vol]` checks it afterwards through both engines.
- `--crash <count|kill|power|nobarrier|fill> <at> <seed> <manifest> <src>
  <work> <model> [vol]`: engine writes, sync, save model, then a churn of 400
  ops under /crash with a simulated crash armed; `fill` instead fills the disk
  to ENOSPC, deletes, waits for the space to come back and writes again.
- `--verify-crash` (entries under /crash may exist), `--recover <work> [vol]`.

**Crash simulation** (`apfsrw_test_crash`, kshim_bdev.c): device writes are
counted after arming; at write N the process exits 99. `kill`: every earlier
write reached the file. `power`: writes since the last flush are held in
memory (reads see them), and a seeded random subset is applied at the crash:
a power cut with a volatile cache, which checks the barriers. `nobarrier`:
the same, but flushes don't release anything; this must corrupt the image,
and it does (proves the checks can see damage). `tests/crash_test.ps1` counts
the churn's writes, then crashes at 6 evenly spread points per mode and
requires: fsck clean, the synced state exact through both engines, a
read-write remount that writes, then `fsck -c` clean and the state still exact.

CTest (104 tests, ~100 s): `mountwrite.*` (Win32 through the drive on basic
bare/GPT, casesensitive, multivol VolB, each + verify, fsck, fsck -c),
`mountwrite_refuse.{rawdisk,encrypted}`, `crash.*` (basic, casesensitive,
VolB: 12 crashes each), `crash_detects.basic.img`, `diskfull.*` (basic,
casesensitive) + verify + fsck -c.

Findings: ENOSPC mid-churn leaves a consistent image. Deleted files' space
comes back asynchronously (the driver's orphan cleanup work frees extents,
and freed blocks count once the free queue is flushed at the next transaction
start), as on Linux. apfsck can crash (access violation) on images corrupted
by `nobarrier` (robustness bug, upstream too presumably).

### W4 done: fidelity (read and write) on the mount

**Engine** (apfsrw.h): `apfsrw_setxattr`/`apfsrw_removexattr` (refuse
com.apple.fs.*, com.apple.decmpfs, a compressed file's resource fork: EPERM;
names ≤ 127 bytes), setattr `APFSRW_SET_CRTIME` and `APFSRW_SET_FLAGS` (only
UF_NODUMP|UF_HIDDEN; via a transaction that joins the inode, the driver writes
`i_crtime`/`i_bsd_flags`), `apfsrw_decompress(dir, name)`: the driver never
writes decmpfs files, so a compressed file is replaced by an uncompressed copy
(temp `.winapfs-decompress-<ino>` in the same dir: data, xattrs except the
compression ones, owner/mode/times/flags; then an atomic rename over it;
-EMLINK for hard-linked files). kshim `XATTR_SIZE_MAX` is 256 MiB (Linux's
64 KiB is a VFS limit; resource forks are bigger).

Driver patch (marked `winapfs (upstream candidate)`, xattr.c): `apfs_xattr_set`
keeps the inode flags that mirror xattrs in sync: HAS_FINDER_INFO
(com.apple.FinderInfo), HAS_RSRC_FORK/NO_RSRC_FORK (com.apple.ResourceFork),
HAS_SECURITY_EA (com.apple.system.Security). Without it every FinderInfo set
failed fsck ("wrong setting for finder info flag").

**Volume**: SetXattr/RemoveXattr/Symlink/Link/SetCreateTime/SetFlags.
RwVolume's Write/SetSize decompress first; the old inode number becomes an
alias of the new one (m_alias), so open mount handles keep working.

**Mount** (ApfsFs):
- Named streams = xattrs: open/create (creating `new:s` creates the file, like
  NTFS), read, write (read-modify-write of the whole xattr, ≤ 256 MiB),
  set size, delete, GetStreamInfo. Only what ListXattrs shows is visible.
  Stream rename: not supported.
- Reparse points: symlinks = IO_REPARSE_TAG_SYMLINK, FIFO/char/block/socket =
  WSL tags (LX_FIFO 0x80000024, LX_CHR, LX_BLK, AF_UNIX). Targets: POSIX
  components name-mapped, '/'→'\'; relative and "/x" (rooted at the volume)
  get SYMLINK_FLAG_RELATIVE; "C:/x" targets are absolute. The substitute name
  maps `/Volumes/<this volume>/...` to the volume root so Mac absolute links
  resolve; the print name keeps the stored target (the verifier reads it).
  A symlink whose target (followed inside the volume, ≤ 8 hops) is a
  directory also gets FILE_ATTRIBUTE_DIRECTORY (`<SYMLINKD>`). Paths through
  links: GetSecurityByName → FspFileSystemFindReparsePoint → STATUS_REPARSE.
- Creating symlinks from Windows (CreateSymbolicLink: empty file/dir, then
  SetReparsePoint): replaced by an APFS symlink; absolute targets inside the
  mount become relative to the link; other reparse tags: NOT_SUPPORTED.
  WinFsp does not demand SeCreateSymbolicLinkPrivilege (works unelevated).
  DeleteReparsePoint leaves an empty file/dir.
- SetBasicInfo: creation time, FILE_ATTRIBUTE_HIDDEN ↔ UF_HIDDEN; "leave
  unchanged" FILETIMEs (0, -1, -2) are ignored. Writable mounts report
  READONLY for files without write bits.

**Tests**: `MOUNT_FIELDS` = type,size,sha256,target,xattrs; `mount.links.img`
now runs (26 entries incl. targets and the FIFO). `winapfs-verify --dir`
reads streams (FindFirstStreamW). writetest models xattrs (from the manifest
for every macOS entry, so CoW/decompression must keep them), creation time,
hidden flag, nlink; W4 ops: inline/stream/empty/shrunk/removed xattrs,
FinderInfo, xattr on a dir and on a macOS file, crtime, hidden on/off
(keeping read-only), names with `:?*|<>"`, trailing dot/space, file/dir/
dangling/up-level/absolute symlinks, 3 compressed files (patch, shrink,
rewrite). `write.*` and `mountwrite.*` also run on compressed.img and
links.img. 121 tests, ~145 s.

Not done (WinFsp has no hard-link creation; FIFOs can't be made from
Windows; ACLs are still the fixed SD, W7).

### W5 done (opt-in): physical-disk writes and write safety

`winapfs mount|mount-all ... --rw`:
- **Refusals** (`Container::WriteRefusal`, checked before any rw open, images
  too): not cleanly unmounted (block-zero superblock xid ≠ newest checkpoint
  xid: crash, hibernated Mac, unplugged without eject; ApfsLib patch keeps
  block zero's xid), Fusion, encrypted, sealed, macOS-owned roles (System,
  Recovery, VM, Preboot, Installer, Update, Time Machine backup and any other
  non-None/User/Data role). `--force` overrides only the unclean check (with
  a warning). If the engine still opens read-only (its own refusals), the
  mount fails instead of silently mounting read-only.
- **Physical disks** (`\\.\` paths) need `--allow-disk-writes` as well, until
  the macOS fsck_apfs gate has passed. `DiskWriteLock` (core) locks and
  dismounts every Windows volume (the RAW volume Windows makes for the APFS
  partition) overlapping the partition for the life of the mount, as Windows
  requires for raw writes into a volume's extents. kshim gets a raw disk's
  size by IOCTL_DISK_GET_LENGTH_INFO when no size is given.
- **One engine container per container**: kshim_bdev_register reuses the
  device for the same path+offset (ref-counted; read-only and read-write
  registrations can't mix: -EBUSY). Before, each volume of `mount-all` had its
  own driver container (own allocator/omap): two rw volumes would corrupt it.
- **Driver fix (upstream candidate)**, transaction.c: each volume joining a
  container transaction gets writable copies of its own volume superblock,
  omap and catalog (`sbi->s_trans_xid`), not only the volume that started it;
  writing to a second volume crashed on nodes released by the last commit.
- winapfs prints a symbolized stack on a crash (DbgHelp; PDBs are built).
- Tests: `w5_unclean_*` (crash-made unclean image: refused, read-only works,
  `--force` works), `w5_raw_*` (Win32 write test through `\\.\C:\...\copy.img`
  with `--allow-disk-writes`, verify, fsck -c), `w5_multivol_*` (mount-all
  --rw writing all three volumes, fsck -c, read back). 135 tests.
  `tests\physical_test.ps1 -Write` (elevated) does the same on a VHD attached
  read-write as a real \\.\PhysicalDriveN: passed 2026-11-08 (refusal without
  the flag; Win32 writes through \\.\PhysicalDrive2 with Windows' RAW volume
  locked; both engines 3484 entries / 0 problems; fsck -c clean).

macOS `fsck_apfs` gate: **passed in CI on 2026-11-29** (fsck-apfs.yml run
46271715855, macos-26 arm64). The workflow runs the whole suite on Windows,
then checks 9 winapfs-written images (basic, casesensitive, compressed,
conc-compressed, crash-basic, full-basic, links, multivol, w5-multivol; "last
modified by linux-apfs") with Apple's `fsck_apfs -n -l` before macOS touches
them, mounts them read-write on macOS, compares a full-tree checksum read,
writes, and runs `fsck_apfs` again: all OK. Still not validated with Apple's
tools: writes to real disks. Dropping the `--allow-disk-writes` requirement
for physical disks is the user's call.

### W7 status: service, control pipe, tray app, MSI done; bundle next

**Control pipe** (src/mount/Control.h documents the protocol): the service
(`\\.\pipe\winapfs`, SDDL: SYSTEM/Administrators full, interactive users
read/write) and `service debug` (`\\.\pipe\winapfs-debug`) answer one
tab-separated request per connection: list (every volume seen: state
mounted/locked/disabled/failed/unmounted, letter, mode, disk, reason),
mount [password], unmount (stays off until the disk returns), eject
(unmount the disk's volumes, then CM_Request_Device_EjectW on the disk or
its parent), set ReadWrite/Disabled/HideDotfiles (stored, applied by
remounting; ReadWrite remounts the whole container so its device can become
writable), rescan. One listening instance always exists (the next is
created before a client is served); clients retry briefly anyway.
`winapfs ctl list|mount|unmount|eject|set|rescan` is the CLI client;
`winapfs service config <name> <0|1>` sets the global switches (admin).
Failure reasons come from Mount.cpp's per-thread LastLoggedProblem().
Test: `service.control` (tests/ctl_test.ps1, 24 checks incl. unlocking
encrypted.img's Secret).

**winapfs-tray.exe** (src/tray, Win32, per user, single instance, built next
to winapfs.exe): notification-area icon; menu per volume (Open, Mount /
Unmount, Unlock... dialog for encrypted volumes, Eject disk, Read-write,
Mount automatically, reason), Allow writing to disks (warning, then
`winapfs service config AllowDiskWrites 1` elevated via runas), Rescan,
Start/Install service, About (WinFsp notice). Polls `list` every 2.5 s and
shows notifications on changes; clicking the "encrypted" one opens Unlock.
`--pipe` / WINAPFS_PIPE for the debug service. Not yet looked at by the user.

**MSI**: also installs winapfs-tray.exe (HKLM Run key, Start-menu shortcut,
"Start winapfs" checkbox on the last page via WixShellExec, closed with
util:CloseApplication for uninstall/upgrade). installer/test_install.ps1
(elevated, not yet run) checks files, service, PATH, Run key, shortcut,
mount of a VHD, a major upgrade and a clean uninstall.

Bundle (setup.exe with WinFsp): the WinFsp 2.1.25156 MSI that winget
installed is cached as C:\Windows\Installer\c059a.msi (check its signature
before using it).

### W7 stage 1 (auto-mount service)

Stages: (1) service; (2) installer: WiX MSI (winapfs.exe, service, event
source) + Burn bundle chaining the WinFsp MSI, WinFsp notice in the UI, clean
uninstall, upgrades (WiX not installed yet: `dotnet tool install --global
wix`); (3) per-user tray helper for encrypted volumes (password / recovery
key, Credential Manager); (4) Explorer polish (icon, eject), ACLs from POSIX
owner/mode, settings UI.

`winapfs service install|uninstall|start|stop|status|run|debug`
(src/mount/Service.cpp; same exe; README.md documents it):
- LocalSystem, auto-start, restarts on failure, pre-shutdown 60 s. Event log
  source `winapfs` (message table from messages.mc, compiled by the SDK's
  mc.exe in CMake; `;//` for comments in .mc files).
- `AutoMounter`: scans physical drives (or `--image`s in debug) for APFS
  volumes; mounts new ones at the remembered letter (`HKLM\SOFTWARE\winapfs\
  Volumes\<UUID>\DriveLetter`, else highest free); unmounts volumes whose disk
  or UUID is gone. Read-write if `ReadWrite` (per volume or global) — on
  physical disks also `AllowDiskWrites` — else read-only; a refused rw open
  falls back to read-only; `Disabled`, `HideDotfiles` (default 1). Encrypted volumes are
  skipped (stage 3). Skipped volumes are logged once per disk.
- Events: disk-interface arrival/removal → rescan (after 1.5 s and 4.5 s,
  plus every 60 s); a handle notification per mounted disk: query-remove /
  remove-pending / remove-complete unmount that disk before answering, so
  "Safely remove" and VHD detach work; query-remove-failed → rescan.
- Read-write and read-only volumes of one container share the engine
  container: kshim lets read-only mounts reuse a writable device (the driver
  makes them read-only per superblock; the first mount sets the container's
  flags), the service mounts a container's rw volumes first. Before, the ro
  volume fell back to ApfsLib, a second independent reader.
- Mount.cpp: OpenVolume shared by CLI and service (log sink, caller-owned
  DiskLocks). winapfs `--help` ends with the WinFsp notice.
- Tests: `service.automount` (service debug on image copies with
  `WINAPFS_CONFIG_HKCU=1` → HKCU\Software\winapfs-test: mounts everything,
  remembers letters, honours Disabled/DriveLetter/ReadWrite, shares the
  container, fsck clean). `tests\service_admin_test.ps1` (elevated): installs
  the real service, attaches a VHD copy, waits for the drive, detaches, checks
  the drive goes, uninstalls: passed 2026-11-08 (mounted at X: within the
  wait, drive gone after detach, i.e. the query-remove path works). VHD helpers moved to
  tests\vhd_helpers.ps1.

### Performance (2026-11-08, after the user's physical-disk copy test)

Reads (see kshim_pagecache.c above): batched readahead, aligned bounce
buffer, merged adjacent extents. Writes, measured with a 600 MiB copy
through a `--rw` mount of an image (was 25 s, ~15-25 MB/s; now ~1.4 s,
~450 MB/s; engine alone ~600 MB/s), fixed in this order:
1. **One extent per block**: Windows sets the final size before writing
   (CopyFile/Explorer). Growing the APFS file made every write land
   mid-file, where the driver never extends its cached extent (upstream
   TODO), so a 600 MiB file had 153,600 extent records. ApfsFs keeps such
   growth pending (reported size, zero reads, applied at cleanup/flush/
   unmount if the data didn't reach it): now 18 extents. `prealloc.*` tests
   it (fails on the old build with ~2050 pieces).
2. **Page cache reclaim**: a pass that freed little (dirty pages before the
   commit) was retried on every new folio, a full cache scan each time (60%
   of CPU). Now it backs off 4096 folios.
3. **Bitmap search**: the shim's find_next_zero_bit_le went bit by bit over
   the 32768-bit chunk bitmap per allocated block (30%). Now 64-bit words.
4. **Write batching**: submit_bh queues writes per thread (block plugging);
   wait_on_buffer, reads, flush barriers and 4096 queued buffers write them
   sorted and merged (≤ 1 MiB). Mapping writeback sorts and merges too.
   600 MiB: 153,703 device writes → 670. One Win32 event per thread for I/O.
Remaining cost: FlushFileBuffers at each commit (every 64K buffers).

Long copy sessions (user report 2026-11-17: "freezes and slows to almost 0"):
5. **Memory**: folios stayed dirty after the transaction commit had written
   their buffers (the commit writes buffers, not folios), so reclaim never
   dropped them and memory grew ~2x the data written. drop_clean now cleans
   a dirty folio whose buffers are all idle and clean; pages come from a pool
   (2 MiB VirtualAlloc blocks, SLIST free list) instead of _aligned_malloc.
   1.2 GB written: ~275 MB flat.
6. **Single-name directory queries**: after each create something in the
   kernel (pid 0: a filter driver) queries the directory for that one name.
   Without `GetDirInfoByName` (+ `PassQueryDirectoryFileName`) WinFsp answered
   with a full ReadDirectory (ListDir + GetStat per entry): 3000 files in one
   folder made 3015 full listings and the rate fell 1,437 → 512 files/s.
   Now 1 listing, ~3,500 files/s flat (NTFS ~3,000); 30,000 CopyFile'd files
   + 400 MB stay ~1,950 files/s, memory +~1 KB/file (inode cache, known gap).
   Test: `dirquery.*` (tests/dirquery_test.ps1; listing count via
   `WINAPFS_DIRSTATS=1`, exact-name/case/hidden/mapped-name queries).
7. **Page-cache index hang** (the real cause of "slows to ~0, then the copy
   fails"; found on the user's disk with a stack dump of the stuck service:
   one thread spinning in `__filemap_get_folio` → `pmap_get`, every other
   operation waiting on its mapping lock, WinFsp failing the IRPs after 5 min).
   The per-mapping folio index was open addressing with linear probing whose
   tombstones never counted towards the load, so a huge file (ever-new page
   indices created and reclaimed in one mapping) used up every empty slot:
   lookups slowed (237 → 89 MB/s) and then looped forever after ~3 GB.
   Re-reading the same file never triggers it (its tombstones get reused).
   Now separate chaining (`folio->kshim_hnext`, fmix64 hash, load ≤ 1,
   shrinks when a big file's pages are reclaimed); `PMAP_FOR_EACH` iterates
   safely while folios are detached. 24 GiB sparse read: hung before, now 8 s
   at ~3.3 GB/s. Tests: `pagecache.sparse` (`apfsrw-bench ... --sparse 24`,
   60 s no-progress watchdog), `pagecache.reread` (`--reread 8`), + fsck.
   Tool: `stacks.exe` (scratchpad, not in the repo) dumped the SYSTEM
   service's stacks elevated with SeDebugPrivilege and the build's PDBs.
8. **Bounded inode memory**: every inode a session touched stayed cached
   until unmount (RwVolume's inode -> node map and kshim's inode cache): ~1 KB
   per file plus a mapping each, page reclaim walked every mapping (periodic
   stalls), the 4096-bucket inode hash got long chains, and unmount/sync
   rescanned the inode list once per inode (quadratic). Now:
   - `apfsrw_iget(mount, ino)` (driver `apfs_iget` + `d_obtain_alias`) and
     `apfsrw_stat.parent_ino` (`i_parent_id`). RwVolume caches 4096 nodes
     (LRU), opens others by number, hands out held references (`NodeRef`),
     and has no parent map. Unlinked inodes are only forgotten, never reopened.
   - kshim: unreferenced inodes go on `sb->kshim_unused`; beyond 4096,
     `evict_unused_work` (work thread: writing a leftover I_DIRTY inode starts
     a transaction) evicts the oldest down to 3/4, skipping any someone took
     meanwhile. Transactions `ihold` every inode they change until commit, so
     inodes are evictable right after a commit. As in Linux, an inode stays
     hashed while it is evicted and iget waits for it (else an iget during an
     orphan's eviction could clean the orphan twice). iput marks I_FREEING
     under the lock after re-checking the count. evict_inodes and
     sync_filesystem collect in one pass (holding references).
   50,000 files (engine): 50,004 cached inodes → ~3,500-14,000 (dropping at
   each commit); 90,000 files: memory flat at ~285 MB (the page cache's
   256 MB ceiling). Through the mount, 40,000 CopyFile'd files: flat ~290 MB,
   ~2,700 files/s (was ~1,950 and +1 KB/file). Test: `inodecache.small`
   (bench `--small 30000` fails above 16384 cached mappings after a sync).
9. **Next-fit allocation** (spaceman.c, see the patch list above).

### 2026-11-29: hardening after merging the FOLKGG work (PR #4)

- **Antivirus retries**: on the developer's PC (Malwarebytes installed
  2026-11-17), freshly written images were intermittently refused for a moment
  (CreateFile/ReadFile/WriteFile/FlushFileBuffers: access denied); with the
  fatal-I/O latch one hiccup blocked writes for the session and 5-8 tests
  failed per run. kshim_bdev.c, ApfsLib's DeviceWinFile, fsck's compat.c and
  the test tools retry access-denied/sharing/lock violations (25 ms doubling,
  ~1.6 s) before failing; positional I/O and flushes are idempotent.
- **Verify Disk** (`ctl verify`): `apfsrw_freeze`/`apfsrw_thaw` sync and then
  hold the container's nx_big_sem shared, so no transaction commits (the
  engine writes only at commit) and the disk stays at its last checkpoint while
  fsck reads it; counted per container, same thread. The service keeps frozen
  mounts alive (`Mounted::fs` is a shared_ptr) and refuses user
  mount/unmount/eject/set on that disk meanwhile (`BusyReason`).
- **Drive icon**: each service mount sets `HKLM\...\Explorer\DriveIcons\<L>\
  DefaultIcon` = winapfs.exe,0 before the drive appears and removes it with the
  mount (`DriveIcon`, only entries pointing at winapfs.exe; stale ones at start).
  Explorer change notifications already work through WinFsp (tested with a
  FileSystemWatcher: creates, writes, renames, deletes reported as on NTFS).
- **Updates**: the tray's automatic check is opt-in (HKCU\Software\winapfs\Tray
  AutoUpdateCheck); installers are only run if the release's SHA256SUMS lists
  them with a matching SHA-256 (installer\build.ps1 writes dist\SHA256SUMS; the
  CI release job attaches it). CI: build.yml read-only except the tag-only
  release job; WinFsp MSI pinned by SHA-256 and Authenticode-checked.
- **Control pipe** (PR #4 fix): pipe I/O times out (10 s) and is cancelled at
  service stop; ≤ 32 clients; one Verify at a time. `service.idle_client`.
- **Reads hold the inode lock shared** (PR #4 fix): read vs. truncate/write
  deadlock; `race.read_truncate` (`apfsrw-bench --race`).
- The fsck-apfs workflow requires every CTest test to be in one of its stage
  regexes: add new test name prefixes there.

### 2026-11-29: password-handling review (issue #2, SECURITY.md)

- **Control pipe impostors**: the pipe DACL gave interactive users GRGW, and
  GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE (= FILE_APPEND_DATA): any
  local user could serve their own instance of `\\.\pipe\winapfs` and receive
  passwords, including the tray's remembered ones (fake a "locked" volume from
  `ctl list`). Now `kServicePipeSddl` (Control.cpp) gives IU 0x12018b (read,
  FILE_WRITE_DATA, FILE_WRITE_ATTRIBUTES), clients open with
  `kPipeClientAccess`, the service's first instance uses
  FILE_FLAG_FIRST_PIPE_INSTANCE (refuses a name someone already holds), and
  clients of the real pipe check `PipeServedByService` (server PID = the
  running service's PID) before sending. The debug pipe keeps the default DACL.
- **Encrypted volumes per user**: `MountOptions::owner_sid` replaces the
  Everyone ACE with that SID (SY and BA stay). The service impersonates the
  pipe client to get it (`Serve` → `Mount(uuid, pw, sid)` → TryMount); the CLI
  uses `CurrentUserSid()`. Auto-mounts of encrypted volumes don't exist (they
  need a password), so every encrypted mount has an owner.
- ApfsLib's `GetVolume` wipes `m_passphrase` after Init (it kept it for the
  container's lifetime). `winapfs ctl mount <vol> --ask` prompts; help texts
  say `--password` is visible to other programs.
- Tests: `unit.control` (DACL masks, impostor pipe refused), `service.control`
  (Secret's mount ACL has this user's SID, no Everyone).
- Still by design: any interactive user may mount/unmount/eject/set through
  the pipe (the tray needs it; ReadWrite on physical disks also needs the
  admin-only AllowDiskWrites).
Profiling: `WINAPFS_PROFILE=1` samples every winapfs thread (~1 ms) and prints
the hottest functions at exit (Profiler.cpp), plus listings per pid.
`apfsrw-bench ... --files N --small KiB` measures engine file creation.
Seen once: right after a test's unmount, opening the image failed with
error 5 for a moment (environmental, Defender presumably); dirquery_test
waits for the image to open before fsck.
Tools: `apfsrw-bench <img> <container offset> <vol index> <MiB> [chunk KiB]
[--profile]` (engine write throughput; the profile samples the writer every
~15 ms and symbolizes with the Release PDBs, which are now always built);
`KSHIM_IOSTATS=1` (device reads/writes and readahead extent pieces at unmount).

## Milestones (read path)

1. ✅ Repo skeleton, ApfsLib on MSVC, `winapfs-cli list|cat|info|xattr`.
   All 10 volumes pass `--fields all` through the library.
2. ✅ `winapfs mount <image> X:`: open, read, readdir, file info, volume info,
   fixed SD. Win32 checksum walk passes on every volume except links.img
   (symlinks/FIFO, milestone 4).
3. ✅ Physical disks: `winapfs list` / `mount-all` scan \\.\PhysicalDrive0..63
   for GPT APFS partitions. Passed end to end (elevated) with the test images
   attached as read-only VHDs (`tests/physical_test.ps1`, needs admin; it
   builds fixed VHDs by appending a footer). DeviceWinPhys now has a 64 MiB
   chunk cache and an overlapped handle; the first VHD run, before that, took
   ~11 min for Basic. The cached version passes the non-admin `rawdev.*` /
   `mount_rawdev.*` tests (\\.\C:\...\file.img routes through DeviceWinPhys)
   but has not been re-timed on a real disk.
4. ✅ (W4) Fidelity: compression, xattrs as ADS, symlinks/FIFOs as reparse
   points, timestamps incl. creation time, hidden flag, case, normalization.
   Hard links show as separate files (WinFsp has no link count).
5. FileVault: password prompt (CLI done), recovery key.
6. Snapshots, installer, auto-mount service.

## Known gaps

- Reserved DOS names (`nul`, `CON.txt`) are passed through unchanged; Win32
  path parsing may turn them into devices unless accessed via `\\?\`.
- Hard links appear as independent files (same IndexNumber); WinFsp has no
  hard-link count (`HardLinks` is unimplemented).
- Fusion drives (two devices) are not exposed by the front-ends.
- Git Bash rewrites "/path" arguments to C:/Program Files/Git/...; use
  `MSYS_NO_PATHCONV=1` or PowerShell when passing APFS paths to the tools.
- kshim: ioctl `unsigned long arg` is 32-bit on Windows, so pointer ioctls must not go
  through the driver's ioctl handlers; `pgoff_t` is 32-bit (16 TiB file limit).
- Build helpers: `build_target.cmd <target>` builds one target;
  `summarize_errors.sh <target>` builds and groups MSVC errors by kind.
- Vendored upstream files have CRLF line endings (Git for Windows autocrlf):
  use the Edit tool, not perl/sed with `\n`, on files under third_party/.
- No sealed-volume (signed system volume) testing; ApfsLib reads the fext tree.
- `--rw` mounts: hard links can't be made from Windows (WinFsp), the SD is a
  fixed "Everyone: full access" (W7). A Mac hibernated *with the disk cleanly
  checkpointed* can't be told apart (APFS has no hibernation flag); the unclean
  check catches the usual case. Writing a compressed file rewrites
  it whole (decompressed copy); a hard-linked compressed file can't be
  written (EMLINK → unexpected I/O error on Windows).
- Mount Manager drive letters (elevated) are picked from Z: down by
  GetLogicalDrives in the admin session; a network drive the user mapped
  unelevated isn't visible there and could shadow the chosen letter.
- No Python in this environment (the Microsoft Store alias only); script with
  PowerShell (.ps1 files) or the Edit tool.
