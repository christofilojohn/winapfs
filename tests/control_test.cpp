// winapfs - APFS for Windows
// Copyright (C) 2026 winapfs contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Unit tests for Control protocol helpers (SplitTabs) and Updater version /
// security checks (CompareVersions, DownloadUpdateInstaller URL validation).

#include "Control.h"
#include "Updater.h"

#include <Windows.h>
#include <sddl.h>

#include <cstdio>
#include <string>
#include <vector>

using winapfs::CompareVersions;
using winapfs::DownloadUpdateInstaller;
using winapfs::SplitTabs;

static int g_fail = 0;

static void Check(bool ok, const char *what)
{
	if (!ok)
	{
		std::printf("FAIL: %s\n", what);
		g_fail++;
	}
}

static bool VecEq(const std::vector<std::string> &a, const std::vector<std::string> &b)
{
	return a == b;
}

int main()
{
	// ---- SplitTabs
	Check(VecEq(SplitTabs(""), { "" }), "SplitTabs empty string");
	Check(VecEq(SplitTabs("ok"), { "ok" }), "SplitTabs single token");
	Check(VecEq(SplitTabs("a\tb\tc"), { "a", "b", "c" }), "SplitTabs three tokens");
	Check(VecEq(SplitTabs("a\t\tc\t"), { "a", "", "c", "" }), "SplitTabs empty middle & trailing field");

	auto vol = SplitTabs("vol\tUUID-1\tMacintosh HD\tmounted\tM:\trw\t\\\\.\\PhysicalDrive1\t\t0\t12582912\t6291456");
	Check(vol.size() == 11, "SplitTabs 11-field vol status");
	Check(vol.size() == 11 && vol[0] == "vol" && vol[2] == "Macintosh HD" && vol[4] == "M:" && vol[5] == "rw" &&
		vol[7] == "" && vol[8] == "0" && vol[9] == "12582912" && vol[10] == "6291456",
		"SplitTabs parses vol fields accurately");

	// ---- CompareVersions
	Check(CompareVersions("0.7.5", "0.7.5") == 0, "CompareVersions equal");
	Check(CompareVersions("v0.7.5", "0.7.5") == 0, "CompareVersions leading v");
	Check(CompareVersions("0.7.4", "0.7.5") < 0, "CompareVersions 0.7.4 < 0.7.5");
	Check(CompareVersions("0.7.10", "0.7.9") > 0, "CompareVersions 0.7.10 > 0.7.9");
	Check(CompareVersions("1.0.0", "0.99.99") > 0, "CompareVersions 1.0.0 > 0.99.99");
	Check(CompareVersions("0.7.5-beta", "0.7.5") == 0, "CompareVersions pre-release tuple");

	// ---- DownloadUpdateInstaller offline security checks (must reject before network I/O)
	auto Try = [](const std::string &url, const std::string &sums_url) {
		winapfs::UpdateInfo info;
		info.download_url = url;
		info.asset_name = "winapfs-0.7.5-x64-setup.exe";
		info.checksums_url = sums_url;
		std::wstring out_path;
		std::string err;
		return DownloadUpdateInstaller(info, out_path, err);
	};
	Check(!Try("https://github.com/christofilojohn/winapfs/releases/download/v0.7.5/winapfs-0.7.5-x64-setup.exe", ""),
		"DownloadUpdateInstaller refuses a release without SHA256SUMS");
	Check(!Try("https://github.com/christofilojohn/winapfs/releases/download/v0.7.5/winapfs-0.7.5-x64-setup.exe",
		"https://evil.example.com/SHA256SUMS"),
		"DownloadUpdateInstaller refuses SHA256SUMS from another host");
	Check(!Try("https://github.com/christofilojohn/winapfs/releases/download/v0.7.5/winapfs-0.7.5-x64-setup.exe",
		"http://github.com/christofilojohn/winapfs/releases/download/v0.7.5/SHA256SUMS"),
		"DownloadUpdateInstaller refuses SHA256SUMS over HTTP");
	Check(!Try("https://github.com/someone-else/winapfs/releases/download/v0.7.5/SHA256SUMS",
		"https://github.com/someone-else/winapfs/releases/download/v0.7.5/SHA256SUMS"),
		"DownloadUpdateInstaller refuses another repository's SHA256SUMS");

	// ---- SHA256SUMS parsing and hashing
	const std::string h1(64, 'a'), h2 = "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef";
	std::string sums = h1 + "  winapfs-0.7.5-x64.msi\r\n" + h2 + " *winapfs-0.7.5-x64-setup.exe\r\n";
	Check(winapfs::ChecksumFor(sums, "winapfs-0.7.5-x64.msi") == h1, "ChecksumFor finds the MSI line");
	Check(winapfs::ChecksumFor(sums, "winapfs-0.7.5-x64-setup.exe") == "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"ChecksumFor accepts '*' (binary) lines and lowercases");
	Check(winapfs::ChecksumFor(sums, "winapfs-0.7.5-x64").empty(), "ChecksumFor needs the exact name");
	Check(winapfs::ChecksumFor("zz" + h1.substr(2) + "  x.msi\n", "x.msi").empty(), "ChecksumFor rejects a non-hex hash");
	{
		wchar_t dir[MAX_PATH], path[MAX_PATH];
		GetTempPathW(MAX_PATH, dir);
		GetTempFileNameW(dir, L"wap", 0, path);
		HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
		DWORD w = 0;
		WriteFile(f, "abc", 3, &w, nullptr);
		CloseHandle(f);
		Check(winapfs::Sha256File(path) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
			"Sha256File(\"abc\") is the FIPS 180-2 test vector");
		DeleteFileW(path);
	}

	// ---- the service pipe's DACL: interactive users may connect, not serve
	{
		PSECURITY_DESCRIPTOR sd = nullptr;
		bool parsed = ConvertStringSecurityDescriptorToSecurityDescriptorW(winapfs::kServicePipeSddl, SDDL_REVISION_1, &sd, nullptr) != 0;
		Check(parsed, "kServicePipeSddl parses");
		BYTE iu[SECURITY_MAX_SID_SIZE];
		DWORD iu_size = sizeof(iu);
		CreateWellKnownSid(WinInteractiveSid, nullptr, iu, &iu_size);
		BOOL present = FALSE, defaulted = FALSE;
		PACL dacl = nullptr;
		ACCESS_MASK iu_mask = 0;
		bool found = false;
		if (parsed && GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present && dacl)
			for (DWORD i = 0; i < dacl->AceCount; i++)
			{
				void *ace = nullptr;
				if (GetAce(dacl, i, &ace) && static_cast<ACE_HEADER *>(ace)->AceType == ACCESS_ALLOWED_ACE_TYPE)
				{
					auto *a = static_cast<ACCESS_ALLOWED_ACE *>(ace);
					if (EqualSid(&a->SidStart, iu))
					{
						iu_mask |= a->Mask;
						found = true;
					}
				}
			}
		Check(found, "kServicePipeSddl has an interactive-users entry");
		Check(!(iu_mask & (FILE_CREATE_PIPE_INSTANCE | GENERIC_WRITE | GENERIC_ALL | WRITE_DAC | WRITE_OWNER)),
			"interactive users can't create instances of the service pipe or change its DACL");
		GENERIC_MAPPING map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
		DWORD want = winapfs::kPipeClientAccess;
		MapGenericMask(&want, &map);
		Check((iu_mask & want) == want, "interactive users get the access a client opens the pipe with");
		if (sd)
			LocalFree(sd);
	}

	// ---- a pipe served by some other process is not the service
	{
		wchar_t name[64];
		swprintf(name, 64, L"\\\\.\\pipe\\winapfs-test-%lu", GetCurrentProcessId());
		HANDLE srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
			1, 4096, 4096, 0, nullptr);
		HANDLE cli = CreateFileW(name, winapfs::kPipeClientAccess, 0, nullptr, OPEN_EXISTING, 0, nullptr);
		Check(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "test pipe connects with kPipeClientAccess");
		std::string why;
		Check(cli != INVALID_HANDLE_VALUE && !winapfs::PipeServedByService(cli, why) && !why.empty(),
			"PipeServedByService refuses a pipe this test serves");
		if (cli != INVALID_HANDLE_VALUE)
			CloseHandle(cli);
		if (srv != INVALID_HANDLE_VALUE)
			CloseHandle(srv);
	}

	std::printf("%s (%d failures)\n", g_fail ? "FAILED" : "control_test: OK", g_fail);
	return g_fail ? 1 : 0;
}
