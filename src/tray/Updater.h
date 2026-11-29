// winapfs - APFS for Windows
// Copyright (C) 2026 winapfs contributors
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

#include <string>

namespace winapfs {

struct UpdateInfo
{
	bool ok = false;
	bool update_available = false;
	std::string latest_version;
	std::string tag_name;
	std::string release_url;
	std::string download_url;
	std::string asset_name;
	std::string checksums_url;   // the release's SHA256SUMS ("" if it has none)
	std::string error;
};

int CompareVersions(const std::string &a, const std::string &b);
UpdateInfo CheckForUpdates(const std::string &current_version);
// Downloads the installer and checks it against the release's SHA256SUMS;
// refuses (and deletes it) when the list is missing, doesn't name the
// installer, or the hash differs.
bool DownloadUpdateInstaller(const UpdateInfo &info, std::wstring &out_path, std::string &err);
// Lowercase hex SHA-256 of a file, or "" on error.
std::string Sha256File(const std::wstring &path);
// The hash SHA256SUMS lists for name ("hash  name" or "hash *name" lines), or "".
std::string ChecksumFor(const std::string &sums, const std::string &name);

} // namespace winapfs
