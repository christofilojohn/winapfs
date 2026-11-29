// winapfs - APFS for Windows
// Copyright (C) 2026 winapfs contributors
// SPDX-License-Identifier: GPL-2.0-or-later

#include "Updater.h"

#include <nlohmann/json.hpp>

#include <Windows.h>
#include <bcrypt.h>
#include <winhttp.h>

#include <array>
#include <cctype>
#include <cstdlib>
#include <functional>
#include <string>
#include <vector>

namespace winapfs {
namespace {

constexpr const wchar_t *kApiHost = L"api.github.com";
constexpr const wchar_t *kLatestPath = L"/repos/christofilojohn/winapfs/releases/latest";
constexpr size_t kMaxApiJsonBytes = 2u * 1024u * 1024u;
constexpr uint64_t kMinInstallerBytes = 64u * 1024u;
constexpr uint64_t kMaxInstallerBytes = 100u * 1024u * 1024u;

struct WinHttpHandle
{
	HINTERNET h = nullptr;
	~WinHttpHandle()
	{
		if (h)
			WinHttpCloseHandle(h);
	}
	WinHttpHandle() = default;
	WinHttpHandle(const WinHttpHandle &) = delete;
	WinHttpHandle &operator=(const WinHttpHandle &) = delete;
};

std::wstring ToWide(const std::string &s)
{
	if (s.empty())
		return L"";
	int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
	std::wstring w(static_cast<size_t>(n), L'\0');
	MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &w[0], n);
	return w;
}

bool StartsWith(const std::string &s, const char *prefix)
{
	size_t n = strlen(prefix);
	return s.size() >= n && s.compare(0, n, prefix) == 0;
}

bool EndsWithNoCase(const std::string &s, const char *suffix)
{
	size_t n = strlen(suffix);
	if (s.size() < n)
		return false;
	return _stricmp(s.c_str() + (s.size() - n), suffix) == 0;
}

std::string StripLeadingV(std::string s)
{
	if (!s.empty() && (s[0] == 'v' || s[0] == 'V'))
		s.erase(s.begin());
	return s;
}

std::array<unsigned long, 3> ParseVersionTuple(const std::string &raw)
{
	std::array<unsigned long, 3> out = { 0, 0, 0 };
	std::string s = StripLeadingV(raw);
	size_t pos = 0;
	for (size_t i = 0; i < 3 && pos < s.size(); i++)
	{
		if (!std::isdigit(static_cast<unsigned char>(s[pos])))
			break;
		char *end = nullptr;
		out[i] = std::strtoul(s.c_str() + pos, &end, 10);
		if (!end || *end != '.')
			break;
		pos = static_cast<size_t>(end - s.c_str()) + 1;
	}
	return out;
}

// Only this repository's own release assets. browser_download_url is always
// github.com/<owner>/<repo>/releases/download/...; GitHub then redirects
// (HTTPS only, see the redirect policy) to its asset CDN.
constexpr const char *kTrustedDownloadPrefix = "https://github.com/christofilojohn/winapfs/releases/download/";

bool IsTrustedDownloadUrl(const std::string &url)
{
	return StartsWith(url, kTrustedDownloadPrefix) && url.find("..") == std::string::npos;
}

std::wstring SanitizeAssetName(const std::string &asset_name)
{
	std::wstring clean = L"winapfs-update-";
	for (unsigned char ch : asset_name)
	{
		if (std::isalnum(ch) || ch == '.' || ch == '-' || ch == '_')
			clean.push_back(static_cast<wchar_t>(ch));
		else
			clean.push_back(L'_');
	}
	if (asset_name.empty())
		clean += L"setup.exe";
	return clean;
}

std::string Win32Err(const char *what)
{
	return std::string(what) + " (error " + std::to_string(GetLastError()) + ")";
}

} // namespace

int CompareVersions(const std::string &a, const std::string &b)
{
	auto va = ParseVersionTuple(a);
	auto vb = ParseVersionTuple(b);
	for (size_t i = 0; i < 3; i++)
	{
		if (va[i] < vb[i])
			return -1;
		if (va[i] > vb[i])
			return 1;
	}
	return 0;
}

UpdateInfo CheckForUpdates(const std::string &current_version)
{
	UpdateInfo info;
	std::wstring ua = L"winapfs/" + ToWide(current_version);
	WinHttpHandle session{ WinHttpOpen(ua.c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0) };
	if (!session.h)
	{
		info.error = Win32Err("WinHttpOpen failed");
		return info;
	}
	WinHttpSetTimeouts(session.h, 5000, 5000, 10000, 15000);

	WinHttpHandle conn{ WinHttpConnect(session.h, kApiHost, INTERNET_DEFAULT_HTTPS_PORT, 0) };
	if (!conn.h)
	{
		info.error = Win32Err("Cannot connect to GitHub");
		return info;
	}

	WinHttpHandle req{ WinHttpOpenRequest(conn.h, L"GET", kLatestPath, nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) };
	if (!req.h)
	{
		info.error = Win32Err("Cannot open update request");
		return info;
	}

	const wchar_t *headers = L"Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n";
	if (!WinHttpSendRequest(req.h, headers, static_cast<DWORD>(-1), WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
	    !WinHttpReceiveResponse(req.h, nullptr))
	{
		info.error = Win32Err("Cannot reach GitHub Releases");
		return info;
	}

	DWORD status = 0;
	DWORD status_sz = sizeof(status);
	if (!WinHttpQueryHeaders(req.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_sz, WINHTTP_NO_HEADER_INDEX))
	{
		info.error = Win32Err("Cannot read HTTP status");
		return info;
	}

	if (status == 404)
	{
		info.ok = true;
		info.update_available = false;
		info.latest_version = current_version;
		info.release_url = "https://github.com/christofilojohn/winapfs/releases";
		return info;
	}
	if (status != 200)
	{
		info.error = "GitHub returned HTTP " + std::to_string(status);
		return info;
	}

	std::string body;
	char buf[8192];
	for (;;)
	{
		DWORD avail = 0;
		if (!WinHttpQueryDataAvailable(req.h, &avail))
		{
			info.error = Win32Err("Failed reading update response");
			return info;
		}
		if (avail == 0)
			break;
		DWORD to_read = avail < sizeof(buf) ? avail : static_cast<DWORD>(sizeof(buf));
		DWORD got = 0;
		if (!WinHttpReadData(req.h, buf, to_read, &got))
		{
			info.error = Win32Err("Failed reading update response");
			return info;
		}
		if (got == 0)
			break;
		if (body.size() + got > kMaxApiJsonBytes)
		{
			info.error = "Update response is too large";
			return info;
		}
		body.append(buf, got);
	}

	nlohmann::json doc = nlohmann::json::parse(body, nullptr, false);
	if (doc.is_discarded() || !doc.is_object() || !doc.contains("tag_name") || !doc["tag_name"].is_string())
	{
		info.error = "Invalid release metadata from GitHub";
		return info;
	}

	info.tag_name = doc["tag_name"].get<std::string>();
	info.latest_version = StripLeadingV(info.tag_name);
	if (doc.contains("html_url") && doc["html_url"].is_string())
		info.release_url = doc["html_url"].get<std::string>();
	else
		info.release_url = "https://github.com/christofilojohn/winapfs/releases";

	std::string setup_url, setup_name;
	std::string msi_url, msi_name;
	if (doc.contains("assets") && doc["assets"].is_array())
	{
		for (const auto &a : doc["assets"])
		{
			if (!a.is_object() || !a.contains("name") || !a["name"].is_string() ||
			    !a.contains("browser_download_url") || !a["browser_download_url"].is_string())
				continue;
			std::string aname = a["name"].get<std::string>();
			std::string aurl = a["browser_download_url"].get<std::string>();
			if (!IsTrustedDownloadUrl(aurl))
				continue;
			if (aname == "SHA256SUMS")
				info.checksums_url = aurl;
			else if (EndsWithNoCase(aname, "-x64-setup.exe") && setup_url.empty())
			{
				setup_url = aurl;
				setup_name = aname;
			}
			else if (EndsWithNoCase(aname, "-x64.msi") && msi_url.empty())
			{
				msi_url = aurl;
				msi_name = aname;
			}
		}
	}

	if (!setup_url.empty())
	{
		info.download_url = setup_url;
		info.asset_name = setup_name;
	}
	else if (!msi_url.empty())
	{
		info.download_url = msi_url;
		info.asset_name = msi_name;
	}

	info.ok = true;
	info.update_available = CompareVersions(info.latest_version, current_version) > 0;
	return info;
}

// GET a release asset of this repository over HTTPS, handing the body to sink
// in pieces (sink returns false to stop with its own error). At most max_bytes.
static bool HttpsGet(const std::string &url, uint64_t max_bytes, const std::function<bool(const char *, DWORD, std::string &)> &sink,
	uint64_t &total, std::string &err)
{
	total = 0;
	if (!StartsWith(url, "https://"))
	{
		err = "Refusing non-HTTPS update URL";
		return false;
	}
	if (!IsTrustedDownloadUrl(url))
	{
		err = "Refusing untrusted update host";
		return false;
	}
	std::wstring wurl = ToWide(url);
	wchar_t host[256] = {};
	wchar_t path[4096] = {};
	URL_COMPONENTS uc = {};
	uc.dwStructSize = sizeof(uc);
	uc.lpszHostName = host;
	uc.dwHostNameLength = _countof(host);
	uc.lpszUrlPath = path;
	uc.dwUrlPathLength = _countof(path);
	if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc) || uc.nScheme != INTERNET_SCHEME_HTTPS)
	{
		err = "Invalid update URL";
		return false;
	}
	WinHttpHandle session{ WinHttpOpen(L"winapfs/" WINAPFS_VERSION_W, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0) };
	if (!session.h)
	{
		err = Win32Err("WinHttpOpen failed");
		return false;
	}
	WinHttpSetTimeouts(session.h, 5000, 10000, 15000, 60000);
	WinHttpHandle conn{ WinHttpConnect(session.h, host, uc.nPort, 0) };
	if (!conn.h)
	{
		err = Win32Err("Cannot connect to download server");
		return false;
	}
	WinHttpHandle req{ WinHttpOpenRequest(conn.h, L"GET", path[0] ? path : L"/", nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) };
	if (!req.h)
	{
		err = Win32Err("Cannot open download request");
		return false;
	}
	DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
	WinHttpSetOption(req.h, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof(policy));
	if (!WinHttpSendRequest(req.h, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
	    !WinHttpReceiveResponse(req.h, nullptr))
	{
		err = Win32Err("Download failed");
		return false;
	}
	DWORD status = 0;
	DWORD status_sz = sizeof(status);
	if (!WinHttpQueryHeaders(req.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_sz, WINHTTP_NO_HEADER_INDEX) ||
	    status != 200)
	{
		err = "Download failed with HTTP " + std::to_string(status);
		return false;
	}
	char buf[32768];
	for (;;)
	{
		DWORD avail = 0;
		if (!WinHttpQueryDataAvailable(req.h, &avail))
		{
			err = Win32Err("Download interrupted");
			return false;
		}
		if (avail == 0)
			return true;
		DWORD got = 0;
		if (!WinHttpReadData(req.h, buf, avail < sizeof(buf) ? avail : static_cast<DWORD>(sizeof(buf)), &got))
		{
			err = Win32Err("Download read error");
			return false;
		}
		if (got == 0)
			return true;
		if (total + got > max_bytes)
		{
			err = "Download exceeds its size limit";
			return false;
		}
		if (!sink(buf, got, err))
			return false;
		total += got;
	}
}

std::string Sha256File(const std::wstring &path)
{
	HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
	if (f == INVALID_HANDLE_VALUE)
		return "";
	BCRYPT_ALG_HANDLE alg = nullptr;
	BCRYPT_HASH_HANDLE hash = nullptr;
	std::string hex;
	if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
	    BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) == 0)
	{
		std::vector<UCHAR> buf(1 << 20);
		DWORD got = 0;
		bool ok = true;
		while (ok && ReadFile(f, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr) && got > 0)
			ok = BCryptHashData(hash, buf.data(), got, 0) == 0;
		UCHAR digest[32];
		if (ok && BCryptFinishHash(hash, digest, sizeof(digest), 0) == 0)
		{
			static const char *hx = "0123456789abcdef";
			for (UCHAR b : digest)
			{
				hex.push_back(hx[b >> 4]);
				hex.push_back(hx[b & 15]);
			}
		}
	}
	if (hash)
		BCryptDestroyHash(hash);
	if (alg)
		BCryptCloseAlgorithmProvider(alg, 0);
	CloseHandle(f);
	return hex;
}

std::string ChecksumFor(const std::string &sums, const std::string &name)
{
	size_t pos = 0;
	while (pos < sums.size())
	{
		size_t nl = sums.find('\n', pos);
		std::string line = sums.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
		pos = nl == std::string::npos ? sums.size() : nl + 1;
		while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
			line.pop_back();
		if (line.size() < 66 || line[64] != ' ')
			continue;
		std::string hash = line.substr(0, 64);
		size_t n = 65;
		if (n < line.size() && (line[n] == ' ' || line[n] == '*'))
			n++;
		if (line.substr(n) != name)
			continue;
		for (auto &c : hash)
		{
			c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
			if (!std::isxdigit(static_cast<unsigned char>(c)))
				return "";
		}
		return hash;
	}
	return "";
}

bool DownloadUpdateInstaller(const UpdateInfo &info, std::wstring &out_path, std::string &err)
{
	out_path.clear();
	// Only installers the release vouches for: its SHA256SUMS must list this
	// asset, and the download must match. (Before, any file at a release URL
	// of this repository was run.)
	if (info.checksums_url.empty())
	{
		err = "This release has no SHA256SUMS, so its installer can't be checked. Download it from the release page instead.";
		return false;
	}
	std::string sums;
	uint64_t total = 0;
	if (!HttpsGet(info.checksums_url, 64 * 1024, [&](const char *p, DWORD n, std::string &) { sums.append(p, n); return true; }, total, err))
	{
		err = "Cannot download SHA256SUMS: " + err;
		return false;
	}
	std::string want = ChecksumFor(sums, info.asset_name);
	if (want.empty())
	{
		err = "SHA256SUMS does not list " + info.asset_name;
		return false;
	}

	wchar_t tmp_dir[MAX_PATH] = {};
	DWORD tn = GetTempPathW(_countof(tmp_dir), tmp_dir);
	if (!tn || tn >= _countof(tmp_dir))
	{
		err = "Cannot resolve temp folder";
		return false;
	}
	std::wstring dest = std::wstring(tmp_dir) + SanitizeAssetName(info.asset_name);
	HANDLE file = CreateFileW(dest.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
	if (file == INVALID_HANDLE_VALUE)
	{
		err = Win32Err("Cannot create temporary installer file");
		return false;
	}
	bool ok = HttpsGet(info.download_url, kMaxInstallerBytes, [&](const char *p, DWORD n, std::string &e) {
		DWORD written = 0;
		if (!WriteFile(file, p, n, &written, nullptr) || written != n)
		{
			e = Win32Err("Cannot write temporary installer file");
			return false;
		}
		return true;
	}, total, err);
	CloseHandle(file);
	if (ok && total < kMinInstallerBytes)
	{
		err = "Downloaded installer is unexpectedly small";
		ok = false;
	}
	if (ok)
	{
		std::string got = Sha256File(dest);
		if (got != want)
		{
			err = "The downloaded installer does not match the release's SHA256SUMS (got " + (got.empty() ? std::string("no hash") : got) + ")";
			ok = false;
		}
	}
	if (!ok)
	{
		DeleteFileW(dest.c_str());
		return false;
	}
	out_path = dest;
	return true;
}

} // namespace winapfs
