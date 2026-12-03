// DeskPresenceCP.cpp — Sovereign Windows 11 Credential Provider V2 (ICredentialProvider +
// ICredentialProviderSetUserArray + ICredentialProviderCredential2)
// Coexists cleanly with Windows Hello / TPM / PIN / Password; activates on both
// CPUS_UNLOCK_WORKSTATION and CPUS_LOGON (Windows 10/11 uses CPUS_LOGON for lock screens
// when Fast User Switching is enabled) ONLY when DeskPresenceService delivers an
// HMAC-SHA256 authenticated answer (DP2-UNLOCK / DP2-WAKE / DP2-SLEEP) to a fresh per-connection
// challenge over an ACL-restricted, local-only named pipe (SYSTEM + Administrators only) that
// LogonUI keeps owning while it listens. Returns 0 tiles at idle/boot.
// Every command is bound to LogonUI's own session: the pipe name carries the session id,
// the client must run in that session, the session must be the active console session,
// and an UNLOCK tile is only offered when that session belongs to the stored user.
// A stored password that LSA rejects (changed password, lockout) is recorded in cred.rejected
// and never submitted again until the user stores the current one.

#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#include <windows.h>
#include <unknwn.h>
#include <shlwapi.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <sspi.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <sddl.h>
#include <strsafe.h>
#include <wtsapi32.h>

#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <mutex>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "wtsapi32.lib")

// {7B9E4301-7468-6973-6E65-73732E757303}
static const CLSID CLSID_DeskPresenceCP = {
    0x7b9e4301, 0x7468, 0x6973, { 0x6e, 0x65, 0x73, 0x73, 0x2e, 0x75, 0x73, 0x03 }
};

static const wchar_t* kPipePrefix     = L"\\\\.\\pipe\\";
static const wchar_t* kDefaultPipeLeaf = L"DeskPresenceCP-"; // + LogonUI's session id
static const wchar_t* kDefaultDataDir  = L"C:\\ProgramData\\DeskPresence";

static DWORD OwnSessionId() {
    DWORD session = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) return 0xFFFFFFFF;
    return session;
}

// Resolved pipe name and data file paths. Production builds always use the fixed
// ProgramData directory and \\.\pipe\DeskPresenceCP-<session id of this LogonUI>, so a
// daemon can only reach the LogonUI of its own session by name. Only a DLL compiled with
// /DDESKPRESENCE_CP_TEST_HOOKS (the CI test harness build, never registered with
// LogonUI) honours DESKPRESENCE_CP_TEST_DATA_DIR / DESKPRESENCE_CP_TEST_PIPE_NAME (and the
// session overrides below), so the harness can run against a scratch directory and a
// private pipe.
struct CpPaths {
    std::wstring pipeName;
    std::wstring secretPath;
    std::wstring credPath;
    std::wstring rejectedPath;
    std::wstring logPath;
};

#ifdef DESKPRESENCE_CP_TEST_HOOKS
static std::wstring ReadTestOverride(const wchar_t* name) {
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(name, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return {};
    return std::wstring(buf, n);
}

// Exported only from test-hook builds so the harness can refuse to run against a
// production DLL (which would use the real ProgramData files and pipe name).
extern "C" __declspec(dllexport) int DeskPresenceCP_TestHooksEnabled() { return 1; }
#endif

static const CpPaths& Paths() {
    static const CpPaths paths = [] {
        std::wstring dataDir = kDefaultDataDir;
        std::wstring pipeLeaf = std::wstring(kDefaultPipeLeaf) + std::to_wstring(OwnSessionId());
#ifdef DESKPRESENCE_CP_TEST_HOOKS
        std::wstring dirOverride = ReadTestOverride(L"DESKPRESENCE_CP_TEST_DATA_DIR");
        while (!dirOverride.empty() && (dirOverride.back() == L'\\' || dirOverride.back() == L'/')) {
            dirOverride.pop_back();
        }
        if (!dirOverride.empty()) dataDir = dirOverride;
        std::wstring pipeOverride = ReadTestOverride(L"DESKPRESENCE_CP_TEST_PIPE_NAME");
        if (!pipeOverride.empty() && pipeOverride.find_first_of(L"\\/") == std::wstring::npos) {
            pipeLeaf = pipeOverride;
        }
#endif
        CpPaths p;
        p.pipeName   = std::wstring(kPipePrefix) + pipeLeaf;
        p.secretPath = dataDir + L"\\secret.hex";
        p.credPath   = dataDir + L"\\cred.dpapi";
        p.rejectedPath = dataDir + L"\\cred.rejected";
        p.logPath    = dataDir + L"\\cp.log";
        return p;
    }();
    return paths;
}

static std::atomic<long> g_cDllRef{ 0 };
static std::mutex g_logMtx;

static void DllAddRef()  { g_cDllRef.fetch_add(1, std::memory_order_relaxed); }
static void DllRelease() { g_cDllRef.fetch_sub(1, std::memory_order_acq_rel); }

// ---------------------------------------------------------------------------
// Sanitized Diagnostic Logger (never logs passwords or shared secrets)
// ---------------------------------------------------------------------------

static void LogCp(const char* fmt, ...) {
    std::lock_guard<std::mutex> lk(g_logMtx);
    char msg[512]{};
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf_s(msg, sizeof(msg), _TRUNCATE, fmt, ap);
    va_end(ap);

    SYSTEMTIME st{};
    GetLocalTime(&st);
    char line[600]{};
    int len = _snprintf_s(line, sizeof(line), _TRUNCATE,
        "%04u-%02u-%02u %02u:%02u:%02u.%03u %s\r\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, msg);
    if (len <= 0) return;

    const wchar_t* logPath = Paths().logPath.c_str();
    HANDLE h = CreateFileW(logPath, FILE_APPEND_DATA | GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;

    LARGE_INTEGER sz{};
    if (GetFileSizeEx(h, &sz) && sz.QuadPart > 65536) {
        // Rotate to cp.log.1 instead of emptying the file, so the lines leading up to a failure survive.
        CloseHandle(h);
        const std::wstring backup = Paths().logPath + L".1";
        MoveFileExW(logPath, backup.c_str(), MOVEFILE_REPLACE_EXISTING);
        h = CreateFileW(logPath, GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return;
    }

    DWORD written = 0;
    WriteFile(h, line, static_cast<DWORD>(len), &written, nullptr);
    CloseHandle(h);
}

// ---------------------------------------------------------------------------
// Winlogon Desktop Display Wake / Curtain Dismissal / Display Sleep Helpers
// ---------------------------------------------------------------------------

static void WakeAndDismissCurtainOnWinlogon() {
    // 1) Official Modern Standby / DPMS display wake via PowerRequestDisplayRequired
    REASON_CONTEXT ctx{};
    ctx.Version = POWER_REQUEST_CONTEXT_VERSION;
    ctx.Flags = POWER_REQUEST_CONTEXT_SIMPLE_STRING;
    ctx.Reason.SimpleReasonString = const_cast<LPWSTR>(L"DeskPresence Winlogon wake");
    HANDLE hReq = PowerCreateRequest(&ctx);
    if (hReq != INVALID_HANDLE_VALUE) {
        PowerSetRequest(hReq, PowerRequestDisplayRequired);
        PowerSetRequest(hReq, PowerRequestSystemRequired);
    }

    SetThreadExecutionState(ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED);
    PostMessageW(HWND_BROADCAST, WM_SYSCOMMAND, SC_MONITORPOWER, static_cast<LPARAM>(-1));

    // 2) Send harmless input directly on the active Winlogon desktop to lift the Lock Screen curtain
    INPUT inputs[4]{};
    inputs[0].type = INPUT_MOUSE;
    inputs[0].mi.dx = 1;
    inputs[0].mi.dy = 0;
    inputs[0].mi.dwFlags = MOUSEEVENTF_MOVE;

    inputs[1].type = INPUT_MOUSE;
    inputs[1].mi.dx = -1;
    inputs[1].mi.dy = 0;
    inputs[1].mi.dwFlags = MOUSEEVENTF_MOVE;

    inputs[2].type = INPUT_KEYBOARD;
    inputs[2].ki.wVk = VK_SHIFT;

    inputs[3].type = INPUT_KEYBOARD;
    inputs[3].ki.wVk = VK_SHIFT;
    inputs[3].ki.dwFlags = KEYEVENTF_KEYUP;

    UINT sent = SendInput(4, inputs, sizeof(INPUT));
    LogCp("WakeAndDismissCurtainOnWinlogon: SendInput=%u PowerReq=%d", sent, hReq != INVALID_HANDLE_VALUE ? 1 : 0);

    Sleep(180);
    if (hReq != INVALID_HANDLE_VALUE) {
        PowerClearRequest(hReq, PowerRequestDisplayRequired);
        PowerClearRequest(hReq, PowerRequestSystemRequired);
        CloseHandle(hReq);
    }
}

static void SleepDisplaysOnWinlogon() {
    PostMessageW(HWND_BROADCAST, WM_SYSCOMMAND, SC_MONITORPOWER, static_cast<LPARAM>(2));
    LogCp("SleepDisplaysOnWinlogon: posted SC_MONITORPOWER=2");
}

// ---------------------------------------------------------------------------
// Crypto & DPAPI Helpers
// ---------------------------------------------------------------------------

static bool ReadAllBytes(const wchar_t* path, std::vector<uint8_t>& out) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 65536) {
        CloseHandle(h);
        return false;
    }
    out.resize(static_cast<size_t>(sz.QuadPart));
    DWORD read = 0;
    bool ok = ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &read, nullptr) && read == out.size();
    CloseHandle(h);
    return ok;
}

static int HexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool ParseHex(const std::string& s, std::vector<uint8_t>& out) {
    std::string clean;
    for (char c : s) {
        if (c != ' ' && c != '\r' && c != '\n' && c != '\t') clean.push_back(c);
    }
    if (clean.size() % 2 != 0 || clean.empty()) return false;
    out.resize(clean.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        int hi = HexVal(clean[i * 2]);
        int lo = HexVal(clean[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

static bool LoadSecret32(std::vector<uint8_t>& secretOut) {
    std::vector<uint8_t> raw;
    if (!ReadAllBytes(Paths().secretPath.c_str(), raw)) return false;
    std::string hex(reinterpret_cast<const char*>(raw.data()), raw.size());
    bool ok = ParseHex(hex, secretOut) && secretOut.size() == 32;
    SecureZeroMemory(raw.data(), raw.size());
    return ok;
}

static bool ComputeHmacSha256(const std::vector<uint8_t>& key, const std::string& msg, uint8_t out32[32]) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0,
            const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()), 0) == 0) {
            if (BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(msg.data())),
                static_cast<ULONG>(msg.size()), 0) == 0) {
                if (BCryptFinishHash(hHash, out32, 32, 0) == 0) {
                    ok = true;
                }
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

// HKDF-SHA256 (RFC 5869), one 32-byte output block, with the fixed DeskPresence salt: the per-purpose
// keys of PROTOCOL.md "Key derivation" ("desk-presence/v1/pipe", "desk-presence/v1/dpapi-entropy").
static bool DeriveKey(const std::vector<uint8_t>& secret, const char* label, std::vector<uint8_t>& out) {
    static const char kSalt[] = "desk-presence/kdf/v1";
    const std::vector<uint8_t> salt(kSalt, kSalt + sizeof(kSalt) - 1);
    std::string ikm(reinterpret_cast<const char*>(secret.data()), secret.size());
    uint8_t prk[32]{};
    bool ok = !ikm.empty() && ComputeHmacSha256(salt, ikm, prk);
    if (!ikm.empty()) SecureZeroMemory(&ikm[0], ikm.size());
    std::vector<uint8_t> prkKey(prk, prk + sizeof(prk));
    SecureZeroMemory(prk, sizeof(prk));
    std::string info(label);
    info.push_back(static_cast<char>(0x01));
    out.assign(32, 0);
    ok = ok && ComputeHmacSha256(prkKey, info, out.data());
    SecureZeroMemory(prkKey.data(), prkKey.size());
    if (!ok) {
        SecureZeroMemory(out.data(), out.size());
        out.clear();
    }
    return ok;
}

// Fresh per-connection challenge nonce: 16 random bytes as 32 lowercase hex characters.
static bool MakeNonceHex(std::string& out) {
    uint8_t raw[16]{};
    if (BCryptGenRandom(nullptr, raw, sizeof(raw), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return false;
    static const char* kHex = "0123456789abcdef";
    out.clear();
    for (uint8_t b : raw) {
        out.push_back(kHex[(b >> 4) & 0xF]);
        out.push_back(kHex[b & 0xF]);
    }
    SecureZeroMemory(raw, sizeof(raw));
    return true;
}

static bool VerifyPipeCommand(const std::string& line, const std::vector<uint8_t>& secret,
                              DWORD expectedSession, const std::string& expectedNonce, std::string& verbOut) {
    // Expected: DP2-<VERB>:<session_id>:<nonce>:<64_hex_hmac>  where <VERB> in {UNLOCK, WAKE, SLEEP},
    // <session_id> is this LogonUI's session and <nonce> the challenge sent on this connection.
    // HMAC-SHA256 covers "DP2-<VERB>:<session_id>:<nonce>", so a frame is only valid once, here. The MAC key
    // is the pipe key derived from secret.hex, never secret.hex itself.
    std::string trimmed = line;
    while (!trimmed.empty() && (trimmed.back() == '\n' || trimmed.back() == '\r')) trimmed.pop_back();
    if (trimmed.rfind("DP2-", 0) != 0) return false;

    size_t c1 = trimmed.find(':');
    if (c1 == std::string::npos || c1 <= 4) return false;
    size_t c2 = trimmed.find(':', c1 + 1);
    if (c2 == std::string::npos) return false;
    size_t c3 = trimmed.find(':', c2 + 1);
    if (c3 == std::string::npos || trimmed.find(':', c3 + 1) != std::string::npos) return false;

    std::string verb = trimmed.substr(4, c1 - 4);
    if (verb != "UNLOCK" && verb != "WAKE" && verb != "SLEEP") return false;
    if (trimmed.substr(c1 + 1, c2 - c1 - 1) != std::to_string(expectedSession)) return false;
    if (expectedNonce.empty() || trimmed.substr(c2 + 1, c3 - c2 - 1) != expectedNonce) return false;

    std::vector<uint8_t> gotMac;
    if (!ParseHex(trimmed.substr(c3 + 1), gotMac) || gotMac.size() != 32) return false;

    uint8_t expected[32]{};
    std::string msg = trimmed.substr(0, c3);
    std::vector<uint8_t> pipeKey;
    if (!DeriveKey(secret, "desk-presence/v1/pipe", pipeKey)) return false;
    bool macOk = ComputeHmacSha256(pipeKey, msg, expected);
    SecureZeroMemory(pipeKey.data(), pipeKey.size());
    if (!macOk) return false;

    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i) diff |= (gotMac[i] ^ expected[i]);
    if (diff != 0) return false;

    verbOut = verb;
    return true;
}

struct DecryptedCred {
    std::wstring domain;
    std::wstring username;
    std::wstring password;
    std::wstring userSid;

    void Clear() {
        if (!password.empty()) SecureZeroMemory(&password[0], password.size() * sizeof(wchar_t));
        password.clear();
        username.clear();
        domain.clear();
        userSid.clear();
    }
};

static bool LoadAndDecryptCred(const std::vector<uint8_t>& secret, DecryptedCred& out) {
    std::vector<uint8_t> cipher;
    if (!ReadAllBytes(Paths().credPath.c_str(), cipher)) return false;

    // The daemon stores the credential under the derived dpapi-entropy key. A credential stored by an older
    // daemon used secret.hex itself as entropy; it is still read (the daemon re-encrypts it on its next start).
    std::vector<uint8_t> entropy;
    if (!DeriveKey(secret, "desk-presence/v1/dpapi-entropy", entropy)) return false;
    DATA_BLOB inBlob{ static_cast<DWORD>(cipher.size()), cipher.data() };
    DATA_BLOB entBlob{ static_cast<DWORD>(entropy.size()), entropy.data() };
    DATA_BLOB outBlob{};
    BOOL unprotected = CryptUnprotectData(&inBlob, nullptr, &entBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob);
    DWORD derivedErr = unprotected ? 0 : GetLastError();
    SecureZeroMemory(entropy.data(), entropy.size());
    if (!unprotected) {
        DATA_BLOB legacyBlob{ static_cast<DWORD>(secret.size()), const_cast<BYTE*>(secret.data()) };
        unprotected = CryptUnprotectData(&inBlob, nullptr, &legacyBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob);
        if (!unprotected) {
            LogCp("CryptUnprotectData failed: err=%lu legacy_err=%lu", derivedErr, GetLastError());
            return false;
        }
        LogCp("cred.dpapi uses the legacy entropy; the daemon re-encrypts it on its next elevated start");
    }

    size_t wcharCount = outBlob.cbData / sizeof(wchar_t);
    const wchar_t* wptr = reinterpret_cast<const wchar_t*>(outBlob.pbData);
    std::vector<std::wstring> parts;
    std::wstring cur;
    for (size_t i = 0; i < wcharCount; ++i) {
        if (wptr[i] == L'\0') {
            parts.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(wptr[i]);
        }
    }
    if (!cur.empty()) parts.push_back(cur);

    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);

    if (parts.size() < 3 || parts[1].empty() || parts[2].empty()) return false;
    out.domain   = parts[0];
    out.username = parts[1];
    out.password = parts[2];
    if (parts.size() >= 4) out.userSid = parts[3];
    return true;
}

// ---------------------------------------------------------------------------
// Rejected stored credential (cred.rejected). When LSA refuses the stored password (it was changed, the
// account is locked out, ...), ReportResult writes this marker next to cred.dpapi. While it exists the
// provider answers UNLOCK with ERR_CRED_REJECTED and never submits the stale password again, and the daemon
// stops sending UNLOCK. --set-unlock-password (and --clear-unlock-password) delete it.
// ---------------------------------------------------------------------------

// NTSTATUS values (ntstatus.h clashes with windows.h, so they are spelled out) after which retrying the same
// stored password can only add failed logons: a wrong or expired password, or an account that cannot sign in.
static bool IsStoredCredentialRejection(NTSTATUS status, NTSTATUS substatus) {
    const uint32_t s = static_cast<uint32_t>(status);
    const uint32_t sub = static_cast<uint32_t>(substatus);
    switch (s) {
    case 0xC000006Du: // STATUS_LOGON_FAILURE (unknown user name or bad password)
    case 0xC000006Au: // STATUS_WRONG_PASSWORD
    case 0xC0000234u: // STATUS_ACCOUNT_LOCKED_OUT
    case 0xC0000071u: // STATUS_PASSWORD_EXPIRED
    case 0xC0000224u: // STATUS_PASSWORD_MUST_CHANGE
    case 0xC0000072u: // STATUS_ACCOUNT_DISABLED
    case 0xC0000193u: // STATUS_ACCOUNT_EXPIRED
        return true;
    case 0xC000006Eu: // STATUS_ACCOUNT_RESTRICTION: the substatus says which restriction
        return sub == 0xC000006Au || sub == 0xC0000071u || sub == 0xC0000224u
            || sub == 0xC0000072u || sub == 0xC0000193u;
    default:
        return false;
    }
}

static bool StoredCredentialRejected() {
    return GetFileAttributesW(Paths().rejectedPath.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// One line, no account data: "status=0x... substatus=0x... time_ms=<unix ms>". The daemon reads it back for
// presence_status / diagnostics.
static void WriteStoredCredentialRejected(NTSTATUS status, NTSTATUS substatus) {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    const ULONGLONG ticks = (static_cast<ULONGLONG>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    const ULONGLONG unixMs = ticks >= 116444736000000000ULL ? (ticks - 116444736000000000ULL) / 10000ULL : 0;
    char line[128]{};
    int len = _snprintf_s(line, sizeof(line), _TRUNCATE, "status=0x%08lX substatus=0x%08lX time_ms=%llu\n",
        static_cast<unsigned long>(status), static_cast<unsigned long>(substatus), unixMs);
    if (len <= 0) return;
    HANDLE h = CreateFileW(Paths().rejectedPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        LogCp("cred.rejected could not be written: err=%lu", GetLastError());
        return;
    }
    DWORD written = 0;
    WriteFile(h, line, static_cast<DWORD>(len), &written, nullptr);
    CloseHandle(h);
}

static const wchar_t* kCredRejectedStatusText =
    L"DeskPresence: the stored Windows password was rejected. Sign in, then run "
    L"DeskPresenceService.exe --set-unlock-password to store the current password.";

static std::wstring LookupUserSidByName(const std::wstring& domain, const std::wstring& username) {
    std::wstring query = (!domain.empty() && domain != L".") ? (domain + L"\\" + username) : username;
    DWORD cbSid = 0, cchDom = 0;
    SID_NAME_USE use = SidTypeUnknown;
    LookupAccountNameW(nullptr, query.c_str(), nullptr, &cbSid, nullptr, &cchDom, &use);
    if (cbSid == 0) {
        LookupAccountNameW(nullptr, username.c_str(), nullptr, &cbSid, nullptr, &cchDom, &use);
        query = username;
    }
    if (cbSid == 0) return {};

    std::vector<BYTE> sidBuf(cbSid);
    std::vector<wchar_t> domBuf(cchDom + 1);
    if (!LookupAccountNameW(nullptr, query.c_str(), sidBuf.data(), &cbSid, domBuf.data(), &cchDom, &use)) {
        return {};
    }
    LPWSTR sidStr = nullptr;
    if (!ConvertSidToStringSidW(sidBuf.data(), &sidStr) || !sidStr) return {};
    std::wstring res(sidStr);
    LocalFree(sidStr);
    return res;
}

// ---------------------------------------------------------------------------
// Session binding: LogonUI only acts for a client in its own session, only on the
// physical console, and only unlocks the session of the user whose credential is stored.
// ---------------------------------------------------------------------------

static DWORD ActiveConsoleSessionId() {
#ifdef DESKPRESENCE_CP_TEST_HOOKS
    std::wstring o = ReadTestOverride(L"DESKPRESENCE_CP_TEST_CONSOLE_SESSION");
    if (!o.empty()) return static_cast<DWORD>(wcstoul(o.c_str(), nullptr, 10));
#endif
    return WTSGetActiveConsoleSessionId();
}

// SID of the user who owns the given session, or empty when nobody is logged on there
// (for example a fresh "Switch user" / "Other user" logon screen).
static std::wstring SessionUserSid(DWORD sessionId) {
#ifdef DESKPRESENCE_CP_TEST_HOOKS
    std::wstring o = ReadTestOverride(L"DESKPRESENCE_CP_TEST_SESSION_USER_SID");
    if (!o.empty()) return o == L"none" ? std::wstring() : o;
#endif
    // Exact SID from the session's user token (LogonUI runs as SYSTEM, which holds SeTcbPrivilege).
    // This also covers accounts whose WTS user/domain names do not resolve via LookupAccountName
    // (for example Microsoft Entra ID accounts). ERROR_NO_TOKEN means nobody is logged on there.
    HANDLE hToken = nullptr;
    if (WTSQueryUserToken(sessionId, &hToken)) {
        std::wstring sid;
        DWORD cbUser = 0;
        GetTokenInformation(hToken, TokenUser, nullptr, 0, &cbUser);
        if (cbUser) {
            std::vector<BYTE> tu(cbUser);
            if (GetTokenInformation(hToken, TokenUser, tu.data(), cbUser, &cbUser)) {
                LPWSTR sidStr = nullptr;
                if (ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(tu.data())->User.Sid, &sidStr) && sidStr) {
                    sid = sidStr;
                    LocalFree(sidStr);
                }
            }
        }
        CloseHandle(hToken);
        if (!sid.empty()) return sid;
    }
    std::wstring user, domain;
    LPWSTR buf = nullptr;
    DWORD cb = 0;
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessionId, WTSUserName, &buf, &cb) && buf) {
        user = buf;
    }
    if (buf) { WTSFreeMemory(buf); buf = nullptr; }
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessionId, WTSDomainName, &buf, &cb) && buf) {
        domain = buf;
    }
    if (buf) { WTSFreeMemory(buf); buf = nullptr; }
    if (user.empty()) return {};
    return LookupUserSidByName(domain, user);
}

static bool LookupNegotiatePackage(ULONG* pkgIdOut) {
    HANDLE hLsa = nullptr;
    if (LsaConnectUntrusted(&hLsa) != 0) return false;
    LSA_STRING pkgName{};
    char nameBuf[] = "Negotiate";
    pkgName.Buffer = nameBuf;
    pkgName.Length = static_cast<USHORT>(strlen(nameBuf));
    pkgName.MaximumLength = pkgName.Length + 1;
    NTSTATUS st = LsaLookupAuthenticationPackage(hLsa, &pkgName, pkgIdOut);
    LsaDeregisterLogonProcess(hLsa);
    return st == 0;
}

static HRESULT PackKerbLogon(
    const DecryptedCred& cred,
    CREDENTIAL_PROVIDER_USAGE_SCENARIO usage,
    BYTE** rgbOut,
    DWORD* cbOut)
{
    auto copyUnicode = [](BYTE* base, size_t& offset, const std::wstring& s, UNICODE_STRING& u) {
        if (s.empty()) {
            u.Length = 0;
            u.MaximumLength = 0;
            u.Buffer = nullptr;
            return;
        }
        USHORT bytes = static_cast<USHORT>(s.size() * sizeof(wchar_t));
        u.Length = bytes;
        u.MaximumLength = static_cast<USHORT>(bytes + sizeof(wchar_t));
        u.Buffer = reinterpret_cast<PWSTR>(base + offset);
        memcpy(base + offset, s.data(), bytes);
        // NUL terminator
        *reinterpret_cast<wchar_t*>(base + offset + bytes) = L'\0';
        offset += bytes + sizeof(wchar_t);
    };

    size_t extra = 0;
    if (!cred.domain.empty())   extra += (cred.domain.size() + 1) * sizeof(wchar_t);
    if (!cred.username.empty()) extra += (cred.username.size() + 1) * sizeof(wchar_t);
    if (!cred.password.empty()) extra += (cred.password.size() + 1) * sizeof(wchar_t);

    const bool isUnlockStruct = (usage == CPUS_UNLOCK_WORKSTATION);
    const size_t headerSize = isUnlockStruct
        ? sizeof(KERB_INTERACTIVE_UNLOCK_LOGON)
        : sizeof(KERB_INTERACTIVE_LOGON);

    size_t total = headerSize + extra;
    BYTE* buf = static_cast<BYTE*>(CoTaskMemAlloc(total));
    if (!buf) return E_OUTOFMEMORY;
    ZeroMemory(buf, total);

    // KERB_INTERACTIVE_UNLOCK_LOGON begins with KERB_INTERACTIVE_LOGON Logon at offset 0.
    auto* pLogon = reinterpret_cast<KERB_INTERACTIVE_LOGON*>(buf);
    pLogon->MessageType = isUnlockStruct ? KerbWorkstationUnlockLogon : KerbInteractiveLogon;

    size_t off = headerSize;
    copyUnicode(buf, off, cred.domain,   pLogon->LogonDomainName);
    copyUnicode(buf, off, cred.username, pLogon->UserName);
    copyUnicode(buf, off, cred.password, pLogon->Password);

    // Convert non-null pointers to relative offsets from start of buffer as required by LSA serialization
    auto toRel = [buf](UNICODE_STRING& u) {
        if (u.Buffer != nullptr) {
            u.Buffer = reinterpret_cast<PWSTR>(reinterpret_cast<BYTE*>(u.Buffer) - buf);
        }
    };
    toRel(pLogon->LogonDomainName);
    toRel(pLogon->UserName);
    toRel(pLogon->Password);

    *rgbOut = buf;
    *cbOut = static_cast<DWORD>(total);
    return S_OK;
}

// ---------------------------------------------------------------------------
// ICredentialProviderCredential2 Implementation (Windows 10/11 V2)
// ---------------------------------------------------------------------------

enum FIELD_ID {
    FID_TITLE = 0,
    FID_SUBTITLE = 1,
    FID_NUM_FIELDS = 2
};

static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR kFieldDescriptors[FID_NUM_FIELDS] = {
    { FID_TITLE,    CPFT_LARGE_TEXT, const_cast<LPWSTR>(L"DeskPresence"), {} },
    { FID_SUBTITLE, CPFT_SMALL_TEXT, const_cast<LPWSTR>(L"Unlocking via BLE proximity beacon..."), {} }
};

class DeskCredential;

// Lets a credential tell its provider that its logon failed, so the provider drops the spent tile and
// LogonUI re-enumerates (no empty auto-logon tile is left selected). The provider detaches itself before it
// releases the credential, so the pointer never outlives the provider.
struct ICredentialOwner {
    virtual void OnCredentialLogonFailed(DeskCredential* cred) = 0;
protected:
    ~ICredentialOwner() = default;
};

class DeskCredential final : public ICredentialProviderCredential2 {
public:
    DeskCredential(const DecryptedCred& cred, const std::wstring& userSid, CREDENTIAL_PROVIDER_USAGE_SCENARIO usage,
                   ICredentialOwner* owner)
        : m_ref(1), m_cred(cred), m_userSid(userSid), m_usage(usage), m_owner(owner) {
        DllAddRef();
    }

    void DetachOwner() { m_owner.store(nullptr); }
    ~DeskCredential() {
        m_cred.Clear();
        DllRelease();
    }

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() override { return ++m_ref; }
    IFACEMETHODIMP_(ULONG) Release() override {
        long r = --m_ref;
        if (r == 0) delete this;
        return r;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == __uuidof(IUnknown)
            || riid == __uuidof(ICredentialProviderCredential)
            || riid == __uuidof(ICredentialProviderCredential2)) {
            *ppv = static_cast<ICredentialProviderCredential2*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    // ICredentialProviderCredential
    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents*) override { return S_OK; }
    IFACEMETHODIMP UnAdvise() override { return S_OK; }
    IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) override {
        if (pbAutoLogon) *pbAutoLogon = TRUE;
        LogCp("DeskCredential::SetSelected -> pbAutoLogon=TRUE");
        return S_OK;
    }
    IFACEMETHODIMP SetDeselected() override { return S_OK; }
    IFACEMETHODIMP GetFieldState(DWORD dwFieldID, CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
                                 CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override {
        if (dwFieldID >= FID_NUM_FIELDS) return E_INVALIDARG;
        *pcpfs = CPFS_DISPLAY_IN_BOTH;
        *pcpfis = CPFIS_NONE;
        return S_OK;
    }
    IFACEMETHODIMP GetStringValue(DWORD dwFieldID, PWSTR* ppwsz) override {
        if (dwFieldID == FID_TITLE) return SHStrDupW(L"DeskPresence", ppwsz);
        if (dwFieldID == FID_SUBTITLE) return SHStrDupW(L"BLE proximity beacon verified", ppwsz);
        return E_INVALIDARG;
    }
    IFACEMETHODIMP GetBitmapValue(DWORD, HBITMAP*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetCheckboxValue(DWORD, BOOL*, PWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetSubmitButtonValue(DWORD, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueCount(DWORD, DWORD*, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueAt(DWORD, DWORD, PWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetStringValue(DWORD, PCWSTR) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) override { return E_NOTIMPL; }
    IFACEMETHODIMP CommandLinkClicked(DWORD) override { return E_NOTIMPL; }

    IFACEMETHODIMP GetSerialization(
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
        PWSTR* ppwszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override
    {
        *ppwszOptionalStatusText = nullptr;
        *pcpsiOptionalStatusIcon = CPSI_NONE;
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;

        if (m_cred.password.empty() || m_cred.username.empty()) {
            LogCp("DeskCredential::GetSerialization: cred already consumed/empty");
            return E_FAIL;
        }

        ULONG authPkg = 0;
        if (!LookupNegotiatePackage(&authPkg)) {
            LogCp("DeskCredential::GetSerialization: LookupNegotiatePackage failed");
            return E_FAIL;
        }

        BYTE* rgb = nullptr;
        DWORD cb = 0;
        HRESULT hr = PackKerbLogon(m_cred, m_usage, &rgb, &cb);
        m_cred.Clear(); // Wipe password immediately after packing
        if (FAILED(hr)) {
            LogCp("DeskCredential::GetSerialization: PackKerbLogon failed hr=0x%08lX", hr);
            return hr;
        }

        pcpcs->ulAuthenticationPackage = authPkg;
        pcpcs->clsidCredentialProvider = CLSID_DeskPresenceCP;
        pcpcs->cbSerialization = cb;
        pcpcs->rgbSerialization = rgb;
        *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
        // cp.log never records the account name or SID (it is served to local agents as cp_log_tail).
        LogCp("DeskCredential::GetSerialization: OK usage=%d pkg=%lu bytes=%lu",
            static_cast<int>(m_usage), authPkg, cb);
        return S_OK;
    }

    IFACEMETHODIMP ReportResult(NTSTATUS ntsStatus, NTSTATUS ntsSubstatus,
                                PWSTR* ppwszOptionalStatusText,
                                CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override {
        *ppwszOptionalStatusText = nullptr;
        *pcpsiOptionalStatusIcon = CPSI_NONE;
        LogCp("DeskCredential::ReportResult: status=0x%08lX substatus=0x%08lX",
            static_cast<unsigned long>(ntsStatus), static_cast<unsigned long>(ntsSubstatus));
        if (static_cast<LONG>(ntsStatus) >= 0) return S_OK; // NT_SUCCESS: signed in

        m_cred.Clear();
        if (IsStoredCredentialRejection(ntsStatus, ntsSubstatus)) {
            // Never submit this password again until the user stores the current one.
            WriteStoredCredentialRejected(ntsStatus, ntsSubstatus);
            LogCp("DeskCredential::ReportResult: stored credential rejected; cred.rejected written, auto-unlock stopped");
            if (SUCCEEDED(SHStrDupW(kCredRejectedStatusText, ppwszOptionalStatusText))) {
                *pcpsiOptionalStatusIcon = CPSI_WARNING;
            }
        }
        // The tile is spent either way: let the provider drop it.
        if (ICredentialOwner* owner = m_owner.exchange(nullptr)) {
            AddRef();
            owner->OnCredentialLogonFailed(this);
            Release();
        }
        return S_OK;
    }

    // ICredentialProviderCredential2
    IFACEMETHODIMP GetUserSid(PWSTR* ppszSid) override {
        if (!ppszSid) return E_POINTER;
        if (m_userSid.empty()) {
            *ppszSid = nullptr;
            LogCp("DeskCredential::GetUserSid: empty -> S_FALSE");
            return S_FALSE;
        }
        HRESULT hr = SHStrDupW(m_userSid.c_str(), ppszSid);
        LogCp("DeskCredential::GetUserSid: sid=set hr=0x%08lX", hr);
        return hr;
    }

private:
    std::atomic<long> m_ref;
    DecryptedCred m_cred;
    std::wstring m_userSid;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO m_usage;
    std::atomic<ICredentialOwner*> m_owner;
};

// ---------------------------------------------------------------------------
// ICredentialProvider + ICredentialProviderSetUserArray Implementation (V2)
// ---------------------------------------------------------------------------

class DeskProvider final : public ICredentialProvider, public ICredentialProviderSetUserArray, public ICredentialOwner {
public:
    DeskProvider() : m_ref(1) { DllAddRef(); }
    ~DeskProvider() {
        StopPipeThread();
        ReleasePendingCred();
        if (m_pEvents) { m_pEvents->Release(); m_pEvents = nullptr; }
        DllRelease();
    }

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() override { return ++m_ref; }
    IFACEMETHODIMP_(ULONG) Release() override {
        long r = --m_ref;
        if (r == 0) delete this;
        return r;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(ICredentialProvider)) {
            *ppv = static_cast<ICredentialProvider*>(this);
            AddRef();
            return S_OK;
        }
        if (riid == __uuidof(ICredentialProviderSetUserArray)) {
            *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    // ICredentialProviderSetUserArray (V2)
    IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users) override {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_userSids.clear();
        if (!users) return E_INVALIDARG;

        DWORD count = 0;
        if (SUCCEEDED(users->GetCount(&count))) {
            for (DWORD i = 0; i < count; ++i) {
                ICredentialProviderUser* pUser = nullptr;
                if (SUCCEEDED(users->GetAt(i, &pUser)) && pUser) {
                    PWSTR pszSid = nullptr;
                    if (SUCCEEDED(pUser->GetSid(&pszSid)) && pszSid) {
                        m_userSids.emplace_back(pszSid);
                        CoTaskMemFree(pszSid);
                    }
                    pUser->Release();
                }
            }
        }
        LogCp("SetUserArray: count=%lu capturedSids=%zu", count, m_userSids.size());
        return S_OK;
    }

    // ICredentialProvider
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags) override {
        LogCp("SetUsageScenario: cpus=%d flags=0x%lX", static_cast<int>(cpus), dwFlags);
        if (cpus == CPUS_UNLOCK_WORKSTATION || cpus == CPUS_LOGON) {
            m_usage = cpus;
            return S_OK;
        }
        return E_NOTIMPL;
    }

    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) override {
        return E_NOTIMPL;
    }

    IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override {
        std::lock_guard<std::mutex> lk(m_mtx);
        if (m_pEvents) m_pEvents->Release();
        m_pEvents = pcpe;
        if (m_pEvents) m_pEvents->AddRef();
        m_upAdviseContext = upAdviseContext;
        // A new Advise starts with no tile: only a command received while advised may create one.
        ReleasePendingCredLocked();
        StartPipeThreadLocked();
        LogCp("Advise: pipe listener started");
        return S_OK;
    }

    IFACEMETHODIMP UnAdvise() override {
        LogCp("UnAdvise: stopping pipe listener");
        StopPipeThread();
        std::lock_guard<std::mutex> lk(m_mtx);
        if (m_pEvents) { m_pEvents->Release(); m_pEvents = nullptr; }
        ReleasePendingCredLocked();
        return S_OK;
    }

    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override {
        *pdwCount = FID_NUM_FIELDS;
        return S_OK;
    }

    IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override {
        if (dwIndex >= FID_NUM_FIELDS || !ppcpfd) return E_INVALIDARG;
        auto* desc = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(
            CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
        if (!desc) return E_OUTOFMEMORY;
        *desc = kFieldDescriptors[dwIndex];
        SHStrDupW(kFieldDescriptors[dwIndex].pszLabel, &desc->pszLabel);
        *ppcpfd = desc;
        return S_OK;
    }

    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override {
        std::lock_guard<std::mutex> lk(m_mtx);
        if (m_pendingCred) {
            *pdwCount = 1;
            *pdwDefault = 0;
            *pbAutoLogonWithDefault = TRUE;
            LogCp("GetCredentialCount: count=1 default=0 autoLogon=TRUE");
        } else {
            *pdwCount = 0;
            *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
            *pbAutoLogonWithDefault = FALSE;
        }
        return S_OK;
    }

    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override {
        std::lock_guard<std::mutex> lk(m_mtx);
        if (dwIndex != 0 || !m_pendingCred || !ppcpc) return E_INVALIDARG;
        LogCp("GetCredentialAt(0)");
        return m_pendingCred->QueryInterface(__uuidof(ICredentialProviderCredential), reinterpret_cast<void**>(ppcpc));
    }

    // ICredentialOwner: the pending tile's logon failed. Drop it and have LogonUI re-enumerate (0 tiles), so
    // a spent auto-logon tile is not left selected on the lock screen.
    void OnCredentialLogonFailed(DeskCredential* cred) override {
        ICredentialProviderEvents* events = nullptr;
        UINT_PTR ctx = 0;
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            if (m_pendingCred != cred) return;
            ReleasePendingCredLocked();
            events = m_pEvents;
            if (events) events->AddRef();
            ctx = m_upAdviseContext;
        }
        LogCp("OnCredentialLogonFailed: tile dropped");
        if (events) {
            events->CredentialsChanged(ctx);
            events->Release();
        }
    }

private:
    // The tile is always bound to the stored user's SID. When LogonUI supplied a user array
    // that does not list that user, no tile is offered (never another user's tile).
    std::wstring ResolveTargetSidLocked(const std::wstring& credSid) const {
        if (credSid.empty()) return {};
        if (m_userSids.empty()) return credSid;
        for (const auto& candidate : m_userSids) {
            if (_wcsicmp(candidate.c_str(), credSid.c_str()) == 0) return candidate;
        }
        return {};
    }

    void ReleasePendingCred() {
        std::lock_guard<std::mutex> lk(m_mtx);
        ReleasePendingCredLocked();
    }
    void ReleasePendingCredLocked() {
        if (m_pendingCred) {
            m_pendingCred->DetachOwner();
            m_pendingCred->Release();
            m_pendingCred = nullptr;
        }
    }

    // Pipe thread lifetime. The thread holds a reference on this provider and a loader reference on
    // the DLL for as long as it runs, so neither `this` (m_mtx, m_hStopEvent) nor the code it executes
    // can go away under it, even if LogonUI releases the provider while a client stalls the thread.
    // Every wait inside the thread is bounded and wakes on m_hStopEvent, so a stop normally joins within
    // milliseconds; kPipeStopWaitMs only covers a thread stuck in a call into LogonUI (CredentialsChanged).
    static constexpr DWORD kPipeStopWaitMs = 5000;

    void StartPipeThreadLocked() {
        if (m_hThread) {
            if (WaitForSingleObject(m_hThread, 0) != WAIT_OBJECT_0) {
                if (WaitForSingleObject(m_hStopEvent, 0) != WAIT_OBJECT_0) return; // already listening
                // An earlier UnAdvise() timed out and that thread is still finishing; it owns the pipe name.
                LogCp("Advise: previous pipe listener still stopping; not restarting");
                return;
            }
            CloseThreadHandles(); // the previous listener has exited (stopped, or gave up on its own)
        }

        HMODULE hModule = nullptr;
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                reinterpret_cast<LPCWSTR>(&g_cDllRef), &hModule)) {
            LogCp("Advise: GetModuleHandleEx failed: err=%lu", GetLastError());
            return;
        }
        m_hStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!m_hStopEvent) {
            LogCp("Advise: CreateEvent failed: err=%lu", GetLastError());
            FreeLibrary(hModule);
            return;
        }
        m_hModule = hModule;
        AddRef(); // released by the thread on exit
        m_hThread = CreateThread(nullptr, 0, PipeThreadProc, this, 0, &m_threadId);
        if (!m_hThread) {
            LogCp("Advise: CreateThread failed: err=%lu", GetLastError());
            CloseHandle(m_hStopEvent);
            m_hStopEvent = nullptr;
            m_hModule = nullptr;
            FreeLibrary(hModule);
            Release();
        }
    }

    void StopPipeThread() {
        if (m_hStopEvent) SetEvent(m_hStopEvent);
        if (!m_hThread) return;
        if (GetCurrentThreadId() == m_threadId) {
            // The pipe thread dropped the last reference: it no longer touches the provider, and only
            // FreeLibraryAndExitThread remains, so the handles can be closed here.
            CloseThreadHandles();
            return;
        }
        if (WaitForSingleObject(m_hThread, kPipeStopWaitMs) != WAIT_OBJECT_0) {
            // Keep both handles: the thread still uses the stop event, and its own provider reference
            // keeps this object alive until it exits. The destructor or the next Advise() closes them.
            LogCp("UnAdvise: pipe listener did not stop within %lu ms; it finishes on its own", kPipeStopWaitMs);
            return;
        }
        CloseThreadHandles();
    }

    void CloseThreadHandles() {
        if (m_hThread) { CloseHandle(m_hThread); m_hThread = nullptr; }
        if (m_hStopEvent) { CloseHandle(m_hStopEvent); m_hStopEvent = nullptr; }
        m_threadId = 0;
    }

    static DWORD WINAPI PipeThreadProc(LPVOID param) {
        auto* self = static_cast<DeskProvider*>(param);
        const HMODULE hModule = self->m_hModule;
        self->RunPipeLoop();
        self->Release(); // may delete the provider; nothing below touches it
        FreeLibraryAndExitThread(hModule, 0);
    }

    void RunPipeLoop() {
        // ACL: SYSTEM + BUILTIN\Administrators full access only
        PSECURITY_DESCRIPTOR pSD = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &pSD, nullptr)) {
            LogCp("ConvertStringSecurityDescriptor failed: err=%lu", GetLastError());
            return;
        }
        SECURITY_ATTRIBUTES sa{ sizeof(SECURITY_ATTRIBUTES), pSD, FALSE };

        // The first instance must be ours (FILE_FLAG_FIRST_PIPE_INSTANCE): if another process already
        // holds the name, its security descriptor would govern every instance and it would receive the
        // daemon's commands, so refuse to serve and retry. After that, the next instance is always created
        // before the served one is closed, so the name is never free while this provider listens.
        HANDLE hPipe = INVALID_HANDLE_VALUE;
        bool loggedNameInUse = false;
        while (WaitForSingleObject(m_hStopEvent, 0) != WAIT_OBJECT_0) {
            if (hPipe == INVALID_HANDLE_VALUE) {
                hPipe = CreatePipeInstance(&sa, true);
                if (hPipe == INVALID_HANDLE_VALUE) {
                    if (!loggedNameInUse) {
                        LogCp("CreateNamedPipe(first instance) failed: err=%lu (pipe name held by another process?)", GetLastError());
                        loggedNameInUse = true;
                    }
                    if (WaitForSingleObject(m_hStopEvent, 500) == WAIT_OBJECT_0) break;
                    continue;
                }
                loggedNameInUse = false;
            }

            OVERLAPPED ov{};
            ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            BOOL connected = ConnectNamedPipe(hPipe, &ov);
            bool stopping = false;
            if (!connected) {
                DWORD err = GetLastError();
                if (err == ERROR_IO_PENDING) {
                    HANDLE waits[2] = { m_hStopEvent, ov.hEvent };
                    DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                    DWORD dummy = 0;
                    if (wr == WAIT_OBJECT_0) {
                        CancelIoEx(hPipe, &ov);
                        GetOverlappedResult(hPipe, &ov, &dummy, TRUE);
                        stopping = true;
                    } else {
                        connected = GetOverlappedResult(hPipe, &ov, &dummy, FALSE);
                    }
                } else if (err == ERROR_PIPE_CONNECTED) {
                    connected = TRUE;
                }
            }
            CloseHandle(ov.hEvent);
            if (stopping) break;

            if (connected) {
                // Keep the name owned: open the next listening instance before this one is closed.
                HANDLE hNext = CreatePipeInstance(&sa, false);
                HandlePipeClient(hPipe);
                WaitForClientClose(hPipe, 2000);
                DisconnectNamedPipe(hPipe);
                CloseHandle(hPipe);
                hPipe = hNext; // INVALID_HANDLE_VALUE -> re-created as a first instance on the next pass
            } else {
                CloseHandle(hPipe);
                hPipe = INVALID_HANDLE_VALUE;
            }
        }

        if (hPipe != INVALID_HANDLE_VALUE) CloseHandle(hPipe);
        LocalFree(pSD);
    }

    static HANDLE CreatePipeInstance(SECURITY_ATTRIBUTES* sa, bool firstInstance) {
        return CreateNamedPipeW(
            Paths().pipeName.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (firstInstance ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            2, 256, 256, 0, sa);
    }

    // Reads one newline-terminated line (bounded) within timeoutMs; false when nothing arrived.
    bool ReadPipeLine(HANDLE hPipe, std::string& out, DWORD timeoutMs) {
        out.clear();
        const ULONGLONG deadline = GetTickCount64() + timeoutMs;
        char buf[256];
        while (out.size() < sizeof(buf) && out.find('\n') == std::string::npos) {
            const ULONGLONG now = GetTickCount64();
            if (now >= deadline) break;
            OVERLAPPED ov{};
            ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!ov.hEvent) break;
            DWORD bytesRead = 0;
            BOOL ok = ReadFile(hPipe, buf, static_cast<DWORD>(sizeof(buf)), &bytesRead, &ov);
            if (!ok && GetLastError() == ERROR_IO_PENDING) {
                HANDLE waits[2] = { m_hStopEvent, ov.hEvent };
                if (WaitForMultipleObjects(2, waits, FALSE, static_cast<DWORD>(deadline - now)) == WAIT_OBJECT_0 + 1) {
                    ok = GetOverlappedResult(hPipe, &ov, &bytesRead, FALSE);
                } else {
                    CancelIoEx(hPipe, &ov);
                    GetOverlappedResult(hPipe, &ov, &bytesRead, TRUE);
                    ok = FALSE;
                }
            }
            CloseHandle(ov.hEvent);
            if (!ok || bytesRead == 0) break;
            out.append(buf, bytesRead);
        }
        return !out.empty();
    }

    // Writes within 1 s or until stopped; a write that does not complete is cancelled before the
    // OVERLAPPED leaves scope.
    bool WritePipeReply(HANDLE hPipe, const std::string& reply) {
        OVERLAPPED wov{};
        wov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!wov.hEvent) return false;
        DWORD written = 0;
        BOOL ok = WriteFile(hPipe, reply.data(), static_cast<DWORD>(reply.size()), &written, &wov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            HANDLE waits[2] = { m_hStopEvent, wov.hEvent };
            if (WaitForMultipleObjects(2, waits, FALSE, 1000) == WAIT_OBJECT_0 + 1) {
                ok = GetOverlappedResult(hPipe, &wov, &written, FALSE);
            } else {
                CancelIoEx(hPipe, &wov);
                GetOverlappedResult(hPipe, &wov, &written, TRUE);
                ok = FALSE;
            }
        }
        CloseHandle(wov.hEvent);
        return ok && written == reply.size();
    }

    // Gives the client time to read the reply before DisconnectNamedPipe discards unread data. Unlike
    // FlushFileBuffers (which waits for as long as the client does not read) this is bounded and wakes
    // on stop: it returns when the client closes its end, sends anything, or timeoutMs passes.
    void WaitForClientClose(HANDLE hPipe, DWORD timeoutMs) {
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return;
        char ignored = 0;
        DWORD bytesRead = 0;
        if (!ReadFile(hPipe, &ignored, 1, &bytesRead, &ov) && GetLastError() == ERROR_IO_PENDING) {
            HANDLE waits[2] = { m_hStopEvent, ov.hEvent };
            if (WaitForMultipleObjects(2, waits, FALSE, timeoutMs) != WAIT_OBJECT_0 + 1) {
                CancelIoEx(hPipe, &ov);
            }
            GetOverlappedResult(hPipe, &ov, &bytesRead, TRUE);
        }
        CloseHandle(ov.hEvent);
    }

    void HandlePipeClient(HANDLE hPipe) {
        // Session binding: the client must run in this LogonUI's session, and that session
        // must be the physical console (no remote / RDP logon screens, no other user's screen).
        const DWORD ownSession = OwnSessionId();
        ULONG clientSession = 0xFFFFFFFF;
        if (!GetNamedPipeClientSessionId(hPipe, &clientSession) || clientSession != ownSession) {
            LogCp("Pipe: ERR_SESSION client=%lu own=%lu", clientSession, ownSession);
            WritePipeReply(hPipe, "ERR_SESSION\n");
            return;
        }
        const DWORD consoleSession = ActiveConsoleSessionId();
        if (ownSession != consoleSession) {
            LogCp("Pipe: ERR_NOT_CONSOLE own=%lu console=%lu", ownSession, consoleSession);
            WritePipeReply(hPipe, "ERR_NOT_CONSOLE\n");
            return;
        }

        // DP2 challenge: a fresh nonce per connection, so a captured frame cannot be replayed.
        std::string nonce;
        if (!MakeNonceHex(nonce)) {
            LogCp("Pipe: ERR_RNG");
            WritePipeReply(hPipe, "ERR_RNG\n");
            return;
        }
        WritePipeReply(hPipe, "DP2-CHALLENGE:" + std::to_string(ownSession) + ":" + nonce + "\n");

        std::string line;
        if (!ReadPipeLine(hPipe, line, 2000)) return;

        std::vector<uint8_t> secret;
        std::string reply = "ERR_NO_SECRET\n";

        if (LoadSecret32(secret)) {
            std::string verb;
            if (!VerifyPipeCommand(line, secret, ownSession, nonce, verb)) {
                LogCp("Pipe: ERR_BAD_TOKEN");
                reply = "ERR_BAD_TOKEN\n";
            } else if (verb == "WAKE") {
                WakeAndDismissCurtainOnWinlogon();
                reply = "OK_WOKEN\n";
            } else if (verb == "SLEEP") {
                SleepDisplaysOnWinlogon();
                reply = "OK_SLEPT\n";
            } else if (verb == "UNLOCK") {
                DecryptedCred cred;
                if (StoredCredentialRejected()) {
                    LogCp("Pipe UNLOCK: ERR_CRED_REJECTED (stored password was rejected; run --set-unlock-password)");
                    reply = "ERR_CRED_REJECTED\n";
                } else if (!LoadAndDecryptCred(secret, cred)) {
                    LogCp("Pipe UNLOCK: ERR_NO_CRED");
                    reply = "ERR_NO_CRED\n";
                } else {
                    // Only unlock the session of the user whose credential is stored: a
                    // locked session owned by someone else, or a session nobody is logged
                    // on to (Switch user / Other user screen), never gets a tile.
                    std::wstring credSid = !cred.userSid.empty()
                        ? cred.userSid
                        : LookupUserSidByName(cred.domain, cred.username);
                    std::wstring sessionSid = SessionUserSid(ownSession);
                    bool sessionOk = !credSid.empty() && !sessionSid.empty()
                        && _wcsicmp(credSid.c_str(), sessionSid.c_str()) == 0;
                    bool tileOk = false;
                    if (sessionOk) {
                        std::lock_guard<std::mutex> lk(m_mtx);
                        tileOk = !ResolveTargetSidLocked(credSid).empty();
                    }

                    if (!sessionOk) {
                        LogCp("Pipe UNLOCK: ERR_SESSION_USER session=%lu owner=%s stored=%s",
                            ownSession, sessionSid.empty() ? "none" : "other", credSid.empty() ? "unresolved" : "set");
                        reply = "ERR_SESSION_USER\n";
                    } else if (!tileOk) {
                        LogCp("Pipe UNLOCK: ERR_NO_TILE_USER stored user not in LogonUI user array");
                        reply = "ERR_NO_TILE_USER\n";
                    } else {
                        // Wake display & lift Windows 11 Lock Screen curtain on Winlogon desktop first
                        WakeAndDismissCurtainOnWinlogon();

                        ICredentialProviderEvents* events = nullptr;
                        UINT_PTR ctx = 0;
                        std::wstring targetSid;
                        bool stopping = false;
                        {
                            std::lock_guard<std::mutex> lk(m_mtx);
                            // UnAdvise signals the stop event before it takes m_mtx to drop the pending
                            // credential, so checking it here (under the lock) means no credential is
                            // left behind for a later Advise() once UnAdvise has started.
                            stopping = WaitForSingleObject(m_hStopEvent, 0) == WAIT_OBJECT_0;
                            targetSid = ResolveTargetSidLocked(credSid);
                            ReleasePendingCredLocked();
                            if (!targetSid.empty() && !stopping) {
                                m_pendingCred = new DeskCredential(cred, targetSid, m_usage, this);
                                events = m_pEvents;
                                if (events) events->AddRef();
                                ctx = m_upAdviseContext;
                            }
                        }
                        LogCp("Pipe UNLOCK: cred ready tile=%s session=%lu",
                            targetSid.empty() ? "none" : "set", ownSession);
                        if (stopping) {
                            LogCp("Pipe UNLOCK: ERR_STOPPING (UnAdvise in progress)");
                            reply = "ERR_STOPPING\n";
                        } else if (targetSid.empty()) {
                            reply = "ERR_NO_TILE_USER\n";
                        } else if (events) {
                            HRESULT hr = events->CredentialsChanged(ctx);
                            events->Release();
                            LogCp("Pipe UNLOCK: CredentialsChanged hr=0x%08lX", hr);
                            reply = "OK_TRIGGERED\n";
                        } else {
                            LogCp("Pipe UNLOCK: ERR_NO_EVENTS");
                            reply = "ERR_NO_EVENTS\n";
                        }
                    }
                    cred.Clear();
                }
            }
            SecureZeroMemory(secret.data(), secret.size());
        } else {
            LogCp("Pipe: ERR_NO_SECRET");
        }

        WritePipeReply(hPipe, reply);
    }

    std::atomic<long> m_ref;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO m_usage = CPUS_INVALID;
    std::mutex m_mtx;
    ICredentialProviderEvents* m_pEvents = nullptr;
    UINT_PTR m_upAdviseContext = 0;
    DeskCredential* m_pendingCred = nullptr;
    std::vector<std::wstring> m_userSids;
    HANDLE m_hThread = nullptr;
    DWORD m_threadId = 0;
    HANDLE m_hStopEvent = nullptr;
    HMODULE m_hModule = nullptr; // this DLL, pinned by the pipe thread while it runs
};

// ---------------------------------------------------------------------------
// COM Class Factory & DLL Exports
// ---------------------------------------------------------------------------

class DeskClassFactory final : public IClassFactory {
public:
    DeskClassFactory() : m_ref(1) { DllAddRef(); }
    ~DeskClassFactory() { DllRelease(); }

    IFACEMETHODIMP_(ULONG) AddRef() override { return ++m_ref; }
    IFACEMETHODIMP_(ULONG) Release() override {
        long r = --m_ref;
        if (r == 0) delete this;
        return r;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(IClassFactory)) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override {
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        auto* p = new (std::nothrow) DeskProvider();
        if (!p) return E_OUTOFMEMORY;
        HRESULT hr = p->QueryInterface(riid, ppv);
        p->Release();
        return hr;
    }
    IFACEMETHODIMP LockServer(BOOL fLock) override {
        if (fLock) DllAddRef();
        else DllRelease();
        return S_OK;
    }
private:
    std::atomic<long> m_ref;
};

STDAPI DllCanUnloadNow() {
    return g_cDllRef.load(std::memory_order_acquire) == 0 ? S_OK : S_FALSE;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv) {
    if (rclsid != CLSID_DeskPresenceCP) return CLASS_E_CLASSNOTAVAILABLE;
    auto* f = new (std::nothrow) DeskClassFactory();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(riid, ppv);
    f->Release();
    return hr;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
    }
    return TRUE;
}
