// TestDeskPresenceCP.cpp — Real Windows COM + DPAPI + ACL Named Pipe + LSA Serialization
// end-to-end test harness for DeskPresenceCP.dll (Credential Provider V2).
// Exercises the exact LogonUI.exe COM call sequence against the compiled DLL.
//
// The DLL under test MUST be built with /DDESKPRESENCE_CP_TEST_HOOKS. The harness then
// points it at a private temp directory and a unique pipe name through
// DESKPRESENCE_CP_TEST_DATA_DIR / DESKPRESENCE_CP_TEST_PIPE_NAME, so it never reads or
// writes C:\ProgramData\DeskPresence or \\.\pipe\DeskPresenceCP-<session> of a live install.
// DESKPRESENCE_CP_TEST_CONSOLE_SESSION / DESKPRESENCE_CP_TEST_SESSION_USER_SID stand in for
// the active console session and the owner of LogonUI's session, so the session-binding
// rules can be exercised (positive and negative) from a CI runner session.
// Against a production DLL (no test hooks) it refuses to run and exits with code 2.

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

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shlwapi.lib")

static const CLSID CLSID_DeskPresenceCP = {
    0x7b9e4301, 0x7468, 0x6973, { 0x6e, 0x65, 0x73, 0x73, 0x2e, 0x75, 0x73, 0x03 }
};

static int g_failures = 0;

static void Expect(bool cond, const char* name) {
    if (cond) {
        std::printf("  [PASS] %s\n", name);
    } else {
        std::fprintf(stderr, "  [FAIL] %s\n", name);
        g_failures++;
    }
}

class MockUser final : public ICredentialProviderUser {
public:
    explicit MockUser(std::wstring sid) : m_ref(1), m_sid(std::move(sid)) {}
    IFACEMETHODIMP_(ULONG) AddRef() override { return ++m_ref; }
    IFACEMETHODIMP_(ULONG) Release() override {
        long r = --m_ref;
        if (r == 0) delete this;
        return r;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(ICredentialProviderUser)) {
            *ppv = static_cast<ICredentialProviderUser*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP GetSid(LPWSTR* sid) override {
        return SHStrDupW(m_sid.c_str(), sid);
    }
    IFACEMETHODIMP GetProviderID(GUID* providerID) override {
        if (!providerID) return E_POINTER;
        *providerID = GUID_NULL;
        return S_OK;
    }
    IFACEMETHODIMP GetStringValue(REFPROPERTYKEY, LPWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetValue(REFPROPERTYKEY, PROPVARIANT*) override { return E_NOTIMPL; }
private:
    std::atomic<long> m_ref;
    std::wstring m_sid;
};

class MockUserArray final : public ICredentialProviderUserArray {
public:
    explicit MockUserArray(std::vector<std::wstring> sids) : m_ref(1), m_sids(std::move(sids)) {}
    IFACEMETHODIMP_(ULONG) AddRef() override { return ++m_ref; }
    IFACEMETHODIMP_(ULONG) Release() override {
        long r = --m_ref;
        if (r == 0) delete this;
        return r;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(ICredentialProviderUserArray)) {
            *ppv = static_cast<ICredentialProviderUserArray*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP SetProviderFilter(REFGUID) override { return S_OK; }
    IFACEMETHODIMP GetAccountOptions(CREDENTIAL_PROVIDER_ACCOUNT_OPTIONS* opts) override {
        if (opts) *opts = CPAO_NONE;
        return S_OK;
    }
    IFACEMETHODIMP GetCount(DWORD* userCount) override {
        *userCount = static_cast<DWORD>(m_sids.size());
        return S_OK;
    }
    IFACEMETHODIMP GetAt(DWORD idx, ICredentialProviderUser** user) override {
        if (idx >= m_sids.size() || !user) return E_INVALIDARG;
        *user = new MockUser(m_sids[idx]);
        return S_OK;
    }
private:
    std::atomic<long> m_ref;
    std::vector<std::wstring> m_sids;
};

class MockEvents final : public ICredentialProviderEvents {
public:
    MockEvents() : m_ref(1), m_ev(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
    ~MockEvents() { if (m_ev) CloseHandle(m_ev); }
    IFACEMETHODIMP_(ULONG) AddRef() override { return ++m_ref; }
    IFACEMETHODIMP_(ULONG) Release() override {
        long r = --m_ref;
        if (r == 0) delete this;
        return r;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(ICredentialProviderEvents)) {
            *ppv = static_cast<ICredentialProviderEvents*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP CredentialsChanged(UINT_PTR upAdviseContext) override {
        m_lastContext = upAdviseContext;
        m_changedCount.fetch_add(1);
        SetEvent(m_ev);
        return S_OK;
    }
    bool WaitForChanged(DWORD ms) {
        return WaitForSingleObject(m_ev, ms) == WAIT_OBJECT_0;
    }
    long ChangedCount() const { return m_changedCount.load(); }
    UINT_PTR LastContext() const { return m_lastContext; }
private:
    std::atomic<long> m_ref;
    std::atomic<long> m_changedCount{ 0 };
    UINT_PTR m_lastContext = 0;
    HANDLE m_ev = nullptr;
};

static std::string ToHexUpper(const uint8_t* data, size_t len) {
    static const char* kHex = "0123456789ABCDEF";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0xF]);
        out.push_back(kHex[data[i] & 0xF]);
    }
    return out;
}

// Signs "<prefix>" and returns "<prefix>:<HMAC-SHA256 hex>\n".
static std::string SignFrame(const std::vector<uint8_t>& secret, const std::string& prefix) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    uint8_t mac[32]{};
    BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    BCryptCreateHash(hAlg, &hHash, nullptr, 0, const_cast<PUCHAR>(secret.data()), static_cast<ULONG>(secret.size()), 0);
    BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(prefix.data())), static_cast<ULONG>(prefix.size()), 0);
    BCryptFinishHash(hHash, mac, 32, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    return prefix + ":" + ToHexUpper(mac, 32) + "\n";
}

static std::wstring g_pipePath;

static std::string ReadLineFromPipe(HANDLE hPipe) {
    std::string out;
    char buf[256];
    while (out.size() < sizeof(buf) && out.find('\n') == std::string::npos) {
        DWORD read = 0;
        if (!ReadFile(hPipe, buf, sizeof(buf), &read, nullptr) || read == 0) break;
        out.append(buf, read);
    }
    while (!out.empty() && (out.back() == '\r' || out.back() == '\n')) out.pop_back();
    return out;
}

// How a test client deviates from the DP2 protocol.
enum class Tamper { None, WrongSession, WrongNonce, BadMac, ReplayLastFrame, LegacyDp1 };
static std::string g_lastFrame;

// Connects like DeskPresenceService: reads the provider's DP2 challenge, answers it with a signed
// frame (possibly tampered) and returns the provider's reply. When the provider sends a refusal
// instead of a challenge (ERR_SESSION, ERR_NOT_CONSOLE), that refusal is returned.
static std::string SendCommand(const std::vector<uint8_t>& secret, const std::string& verb, Tamper tamper = Tamper::None) {
    HANDLE hPipe = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 40; ++i) {
        hPipe = CreateFileW(g_pipePath.c_str(), GENERIC_READ | GENERIC_WRITE,
            0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hPipe != INVALID_HANDLE_VALUE) break;
        Sleep(100);
    }
    if (hPipe == INVALID_HANDLE_VALUE) return "CONNECT_FAILED";

    const std::string challenge = ReadLineFromPipe(hPipe);
    const std::string kPrefix = "DP2-CHALLENGE:";
    size_t sep = challenge.find(':', kPrefix.size());
    if (challenge.rfind(kPrefix, 0) != 0 || sep == std::string::npos) {
        CloseHandle(hPipe);
        return challenge;
    }
    unsigned long session = std::stoul(challenge.substr(kPrefix.size(), sep - kPrefix.size()));
    std::string nonce = challenge.substr(sep + 1);

    if (tamper == Tamper::WrongSession) session += 1;
    if (tamper == Tamper::WrongNonce && !nonce.empty()) nonce[0] = (nonce[0] == '0') ? '1' : '0';

    std::string frame;
    if (tamper == Tamper::ReplayLastFrame) {
        frame = g_lastFrame;
    } else if (tamper == Tamper::LegacyDp1) {
        frame = SignFrame(secret, "DP1-" + verb + ":" + std::to_string(static_cast<long long>(std::time(nullptr))));
    } else {
        frame = SignFrame(secret, "DP2-" + verb + ":" + std::to_string(session) + ":" + nonce);
        if (tamper == Tamper::BadMac) frame[frame.size() - 2] = (frame[frame.size() - 2] == '0') ? '1' : '0';
    }
    if (tamper == Tamper::None) g_lastFrame = frame;

    DWORD written = 0;
    WriteFile(hPipe, frame.data(), static_cast<DWORD>(frame.size()), &written, nullptr);
    FlushFileBuffers(hPipe);
    std::string reply = ReadLineFromPipe(hPipe);
    CloseHandle(hPipe);
    return reply;
}

static std::wstring ReadRelativeUnicode(const BYTE* base, size_t cb, const UNICODE_STRING& u) {
    if (u.Length == 0 || u.Buffer == nullptr) return {};
    size_t offset = reinterpret_cast<size_t>(u.Buffer);
    if (offset > cb || u.Length > cb - offset) return L"<out of bounds>";
    const wchar_t* ptr = reinterpret_cast<const wchar_t*>(base + offset);
    return std::wstring(ptr, u.Length / sizeof(wchar_t));
}

static size_t PackedStringBytes(const std::wstring& s) {
    return s.empty() ? 0 : (s.size() + 1) * sizeof(wchar_t);
}

// Checks an LSA logon serialization the way LSA consumes it: the MessageType, the exact
// blob size (header + NUL-terminated domain/user/password) and that every relative
// UNICODE_STRING offset is laid out back to back after the header and decodes exactly.
static void CheckKerbSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& cpcs,
                                   KERB_LOGON_SUBMIT_TYPE expectedType, size_t headerSize,
                                   const std::string& label,
                                   const std::wstring& dom, const std::wstring& usr, const std::wstring& pass) {
    const BYTE* base = cpcs.rgbSerialization;
    const size_t cb = cpcs.cbSerialization;
    const size_t expectedCb = headerSize + PackedStringBytes(dom) + PackedStringBytes(usr) + PackedStringBytes(pass);
    Expect(cb == expectedCb, (label + " cbSerialization == sizeof(header) + NUL-terminated string bytes").c_str());
    if (base == nullptr || cb < sizeof(KERB_INTERACTIVE_LOGON)) return;

    // KERB_INTERACTIVE_UNLOCK_LOGON starts with a KERB_INTERACTIVE_LOGON, so this view is valid for both.
    const auto* pLogon = reinterpret_cast<const KERB_INTERACTIVE_LOGON*>(base);
    Expect(pLogon->MessageType == expectedType, (label + " MessageType matches usage scenario").c_str());

    const size_t domOff  = headerSize;
    const size_t usrOff  = domOff + PackedStringBytes(dom);
    const size_t passOff = usrOff + PackedStringBytes(usr);
    Expect(reinterpret_cast<size_t>(pLogon->LogonDomainName.Buffer) == domOff
           && reinterpret_cast<size_t>(pLogon->UserName.Buffer) == usrOff
           && reinterpret_cast<size_t>(pLogon->Password.Buffer) == passOff,
           (label + " relative Buffer offsets follow the header back to back").c_str());
    Expect(pLogon->LogonDomainName.Length == dom.size() * sizeof(wchar_t)
           && pLogon->UserName.Length == usr.size() * sizeof(wchar_t)
           && pLogon->Password.Length == pass.size() * sizeof(wchar_t)
           && pLogon->Password.MaximumLength == pass.size() * sizeof(wchar_t) + sizeof(wchar_t),
           (label + " UNICODE_STRING Length/MaximumLength").c_str());

    std::wstring gotDom  = ReadRelativeUnicode(base, cb, pLogon->LogonDomainName);
    std::wstring gotUsr  = ReadRelativeUnicode(base, cb, pLogon->UserName);
    std::wstring gotPass = ReadRelativeUnicode(base, cb, pLogon->Password);
    Expect(gotDom == dom && gotUsr == usr && gotPass == pass,
           (label + " relative LSA UNICODE_STRING offsets decode to exact domain/user/password").c_str());
    if (!gotPass.empty()) SecureZeroMemory(&gotPass[0], gotPass.size() * sizeof(wchar_t));
}

static std::wstring g_testDir;

// Private scratch directory under %TEMP%: protected DACL (SYSTEM, Administrators and the
// creating owner only), so the test secret and DPAPI blob are not readable by other users.
static bool CreatePrivateTestDir() {
    wchar_t tmp[MAX_PATH]{};
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    if (n == 0 || n >= MAX_PATH) return false;

    PSECURITY_DESCRIPTOR pSD = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)", SDDL_REVISION_1, &pSD, nullptr)) {
        return false;
    }
    SECURITY_ATTRIBUTES sa{ sizeof(SECURITY_ATTRIBUTES), pSD, FALSE };
    std::wstring dir = std::wstring(tmp) + L"DeskPresenceCP-test-"
        + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    BOOL ok = CreateDirectoryW(dir.c_str(), &sa);
    LocalFree(pSD);
    if (!ok) return false;
    g_testDir = dir;
    return true;
}

static void CleanupTestDir() {
    if (g_testDir.empty()) return;
    for (const wchar_t* name : { L"secret.hex", L"cred.dpapi", L"cred.rejected", L"cp.log" }) {
        DeleteFileW((g_testDir + L"\\" + name).c_str());
    }
    RemoveDirectoryW(g_testDir.c_str());
    g_testDir.clear();
}

int wmain(int argc, wchar_t** argv) {
    std::printf("=== DeskPresenceCP V2 End-to-End COM + Pipe + DPAPI Test ===\n");
    const wchar_t* dllPath = (argc >= 2) ? argv[1] : L"windows\\publish\\cp\\DeskPresenceCP-test.dll";

    // Isolate the DLL under test: private temp data dir + unique pipe name. Must be set
    // before LoadLibraryW because the DLL resolves its paths once, on first use.
    if (!CreatePrivateTestDir()) {
        std::fprintf(stderr, "Could not create a private temp directory for the test (err=%lu)\n", GetLastError());
        return 2;
    }
    const std::wstring pipeLeaf = L"DeskPresenceCP-test-"
        + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    g_pipePath = L"\\\\.\\pipe\\" + pipeLeaf;
    SetEnvironmentVariableW(L"DESKPRESENCE_CP_TEST_DATA_DIR", g_testDir.c_str());
    SetEnvironmentVariableW(L"DESKPRESENCE_CP_TEST_PIPE_NAME", pipeLeaf.c_str());
    const std::wstring secretPath = g_testDir + L"\\secret.hex";
    const std::wstring credPath   = g_testDir + L"\\cred.dpapi";
    const std::wstring logPath    = g_testDir + L"\\cp.log";

    HMODULE hMod = LoadLibraryW(dllPath);
    Expect(hMod != nullptr, "LoadLibraryW(DeskPresenceCP.dll)");
    if (!hMod) {
        CleanupTestDir();
        return 1;
    }
    if (GetProcAddress(hMod, "DeskPresenceCP_TestHooksEnabled") == nullptr) {
        std::fprintf(stderr,
            "Refusing to run: %ls was not built with /DDESKPRESENCE_CP_TEST_HOOKS.\n"
            "A production DLL would use the real C:\\ProgramData\\DeskPresence files and pipe.\n",
            dllPath);
        FreeLibrary(hMod);
        CleanupTestDir();
        return 2;
    }
    Expect(true, "DLL built with test hooks (private temp data dir + unique pipe name)");

    auto hexBytes = [](const std::string& hex) {
        std::vector<uint8_t> out(hex.size() / 2);
        for (size_t i = 0; i < out.size(); ++i) {
            out[i] = static_cast<uint8_t>(std::stoi(hex.substr(i * 2, 2), nullptr, 16));
        }
        return out;
    };
    const std::string secretHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const std::vector<uint8_t> secretBytes = hexBytes(secretHex);
    // HKDF-SHA256 keys of this secret (PROTOCOL.md "Key derivation" vectors): the daemon signs pipe frames
    // with the pipe key and stores cred.dpapi under the dpapi-entropy key, so the DLL must derive the same.
    const std::vector<uint8_t> pipeKey = hexBytes("71ff460073da3ed5947d18e9295d555b5294ebf772af6c4f420ab148b3464b65");
    std::vector<uint8_t> dpapiEntropy = hexBytes("c32496e89f6e34712c7c4d1f2c41af8e50f6fd080cc68ee961dc70630bd959f9");

    {
        std::ofstream f(secretPath.c_str(), std::ios::binary | std::ios::trunc);
        f << secretHex << "\n";
    }

    const std::wstring testDomain = L"TESTHOST";
    const std::wstring testUser   = L"TestUser";
    const std::wstring testPass   = L"SuperSecretTestPass!42";
    const std::wstring testSid    = L"S-1-5-21-111111111-222222222-333333333-1001";

    // Session binding: the harness process plays the console session, owned by the test user.
    DWORD ownSession = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &ownSession);
    const std::wstring ownSessionStr = std::to_wstring(ownSession);
    SetEnvironmentVariableW(L"DESKPRESENCE_CP_TEST_CONSOLE_SESSION", ownSessionStr.c_str());
    SetEnvironmentVariableW(L"DESKPRESENCE_CP_TEST_SESSION_USER_SID", testSid.c_str());

    std::wstring credJoined;
    credJoined += testDomain; credJoined.push_back(L'\0');
    credJoined += testUser;   credJoined.push_back(L'\0');
    credJoined += testPass;   credJoined.push_back(L'\0');
    credJoined += testSid;

    DATA_BLOB inBlob{ static_cast<DWORD>(credJoined.size() * sizeof(wchar_t)),
                      reinterpret_cast<BYTE*>(const_cast<wchar_t*>(credJoined.data())) };
    auto writeCred = [&](std::vector<uint8_t> entropy) {
        DATA_BLOB entBlob{ static_cast<DWORD>(entropy.size()), entropy.data() };
        DATA_BLOB cipherBlob{};
        BOOL ok = CryptProtectData(&inBlob, nullptr, &entBlob, nullptr, nullptr,
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &cipherBlob);
        if (ok) {
            std::ofstream cf(credPath.c_str(), std::ios::binary | std::ios::trunc);
            cf.write(reinterpret_cast<const char*>(cipherBlob.pbData), cipherBlob.cbData);
            LocalFree(cipherBlob.pbData);
        }
        return ok != FALSE;
    };
    Expect(writeCred(dpapiEntropy), "CryptProtectData created test cred.dpapi (derived dpapi-entropy key)");

    using FnGetClassObj = HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, void**);
    using FnCanUnload   = HRESULT(STDAPICALLTYPE*)();
    auto fnGetClassObj = reinterpret_cast<FnGetClassObj>(GetProcAddress(hMod, "DllGetClassObject"));
    auto fnCanUnload   = reinterpret_cast<FnCanUnload>(GetProcAddress(hMod, "DllCanUnloadNow"));
    Expect(fnGetClassObj != nullptr && fnCanUnload != nullptr, "Exported DllGetClassObject & DllCanUnloadNow");

    IClassFactory* pFactory = nullptr;
    HRESULT hr = fnGetClassObj(CLSID_DeskPresenceCP, __uuidof(IClassFactory), reinterpret_cast<void**>(&pFactory));
    Expect(SUCCEEDED(hr) && pFactory != nullptr, "DllGetClassObject(CLSID_DeskPresenceCP)");

    ICredentialProvider* pProv = nullptr;
    hr = pFactory->CreateInstance(nullptr, __uuidof(ICredentialProvider), reinterpret_cast<void**>(&pProv));
    Expect(SUCCEEDED(hr) && pProv != nullptr, "CreateInstance(ICredentialProvider)");

    // V2 interface check
    ICredentialProviderSetUserArray* pSetUsers = nullptr;
    hr = pProv->QueryInterface(__uuidof(ICredentialProviderSetUserArray), reinterpret_cast<void**>(&pSetUsers));
    Expect(SUCCEEDED(hr) && pSetUsers != nullptr, "QueryInterface(ICredentialProviderSetUserArray) [V2]");

    // Scenario checks: must reject CPUS_CREDUI/CPUS_CHANGE_PASSWORD and accept CPUS_LOGON + CPUS_UNLOCK_WORKSTATION.
    // This pass ends in CPUS_UNLOCK_WORKSTATION; pass 2 below covers a provider that stays in CPUS_LOGON.
    Expect(pProv->SetUsageScenario(CPUS_CREDUI, 0) == E_NOTIMPL, "Rejects CPUS_CREDUI (leaves UAC/CredUI untouched)");
    Expect(pProv->SetUsageScenario(CPUS_CHANGE_PASSWORD, 0) == E_NOTIMPL, "Rejects CPUS_CHANGE_PASSWORD");
    Expect(SUCCEEDED(pProv->SetUsageScenario(CPUS_LOGON, 0)), "Accepts CPUS_LOGON (Windows 10/11 Fast User Switching lock screen)");
    Expect(SUCCEEDED(pProv->SetUsageScenario(CPUS_UNLOCK_WORKSTATION, 0)), "Accepts CPUS_UNLOCK_WORKSTATION");

    auto* mockUsers = new MockUserArray({ testSid });
    Expect(SUCCEEDED(pSetUsers->SetUserArray(mockUsers)), "SetUserArray(mock user SID)");
    mockUsers->Release();

    auto* mockEvents = new MockEvents();
    const UINT_PTR kCtx = 0x4301;
    Expect(SUCCEEDED(pProv->Advise(mockEvents, kCtx)), "Advise() starts ACL named pipe thread");

    // Idle state: 0 credentials
    DWORD cnt = 99, defIdx = 99;
    BOOL autoLogon = TRUE;
    Expect(SUCCEEDED(pProv->GetCredentialCount(&cnt, &defIdx, &autoLogon))
           && cnt == 0 && defIdx == CREDENTIAL_PROVIDER_NO_DEFAULT && autoLogon == FALSE,
           "Idle GetCredentialCount returns 0 tiles (Windows Hello untouched)");

    // Pipe security: every frame that does not answer this connection's challenge is rejected
    Expect(SendCommand(pipeKey, "UNLOCK", Tamper::BadMac) == "ERR_BAD_TOKEN", "Pipe rejects a forged HMAC (ERR_BAD_TOKEN)");
    Expect(SendCommand(pipeKey, "UNLOCK", Tamper::LegacyDp1) == "ERR_BAD_TOKEN",
           "Pipe rejects a legacy DP1 timestamp frame (no challenge nonce)");
    Expect(SendCommand(pipeKey, "UNLOCK", Tamper::WrongNonce) == "ERR_BAD_TOKEN",
           "Pipe rejects a frame signed for another nonce");
    Expect(SendCommand(pipeKey, "UNLOCK", Tamper::WrongSession) == "ERR_BAD_TOKEN",
           "Pipe rejects a frame signed for another session");
    Expect(SendCommand(secretBytes, "UNLOCK") == "ERR_BAD_TOKEN",
           "Pipe rejects a frame keyed with secret.hex itself (only the derived pipe key is accepted)");
    Expect(mockEvents->ChangedCount() == 0, "Rejected frames never trigger CredentialsChanged");

    // Valid WAKE command
    std::string wakeReply = SendCommand(pipeKey, "WAKE");
    Expect(wakeReply == "OK_WOKEN", "Pipe handles signed DP2-WAKE (OK_WOKEN)");

    // Replaying a frame that was accepted on an earlier connection fails: the nonce is per connection.
    Expect(SendCommand(pipeKey, "WAKE", Tamper::ReplayLastFrame) == "ERR_BAD_TOKEN",
           "Pipe rejects a replayed DP2 frame (fresh nonce per connection)");

    // The provider keeps owning the pipe name between clients, so nobody can create a first instance.
    {
        HANDLE squat = CreateNamedPipeW(g_pipePath.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, PIPE_UNLIMITED_INSTANCES, 256, 256, 0, nullptr);
        DWORD squatErr = GetLastError();
        Expect(squat == INVALID_HANDLE_VALUE && squatErr == ERROR_ACCESS_DENIED,
               "Pipe name stays owned by the provider between clients (FILE_FLAG_FIRST_PIPE_INSTANCE fails)");
        if (squat != INVALID_HANDLE_VALUE) CloseHandle(squat);
    }

    // Valid UNLOCK command
    std::string unlockReply = SendCommand(pipeKey, "UNLOCK");
    Expect(unlockReply == "OK_TRIGGERED", "Pipe handles signed DP2-UNLOCK (OK_TRIGGERED)");
    Expect(mockEvents->WaitForChanged(2000) && mockEvents->LastContext() == kCtx,
           "CredentialsChanged(upAdviseContext) callback fired");

    // Re-enumerate just like LogonUI.exe
    Expect(SUCCEEDED(pProv->GetCredentialCount(&cnt, &defIdx, &autoLogon))
           && cnt == 1 && defIdx == 0 && autoLogon == TRUE,
           "Triggered GetCredentialCount returns count=1 default=0 autoLogon=TRUE");

    ICredentialProviderCredential* pCred1 = nullptr;
    Expect(SUCCEEDED(pProv->GetCredentialAt(0, &pCred1)) && pCred1 != nullptr, "GetCredentialAt(0)");

    ICredentialProviderCredential2* pCred2 = nullptr;
    Expect(SUCCEEDED(pCred1->QueryInterface(__uuidof(ICredentialProviderCredential2), reinterpret_cast<void**>(&pCred2)))
           && pCred2 != nullptr,
           "QueryInterface(ICredentialProviderCredential2) [V2]");

    PWSTR gotSid = nullptr;
    hr = pCred2->GetUserSid(&gotSid);
    Expect(SUCCEEDED(hr) && gotSid != nullptr && testSid == gotSid, "GetUserSid matches exact locked user SID");
    if (gotSid) CoTaskMemFree(gotSid);

    BOOL selAuto = FALSE;
    Expect(SUCCEEDED(pCred2->SetSelected(&selAuto)) && selAuto == TRUE, "SetSelected sets pbAutoLogon=TRUE");

    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE cpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION cpcs{};
    PWSTR optText = nullptr;
    CREDENTIAL_PROVIDER_STATUS_ICON optIcon = CPSI_NONE;
    hr = pCred2->GetSerialization(&cpgsr, &cpcs, &optText, &optIcon);
    Expect(SUCCEEDED(hr) && cpgsr == CPGSR_RETURN_CREDENTIAL_FINISHED
           && cpcs.clsidCredentialProvider == CLSID_DeskPresenceCP
           && cpcs.rgbSerialization != nullptr && cpcs.cbSerialization >= sizeof(KERB_INTERACTIVE_UNLOCK_LOGON),
           "GetSerialization returns packed KERB_INTERACTIVE_UNLOCK_LOGON");

    if (cpcs.rgbSerialization) {
        CheckKerbSerialization(cpcs, KerbWorkstationUnlockLogon, sizeof(KERB_INTERACTIVE_UNLOCK_LOGON),
                               "[UNLOCK_WORKSTATION] KerbWorkstationUnlockLogon:", testDomain, testUser, testPass);
        SecureZeroMemory(cpcs.rgbSerialization, cpcs.cbSerialization);
        CoTaskMemFree(cpcs.rgbSerialization);
    }

    // Single-use password wipe verification
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION cpcs2{};
    Expect(FAILED(pCred2->GetSerialization(&cpgsr, &cpcs2, &optText, &optIcon)),
           "Second GetSerialization fails (single-use credential wiped)");

    Expect(SUCCEEDED(pCred2->ReportResult(0, 0, &optText, &optIcon)) && optText == nullptr && optIcon == CPSI_NONE,
           "ReportResult logs a successful logon cleanly (no status text)");

    // A failed logon: trigger a fresh tile, serialize it, then report `status`/`substatus` from LSA.
    // Returns the ReportResult status text (caller frees) and icon.
    const std::wstring rejectedPath = g_testDir + L"\\cred.rejected";
    auto failLogon = [&](NTSTATUS status, NTSTATUS substatus, CREDENTIAL_PROVIDER_STATUS_ICON& iconOut,
                         long& changedAfterFailure) -> PWSTR {
        PWSTR text = nullptr;
        iconOut = CPSI_NONE;
        changedAfterFailure = -1;
        if (SendCommand(pipeKey, "UNLOCK") != "OK_TRIGGERED") return nullptr;
        ICredentialProviderCredential* c = nullptr;
        if (FAILED(pProv->GetCredentialAt(0, &c)) || !c) return nullptr;
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE r = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION s{};
        PWSTR t = nullptr;
        CREDENTIAL_PROVIDER_STATUS_ICON i = CPSI_NONE;
        if (SUCCEEDED(c->GetSerialization(&r, &s, &t, &i)) && s.rgbSerialization) {
            SecureZeroMemory(s.rgbSerialization, s.cbSerialization);
            CoTaskMemFree(s.rgbSerialization);
        }
        const long before = mockEvents->ChangedCount();
        c->ReportResult(status, substatus, &text, &iconOut);
        changedAfterFailure = mockEvents->ChangedCount() - before;
        c->Release();
        return text;
    };

    // A failure that is not about the password (no logon server): the tile is dropped, nothing is marked.
    {
        CREDENTIAL_PROVIDER_STATUS_ICON icon = CPSI_NONE;
        long changed = 0;
        PWSTR text = failLogon(static_cast<NTSTATUS>(0xC000005E) /* STATUS_NO_LOGON_SERVERS */, 0, icon, changed);
        Expect(text == nullptr && icon == CPSI_NONE && GetFileAttributesW(rejectedPath.c_str()) == INVALID_FILE_ATTRIBUTES,
               "ReportResult(STATUS_NO_LOGON_SERVERS) does not mark the stored credential rejected");
        if (text) CoTaskMemFree(text);
        Expect(changed == 1 && SUCCEEDED(pProv->GetCredentialCount(&cnt, &defIdx, &autoLogon)) && cnt == 0 && autoLogon == FALSE,
               "A failed logon drops the spent tile and re-enumerates (no dead auto-logon tile)");
    }

    // The stored password was rejected (changed password): marker written, status text shown, no more UNLOCK.
    {
        CREDENTIAL_PROVIDER_STATUS_ICON icon = CPSI_NONE;
        long changed = 0;
        PWSTR text = failLogon(static_cast<NTSTATUS>(0xC000006D) /* STATUS_LOGON_FAILURE */,
                               static_cast<NTSTATUS>(0xC000006A) /* STATUS_WRONG_PASSWORD */, icon, changed);
        Expect(text != nullptr && std::wstring(text).find(L"--set-unlock-password") != std::wstring::npos && icon == CPSI_WARNING,
               "ReportResult(STATUS_LOGON_FAILURE) tells the user to run --set-unlock-password");
        if (text) CoTaskMemFree(text);
        std::ifstream mf(rejectedPath.c_str());
        std::string marker((std::istreambuf_iterator<char>(mf)), std::istreambuf_iterator<char>());
        mf.close();
        Expect(marker.rfind("status=0xC000006D substatus=0xC000006A time_ms=", 0) == 0,
               "Rejected logon writes cred.rejected with the NTSTATUS and time");
        Expect(changed == 1 && SUCCEEDED(pProv->GetCredentialCount(&cnt, &defIdx, &autoLogon)) && cnt == 0,
               "Rejected logon drops the tile");
        const long before = mockEvents->ChangedCount();
        Expect(SendCommand(pipeKey, "UNLOCK") == "ERR_CRED_REJECTED" && mockEvents->ChangedCount() == before
               && SUCCEEDED(pProv->GetCredentialCount(&cnt, &defIdx, &autoLogon)) && cnt == 0,
               "UNLOCK is refused while cred.rejected exists (ERR_CRED_REJECTED, no tile)");
        Expect(SendCommand(pipeKey, "WAKE") == "OK_WOKEN", "WAKE still works while the stored credential is rejected");
        Expect(DeleteFileW(rejectedPath.c_str()) != FALSE, "cred.rejected removed (as --set-unlock-password does)");
        Expect(SendCommand(pipeKey, "UNLOCK") == "OK_TRIGGERED", "UNLOCK works again once cred.rejected is gone");
    }

    // Verify cp.log exists and NEVER contains plaintext password
    {
        std::ifstream lf(logPath.c_str());
        std::string logContent((std::istreambuf_iterator<char>(lf)), std::istreambuf_iterator<char>());
        Expect(!logContent.empty() && logContent.find("GetUserSid") != std::string::npos
               && logContent.find("ReportResult") != std::string::npos,
               "cp.log recorded V2 GetUserSid + ReportResult diagnostics");
        Expect(logContent.find("SuperSecretTestPass") == std::string::npos,
               "cp.log contains ZERO plaintext password leakage");
        Expect(logContent.find("TestUser") == std::string::npos && logContent.find("TESTHOST") == std::string::npos
               && logContent.find("S-1-5-21-111111111") == std::string::npos,
               "cp.log records no account name, domain or SID");
    }

    // Clean teardown & COM refcount leak check
    pCred2->Release();
    pCred1->Release();

    // A client that connects and never reads must not hold up teardown: the pipe thread may not sit in
    // an unbounded flush, and UnAdvise() must join it rather than give up while it still runs.
    HANDLE staller = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 40 && staller == INVALID_HANDLE_VALUE; ++i) {
        staller = CreateFileW(g_pipePath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (staller == INVALID_HANDLE_VALUE) Sleep(100);
    }
    Expect(staller != INVALID_HANDLE_VALUE, "Stalling client connects to the pipe");
    Sleep(300); // the provider has sent its challenge and now waits for a frame that never comes
    const ULONGLONG unadviseStart = GetTickCount64();
    Expect(SUCCEEDED(pProv->UnAdvise()), "UnAdvise() cleanly stops pipe listener");
    Expect(GetTickCount64() - unadviseStart < 1500,
           "UnAdvise() returns promptly while a client stalls without reading the challenge");
    if (staller != INVALID_HANDLE_VALUE) CloseHandle(staller);
    {
        HANDLE after = CreateFileW(g_pipePath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        DWORD afterErr = GetLastError();
        Expect(after == INVALID_HANDLE_VALUE && afterErr == ERROR_FILE_NOT_FOUND,
               "Pipe listener has fully exited after UnAdvise() (no instance left)");
        if (after != INVALID_HANDLE_VALUE) CloseHandle(after);
    }
    mockEvents->Release();
    pSetUsers->Release();
    pProv->Release();

    // --- Pass 2: CPUS_LOGON (Windows 10/11 lock screen when Fast User Switching is on) ---
    // A fresh provider that stays in CPUS_LOGON must pack a plain KERB_INTERACTIVE_LOGON
    // (MessageType KerbInteractiveLogon). The user array lists another account first, so
    // the tile must be bound to the SID stored with the credential, not to index 0.
    // This pass stores the credential the way older daemons did (secret.hex itself as DPAPI
    // entropy), so the successful unlock below also proves the upgrade path.
    Expect(writeCred(secretBytes), "CryptProtectData re-created cred.dpapi with the legacy entropy (secret.hex)");
    {
        // Another process grabbed the pipe name first: the provider must not serve under a name it
        // does not own (FILE_FLAG_FIRST_PIPE_INSTANCE) and only starts listening once it is gone.
        HANDLE squatter = CreateNamedPipeW(g_pipePath.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, PIPE_UNLIMITED_INSTANCES, 256, 256, 0, nullptr);
        Expect(squatter != INVALID_HANDLE_VALUE, "[LOGON] a squatter holds the pipe name before the provider starts");
        const std::wstring otherSid = L"S-1-5-21-111111111-222222222-333333333-1002";

        ICredentialProvider* pProvLogon = nullptr;
        hr = pFactory->CreateInstance(nullptr, __uuidof(ICredentialProvider), reinterpret_cast<void**>(&pProvLogon));
        Expect(SUCCEEDED(hr) && pProvLogon != nullptr, "[LOGON] CreateInstance(ICredentialProvider)");
        if (pProvLogon) {
            Expect(SUCCEEDED(pProvLogon->SetUsageScenario(CPUS_LOGON, 0)), "[LOGON] SetUsageScenario(CPUS_LOGON)");

            ICredentialProviderSetUserArray* pSetUsersLogon = nullptr;
            hr = pProvLogon->QueryInterface(__uuidof(ICredentialProviderSetUserArray), reinterpret_cast<void**>(&pSetUsersLogon));
            Expect(SUCCEEDED(hr) && pSetUsersLogon != nullptr, "[LOGON] QueryInterface(ICredentialProviderSetUserArray)");
            if (pSetUsersLogon) {
                auto* logonUsers = new MockUserArray({ otherSid, testSid });
                Expect(SUCCEEDED(pSetUsersLogon->SetUserArray(logonUsers)), "[LOGON] SetUserArray(two user SIDs)");
                logonUsers->Release();
            }

            auto* logonEvents = new MockEvents();
            const UINT_PTR kCtxLogon = 0x4302;
            Expect(SUCCEEDED(pProvLogon->Advise(logonEvents, kCtxLogon)), "[LOGON] Advise() starts pipe thread");
            if (squatter != INVALID_HANDLE_VALUE) {
                Sleep(800); // the provider's first-instance attempt fails while the squatter holds the name
                CloseHandle(squatter);
                squatter = INVALID_HANDLE_VALUE;
            }

            // Negative session-binding cases: every one must be refused without offering a tile.
            auto expectNoTile = [&](const char* name) {
                DWORD ncnt = 99, ndef = 99;
                BOOL nauto = TRUE;
                Expect(logonEvents->ChangedCount() == 0
                       && SUCCEEDED(pProvLogon->GetCredentialCount(&ncnt, &ndef, &nauto))
                       && ncnt == 0 && nauto == FALSE, name);
            };

            // LogonUI's session belongs to another user (their lock screen while ours is in the background).
            SetEnvironmentVariableW(L"DESKPRESENCE_CP_TEST_SESSION_USER_SID", otherSid.c_str());
            Expect(SendCommand(pipeKey, "UNLOCK") == "ERR_SESSION_USER",
                   "[LOGON] UNLOCK refused when LogonUI's session belongs to another user (ERR_SESSION_USER)");
            expectNoTile("[LOGON] no tile and no CredentialsChanged for another user's session");

            // Switch user / Other user screen: a fresh session nobody is logged on to.
            SetEnvironmentVariableW(L"DESKPRESENCE_CP_TEST_SESSION_USER_SID", L"none");
            Expect(SendCommand(pipeKey, "UNLOCK") == "ERR_SESSION_USER",
                   "[LOGON] UNLOCK refused on a Switch-user logon screen (no session owner)");
            expectNoTile("[LOGON] no tile on a Switch-user logon screen");
            SetEnvironmentVariableW(L"DESKPRESENCE_CP_TEST_SESSION_USER_SID", testSid.c_str());

            // LogonUI is not on the physical console (remote / RDP logon screen): refuse every verb.
            const std::wstring otherConsole = std::to_wstring(ownSession + 1000);
            SetEnvironmentVariableW(L"DESKPRESENCE_CP_TEST_CONSOLE_SESSION", otherConsole.c_str());
            Expect(SendCommand(pipeKey, "UNLOCK") == "ERR_NOT_CONSOLE",
                   "[LOGON] UNLOCK refused when LogonUI's session is not the console session (ERR_NOT_CONSOLE)");
            Expect(SendCommand(pipeKey, "WAKE") == "ERR_NOT_CONSOLE",
                   "[LOGON] WAKE refused when LogonUI's session is not the console session");
            expectNoTile("[LOGON] no tile for a non-console session");
            SetEnvironmentVariableW(L"DESKPRESENCE_CP_TEST_CONSOLE_SESSION", ownSessionStr.c_str());

            // The stored user is not in LogonUI's user array: no fallback to the first tile.
            if (pSetUsersLogon) {
                auto* strangers = new MockUserArray({ otherSid });
                pSetUsersLogon->SetUserArray(strangers);
                strangers->Release();
                Expect(SendCommand(pipeKey, "UNLOCK") == "ERR_NO_TILE_USER",
                       "[LOGON] UNLOCK refused when the stored SID is not in the user array (no index-0 fallback)");
                expectNoTile("[LOGON] no tile bound to another user's SID");
                auto* logonUsersAgain = new MockUserArray({ otherSid, testSid });
                pSetUsersLogon->SetUserArray(logonUsersAgain);
                logonUsersAgain->Release();
            }

            std::string logonReply = SendCommand(pipeKey, "UNLOCK");
            Expect(logonReply == "OK_TRIGGERED", "[LOGON] Pipe handles signed DP2-UNLOCK (OK_TRIGGERED)");
            Expect(logonEvents->WaitForChanged(2000) && logonEvents->LastContext() == kCtxLogon,
                   "[LOGON] CredentialsChanged(upAdviseContext) callback fired");

            DWORD lcnt = 99, ldef = 99;
            BOOL lauto = FALSE;
            Expect(SUCCEEDED(pProvLogon->GetCredentialCount(&lcnt, &ldef, &lauto))
                   && lcnt == 1 && ldef == 0 && lauto == TRUE,
                   "[LOGON] GetCredentialCount returns count=1 default=0 autoLogon=TRUE");

            ICredentialProviderCredential* pLogonCred = nullptr;
            Expect(SUCCEEDED(pProvLogon->GetCredentialAt(0, &pLogonCred)) && pLogonCred != nullptr,
                   "[LOGON] GetCredentialAt(0)");
            ICredentialProviderCredential2* pLogonCred2 = nullptr;
            if (pLogonCred) {
                pLogonCred->QueryInterface(__uuidof(ICredentialProviderCredential2), reinterpret_cast<void**>(&pLogonCred2));
            }
            Expect(pLogonCred2 != nullptr, "[LOGON] QueryInterface(ICredentialProviderCredential2)");
            if (pLogonCred2) {
                PWSTR logonSid = nullptr;
                hr = pLogonCred2->GetUserSid(&logonSid);
                Expect(SUCCEEDED(hr) && logonSid != nullptr && testSid == logonSid,
                       "[LOGON] GetUserSid picks the stored SID, not the first user in the array");
                if (logonSid) CoTaskMemFree(logonSid);

                CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE lgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
                CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION lcs{};
                PWSTR lText = nullptr;
                CREDENTIAL_PROVIDER_STATUS_ICON lIcon = CPSI_NONE;
                hr = pLogonCred2->GetSerialization(&lgsr, &lcs, &lText, &lIcon);
                Expect(SUCCEEDED(hr) && lgsr == CPGSR_RETURN_CREDENTIAL_FINISHED
                       && lcs.clsidCredentialProvider == CLSID_DeskPresenceCP
                       && lcs.rgbSerialization != nullptr,
                       "[LOGON] GetSerialization returns a packed credential");
                if (lcs.rgbSerialization) {
                    CheckKerbSerialization(lcs, KerbInteractiveLogon, sizeof(KERB_INTERACTIVE_LOGON),
                                           "[LOGON] KerbInteractiveLogon:", testDomain, testUser, testPass);
                    SecureZeroMemory(lcs.rgbSerialization, lcs.cbSerialization);
                    CoTaskMemFree(lcs.rgbSerialization);
                }
                pLogonCred2->Release();
            }
            if (pLogonCred) pLogonCred->Release();

            Expect(SUCCEEDED(pProvLogon->UnAdvise()), "[LOGON] UnAdvise() cleanly stops pipe listener");
            logonEvents->Release();
            if (pSetUsersLogon) pSetUsersLogon->Release();
            pProvLogon->Release();

            std::ifstream lf(logPath.c_str());
            std::string logContent((std::istreambuf_iterator<char>(lf)), std::istreambuf_iterator<char>());
            Expect(logContent.find("CreateNamedPipe(first instance) failed") != std::string::npos,
                   "[LOGON] provider refused to serve while another process held the pipe name");
        }
        if (squatter != INVALID_HANDLE_VALUE) CloseHandle(squatter);
    }

    pFactory->Release();
    Expect(fnCanUnload() == S_OK, "DllCanUnloadNow() == S_OK (zero COM refcount leaks)");

    FreeLibrary(hMod);
    CleanupTestDir();

    std::printf(g_failures == 0 ? "ALL DESKPRESENCE CP V2 TESTS PASSED.\n" : "FAILED %d TEST(S).\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
