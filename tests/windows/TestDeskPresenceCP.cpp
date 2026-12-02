// TestDeskPresenceCP.cpp — Real Windows COM + DPAPI + ACL Named Pipe + LSA Serialization
// end-to-end test harness for DeskPresenceCP.dll (Credential Provider V2).
// Exercises the exact LogonUI.exe COM call sequence against the compiled DLL.
//
// The DLL under test MUST be built with /DDESKPRESENCE_CP_TEST_HOOKS. The harness then
// points it at a private temp directory and a unique pipe name through
// DESKPRESENCE_CP_TEST_DATA_DIR / DESKPRESENCE_CP_TEST_PIPE_NAME, so it never reads or
// writes C:\ProgramData\DeskPresence or \\.\pipe\DeskPresenceCP of a live install.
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
    explicit MockUserArray(std::wstring sid) : m_ref(1), m_sid(std::move(sid)) {}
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
        *userCount = 1;
        return S_OK;
    }
    IFACEMETHODIMP GetAt(DWORD idx, ICredentialProviderUser** user) override {
        if (idx != 0 || !user) return E_INVALIDARG;
        *user = new MockUser(m_sid);
        return S_OK;
    }
private:
    std::atomic<long> m_ref;
    std::wstring m_sid;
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

static std::string SignPipeCommand(const std::vector<uint8_t>& secret, const std::string& verb) {
    long long ts = static_cast<long long>(std::time(nullptr));
    std::string prefix = "DP1-" + verb + ":" + std::to_string(ts);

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

static std::string SendPipe(const std::string& payload) {
    HANDLE hPipe = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 40; ++i) {
        hPipe = CreateFileW(g_pipePath.c_str(), GENERIC_READ | GENERIC_WRITE,
            0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hPipe != INVALID_HANDLE_VALUE) break;
        Sleep(100);
    }
    if (hPipe == INVALID_HANDLE_VALUE) return "CONNECT_FAILED";

    DWORD written = 0;
    WriteFile(hPipe, payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr);
    FlushFileBuffers(hPipe);

    char resp[128]{};
    DWORD read = 0;
    ReadFile(hPipe, resp, sizeof(resp) - 1, &read, nullptr);
    CloseHandle(hPipe);

    std::string out(resp, read);
    while (!out.empty() && (out.back() == '\r' || out.back() == '\n')) out.pop_back();
    return out;
}

static std::wstring ReadRelativeUnicode(const BYTE* base, const UNICODE_STRING& u) {
    if (u.Length == 0 || u.Buffer == nullptr) return {};
    size_t offset = reinterpret_cast<size_t>(u.Buffer);
    const wchar_t* ptr = reinterpret_cast<const wchar_t*>(base + offset);
    return std::wstring(ptr, u.Length / sizeof(wchar_t));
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
    for (const wchar_t* name : { L"secret.hex", L"cred.dpapi", L"cp.log" }) {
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

    const std::string secretHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    std::vector<uint8_t> secretBytes(32);
    for (size_t i = 0; i < 32; ++i) {
        secretBytes[i] = static_cast<uint8_t>(std::stoi(secretHex.substr(i * 2, 2), nullptr, 16));
    }

    {
        std::ofstream f(secretPath.c_str(), std::ios::binary | std::ios::trunc);
        f << secretHex << "\n";
    }

    const std::wstring testDomain = L"TESTHOST";
    const std::wstring testUser   = L"TestUser";
    const std::wstring testPass   = L"SuperSecretTestPass!42";
    const std::wstring testSid    = L"S-1-5-21-111111111-222222222-333333333-1001";

    std::wstring credJoined;
    credJoined += testDomain; credJoined.push_back(L'\0');
    credJoined += testUser;   credJoined.push_back(L'\0');
    credJoined += testPass;   credJoined.push_back(L'\0');
    credJoined += testSid;

    DATA_BLOB inBlob{ static_cast<DWORD>(credJoined.size() * sizeof(wchar_t)),
                      reinterpret_cast<BYTE*>(const_cast<wchar_t*>(credJoined.data())) };
    DATA_BLOB entBlob{ static_cast<DWORD>(secretBytes.size()), secretBytes.data() };
    DATA_BLOB cipherBlob{};
    BOOL dpapiOk = CryptProtectData(&inBlob, nullptr, &entBlob, nullptr, nullptr,
        CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &cipherBlob);
    Expect(dpapiOk != FALSE, "CryptProtectData created test cred.dpapi");
    if (dpapiOk) {
        std::ofstream cf(credPath.c_str(), std::ios::binary | std::ios::trunc);
        cf.write(reinterpret_cast<const char*>(cipherBlob.pbData), cipherBlob.cbData);
        LocalFree(cipherBlob.pbData);
    }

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

    // Scenario checks: must reject CPUS_CREDUI/CPUS_CHANGE_PASSWORD and accept CPUS_LOGON + CPUS_UNLOCK_WORKSTATION
    Expect(pProv->SetUsageScenario(CPUS_CREDUI, 0) == E_NOTIMPL, "Rejects CPUS_CREDUI (leaves UAC/CredUI untouched)");
    Expect(SUCCEEDED(pProv->SetUsageScenario(CPUS_LOGON, 0)), "Accepts CPUS_LOGON (Windows 10/11 Fast User Switching lock screen)");
    Expect(SUCCEEDED(pProv->SetUsageScenario(CPUS_UNLOCK_WORKSTATION, 0)), "Accepts CPUS_UNLOCK_WORKSTATION");

    auto* mockUsers = new MockUserArray(testSid);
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

    // Pipe security: forged token rejected
    std::string badReply = SendPipe("DP1-UNLOCK:1795910400:0000000000000000000000000000000000000000000000000000000000000000\n");
    Expect(badReply == "ERR_BAD_TOKEN", "Pipe rejects forged/stale token (ERR_BAD_TOKEN)");

    // Valid WAKE command
    std::string wakeReply = SendPipe(SignPipeCommand(secretBytes, "WAKE"));
    Expect(wakeReply == "OK_WOKEN", "Pipe handles signed DP1-WAKE (OK_WOKEN)");

    // Valid UNLOCK command
    std::string unlockReply = SendPipe(SignPipeCommand(secretBytes, "UNLOCK"));
    Expect(unlockReply == "OK_TRIGGERED", "Pipe handles signed DP1-UNLOCK (OK_TRIGGERED)");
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
        const auto* pUnlock = reinterpret_cast<const KERB_INTERACTIVE_UNLOCK_LOGON*>(cpcs.rgbSerialization);
        Expect(pUnlock->Logon.MessageType == KerbWorkstationUnlockLogon, "MessageType == KerbWorkstationUnlockLogon");
        std::wstring dom  = ReadRelativeUnicode(cpcs.rgbSerialization, pUnlock->Logon.LogonDomainName);
        std::wstring usr  = ReadRelativeUnicode(cpcs.rgbSerialization, pUnlock->Logon.UserName);
        std::wstring pass = ReadRelativeUnicode(cpcs.rgbSerialization, pUnlock->Logon.Password);
        Expect(dom == testDomain && usr == testUser && pass == testPass,
               "Relative LSA UNICODE_STRING offsets decode to exact domain/user/password");
        SecureZeroMemory(cpcs.rgbSerialization, cpcs.cbSerialization);
        CoTaskMemFree(cpcs.rgbSerialization);
    }

    // Single-use password wipe verification
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION cpcs2{};
    Expect(FAILED(pCred2->GetSerialization(&cpgsr, &cpcs2, &optText, &optIcon)),
           "Second GetSerialization fails (single-use credential wiped)");

    Expect(SUCCEEDED(pCred2->ReportResult(0, 0, &optText, &optIcon)), "ReportResult logs status cleanly");

    // Verify cp.log exists and NEVER contains plaintext password
    {
        std::ifstream lf(logPath.c_str());
        std::string logContent((std::istreambuf_iterator<char>(lf)), std::istreambuf_iterator<char>());
        Expect(!logContent.empty() && logContent.find("GetUserSid") != std::string::npos
               && logContent.find("ReportResult") != std::string::npos,
               "cp.log recorded V2 GetUserSid + ReportResult diagnostics");
        Expect(logContent.find("SuperSecretTestPass") == std::string::npos,
               "cp.log contains ZERO plaintext password leakage");
    }

    // Clean teardown & COM refcount leak check
    pCred2->Release();
    pCred1->Release();
    Expect(SUCCEEDED(pProv->UnAdvise()), "UnAdvise() cleanly stops pipe listener");
    mockEvents->Release();
    pSetUsers->Release();
    pProv->Release();
    pFactory->Release();
    Expect(fnCanUnload() == S_OK, "DllCanUnloadNow() == S_OK (zero COM refcount leaks)");

    FreeLibrary(hMod);
    CleanupTestDir();

    std::printf(g_failures == 0 ? "ALL DESKPRESENCE CP V2 TESTS PASSED.\n" : "FAILED %d TEST(S).\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
