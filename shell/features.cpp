// The Windows image can contain .NET 3.5 but the servicing engine isn't running here. Don't mark CBS packages
// installed. Ask the app to recover missing WinSxS dependencies from the same ESD and test the real guest runtime.
#include "native.hpp"
#include "ui.hpp"

#include <commctrl.h>
#include <objbase.h>
#include <string>

namespace native {
namespace {

bool chinese() { return PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_CHINESE; }
const wchar_t *title() { return chinese() ? L"Windows 功能（PocketNT 兼容模式）" : L"Windows Features (PocketNT compatibility mode)"; }

bool staged() {
    const std::wstring store = L"C:\\Windows\\WinSxS\\";
    for (const wchar_t *cpu : {L"x86", L"amd64"}) {
        for (const wchar_t *crt : {L"80", L"90"}) {
            const std::wstring pattern = store + L"Manifests\\" + cpu + L"_microsoft.vc" + crt + L".crt_1fc8b3b9a1e18e3b_*_none.manifest";
            WIN32_FIND_DATAW f;
            HANDLE h = FindFirstFileW(pattern.c_str(), &f);
            if (h == INVALID_HANDLE_VALUE) return false;
            FindClose(h);
            const std::wstring dir = store + std::wstring(f.cFileName, wcslen(f.cFileName) - wcslen(L".manifest"));
            for (const wchar_t *stem : {L"msvcr", L"msvcp", L"msvcm"})
                if (GetFileAttributesW((dir + L"\\" + stem + crt + L".dll").c_str()) == INVALID_FILE_ATTRIBUTES) return false;
        }
    }
    return true;  // enough to offer a test, NOT evidence of a working installation
}

DWORD run_hidden(const std::wstring &exe, const std::wstring &args, const std::wstring &dir) {
    std::wstring line = L"\"" + exe + L"\" " + args;
    STARTUPINFOW si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi{};
    // No console host is needed: the only result we consume is the process exit code.
    if (!CreateProcessW(exe.c_str(), line.data(), nullptr, nullptr, FALSE, DETACHED_PROCESS, nullptr, dir.c_str(), &si, &pi))
        return HRESULT_FROM_WIN32(GetLastError());
    CloseHandle(pi.hThread);
    DWORD code = HRESULT_FROM_WIN32(ERROR_TIMEOUT);
    if (WaitForSingleObject(pi.hProcess, 120000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    else TerminateProcess(pi.hProcess, code);
    CloseHandle(pi.hProcess);
    return code;
}

// ILAsm from the image builds both programs without csc's cvtres subprocess, which can require a console host
// even for a detached compiler. Test the CLR version, a .NET 3.0 constructor, and LINQ's Range(1,3).Sum() == 6.
// A successful process exit alone isn't sufficient: the probe returns 30 + IntPtr.Size.
constexpr char source[] = R"il(.assembly extern mscorlib { .publickeytoken = (B7 7A 5C 56 19 34 E0 89) .ver 2:0:0:0 }
.assembly extern System.Core { .publickeytoken = (B7 7A 5C 56 19 34 E0 89) .ver 3:5:0:0 }
.assembly extern System.ServiceModel { .publickeytoken = (B7 7A 5C 56 19 34 E0 89) .ver 3:0:0:0 }
.assembly Probe {}
.module Probe.exe
.method public static int32 Main() cil managed {
    .entrypoint
    .maxstack 2
    call class [mscorlib]System.Version [mscorlib]System.Environment::get_Version()
    callvirt instance int32 [mscorlib]System.Version::get_Major()
    ldc.i4.2
    bne.un.s fail
    newobj instance void [System.ServiceModel]System.ServiceModel.ServiceContractAttribute::.ctor()
    pop
    ldc.i4.1
    ldc.i4.3
    call class [mscorlib]System.Collections.Generic.IEnumerable`1<int32> [System.Core]System.Linq.Enumerable::Range(int32,int32)
    call int32 [System.Core]System.Linq.Enumerable::Sum(class [mscorlib]System.Collections.Generic.IEnumerable`1<int32>)
    ldc.i4.6
    bne.un.s fail
    ldc.i4.s 30
    call int32 [mscorlib]System.IntPtr::get_Size()
    add
    ret
fail: ldc.i4.1
    ret
}
)il";

DWORD probe(const std::wstring &dir, bool wide, bool &compiled) {
    const std::wstring exe = dir + (wide ? L"\\test64.exe" : L"\\test.exe");
    const std::wstring compiler = L"C:\\Windows\\Microsoft.NET\\Framework\\v2.0.50727\\ilasm.exe";
    const std::wstring args = wide ? L"/x64 /pe64 " : L"";
    DWORD code = run_hidden(compiler, args + L"/exe /quiet /output=\"" + exe + L"\" probe.il", dir);
    compiled = code == 0;
    if (compiled) code = run_hidden(exe, L"", dir);
    DeleteFileW(exe.c_str());
    return code;
}

}  // namespace

int test_netfx3(bool show) {
    const bool zh = chinese();
    wchar_t temp[MAX_PATH];
    const DWORD n = GetTempPathW(MAX_PATH, temp);
    std::wstring dir = n && n < MAX_PATH ? temp : L"C:\\Windows\\Temp\\";
    dir += L"pnt35-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    const std::wstring file = dir + L"\\probe.il";
    int failed = 0;
    std::wstring result;
    if (CreateDirectoryW(dir.c_str(), nullptr)) {
        HANDLE h = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        DWORD bytes = 0;
        if (h != INVALID_HANDLE_VALUE) {
            WriteFile(h, source, sizeof source - 1, &bytes, nullptr);
            CloseHandle(h);
            if (bytes == sizeof source - 1) {
                for (bool wide : {true, false}) {
                    bool compiled;
                    DWORD code = probe(dir, wide, compiled);
                    result += wide ? L"x64: " : L"AnyCPU: ";
#ifdef __aarch64__
                    const DWORD expected = wide ? 38 : 34;  // CLR 2 has no ARM64 runtime; AnyCPU must run on x86.
#else
                    const DWORD expected = 38;
#endif
                    if (compiled && code == expected) result += zh ? L"通过\n" : L"passed\n";
                    else {
                        failed |= wide ? 1 : 2;
                        wchar_t why[100];
                        wsprintfW(why, L"%s (0x%08X)\n", compiled ? (zh ? L"运行失败" : L"runtime failed") : (zh ? L"编译失败" : L"compiler failed"), code);
                        result += why;
                    }
                }
            }
            DeleteFileW(file.c_str());
        }
        RemoveDirectoryW(dir.c_str());
    }
    if (result.empty()) {
        failed = 3;
        result = zh ? L"无法创建临时验证文件。" : L"Could not create temporary test files.";
    }
    if (show) {
        if (!failed) result += zh ? L"\n.NET Framework 3.5 运行时可用（CLR 2、ServiceModel 3.0、LINQ 3.5）。" : L"\n.NET Framework 3.5 works (CLR 2, ServiceModel 3.0, LINQ 3.5).";
        MessageBoxW(nullptr, result.c_str(), title(), MB_OK | (failed ? MB_ICONWARNING : MB_ICONINFORMATION));
    }
    return failed;
}

int features() {
    const bool zh = chinese(), ready = staged();
    const wchar_t *name = zh ? L".NET Framework 3.5（包括 .NET 2.0 和 3.0）" : L".NET Framework 3.5 (includes .NET 2.0 and 3.0)";
    const wchar_t *about = ready ? (zh ? L"依赖文件已找到。点“确定”编译并运行 x64 和 AnyCPU 验证，可能需要几分钟。这不是 CBS 组件状态。"
                                      : L"Dependencies found. OK compiles and runs x64 and AnyCPU tests. This may take a few minutes. This is not CBS status.")
                                 : (zh ? L"勾选后点“确定”，选择安装此 Windows 时使用的原始 ESD。仅补装运行时依赖并验证，不重装 Windows。其他 CBS 功能不可用。"
                                       : L"Check the box, click OK and choose the original Windows ESD. Only runtime dependencies will be added and tested. Other CBS features are unavailable.");
    SetProcessDPIAware();
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    TASKDIALOGCONFIG d{};
    d.cbSize = sizeof d;
    d.pszWindowTitle = title();
    d.pszMainInstruction = ready ? (zh ? L"验证 Windows 功能" : L"Test a Windows feature") : (zh ? L"启用 Windows 功能" : L"Enable a Windows feature");
    d.pszContent = about;
    d.pszVerificationText = name;
    d.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | (ready ? TDF_VERIFICATION_FLAG_CHECKED : 0);
    d.dwCommonButtons = TDCBF_OK_BUTTON | TDCBF_CANCEL_BUTTON;
    d.lpCallbackData = ready;
    d.pfCallback = [](HWND w, UINT msg, WPARAM param, LPARAM, LONG_PTR initial) -> HRESULT {
        if (msg == TDN_CREATED || msg == TDN_VERIFICATION_CLICKED) SendMessageW(w, TDM_ENABLE_BUTTON, IDOK, msg == TDN_CREATED ? initial : param);
        return S_OK;
    };
    int button = 0;
    BOOL checked = FALSE;
    HMODULE controls = LoadLibraryW(L"comctl32.dll");
    using Dialog = HRESULT(WINAPI *)(const TASKDIALOGCONFIG *, int *, int *, BOOL *);
    auto dialog = controls ? reinterpret_cast<Dialog>(reinterpret_cast<void *>(GetProcAddress(controls, "TaskDialogIndirect"))) : nullptr;
    if (!dialog || FAILED(dialog(&d, &button, nullptr, &checked))) {
        button = MessageBoxW(nullptr, (std::wstring(name) + L"\n\n" + about).c_str(), title(), MB_OKCANCEL);
        checked = button == IDOK;
    }
    CoUninitialize();
    if (button != IDOK || !checked) return 0;
    if (ready) return test_netfx3(true);
    if (ui::to_android(L"netfx3", L"")) return 0;
    MessageBoxW(nullptr, zh ? L"请在 PocketNT 安卓应用中打开此窗口，选择原始 ESD。" : L"Open this window in PocketNT on Android to choose the original ESD.", title(), MB_ICONWARNING);
    return 1;
}

}  // namespace native
