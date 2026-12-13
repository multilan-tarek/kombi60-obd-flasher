typedef unsigned char U8;
typedef unsigned short U16;
typedef unsigned int U32;
typedef int I32;
typedef void *P;
#define API __declspec(dllimport) __stdcall
P API LoadLibraryExA(const char *, P, U32);
P API LoadLibraryExW(const U16 *, P, U32);
int API SetCurrentDirectoryW(const U16 *);
P API GetProcAddress(P, const char *);
U32 API GetLastError(void);
int API VirtualProtect(P, U32, U32, U32 *);
P API CreateFileA(const char *, U32, U32, P, U32, U32, P);
P API CreateFileW(const U16 *, U32, U32, P, U32, U32, P);
int API ReadFile(P, P, U32, U32 *, P);
int API WriteFile(P, const void *, U32, U32 *, P);
int API CloseHandle(P);
P API GetStdHandle(U32);
int API SetCurrentDirectoryA(const char *);
void API ExitProcess(U32);
P API SetUnhandledExceptionFilter(P);
static P log_handle;
static U8 request[16384];
static U8 response[280];
static U16 response_path[8192];
static const U16 *catalog_directory;
static P system_modules[19];

static U32 slen(const char *s) {
    U32 n = 0;
    while (s[n])
        n++;
    return n;
}

static int equal(const char *a, const char *b) {
    while (*a && *b && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static void log_text(const char *s) {
    U32 n;
    WriteFile(log_handle, s, slen(s), &n, 0);
}

static void log_hex(U32 v) {
    char h[11] = "0x00000000";
    const char *d = "0123456789ABCDEF";
    int i;
    for (i = 0; i < 8; i++)
        h[9 - i] = d[(v >> (4 * i)) & 15];
    log_text(h);
}

static void die(U32 code) {
    ExitProcess(code);
}

static void blocked_import(void) {
    log_text("blocked non-system import invoked\n");
    die(90);
}

static int module_index(const char *s) {
    static const char *names[19] = {"kernel32.dll", "user32.dll",  "gdi32.dll",    "uxtheme.dll", "dwmapi.dll",
                                    "comctl32.dll", "msimg32.dll", "shlwapi.dll",  "shell32.dll", "ole32.dll",
                                    "oleaut32.dll", "version.dll", "advapi32.dll", "gdiplus.dll", "oleacc.dll",
                                    "imm32.dll",    "winmm.dll",   "comdlg32.dll", "winspool.drv"};
    U32 i, j;
    if (s[0] && s[1] && s[2] == '\\') {
        const char *base = s;
        for (i = 0; s[i]; i++)
            if (s[i] == '\\' || s[i] == '/')
                base = s + i + 1;
        s = base;
    }
    for (i = 0; i < 19; i++) {
        for (j = 0; s[j] && names[i][j]; j++) {
            char c = s[j];
            if (c >= 'A' && c <= 'Z')
                c += 32;
            if (c != names[i][j])
                break;
        }
        if (!s[j] && !names[i][j])
            return (int)i;
    }
    return -1;
}

static P __stdcall guarded_load_a(const char *name) {
    int i = module_index(name);
    if (i < 0) {
        log_text("blocked library ");
        log_text(name);
        log_text("\n");
        blocked_import();
    }
    return LoadLibraryExA(name, 0, 0);
}

static P __stdcall guarded_load_ex_a(const char *name, P file, U32 flags) {
    if (module_index(name) < 0) {
        log_text("blocked library ");
        log_text(name);
        log_text("\n");
        blocked_import();
    }
    return LoadLibraryExA(name, file, flags);
}

static P __stdcall guarded_load_w(const U16 *name) {
    char a[32];
    U32 i;
    for (i = 0; name[i] && i < 31; i++) {
        if (name[i] > 127)
            blocked_import();
        a[i] = (char)name[i];
    }
    a[i] = 0;
    return guarded_load_a(a);
}

static P __stdcall guarded_load_ex_w(const U16 *name, P file, U32 flags) {
    char a[32];
    U32 i;
    for (i = 0; name[i] && i < 31; i++) {
        if (name[i] > 127)
            blocked_import();
        a[i] = (char)name[i];
    }
    a[i] = 0;
    return guarded_load_ex_a(a, file, flags);
}

static P __stdcall guarded_proc(P module, const char *name) {
    U32 i;
    for (i = 0; i < 19; i++)
        if (module == system_modules[i])
            return GetProcAddress(module, name);
    log_text("blocked module lookup ");
    log_hex((U32)module);
    if ((U32)name > 65535) {
        log_text(" ");
        log_text(name);
    }
    log_text("\n");
    blocked_import();
    return 0;
}

static int device_path_a(const char *s) {
    char a[4];
    U32 i;
    if (s[0] == '\\' && s[1] == '\\')
        return 1;
    for (i = 0; i < 3 && s[i]; i++) {
        a[i] = s[i];
        if (a[i] >= 'a' && a[i] <= 'z')
            a[i] -= 32;
    }
    return i == 3 && ((a[0] == 'C' && a[1] == 'O' && a[2] == 'M') || (a[0] == 'L' && a[1] == 'P' && a[2] == 'T')) &&
           s[3] >= '0' && s[3] <= '9';
}

static P __stdcall guarded_file_a(const char *name, U32 access, U32 sharing, P attrs, U32 creation, U32 flags, P tmpl) {
    if (device_path_a(name))
        blocked_import();
    return CreateFileA(name, access, sharing, attrs, creation, flags, tmpl);
}

static I32 __stdcall unhandled(P ep) {
    P *a = (P *)ep;
    U32 *ex = (U32 *)a[0];
    log_text("provider exception ");
    log_hex(ex[0]);
    log_text(" at ");
    log_hex(ex[3]);
    log_text("\n");
    die(91);
    return 1;
}

static P map_provider(const U16 *path) {
    U8 *m = (U8 *)LoadLibraryExW(path, 0, 1);
    U32 *imp;
    U32 nt;
    if (!m) {
        log_text("LoadLibraryEx failed ");
        log_hex(GetLastError());
        log_text("\n");
        die(80);
    }
    log_text("provider base ");
    log_hex((U32)m);
    log_text("\n");
    system_modules[0] = LoadLibraryExA("kernel32.dll", 0, 0);
    system_modules[1] = LoadLibraryExA("user32.dll", 0, 0);
    system_modules[2] = LoadLibraryExA("gdi32.dll", 0, 0);
    system_modules[3] = LoadLibraryExA("uxtheme.dll", 0, 0);
    system_modules[4] = LoadLibraryExA("dwmapi.dll", 0, 0);
    system_modules[5] = LoadLibraryExA("comctl32.dll", 0, 0);
    system_modules[6] = LoadLibraryExA("msimg32.dll", 0, 0);
    system_modules[7] = LoadLibraryExA("shlwapi.dll", 0, 0);
    system_modules[8] = LoadLibraryExA("shell32.dll", 0, 0);
    system_modules[9] = LoadLibraryExA("ole32.dll", 0, 0);
    system_modules[10] = LoadLibraryExA("oleaut32.dll", 0, 0);
    system_modules[11] = LoadLibraryExA("version.dll", 0, 0);
    system_modules[12] = LoadLibraryExA("advapi32.dll", 0, 0);
    system_modules[13] = LoadLibraryExA("gdiplus.dll", 0, 0);
    system_modules[14] = LoadLibraryExA("oleacc.dll", 0, 0);
    system_modules[15] = LoadLibraryExA("imm32.dll", 0, 0);
    system_modules[16] = LoadLibraryExA("winmm.dll", 0, 0);
    system_modules[17] = LoadLibraryExA("comdlg32.dll", 0, 0);
    system_modules[18] = LoadLibraryExA("winspool.drv", 0, 0);
    nt = *(U32 *)(m + 60);
    if (*(U32 *)(m + 0x1D8A26) == 0x667A24 && (U32)m != 0x400000) {
        U32 old, delta = (U32)m - 0x400000;
        U32 rva = *(U32 *)(m + nt + 24 + 96 + 40);
        U32 size = *(U32 *)(m + nt + 24 + 96 + 44);
        U8 *b = m + rva, *end = b + size;
        if (!VirtualProtect(m, *(U32 *)(m + nt + 24 + 56), 0x40, &old))
            die(92);
        while (b < end) {
            U32 page = *(U32 *)b, len = *(U32 *)(b + 4), i;
            if (len < 8)
                die(92);
            for (i = 8; i + 1 < len; i += 2) {
                U16 e = *(U16 *)(b + i);
                if ((e >> 12) == 3)
                    *(U32 *)(m + page + (e & 0xFFF)) += delta;
                else if (e >> 12)
                    die(92);
            }
            b += len;
        }
        log_text("normal PE base relocations applied\n");
    }
    nt = *(U32 *)(m + 60);
    imp = (U32 *)(m + *(U32 *)(m + nt + 128));
    while (imp[0] || imp[1] || imp[2] || imp[3] || imp[4]) {
        char *dll = (char *)(m + imp[3]);
        P lib = 0;
        U32 *names = (U32 *)(m + (imp[0] ? imp[0] : imp[4]));
        U32 *iat = (U32 *)(m + imp[4]);
        U32 old;
        {
            int i = module_index(dll);
            if (i >= 0)
                lib = system_modules[i];
        }
        while (*names) {
            P fp = (P)blocked_import;
            if (lib)
                fp = GetProcAddress(lib, (*names & 0x80000000) ? (char *)(*names & 0xffff) : (char *)(m + *names + 2));
            if (lib && !(*names & 0x80000000)) {
                const char *symbol = (char *)(m + *names + 2);
                if (equal(symbol, "LoadLibraryA"))
                    fp = (P)guarded_load_a;
                else if (equal(symbol, "LoadLibraryW"))
                    fp = (P)guarded_load_w;
                else if (equal(symbol, "LoadLibraryExA"))
                    fp = (P)guarded_load_ex_a;
                else if (equal(symbol, "LoadLibraryExW"))
                    fp = (P)guarded_load_ex_w;
                else if (equal(symbol, "GetProcAddress"))
                    fp = (P)guarded_proc;
                else if (equal(symbol, "CreateFileA"))
                    fp = (P)guarded_file_a;
            }
            if (!fp) {
                log_text("missing system import\n");
                die(81);
            }
            if (!VirtualProtect(iat, 4, 4, &old))
                die(82);
            *iat = (U32)fp;
            VirtualProtect(iat, 4, old, &old);
            names++;
            iat++;
        }
        imp += 5;
    }
    return m;
}

static void init_provider(U8 *m) {
    int(__cdecl * heap_init)(void) = (P)(m + 0x1D525C);
    int(__cdecl * thread_init)(void) = (P)(m + 0x1D1695);
    int(__cdecl * io_init)(void) = (P)(m + 0x1D5017);
    int(__cdecl * c_init)(int) = (P)(m + 0x1C8D44);
    void(__cdecl * cookie_init)(void) = (P)(m + 0x1D8A1D);
    cookie_init();
    log_text("security runtime initialized\n");
    if (!heap_init()) {
        log_text("heap init failed\n");
        die(83);
    }
    log_text("heap initialized\n");
    if (!thread_init()) {
        log_text("thread init failed\n");
        die(84);
    }
    log_text("thread runtime initialized\n");
    if (io_init() < 0) {
        log_text("io init failed\n");
        die(85);
    }
    log_text("file runtime initialized\n");
    if (c_init(1)) {
        log_text("static init failed\n");
        die(93);
    }
    log_text("original static initialization completed\n");
}

void __cdecl mainCRTStartup(void) {
    U8 *m;
    P f;
    U32 n = 0, wrote = 0;
    I32 out_len = 264, status = -1;
    int(__cdecl * length)(const char *);
    void(__cdecl * random)(char *, char *);
    void(__cdecl * auth)(const char *, const char *, const char *, const char *, const U8 *, int, U8 *, I32 *, I32 *);
    char user[8] = {0}, ascii[16] = {0};
    log_handle = GetStdHandle((U32)-12);
    SetUnhandledExceptionFilter((P)unhandled);
    f = CreateFileA("request.bin", 0x80000000, 1, 0, 3, 0, 0);
    if (f == (P)-1) {
        log_text("request absent\n");
        die(86);
    }
    if (!ReadFile(f, request, sizeof(request), &n, 0))
        die(86);
    CloseHandle(f);
    if (n < 40)
        die(86);
    {
        U32 a = *(U16 *)(request + 4), b = *(U16 *)(request + 6);
        if (n != 36 + 2 * (a + b + 2) || !a || !b || ((U16 *)(request + 36))[a] ||
            ((U16 *)(request + 36 + 2 * (a + 1)))[b])
            die(86);
        {
            U32 i;
            static const U16 suffix[] = {'\\', 'r', 'e', 's', 'p', 'o', 'n', 's', 'e', '.', 'b', 'i', 'n', 0};
            catalog_directory = (U16 *)(request + 36 + 2 * (a + 1));
            for (i = 0; i < b; i++)
                response_path[i] = catalog_directory[i];
            for (i = 0; i < 14; i++)
                response_path[b + i] = suffix[i];
        }
        if (!SetCurrentDirectoryW(catalog_directory))
            die(87);
        m = (U8 *)map_provider((U16 *)(request + 36));
    }
    length = (P)(m + 0xB89A0);
    log_text("native response capacity ");
    log_hex(length("Asymetrisch"));
    log_text("\n");
    init_provider(m);
    if (!SetCurrentDirectoryW(catalog_directory))
        die(87);
    random = (P)(m + 0x61800);
    if (request[0] == 'C' && request[1] == 'L' && request[2] == 'P' && request[3] == '1') {
        random(user, ascii);
        log_text("original nonce producer returned\n");
        *(U32 *)response = 0;
        *(U32 *)(response + 4) = 4;
        for (n = 0; n < 4; n++)
            response[8 + n] = (U8)user[n];
        out_len = 4;
    } else if (request[0] == 'C' && request[1] == 'L' && request[2] == 'H' && request[3] == '1') {
        char family[9] = {0}, serial[9] = {0};
        for (n = 0; n < 8; n++) {
            family[n] = (char)request[8 + n];
            serial[n] = (char)request[20 + n];
        }
        for (n = 0; n < 4; n++)
            user[n] = (char)request[16 + n];
        if (!equal(family, "KOMB60") && !equal(family, "KOMBI6"))
            die(87);
        auth = (P)(m + 0x61800 - 0x40);
        auth(family, user, serial, "Asymetrisch", request + 28, 3, response + 8, &out_len, &status);
        log_text("normal provider status ");
        log_hex((U32)status);
        log_text(" length ");
        log_hex(out_len);
        log_text("\n");
        *(I32 *)response = status;
        *(I32 *)(response + 4) = out_len;
        if (status || out_len < 0 || out_len > 264)
            out_len = 0;
    } else
        die(88);
    f = CreateFileW(response_path, 0x40000000, 0, 0, 2, 0, 0);
    if (f == (P)-1)
        die(89);
    if (!WriteFile(f, response, (U32)out_len + 8, &wrote, 0))
        die(89);
    CloseHandle(f);
    die(0);
}
