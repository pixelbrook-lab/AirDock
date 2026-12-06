#include <windows.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void* (__cdecl *NameFn)(const char*);
typedef void* (__cdecl *Msg2)(void*, void*);
typedef void* (__cdecl *Msg3)(void*, void*, void*);
typedef int (__cdecl *StartFn)(int64_t, const void*, uint32_t, void**, uint32_t*, uint32_t*);
typedef int (__cdecl *EndFn)(uint32_t, const void*, uint32_t, const void*, uint32_t);
typedef int (__cdecl *DestroyFn)(uint32_t);
typedef void (__cdecl *DisposeFn)(void*);
typedef int (__cdecl *SyncFn)(int64_t, const void*, uint32_t, void**, uint32_t*, void**, uint32_t*);

static NameFn cls, sel;
static Msg2 m2;
static Msg3 m3;

static void* ns(const char* s) {
    return m3(cls("NSString"), sel("stringWithUTF8String:"), (void*)s);
}

static const char* utf(void* x) {
    return x ? (const char*)m2(x, sel("UTF8String")) : NULL;
}

static char* enc(const void* p, DWORD n) {
    DWORD k = 0;
    if (!p || !n) return _strdup("");
    if (!CryptBinaryToStringA(p, n, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, NULL, &k)) return NULL;
    char* b = (char*)malloc(k);
    if (!b) return NULL;
    if (!CryptBinaryToStringA(p, n, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, b, &k)) {
        free(b);
        return NULL;
    }
    return b;
}

static void* dec(const char* s, DWORD* n) {
    *n = 0;
    if (!s || !CryptStringToBinaryA(s, 0, CRYPT_STRING_BASE64, NULL, n, NULL, NULL) || *n > 131072) {
        return NULL;
    }
    void* b = malloc(*n);
    if (!b) return NULL;
    if (!CryptStringToBinaryA(s, 0, CRYPT_STRING_BASE64, (BYTE*)b, n, NULL, NULL)) {
        free(b);
        return NULL;
    }
    return b;
}

int main(int argc, char** argv) {
    int minimal = argc > 1 && !strcmp(argv[1], "--minimal");
    setvbuf(stdout, NULL, _IONBF, 0);
    SetDllDirectoryA("C:/Program Files/Common Files/Apple/Apple Application Support");
    SetCurrentDirectoryA("C:/Program Files/Common Files/Apple/Internet Services");
    fprintf(stderr, "ADI_PHASE_LIBRARIES_BEGIN\n");
    fflush(stderr);

    HMODULE o = LoadLibraryA("C:/Program Files/Common Files/Apple/Apple Application Support/objc.dll");
    HMODULE f = LoadLibraryA("C:/Program Files/Common Files/Apple/Apple Application Support/Foundation.dll");
    HMODULE a = LoadLibraryA("C:/Program Files/Common Files/Apple/Internet Services/AOSKit.dll");
    HMODULE ic = minimal ? NULL : LoadLibraryA("C:/Program Files/Common Files/Apple/Internet Services/iCloud_main.dll");
    if (!o || !f || !a || (!minimal && !ic)) {
        printf("ERR\tLOAD\t%lu\n", GetLastError());
        return 2;
    }
    fprintf(stderr, "ADI_PHASE_LIBRARIES_READY\n");
    fflush(stderr);

    cls = (NameFn)GetProcAddress(o, "objc_getClass");
    sel = (NameFn)GetProcAddress(o, "sel_registerName");
    m2 = (Msg2)GetProcAddress(o, "objc_msgSend");
    m3 = (Msg3)m2;

    void* pool = m2(m2(cls("NSAutoreleasePool"), sel("alloc")), sel("init"));
    fprintf(stderr, "ADI_PHASE_OTP_INITIALIZATION\n");
    fflush(stderr);

    void* ds = ns("-2");
    m3(cls("AOSUtilities"), sel("retrieveOTPHeadersForDSID:"), ds);
    fprintf(stderr, "ADI_PHASE_PROTOCOL_READY\n");
    fflush(stderr);

    /* AOSKit 7.21.0.23 outer adapter entry offsets */
    StartFn start = (StartFn)((uintptr_t)a + 0x1ae50);
    EndFn end = (EndFn)((uintptr_t)a + 0x1a310);
    DestroyFn destroy = (DestroyFn)((uintptr_t)a + 0x1a220);
    DisposeFn dispose = (DisposeFn)((uintptr_t)a + 0x18880);
    SyncFn sync = (SyncFn)((uintptr_t)a + 0x19490);

    uintptr_t ref = ic ? (uintptr_t)GetProcAddress(ic, "PL_FreeArenaPool") : 0;
    if (!minimal && !ref) {
        puts("ERR\tREFERENCE");
        return 3;
    }
    typedef void* (__cdecl *GetObj)(void);
    GetObj getid = (GetObj)(ref + (0x23d8b0 - 0x1aa2a0));
    GetObj getlu = (GetObj)(ref + (0x23db30 - 0x1aa2a0));

    uint32_t session = 0;
    int active = 0;
    char line[262144];
    puts("READY");

    while (fgets(line, sizeof(line), stdin)) {
        fprintf(stderr, "ADI_COMMAND_%c_LENGTH_%u\n", line[0], (unsigned)strlen(line));
        fflush(stderr);
        line[strcspn(line, "\r\n")] = 0;
        char* cmd = strtok(line, " \t");
        if (!cmd) continue;

        if (!strcmp(cmd, "I")) {
            if (minimal) {
                puts("ERR\tIDENTITY_CACHE_REQUIRED");
                continue;
            }
            const char* i = utf(getid());
            const char* l = utf(getlu());
            char* bi = enc(i, i ? (DWORD)strlen(i) : 0);
            char* bl = enc(l, l ? (DWORD)strlen(l) : 0);
            printf("I\t%s\t%s\n", bi ? bi : "", bl ? bl : "");
            free(bi);
            free(bl);
        } else if (!strcmp(cmd, "S")) {
            char* s = strtok(NULL, " \t");
            DWORD n = 0;
            void* spim = dec(s, &n);
            void* cpim = NULL;
            uint32_t cn = 0;
            int r = spim ? start(-2, spim, n, &cpim, &cn, &session) : -1;
            active = (r == 0);
            char* b = (r == 0 && cpim && cn <= 1048576) ? enc(cpim, cn) : _strdup("");
            printf("S\t%d\t%s\n", r, b ? b : "");
            free(b);
            free(spim);
            if (r == 0 && cpim) dispose(cpim);
        } else if (!strcmp(cmd, "E")) {
            char* ps = strtok(NULL, " \t");
            char* ts = strtok(NULL, " \t");
            DWORD pn = 0, tn = 0;
            void* p = dec(ps, &pn);
            void* t = dec(ts, &tn);
            int r = (active && p && t) ? end(session, p, pn, t, tn) : -1;
            printf("E\t%d\n", r);
            free(p);
            free(t);
            if (active) {
                destroy(session);
                active = 0;
            }
        } else if (!strcmp(cmd, "O")) {
            void* h = m3(cls("AOSUtilities"), sel("retrieveOTPHeadersForDSID:"), ds);
            const char* mid = utf(m3(h, sel("objectForKey:"), ns("X-Apple-MD-M")));
            const char* otp = utf(m3(h, sel("objectForKey:"), ns("X-Apple-MD")));
            char* bm = enc(mid, mid ? (DWORD)strlen(mid) : 0);
            char* bo = enc(otp, otp ? (DWORD)strlen(otp) : 0);
            printf("O\t%s\t%s\n", bm ? bm : "", bo ? bo : "");
            free(bm);
            free(bo);
        } else if (!strcmp(cmd, "R")) {
            char* s = strtok(NULL, " \t");
            DWORD n = 0;
            void* sim = dec(s, &n);
            void* mid = NULL;
            void* srm = NULL;
            uint32_t mn = 0, sn = 0;
            int r = sim ? sync(-2, sim, n, &mid, &mn, &srm, &sn) : -1;
            char* bm = (r == 0 && mid && mn <= 1048576) ? enc(mid, mn) : _strdup("");
            char* bs = (r == 0 && srm && sn <= 1048576) ? enc(srm, sn) : _strdup("");
            printf("R\t%d\t%s\t%s\n", r, bm ? bm : "", bs ? bs : "");
            free(bm);
            free(bs);
            free(sim);
            if (r == 0) {
                if (mid) dispose(mid);
                if (srm) dispose(srm);
            }
        } else if (!strcmp(cmd, "Q")) {
            break;
        }
    }

    if (active) destroy(session);
    m2(pool, sel("release"));
    return 0;
}
