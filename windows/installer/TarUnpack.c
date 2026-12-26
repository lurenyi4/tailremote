#include "TarUnpack.h"

#define TR_TAR_MAX_PATH_BYTES  4096u
#define TR_TAR_MAX_WIDE_PATH   4096u
#define TR_TAR_MAX_ENTRIES     4096u
#define TR_TAR_MAX_TOTAL_BYTES (256u * 1024u * 1024u)

typedef struct TrTarScratch {
    char paxPath[TR_TAR_MAX_PATH_BYTES + 1u];
    char gnuName[TR_TAR_MAX_PATH_BYTES + 1u];
    char rawPath[TR_TAR_MAX_PATH_BYTES + 1u];
    wchar_t wideBuf[TR_TAR_MAX_WIDE_PATH];
    wchar_t relPath[TR_TAR_MAX_WIDE_PATH];
    wchar_t fullPath[TR_TAR_MAX_WIDE_PATH];
} TrTarScratch;

static void copy_bytes(void *dst, const void *src, size_t len) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (size_t i = 0; i < len; ++i) d[i] = s[i];
}

static size_t wide_len(const wchar_t *s) {
    size_t n = 0;
    while (s[n]) ++n;
    return n;
}

static int wide_cat_checked(wchar_t *dst, size_t cap, const wchar_t *src) {
    size_t d = wide_len(dst);
    size_t i = 0;
    while (src[i]) {
        if (d + 1u >= cap) return 0;
        dst[d++] = src[i++];
    }
    dst[d] = 0;
    return 1;
}

static int parse_tar_num(const uint8_t *field, size_t len, uint64_t *out, int requireDigit) {
    if (len > 0 && (field[0] & 0x80u) != 0) {
        if ((field[0] & 0x40u) != 0) return 0;
        uint64_t v = (uint64_t)(field[0] & 0x7Fu);
        for (size_t i = 1; i < len; ++i) {
            if (v > (UINT64_MAX >> 8)) return 0;
            v = (v << 8) | field[i];
        }
        *out = v;
        return 1;
    }
    uint64_t v = 0;
    size_t i = 0;
    while (i < len && (field[i] == ' ' || field[i] == 0)) ++i;
    int sawDigit = 0;
    for (; i < len; ++i) {
        uint8_t c = field[i];
        if (c == ' ' || c == 0) {
            for (size_t j = i + 1u; j < len; ++j) {
                if (field[j] != ' ' && field[j] != 0) return 0;
            }
            break;
        }
        if (c < '0' || c > '7') return 0;
        sawDigit = 1;
        if (v > (UINT64_MAX >> 3)) return 0;
        v = (v << 3) | (uint64_t)(c - '0');
    }
    if (requireDigit && !sawDigit) return 0;
    *out = v;
    return 1;
}

static int verify_tar_header_checksum(const uint8_t *hdr) {
    uint64_t stored = 0;
    if (!parse_tar_num(hdr + 148, 8, &stored, 1)) return 0;
    uint64_t unsignedSum = 0;
    for (int i = 0; i < 512; ++i) {
        unsignedSum += (i >= 148 && i < 156) ? (uint64_t)' ' : (uint64_t)hdr[i];
    }
    return stored == unsignedSum;
}

static int is_reserved_dos_name(const wchar_t *seg, int len) {
    int baseLen = len;
    for (int i = 0; i < len; ++i) {
        if (seg[i] == L'.') {
            baseLen = i;
            break;
        }
    }
    while (baseLen > 0 && seg[baseLen - 1] == L' ') --baseLen;
    if (baseLen < 3 || baseLen > 4) return 0;
    wchar_t up[4];
    for (int i = 0; i < baseLen; ++i) {
        wchar_t c = seg[i];
        up[i] = (c >= L'a' && c <= L'z') ? (wchar_t)(c - L'a' + L'A') : c;
    }
    if (baseLen == 3) {
        if ((up[0] == L'C' && up[1] == L'O' && up[2] == L'N') ||
            (up[0] == L'P' && up[1] == L'R' && up[2] == L'N') ||
            (up[0] == L'A' && up[1] == L'U' && up[2] == L'X') ||
            (up[0] == L'N' && up[1] == L'U' && up[2] == L'L')) {
            return 1;
        }
    } else if (baseLen == 4 && up[3] >= L'0' && up[3] <= L'9') {
        if ((up[0] == L'C' && up[1] == L'O' && up[2] == L'M') ||
            (up[0] == L'L' && up[1] == L'P' && up[2] == L'T')) {
            return 1;
        }
    }
    return 0;
}

static int sanitize_rel_utf8(const char *raw, size_t rawLen, wchar_t *wideBuf, size_t wideCap,
                             wchar_t *out, size_t outCap) {
    if (!raw || rawLen == 0 || rawLen > TR_TAR_MAX_PATH_BYTES) return 0;
    if (raw[0] == '/' || raw[0] == '\\') return 0;
    for (size_t k = 0; k < rawLen; ++k) {
        if (raw[k] == 0) return 0;
    }
    int wn = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, raw, (int)rawLen,
                                 wideBuf, (int)(wideCap - 1u));
    if (wn <= 0 || (size_t)wn >= wideCap - 1u) return 0;
    wideBuf[wn] = 0;

    size_t dst = 0;
    int i = 0;
    while (i < wn) {
        while (i < wn && (wideBuf[i] == L'/' || wideBuf[i] == L'\\')) ++i;
        if (i >= wn) break;
        int start = i;
        while (i < wn && wideBuf[i] != L'/' && wideBuf[i] != L'\\') {
            wchar_t c = wideBuf[i];
            if (c == 0 || c < 0x20 || c == 0x7F || c == L':' || c == L'<' || c == L'>' ||
                c == L'"' || c == L'|' || c == L'?' || c == L'*') {
                return 0;
            }
            ++i;
        }
        int segLen = i - start;
        if (segLen == 1 && wideBuf[start] == L'.') continue;
        if (segLen == 2 && wideBuf[start] == L'.' && wideBuf[start + 1] == L'.') return 0;
        if (wideBuf[start + segLen - 1] == L'.' || wideBuf[start + segLen - 1] == L' ') return 0;
        if (is_reserved_dos_name(wideBuf + start, segLen)) return 0;
        if (dst > 0) {
            if (dst + 1u >= outCap) return 0;
            out[dst++] = L'\\';
        }
        if (dst + (size_t)segLen >= outCap) return 0;
        for (int k = 0; k < segLen; ++k) out[dst++] = wideBuf[start + k];
    }
    out[dst] = 0;
    return dst > 0 ? 1 : 0;
}

static int verify_real_dir_no_reparse(const wchar_t *path, DWORD *winErrOut) {
    HANDLE h = CreateFileW(path, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        if (winErrOut) *winErrOut = GetLastError();
        return 0;
    }
    BY_HANDLE_FILE_INFORMATION info;
    info.dwFileAttributes = 0;
    BOOL got = GetFileInformationByHandle(h, &info);
    DWORD err = got ? 0 : GetLastError();
    CloseHandle(h);
    if (!got ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        if (winErrOut) *winErrOut = err ? err : ERROR_ACCESS_DENIED;
        return 0;
    }
    return 1;
}

static int verify_stage_and_ancestors_no_reparse(const wchar_t *stageDir, wchar_t *buf, size_t cap,
                                                 DWORD *winErrOut) {
    size_t len = wide_len(stageDir);
    if (len == 0 || len >= cap) {
        if (winErrOut) *winErrOut = ERROR_INVALID_PARAMETER;
        return 0;
    }
    for (size_t i = 0; i <= len; ++i) buf[i] = stageDir[i];

    size_t minLen = 0;
    if (len >= 3 &&
        ((buf[0] >= L'A' && buf[0] <= L'Z') || (buf[0] >= L'a' && buf[0] <= L'z')) &&
        buf[1] == L':' && (buf[2] == L'\\' || buf[2] == L'/')) {
        minLen = 3;
    } else if (len >= 2 && (buf[0] == L'\\' || buf[0] == L'/') && (buf[1] == L'\\' || buf[1] == L'/')) {
        /* Reject UNC or device paths for tar extraction staging */
        if (winErrOut) *winErrOut = ERROR_ACCESS_DENIED;
        return 0;
    }

    while (len > minLen && (buf[len - 1u] == L'\\' || buf[len - 1u] == L'/')) {
        buf[--len] = 0;
    }
    if (!verify_real_dir_no_reparse(buf, winErrOut)) return 0;

    while (len > minLen) {
        size_t pos = len;
        while (pos > minLen && buf[pos - 1u] != L'\\' && buf[pos - 1u] != L'/') --pos;
        while (pos > minLen && (buf[pos - 1u] == L'\\' || buf[pos - 1u] == L'/')) --pos;
        if (pos <= minLen) break;
        buf[pos] = 0;
        len = pos;
        if (!verify_real_dir_no_reparse(buf, winErrOut)) return 0;
    }
    return 1;
}

static int ensure_dir_single(const wchar_t *path, DWORD *winErrOut) {
    if (CreateDirectoryW(path, NULL)) {
        return verify_real_dir_no_reparse(path, winErrOut);
    }
    DWORD err = GetLastError();
    if (err == ERROR_ALREADY_EXISTS) {
        return verify_real_dir_no_reparse(path, winErrOut);
    }
    if (winErrOut) *winErrOut = err;
    return 0;
}

static int ensure_parent_dirs(wchar_t *path, size_t startOffset, DWORD *winErrOut) {
    for (wchar_t *p = path + startOffset; *p; ++p) {
        if (*p == L'\\' || *p == L'/') {
            if (p > path && *(p - 1) == L':') continue;
            wchar_t saved = *p;
            *p = 0;
            int ok = ensure_dir_single(path, winErrOut);
            *p = saved;
            if (!ok) return 0;
        }
    }
    return 1;
}

int TrTarExtractStrict(const uint8_t *data, size_t size, const wchar_t *stageDir, DWORD *winErrOut) {
    if (winErrOut) *winErrOut = 0;
    if (!data || size < 512u || !stageDir || !stageDir[0]) return 0;

    HANDLE heap = GetProcessHeap();
    TrTarScratch *sc = (TrTarScratch *)HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(TrTarScratch));
    if (!sc) {
        if (winErrOut) *winErrOut = ERROR_OUTOFMEMORY;
        return 0;
    }

    if (!verify_stage_and_ancestors_no_reparse(stageDir, sc->fullPath, TR_TAR_MAX_WIDE_PATH, winErrOut)) {
        HeapFree(heap, 0, sc);
        return 0;
    }

    size_t stageLen = wide_len(stageDir);
    int stageHasSlash = (stageLen > 0 && (stageDir[stageLen - 1] == L'\\' || stageDir[stageLen - 1] == L'/'));
    size_t relStartOffset = stageLen + (stageHasSlash ? 0u : 1u);

    size_t off = 0;
    size_t paxPathLen = 0;
    int hasPaxSize = 0;
    uint64_t paxSize = 0;
    size_t gnuNameLen = 0;
    size_t entryCount = 0;
    size_t extractedFiles = 0;
    uint64_t totalExtractedBytes = 0;
    int ok = 1;

    while (off + 512u <= size) {
        const uint8_t *hdr = data + off;
        int allZero = 1;
        for (int i = 0; i < 512; ++i) {
            if (hdr[i] != 0) {
                allZero = 0;
                break;
            }
        }
        if (allZero) break;

        if (++entryCount > TR_TAR_MAX_ENTRIES) {
            ok = 0;
            break;
        }

        if (!verify_tar_header_checksum(hdr)) {
            ok = 0;
            break;
        }

        uint64_t entryLen = 0;
        if (!parse_tar_num(hdr + 124, 12, &entryLen, 0) || entryLen > UINT64_MAX - 511u) {
            ok = 0;
            break;
        }
        char type = (char)hdr[156];
        size_t dataOff = off + 512u;
        uint64_t padded = (entryLen + 511u) & ~(uint64_t)511u;
        if (entryLen > size || dataOff > size - (size_t)entryLen || padded > size - dataOff) {
            ok = 0;
            break;
        }
        size_t nextOff = dataOff + (size_t)padded;

        if (type == 'L') {
            if (gnuNameLen > 0) {
                ok = 0;
                break;
            }
            size_t n = (size_t)entryLen;
            while (n > 0 && data[dataOff + n - 1u] == 0) --n;
            if (n == 0 || n > TR_TAR_MAX_PATH_BYTES) {
                ok = 0;
                break;
            }
            copy_bytes(sc->gnuName, data + dataOff, n);
            sc->gnuName[n] = 0;
            gnuNameLen = n;
            off = nextOff;
            continue;
        }
        if (type == 'x') {
            if (paxPathLen > 0 || hasPaxSize) {
                ok = 0;
                break;
            }
            size_t p = 0;
            while (p < (size_t)entryLen) {
                uint64_t recLen = 0;
                size_t numStart = p;
                size_t rem = (size_t)entryLen - numStart;
                while (p < (size_t)entryLen && data[dataOff + p] >= '0' && data[dataOff + p] <= '9') {
                    uint64_t d = (uint64_t)(data[dataOff + p] - '0');
                    if (recLen > (rem - d) / 10u) {
                        ok = 0;
                        break;
                    }
                    recLen = recLen * 10u + d;
                    ++p;
                }
                if (!ok || p == numStart || p >= (size_t)entryLen || data[dataOff + p] != ' ' ||
                    recLen < (uint64_t)(p - numStart) + 2u || recLen > (uint64_t)rem ||
                    data[dataOff + numStart + (size_t)recLen - 1u] != '\n') {
                    ok = 0;
                    break;
                }
                ++p;
                size_t kvEnd = numStart + (size_t)recLen - 1u;
                size_t eq = p;
                while (eq < kvEnd && data[dataOff + eq] != '=') ++eq;
                if (eq < kvEnd) {
                    size_t klen = eq - p;
                    size_t vlen = kvEnd - (eq + 1u);
                    const char *k = (const char *)(data + dataOff + p);
                    const char *v = (const char *)(data + dataOff + eq + 1u);
                    if (klen == 4u && k[0] == 'p' && k[1] == 'a' && k[2] == 't' && k[3] == 'h') {
                        if (paxPathLen > 0 || vlen == 0 || vlen > TR_TAR_MAX_PATH_BYTES) {
                            ok = 0;
                            break;
                        }
                        for (size_t j = 0; j < vlen; ++j) {
                            if (v[j] == 0) {
                                ok = 0;
                                break;
                            }
                        }
                        if (!ok) break;
                        copy_bytes(sc->paxPath, v, vlen);
                        sc->paxPath[vlen] = 0;
                        paxPathLen = vlen;
                    } else if (klen == 4u && k[0] == 's' && k[1] == 'i' && k[2] == 'z' && k[3] == 'e') {
                        if (hasPaxSize || vlen == 0) {
                            ok = 0;
                            break;
                        }
                        uint64_t sz = 0;
                        for (size_t j = 0; j < vlen; ++j) {
                            if (v[j] < '0' || v[j] > '9') {
                                ok = 0;
                                break;
                            }
                            uint64_t d = (uint64_t)(v[j] - '0');
                            if (sz > (UINT64_MAX - d) / 10u) {
                                ok = 0;
                                break;
                            }
                            sz = sz * 10u + d;
                        }
                        if (!ok) break;
                        paxSize = sz;
                        hasPaxSize = 1;
                    }
                }
                p = numStart + (size_t)recLen;
            }
            if (!ok) break;
            off = nextOff;
            continue;
        }
        if (type != '0' && type != 0 && type != '5') {
            ok = 0;
            break;
        }

        if (hasPaxSize) {
            entryLen = paxSize;
            if (entryLen > UINT64_MAX - 511u) {
                ok = 0;
                break;
            }
            padded = (entryLen + 511u) & ~(uint64_t)511u;
            if (entryLen > size || dataOff > size - (size_t)entryLen || padded > size - dataOff) {
                ok = 0;
                break;
            }
            nextOff = dataOff + (size_t)padded;
        }

        if (type == '5' && entryLen != 0) {
            ok = 0;
            break;
        }
        if (entryLen > TR_TAR_MAX_TOTAL_BYTES - totalExtractedBytes) {
            ok = 0;
            break;
        }
        totalExtractedBytes += entryLen;

        size_t rawLen = 0;
        if (paxPathLen > 0) {
            copy_bytes(sc->rawPath, sc->paxPath, paxPathLen);
            rawLen = paxPathLen;
        } else if (gnuNameLen > 0) {
            copy_bytes(sc->rawPath, sc->gnuName, gnuNameLen);
            rawLen = gnuNameLen;
        } else {
            size_t prefLen = 0;
            while (prefLen < 155u && hdr[345u + prefLen] != 0) ++prefLen;
            size_t nameLen = 0;
            while (nameLen < 100u && hdr[nameLen] != 0) ++nameLen;
            if (prefLen > 0) {
                if (prefLen + 1u + nameLen > TR_TAR_MAX_PATH_BYTES) {
                    ok = 0;
                    break;
                }
                copy_bytes(sc->rawPath, hdr + 345u, prefLen);
                sc->rawPath[prefLen] = '/';
                copy_bytes(sc->rawPath + prefLen + 1u, hdr, nameLen);
                rawLen = prefLen + 1u + nameLen;
            } else {
                copy_bytes(sc->rawPath, hdr, nameLen);
                rawLen = nameLen;
            }
        }
        paxPathLen = 0;
        hasPaxSize = 0;
        gnuNameLen = 0;

        if (!sanitize_rel_utf8(sc->rawPath, rawLen, sc->wideBuf, TR_TAR_MAX_WIDE_PATH,
                               sc->relPath, TR_TAR_MAX_WIDE_PATH)) {
            ok = 0;
            break;
        }

        sc->fullPath[0] = 0;
        if (!wide_cat_checked(sc->fullPath, TR_TAR_MAX_WIDE_PATH, stageDir) ||
            (!stageHasSlash && !wide_cat_checked(sc->fullPath, TR_TAR_MAX_WIDE_PATH, L"\\")) ||
            !wide_cat_checked(sc->fullPath, TR_TAR_MAX_WIDE_PATH, sc->relPath)) {
            ok = 0;
            break;
        }

        if (type == '5') {
            if (!ensure_parent_dirs(sc->fullPath, relStartOffset, winErrOut) ||
                !ensure_dir_single(sc->fullPath, winErrOut)) {
                ok = 0;
                break;
            }
        } else {
            if (!ensure_parent_dirs(sc->fullPath, relStartOffset, winErrOut)) {
                ok = 0;
                break;
            }
            /* CREATE_NEW + FILE_FLAG_OPEN_REPARSE_POINT prevents overwriting pre-planted files or following symlinks. */
            HANDLE f = CreateFileW(sc->fullPath, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                                   FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
            if (f == INVALID_HANDLE_VALUE) {
                if (winErrOut) *winErrOut = GetLastError();
                ok = 0;
                break;
            }
            BY_HANDLE_FILE_INFORMATION fInfo;
            fInfo.dwFileAttributes = 0;
            if (!GetFileInformationByHandle(f, &fInfo) ||
                (fInfo.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
                CloseHandle(f);
                DeleteFileW(sc->fullPath);
                if (winErrOut) *winErrOut = ERROR_ACCESS_DENIED;
                ok = 0;
                break;
            }
            size_t writtenTotal = 0;
            while (writtenTotal < (size_t)entryLen) {
                size_t rem = (size_t)entryLen - writtenTotal;
                DWORD chunk = rem > (1024u * 1024u) ? (1024u * 1024u) : (DWORD)rem;
                DWORD written = 0;
                if (!WriteFile(f, data + dataOff + writtenTotal, chunk, &written, NULL) || written != chunk) {
                    DWORD writeErr = GetLastError();
                    CloseHandle(f);
                    DeleteFileW(sc->fullPath);
                    if (winErrOut) *winErrOut = writeErr ? writeErr : ERROR_WRITE_FAULT;
                    ok = 0;
                    break;
                }
                writtenTotal += written;
            }
            if (!ok) break;
            CloseHandle(f);
            ++extractedFiles;
        }
        off = nextOff;
    }

    if (ok && (paxPathLen > 0 || hasPaxSize || gnuNameLen > 0 || extractedFiles == 0)) {
        ok = 0;
    }

    HeapFree(heap, 0, sc);
    return ok;
}
