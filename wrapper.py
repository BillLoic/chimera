#!/usr/bin/env python3
import os
import sys
import zlib
import ctypes
import shutil
import struct
import random
import argparse

CHUNK_SIZE = 4096
PLUGINS_DIR = "plugins"
DIST_DIR = "dist"


def resolve_plugin_path(plugin_name: str) -> str:
    ext = ".dll" if sys.platform == "win32" else ".so"
    candidates = [
        os.path.join(PLUGINS_DIR, plugin_name),
        os.path.join(PLUGINS_DIR, plugin_name + ext),
        os.path.join(PLUGINS_DIR, f"lib{plugin_name}{ext}"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            return os.path.abspath(path)
    raise FileNotFoundError(
        f"在 {PLUGINS_DIR}/ 下找不到預編譯外掛 '{plugin_name}'（嘗試路徑: {candidates}）"
    )


def invoke_precompiled_encryptor(
    plugin_path: str, plain_data: bytes, key_bytes: bytes
) -> bytes:
    lib = ctypes.CDLL(plugin_path)
    FREE_FUNC_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p)

    lib.cipher_encrypt.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)),
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.POINTER(FREE_FUNC_TYPE),
    ]
    lib.cipher_encrypt.restype = ctypes.c_int

    in_arr = (ctypes.c_uint8 * len(plain_data)).from_buffer_copy(plain_data)
    key_arr = (ctypes.c_uint8 * len(key_bytes)).from_buffer_copy(key_bytes)

    out_ptr = ctypes.POINTER(ctypes.c_uint8)()
    out_len = ctypes.c_size_t(0)
    free_fn = FREE_FUNC_TYPE()

    rc = lib.cipher_encrypt(
        in_arr,
        len(plain_data),
        key_arr,
        len(key_bytes),
        ctypes.byref(out_ptr),
        ctypes.byref(out_len),
        ctypes.byref(free_fn),
    )
    if rc != 0:
        raise RuntimeError(f"預編譯加密外掛執行失敗，回傳碼: {rc}")

    encrypted = bytes(ctypes.string_at(out_ptr, out_len.value))
    if free_fn:
        free_fn(out_ptr)
    return encrypted


def obfuscate_chunk(chunk: bytes, chunk_idx: int, master_mask_seed: int) -> bytes:
    state = (master_mask_seed ^ ((chunk_idx + 1) * 0x9E3779B1)) & 0xFFFFFFFF
    if state == 0:
        state = 0x13579BDF

    out = bytearray(len(chunk))
    for i, b in enumerate(chunk):
        state ^= (state << 13) & 0xFFFFFFFF
        state ^= (state >> 17) & 0xFFFFFFFF
        state ^= (state << 5) & 0xFFFFFFFF
        mask_byte = ((state >> 24) ^ (state >> 16) ^ (i & 0xFF)) & 0xFF
        val = b ^ mask_byte
        out[i] = ((val << 3) | (val >> 5)) & 0xFF
    return bytes(out)


def format_c_byte_array(name: str, data: bytes) -> str:
    lines = [f"static const uint8_t {name}[{len(data)}] = {{"]
    for i in range(0, len(data), 16):
        row = ", ".join(f"0x{b:02X}" for b in data[i : i + 16])
        lines.append(f"    {row},")
    lines.append("};")
    return "\n".join(lines)


def generate_payload_source(
    encrypted_data: bytes,
    original_filename: str,
    decrypt_symbol: str,
    env_var_name: str,
    out_c_path: str,
) -> None:
    master_mask_seed = struct.unpack("<I", os.urandom(4))[0] or 0xCAFEBABE

    raw_chunks = [
        encrypted_data[i : i + CHUNK_SIZE]
        for i in range(0, len(encrypted_data), CHUNK_SIZE)
    ]
    num_chunks = len(raw_chunks)

    obfuscated_chunks = [
        obfuscate_chunk(c, idx, master_mask_seed) for idx, c in enumerate(raw_chunks)
    ]

    physical_order = list(range(num_chunks))
    rng = random.SystemRandom(os.urandom(16))
    rng.shuffle(physical_order)

    chunk_defs = []
    for phys_idx in physical_order:
        arr_name = f"BLK_{phys_idx:05d}"
        chunk_defs.append(format_c_byte_array(arr_name, obfuscated_chunks[phys_idx]))

    table_entries = []
    for logical_idx in range(num_chunks):
        table_entries.append(
            f"    {{ BLK_{logical_idx:05d}, {len(obfuscated_chunks[logical_idx])}ULL }},"
        )

    c_code = f"""/* Auto-generated LD_PRELOAD Payload (Pure C11) */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
  #include <windows.h>
  #include <psapi.h>
  #define EXPORT_API __declspec(dllexport)
#else
  #define _GNU_SOURCE
  #include <dlfcn.h>
  #define EXPORT_API __attribute__((visibility("default")))
#endif

typedef struct {{
    const uint8_t *data;
    size_t len;
}} ChunkSlice;

/* 1. 亂序排列且經過位元遮罩混淆的資料區塊 */
{chr(10).join(chunk_defs)}

/* 2. 邏輯重組索引表 */
static const ChunkSlice OBFUSCATED_TABLE[{num_chunks}] = {{
{chr(10).join(table_entries)}
}};

static const size_t TOTAL_CHUNKS = {num_chunks}ULL;
static const size_t TOTAL_ENCRYPTED_SIZE = {len(encrypted_data)}ULL;
static const uint32_t RUNTIME_MASK_SEED = 0x{master_mask_seed:08X}u;
static const char *TARGET_FILENAME = "{os.path.basename(original_filename)}";
static const char *DECRYPT_SYMBOL_NAME = "{decrypt_symbol}";
static const char *KEY_PATH_ENV_VAR = "{env_var_name}";

typedef int (*CipherDecryptFn)(
    const ChunkSlice *chunks,
    size_t num_chunks,
    const uint8_t *key_buf,
    size_t key_len,
    uint8_t *out_plain_buf,
    size_t *out_plain_len
);

static void secure_zero(void *ptr, size_t len) {{
    if (!ptr || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
}}

static void deobfuscate_chunk(const uint8_t *src, uint8_t *dst, size_t len, size_t chunk_idx) {{
    uint32_t state = RUNTIME_MASK_SEED ^ ((uint32_t)(chunk_idx + 1) * 0x9E3779B1u);
    if (state == 0) state = 0x13579BDFu;

    for (size_t i = 0; i < len; ++i) {{
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        uint8_t mask_byte = (uint8_t)((state >> 24) ^ (state >> 16) ^ (i & 0xFF));
        uint8_t val = (uint8_t)((src[i] >> 3) | (src[i] << 5));
        dst[i] = val ^ mask_byte;
    }}
}}

/* 核心解密與落盤邏輯 */
EXPORT_API int extract_with_key(const uint8_t *key_buf, size_t key_len) {{
    if (!key_buf || key_len == 0) {{
        return -10;
    }}

    CipherDecryptFn decrypt_fn = NULL;

#ifdef _WIN32
    HMODULE hMods[1024];
    DWORD cbNeeded;
    HANDLE hProcess = GetCurrentProcess();
    if (EnumProcessModules(hProcess, hMods, sizeof(hMods), &cbNeeded)) {{
        size_t count = cbNeeded / sizeof(HMODULE);
        for (size_t i = 0; i < count; i++) {{
            FARPROC proc = GetProcAddress(hMods[i], DECRYPT_SYMBOL_NAME);
            if (proc) {{
                decrypt_fn = (CipherDecryptFn)(void *)proc;
                break;
            }}
        }}
    }}
#else
    union {{
        void *obj;
        CipherDecryptFn fn;
    }} sym_cast;
    sym_cast.obj = dlsym(RTLD_DEFAULT, DECRYPT_SYMBOL_NAME);
    decrypt_fn = sym_cast.fn;
#endif

    if (!decrypt_fn) {{
        return -2; /* 同 PID 內未偵測到解密符號 */
    }}

    uint8_t *transient_cipher = (uint8_t *)malloc(TOTAL_ENCRYPTED_SIZE);
    ChunkSlice *live_chunks = (ChunkSlice *)malloc(sizeof(ChunkSlice) * TOTAL_CHUNKS);
    uint8_t *plain_buf = (uint8_t *)malloc(TOTAL_ENCRYPTED_SIZE);

    if (!transient_cipher || !live_chunks || !plain_buf) {{
        free(transient_cipher);
        free(live_chunks);
        free(plain_buf);
        return -3;
    }}

    size_t offset = 0;
    for (size_t i = 0; i < TOTAL_CHUNKS; ++i) {{
        size_t clen = OBFUSCATED_TABLE[i].len;
        deobfuscate_chunk(OBFUSCATED_TABLE[i].data, transient_cipher + offset, clen, i);
        live_chunks[i].data = transient_cipher + offset;
        live_chunks[i].len = clen;
        offset += clen;
    }}

    size_t plain_len = 0;
    int rc = decrypt_fn(
        live_chunks,
        TOTAL_CHUNKS,
        key_buf,
        key_len,
        plain_buf,
        &plain_len
    );

    secure_zero(transient_cipher, TOTAL_ENCRYPTED_SIZE);
    free(transient_cipher);
    free(live_chunks);

    if (rc != 0) {{
        secure_zero(plain_buf, TOTAL_ENCRYPTED_SIZE);
        free(plain_buf);
        return -4;
    }}

    FILE *fp = fopen(TARGET_FILENAME, "wb");
    if (!fp) {{
        secure_zero(plain_buf, TOTAL_ENCRYPTED_SIZE);
        free(plain_buf);
        return -5;
    }}

    size_t written = fwrite(plain_buf, 1, plain_len, fp);
    fclose(fp);

    secure_zero(plain_buf, TOTAL_ENCRYPTED_SIZE);
    free(plain_buf);

    return (written == plain_len) ? 0 : -6;
}}

/* 從協調好的環境變數讀取金鑰檔案並執行提取 */
EXPORT_API int extract_from_env(void) {{
    const char *key_path = getenv(KEY_PATH_ENV_VAR);
    if (!key_path || key_path[0] == '\\0') {{
        return -11; /* 未設定指定的金鑰環境變數 */
    }}

    FILE *kf = fopen(key_path, "rb");
    if (!kf) {{
        return -12; /* 無法開啟環境變數指向的金鑰檔案 */
    }}

    if (fseek(kf, 0, SEEK_END) != 0) {{
        fclose(kf);
        return -13;
    }}
    long ksize = ftell(kf);
    if (ksize <= 0 || ksize > 1048576L) {{ /* 限制最大 1MB 防止異常路徑 */
        fclose(kf);
        return -14;
    }}
    rewind(kf);

    uint8_t *key_buf = (uint8_t *)malloc((size_t)ksize);
    if (!key_buf) {{
        fclose(kf);
        return -3;
    }}

    size_t read_len = fread(key_buf, 1, (size_t)ksize, kf);
    fclose(kf);

    if (read_len != (size_t)ksize) {{
        secure_zero(key_buf, (size_t)ksize);
        free(key_buf);
        return -15;
    }}

    int rc = extract_with_key(key_buf, read_len);
    secure_zero(key_buf, (size_t)ksize);
    free(key_buf);
    return rc;
}}

/*
 * [LD_PRELOAD / DLL Injection 自動觸發入口]
 * 當動態連結器將此模組與 decryptor 同時載入進程時自動執行。
 * 若環境變數未設定（例如收件人想自己寫程式手動呼叫 extract_with_key），則安靜跳過。
 */
#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {{
    (void)hinstDLL;
    (void)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {{
        const char *env_val = getenv(KEY_PATH_ENV_VAR);
        if (env_val && env_val[0] != '\\0') {{
            int rc = extract_from_env();
            if (rc != 0) {{
                fprintf(stderr, "[pidlock] 提取失敗，錯誤碼: %d\\n", rc);
            }} else {{
                fprintf(stderr, "[pidlock] 已透過環境變數 %s 成功還原 %s\\n",
                        KEY_PATH_ENV_VAR, TARGET_FILENAME);
            }}
        }}
    }}
    return TRUE;
}}
#else
__attribute__((constructor))
static void on_preload_init(void) {{
    const char *env_val = getenv(KEY_PATH_ENV_VAR);
    if (env_val && env_val[0] != '\\0') {{
        int rc = extract_from_env();
        if (rc != 0) {{
            fprintf(stderr, "[pidlock] LD_PRELOAD 提取失敗，錯誤碼: %d\\n", rc);
        }} else {{
            fprintf(stderr, "[pidlock] 已透過 %s 成功還原 %s 至當前工作目錄\\n",
                    KEY_PATH_ENV_VAR, TARGET_FILENAME);
        }}
    }}
}}
#endif
"""
    with open(out_c_path, "w", encoding="utf-8") as f:
        f.write(c_code)


def main():
    parser = argparse.ArgumentParser(
        description="LD_PRELOAD-Enabled Source-Distributing Payload Wrapper"
    )
    parser.add_argument("input_file", help="要打包的原始檔案")
    parser.add_argument(
        "--plugin",
        default="xor_fsm",
        help="位於 plugins/ 下的預編譯演算法名稱 (預設: xor_fsm)",
    )
    parser.add_argument(
        "--key-bytes",
        type=int,
        default=32,
        help="使用 os.urandom 生成的隨機金鑰位元組長度 (預設: 32)",
    )
    parser.add_argument(
        "--symbol",
        default="cipher_decrypt",
        help="解密外掛匯出的函式符號名稱 (預設: cipher_decrypt)",
    )
    parser.add_argument(
        "--env-var",
        default="PIDLOCK_KEY_PATH",
        help="與收件人約定存放金鑰檔案路徑的系統環境變數名稱 (預設: PIDLOCK_KEY_PATH)",
    )
    parser.add_argument(
        "--no-compress",
        action="store_true",
        help="停用 zlib 壓縮",
    )
    args = parser.parse_args()

    if not os.path.isfile(args.input_file):
        print(f"[!] 找不到輸入檔案: {args.input_file}", file=sys.stderr)
        sys.exit(1)

    plugin_src_path = resolve_plugin_path(args.plugin)
    os.makedirs(DIST_DIR, exist_ok=True)

    key_data = os.urandom(args.key_bytes)
    dist_key_path = os.path.join(DIST_DIR, "secret.key")
    with open(dist_key_path, "wb") as kf:
        kf.write(key_data)

    with open(args.input_file, "rb") as f:
        raw_data = f.read()
    payload_input = raw_data if args.no_compress else zlib.compress(raw_data, level=6)
    print(f"Head 20 bytes of raw data: {payload_input[:20]}")

    encrypted_data = invoke_precompiled_encryptor(plugin_src_path, payload_input, key_data)
    print(f"Head 20 bytes of encrypted data: {encrypted_data[:20]}")

    dist_c_path = os.path.join(DIST_DIR, "payload_gen.c")
    generate_payload_source(
        encrypted_data, args.input_file, args.symbol, args.env_var, dist_c_path
    )

    ext = ".dll" if sys.platform == "win32" else ".so"
    dist_decryptor_path = os.path.join(DIST_DIR, f"decryptor{ext}")
    shutil.copy2(plugin_src_path, dist_decryptor_path)

    print(f"[+] 打包完成！分發產物已輸出至 {DIST_DIR}/:")
    print(f"    1. 待編譯原始碼: {dist_c_path}")
    print(f"    2. 預編譯解密庫: {dist_decryptor_path}")
    print(f"    3. 隨機分離金鑰: {dist_key_path}")
    print(f"    4. 約定環境變數: {args.env_var}")


if __name__ == "__main__":
    main()