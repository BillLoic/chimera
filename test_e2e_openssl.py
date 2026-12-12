#!/usr/bin/env python3
"""
test_e2e_aes.py - OpenSSL HKDF-SHA256 + AES-256-GCM 端到端測試套件
"""
import os
import sys
import shutil
import hashlib
import subprocess
import tempfile

EXT = ".dll" if sys.platform == "win32" else ".so"


def run_cmd(cmd, cwd=None, env=None, check=True):
    print(f"    $ {' '.join(cmd)}")
    return subprocess.run(cmd, cwd=cwd, env=env, check=check, capture_output=True, text=True)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    print("=== [1/6] 預編譯 OpenSSL HKDF + AES-256-GCM 外掛至 plugins/ ===")
    os.makedirs("plugins", exist_ok=True)
    if os.path.exists("dist"):
        shutil.rmtree("dist")

    plugin_out = os.path.join("plugins", f"aes256_gcm{EXT}")
    compile_plugin_cmd = [
        "gcc", "-O2", "-std=c11", "-fPIC", "-shared",
        "plugins/src/aes256_gcm.c", "-o", plugin_out, "-lcrypto"
    ]
    if sys.platform == "win32":
        compile_plugin_cmd.remove("-fPIC")
    run_cmd(compile_plugin_cmd)

    print("\n=== [2/6] 建立機密測試檔案並執行 Wrapper 打包至 dist/ ===")
    secret_marker = b"OPENSSL_AES256_GCM_HKDF_CANARY_2026"
    test_input = "classified_telemetry.bin"
    with open(test_input, "wb") as f:
        # 寫入約 128 KB 測試資料（跨越 32 個 4KB 分塊以驗證跨區塊串流讀取）
        f.write(secret_marker + b"\n" + os.urandom(131072))
    orig_hash = sha256_file(test_input)

    env_var_name = "AES_MASTER_KEY_PATH"
    run_cmd([
        sys.executable, "wrapper.py", test_input,
        "--plugin", "aes256_gcm",
        "--key-bytes", "64",
        "--env-var", env_var_name,
        "--no-compress"
    ])

    assert os.path.isfile("dist/payload_gen.c")
    assert os.path.isfile(f"dist/decryptor{EXT}")
    assert os.path.isfile("dist/secret.key")

    print("\n=== [3/6] 模擬收件人端自行編譯 dist/payload_gen.c ===")
    payload_bin = os.path.join("dist", f"payload{EXT}")
    compile_payload_cmd = [
        "gcc", "-O2", "-std=c11", "-fPIC", "-shared",
        "dist/payload_gen.c", "-o", payload_bin
    ]
    if sys.platform == "win32":
        compile_payload_cmd.remove("-fPIC")
        compile_payload_cmd.append("-lpsapi")
    else:
        compile_payload_cmd.append("-ldl")
    run_cmd(compile_payload_cmd)

    print("\n=== [4/6] 驗證防靜態 Dump 機制 ===")
    with open(payload_bin, "rb") as f:
        so_bytes = f.read()
    assert secret_marker not in so_bytes, "失敗：明文特徵可直接從二進位檔 Dump！"
    print("[+] 通過：二進位檔已亂序且完成執行期動態遮罩，無法靜態 Dump。")

    print("\n=== [5/6] 負向測試：錯誤 Master Key 與 1-bit 竄改偵測 (GCM Tag) ===")
    with tempfile.TemporaryDirectory() as recipient_pwd:
        abs_dec = os.path.abspath(f"dist/decryptor{EXT}")
        abs_pay = os.path.abspath(payload_bin)
        abs_key = os.path.abspath("dist/secret.key")

        if sys.platform != "win32":
            # 測試 A：錯誤的 64-byte 金鑰
            wrong_key_path = os.path.join(recipient_pwd, "bad.key")
            with open(wrong_key_path, "wb") as wf:
                wf.write(os.urandom(64))

            bad_env = os.environ.copy()
            bad_env["LD_PRELOAD"] = f"{abs_dec}:{abs_pay}"
            bad_env[env_var_name] = wrong_key_path

            res_bad = run_cmd([sys.executable, "-c", "pass"], cwd=recipient_pwd, env=bad_env)
            assert not os.path.exists(os.path.join(recipient_pwd, test_input))
            print(f"[+] 錯誤金鑰攔截成功: {res_bad.stderr.strip()}")

            # 測試 B：竄改 payload.so 中間某個位元組，驗證 GCM AEAD 完整性保護
            tampered_pay = os.path.join(recipient_pwd, f"tampered_payload{EXT}")
            mutated = bytearray(so_bytes)
            mutated[len(mutated) // 2] ^= 0x01
            with open(tampered_pay, "wb") as tf:
                tf.write(mutated)

            tamper_env = os.environ.copy()
            tamper_env["LD_PRELOAD"] = f"{abs_dec}:{tampered_pay}"
            tamper_env[env_var_name] = abs_key

            res_tamper = run_cmd([sys.executable, "-c", "pass"], cwd=recipient_pwd, env=tamper_env)
            assert not os.path.exists(os.path.join(recipient_pwd, test_input))
            print(f"[+] 密文竄改攔截成功 (GCM Tag Mismatch): {res_tamper.stderr.strip()}")

            print("\n=== [6/6] 正向測試：透過 LD_PRELOAD + 環境變數完成 AES-256-GCM 解密 ===")
            good_env = os.environ.copy()
            good_env["LD_PRELOAD"] = f"{abs_dec}:{abs_pay}"
            good_env[env_var_name] = abs_key

            res_good = run_cmd([sys.executable, "-c", "pass"], cwd=recipient_pwd, env=good_env)
            print(f"[+] 宿主程序輸出: {res_good.stderr.strip()}")

            restored_file = os.path.join(recipient_pwd, test_input)
            assert os.path.isfile(restored_file), "失敗：PWD 中未找到還原檔案！"
            restored_hash = sha256_file(restored_file)
            assert orig_hash == restored_hash, f"雜湊不符: {orig_hash} != {restored_hash}"
            print(f"[+] 驗證成功！還原檔案 SHA-256 完全一致: {restored_hash}")
        else:
            win_env = os.environ.copy()
            win_env[env_var_name] = abs_key
            py_oneliner = (
                f"import ctypes; "
                f"d = ctypes.WinDLL(r'{abs_dec}'); "
                f"p = ctypes.WinDLL(r'{abs_pay}')"
            )
            run_cmd([sys.executable, "-c", py_oneliner], cwd=recipient_pwd, env=win_env)
            restored_file = os.path.join(recipient_pwd, test_input)
            assert sha256_file(restored_file) == orig_hash
            print("[+] Windows AES-256-GCM 驗證成功！")

    os.remove(test_input)
    print("\n=== OpenSSL AES-256-GCM 端到端測試全數通過！ ===")


if __name__ == "__main__":
    main()