#!/usr/bin/env python3
"""
test_e2e.py - LD_PRELOAD + 環境變數端到端自動化驗證套件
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
    print("\n=== [2/5] 執行 Wrapper 生成 dist/ 產物 (自訂環境變數 SECRET_VAULT_KEY) ===")
    secret_marker = b"CANARY_PAYLOAD_DATA_FOR_LD_PRELOAD_TEST_2026"
    test_input = "mission_archive.bin"
    with open(test_input, "wb") as f:
        f.write(secret_marker + b"\n" + os.urandom(32768))
    orig_hash = sha256_file(test_input)

    custom_env_var = "SECRET_VAULT_KEY"
    run_cmd([
        sys.executable, "wrapper.py", test_input,
        "--plugin", "xor_fsm",
        "--key-bytes", "32",
        "--env-var", custom_env_var,
        "--no-compress"
    ])

    print("\n=== [3/5] 模擬收件人自行編譯 dist/payload_gen.c ===")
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

    print("\n=== [4/5] 驗證靜態二進位防 Dump ===")
    with open(payload_bin, "rb") as f:
        assert secret_marker not in f.read(), "失敗：原始標記可被直接 Dump！"
    print("[+] 通過：二進位檔已完全亂序遮罩。")

    print("\n=== [5/5] 透過 LD_PRELOAD + 環境變數注入宿主程序進行還原驗證 ===")
    with tempfile.TemporaryDirectory() as recipient_pwd:
        abs_dec = os.path.abspath(f"dist/decryptor{EXT}")
        abs_pay = os.path.abspath(payload_bin)
        abs_key = os.path.abspath("dist/secret.key")

        if sys.platform != "win32":
            # 測試 1: 錯誤金鑰檔案應無法還原出檔案
            bad_key_path = os.path.join(recipient_pwd, "wrong.key")
            with open(bad_key_path, "wb") as bf:
                bf.write(os.urandom(32))

            bad_env = os.environ.copy()
            bad_env["LD_PRELOAD"] = f"{abs_dec}:{abs_pay}"
            bad_env[custom_env_var] = bad_key_path

            # 借用任意系統指令 (如 python -c pass 或 /bin/true) 作為同 PID 宿主
            res_bad = run_cmd([sys.executable, "-c", "pass"], cwd=recipient_pwd, env=bad_env)
            assert not os.path.exists(os.path.join(recipient_pwd, test_input)), "錯誤金鑰不應還原檔案！"
            print(f"[+] 負向測試通過: {res_bad.stderr.strip()}")

            # 測試 2: 正確金鑰檔案透過環境變數注入，在 PWD 還原原始檔案
            good_env = os.environ.copy()
            good_env["LD_PRELOAD"] = f"{abs_dec}:{abs_pay}"
            good_env[custom_env_var] = abs_key

            res_good = run_cmd([sys.executable, "-c", "pass"], cwd=recipient_pwd, env=good_env)
            print(f"[+] 正向測試輸出: {res_good.stderr.strip()}")

            restored_file = os.path.join(recipient_pwd, test_input)
            assert os.path.isfile(restored_file), "失敗：PWD 中未找到還原檔案！"
            restored_hash = sha256_file(restored_file)
            assert orig_hash == restored_hash, "失敗：SHA-256 雜湊不一致！"
            print(f"[+] 驗證成功！SHA-256 一致: {restored_hash}")
        else:
            # Windows 平台示範透過 ctypes 載入觸發 DllMain(DLL_PROCESS_ATTACH)
            win_env = os.environ.copy()
            win_env[custom_env_var] = abs_key
            py_oneliner = (
                f"import ctypes; "
                f"d = ctypes.WinDLL(r'{abs_dec}'); "
                f"p = ctypes.WinDLL(r'{abs_pay}')"
            )
            run_cmd([sys.executable, "-c", py_oneliner], cwd=recipient_pwd, env=win_env)
            restored_file = os.path.join(recipient_pwd, test_input)
            assert sha256_file(restored_file) == orig_hash
            print("[+] Windows DLL_PROCESS_ATTACH + 環境變數驗證成功！")

    os.remove(test_input)
    print("\n=== 所有 LD_PRELOAD + 環境變數測試全數通過！ ===")


if __name__ == "__main__":
    main()