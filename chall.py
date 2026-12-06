import os
import re
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

KEY = os.urandom(16)
SESSION_NIM = os.urandom(4).hex().upper().encode()     
SECRET_PIN = os.urandom(4).hex().upper().encode()     
MAX_QUERIES = 400
MAX_REDEEM = 200                                       

with open("flag.txt", "rb") as f:
    FLAG = f.read().strip()


def build_token(tag: bytes) -> bytes:
    case_id = os.urandom(2).hex().upper().encode()      
    header = b"NIM:" + SESSION_NIM + b"|NM:" + case_id
    suffix = b"|STATUS:ALPA|NILAI:E|PIN:" + SECRET_PIN
    return AES.new(KEY, AES.MODE_ECB).encrypt(pad(header + tag + suffix, 16))


def redeem(token: bytes, pin_guess: bytes) -> bytes:
    if not token or len(token) % 16 != 0 or len(token) > 160:
        return b"TOKEN INVALID: panjang aneh, kamu nge-hack ya? mau tipsen?"

    try:
        pt = unpad(AES.new(KEY, AES.MODE_ECB).decrypt(token), 16)
    except Exception:
        return b"TOKEN RUSAK: padding error, mau tipsen yah? gagal cumlaude kamu"

    nim = re.search(rb"NIM:([0-9A-F]{8})", pt)
    nm = re.search(rb"NM:([A-Za-z0-9_]+)", pt)
    status = re.search(rb"STATUS:([A-Z]+)", pt)
    nilai = re.search(rb"NILAI:([A-Z]+)", pt)

    if not (nim and nm and status and nilai):
        return b"DATA TIDAK LENGKAP: masih bolos ya? gagal cumlaude kamu :("
    if nim.group(1) != SESSION_NIM:
        return b"DATA TIDAK VALID: NIM salah, kamu siapa?"
    if status.group(1) != b"HADIR" or nilai.group(1) != b"A":
        return b"DATA TIDAK VALID: status atau nilai salah, masih bolos ya? :("

    guess = pin_guess.upper()
    matches = 0
    for a, b in zip(guess, SECRET_PIN):
        if a == b:
            matches += 1
        else:
            break
    if matches == len(SECRET_PIN):
        return b"SELAMAT! Kamu cumlaude! " + FLAG
    return f"PIN DOSEN SALAH: {matches}/{len(SECRET_PIN)} byte benar. Mau tipsen?".encode()


def menu(queries: int, attempts: int):
    print("\n=== SistemAkademix Lite: Sistem Absensi ===")
    print(f"NIM Sesi     : {SESSION_NIM.decode()}")
    print(f"Kuota Token  : {queries}/{MAX_QUERIES}")
    print(f"Kuota Submit : {attempts}/{MAX_REDEEM}")
    print("1) Buat token absen")
    print("2) Submit token absen")
    print("3) Kabur dari kelas")


def main():
    queries = 0
    attempts = 0

    while True:
        menu(queries, attempts)
        try:
            choice = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            break

        if choice == "1":
            if queries >= MAX_QUERIES:
                print("kuota token habis bro, kelas udah kelar")
                continue

            h = input("Nama kamu (hex): ").strip()
            try:
                tag = bytes.fromhex(h)
            except ValueError:
                print("hex-nya salah bro")
                continue

            if len(tag) > 64 or b"|" in tag or b":" in tag:
                print("nama kamu aneh, max 64 byte dan gak boleh ada | atau :")
                continue

            queries += 1
            print("Token absen:", build_token(tag).hex())

        elif choice == "2":
            if attempts >= MAX_REDEEM:
                print("kuota submit habis bro, akun dikunci!")
                break

            h = input("Token absen (hex): ").strip()
            pin_guess = input("PIN dosen (hex): ").strip().encode()
            try:
                token = bytes.fromhex(h)
            except ValueError:
                print("hex-nya salah bro")
                continue

            attempts += 1
            res = redeem(token, pin_guess)
            print(res.decode(errors="replace"))

            if res.startswith(b"SELAMAT!"):
                break
            if attempts >= MAX_REDEEM:
                print("kuota submit habis bro, akun dikunci!")
                break

        elif choice == "3":
            print("bye, jangan lupa absen ya")
            break

        else:
            print("pilihan gak ada bro")


if __name__ == "__main__":
    main()