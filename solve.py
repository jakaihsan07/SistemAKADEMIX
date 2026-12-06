#!/usr/bin/env python3
"""Arkavidia CTF client for the supplied AES-ECB token challenge.

Usage:
    python3 solve.py
    python3 solve.py chall.ctf.arkavidia.com 8270

The protocol assumptions (prompt strings, output wording, 8-character
hexadecimal PIN alphabet) are taken from the challenge snippets in this chat.
"""

import re
import socket
import sys
import time
from typing import Optional

HOST = "chall.ctf.arkavidia.com"
PORT = 8270
BLOCK_SIZE = 16
HEX_ALPHABET = "0123456789ABCDEF"


class Conn:
    def __init__(self, host: str, port: int, timeout: float = 10.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b""

    def recv_until(self, marker: bytes = b"> ", timeout: float = 15.0) -> bytes:
        deadline = time.monotonic() + timeout

        while True:
            idx = self.buf.find(marker)
            if idx >= 0:
                end = idx + len(marker)
                result, self.buf = self.buf[:end], self.buf[end:]
                return result

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"Timeout waiting for {marker!r}; buffered={self.buf!r}"
                )

            self.sock.settimeout(remaining)
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout as exc:
                raise TimeoutError(
                    f"Timeout waiting for {marker!r}; buffered={self.buf!r}"
                ) from exc

            if not chunk:
                raise EOFError(f"Server closed connection; buffered={self.buf!r}")

            self.buf += chunk

    def send_line(self, line) -> None:
        if isinstance(line, str):
            data = line.encode("ascii")
        else:
            data = bytes(line)
        self.sock.sendall(data + b"\n")

    def menu(self) -> bytes:
        return self.recv_until(b"> ")

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _extract_hex_token(response: bytes) -> bytes:
    """Extract a long hexadecimal ciphertext from a server response line."""
    # Restrict to contiguous hex strings of at least two AES blocks.
    candidates = re.findall(rb"(?i)(?<![0-9a-f])[0-9a-f]{64,}(?![0-9a-f])", response)
    if not candidates:
        raise ValueError(f"Could not find ciphertext hex in response: {response!r}")

    token = bytes.fromhex(candidates[-1].decode("ascii"))
    if not token or len(token) % BLOCK_SIZE:
        raise ValueError(f"Ciphertext length is not a multiple of 16: {len(token)}")
    return token


def build_token_query(conn: Conn, tag_bytes: bytes) -> bytes:
    conn.menu()
    conn.send_line("1")
    conn.recv_until(b": ")

    # The challenge input is hexadecimal text, not raw Latin-1 bytes.
    conn.send_line(tag_bytes.hex())

    response = conn.recv_until(b"\n")
    return _extract_hex_token(response)


def redeem_query(conn: Conn, token: bytes, pin_guess: str) -> str:
    conn.menu()
    conn.send_line("2")
    conn.recv_until(b": ")
    conn.send_line(token.hex())
    conn.recv_until(b": ")
    conn.send_line(pin_guess)

    # The supplied challenge response snippets describe a one-line result.
    response = conn.recv_until(b"\n")
    return response.decode("utf-8", errors="replace").strip()


def forge_token(conn: Conn) -> bytes:
    """Construct the 9-block token using the stated 20-byte header/suffix."""
    print("[*] Query A (STATUS prefix alignment)")
    tok_a = build_token_query(conn, b"Q" * 4)
    if len(tok_a) < 32:
        raise ValueError(f"Token A too short: {len(tok_a)} bytes")
    c_prefix = tok_a[:32]

    print("[*] Query B (HADIR block)")
    tok_b = build_token_query(conn, b"Z" * 12 + b"HADIR")
    if len(tok_b) < 48:
        raise ValueError(f"Token B too short: {len(tok_b)} bytes")
    c_hadir = tok_b[32:48]

    print("[*] Query C (prefix ending immediately after NILAI:)")
    tok_c = build_token_query(conn, b"W" * 9)
    if len(tok_c) < 48:
        raise ValueError(f"Token C too short: {len(tok_c)} bytes")
    # Important: keep the first THREE blocks, not only tok_c[32:48].
    c_nilai_prefix = tok_c[:48]

    print("[*] Query D (A value followed by original PIN field)")
    tok_d = build_token_query(conn, b"Y" * 12 + b"A")
    if len(tok_d) <= 32:
        raise ValueError(f"Token D too short: {len(tok_d)} bytes")
    # This tail starts with the injected 'A', continues through PIN, and
    # retains token D's valid PKCS#7 padding at the end.
    c_a_and_tail = tok_d[32:]

    forged = c_prefix + c_hadir + c_nilai_prefix + c_a_and_tail

    if len(forged) != 144:
        raise ValueError(
            f"Unexpected forged length {len(forged)}; expected 144 bytes "
            "under the stated header/suffix lengths"
        )
    if len(forged) % BLOCK_SIZE:
        raise ValueError("Forged ciphertext is not block aligned")

    print(f"[+] Forged token length: {len(forged)} bytes ({len(forged)//16} blocks)")
    print(f"[+] Forged token: {forged.hex()}")
    return forged


def parse_match_count(response: str) -> int:
    match = re.search(r"(\d+)\s*/\s*8\s*byte\s+benar", response, re.IGNORECASE)
    if not match:
        raise ValueError(f"Could not parse match count from response: {response!r}")
    return int(match.group(1))


def extract_flag(response: str) -> Optional[str]:
    # Prefer a conventional flag wrapper if one is present.
    match = re.search(r"[A-Za-z0-9_]+\{[^}\r\n]+\}", response)
    if match:
        return match.group(0)
    return None


def crack_pin(conn: Conn, forged: bytes) -> str:
    """Recover an 8-character hexadecimal PIN from the challenge's count oracle."""
    known = ""

    for pos in range(8):
        found = False

        for ch in HEX_ALPHABET:
            # Submit a full-length guess; the known prefix is what matters
            # because the server reports the matching prefix length.
            guess = known + ch + ("0" * (7 - pos))
            response = redeem_query(conn, forged, guess)

            if "SELAMAT" in response.upper():
                flag = extract_flag(response)
                print("[+] Success response:", response)
                if flag:
                    print("[+] FLAG:", flag)
                return guess

            matches = parse_match_count(response)
            if matches >= pos + 1:
                known += ch
                found = True
                print(f"[*] PIN prefix ({len(known)}/8): {known}")
                break

        if not found:
            raise RuntimeError(
                f"No matching hexadecimal character found at position {pos}. "
                "Check token validity, PIN alphabet, and oracle response wording."
            )

    return known


def main() -> None:
    host = sys.argv[1] if len(sys.argv) > 1 else HOST
    port = int(sys.argv[2]) if len(sys.argv) > 2 else PORT
    conn = Conn(host, port)

    try:
        print(f"[*] Connected to {host}:{port}")
        forged = forge_token(conn)
        print("[*] Starting PIN-oracle phase")
        pin = crack_pin(conn, forged)
        print("[+] PIN candidate:", pin)

        # Check the recovered full-length PIN once more.
        final_response = redeem_query(conn, forged, pin)
        print("[*] Final response:", final_response)
        flag = extract_flag(final_response)
        if flag:
            print("[+] FLAG:", flag)

    except (OSError, EOFError, TimeoutError, ValueError, RuntimeError) as exc:
        print(f"[-] Error: {exc}")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
