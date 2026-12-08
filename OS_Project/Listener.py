#!/usr/bin/env python3
"""
Listener.py  --  Attacker / Receiver host listener (runs on the Chromebook).

Listens on:
  * Port 4444 : Plain TCP   (used by attacks A1, A2, A3, A5, A6, A7)
  * Port 4445 : TLS         (used by attack A4, socat openssl-connect)
        - an self-signed certificate is auto-generated into /tmp on first run.

Benign payload verification (HARDCODED ONLY HERE):
  Whenever a connection is accepted on either port we immediately push the
  line "echo PWNED_OK\n" down the socket, then read up to 1024 bytes with a
  1.5 s timeout and log whether the string "PWNED_OK" came back.
  The session is kept open until the defender kills it or the 3.0 s watchdog
  expires.

Usage:
    python3 Listener.py
"""

import os
import ssl
import stat
import time
import socket
import subprocess
import threading
import sys

PLAIN_PORT = 4444
TLS_PORT   = 4445

PAYLOAD_CMD = b"echo PWNED_OK\n"     # benign marker command -> lives ONLY here
MARKER      = b"PWNED_OK"

SESSION_TIMEOUT = 3.0                # watchdog (seconds) per accepted session
READ_TIMEOUT    = 1.5                # read timeout waiting for command output

CERT_FILE = "/tmp/cyberdefense_listener.crt"
KEY_FILE  = "/tmp/cyberdefense_listener.key"


def ts_ms():
    return int(time.time() * 1000)


def log(msg):
    print("[LISTENER %d] %s" % (ts_ms(), msg), flush=True)


def ensure_cert():
    """Auto-generate a self-signed cert in /tmp if it does not already exist."""
    if os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE):
        return True
    cmds = [
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", KEY_FILE, "-out", CERT_FILE, "-days", "365",
         "-subj", "/CN=cyberdefense-listener"],
        # Fall back to a shorter key if openssl defaults are unhappy
        ["openssl", "req", "-x509", "-newkey", "rsa:1024", "-nodes",
         "-keyout", KEY_FILE, "-out", CERT_FILE, "-days", "365",
         "-subj", "/CN=cyberdefense-listener"],
    ]
    for c in cmds:
        try:
            subprocess.run(c, check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            os.chmod(KEY_FILE, stat.S_IRUSR | stat.S_IWUSR)
            log("Generated self-signed cert: %s" % CERT_FILE)
            return True
        except Exception as e:
            log("openssl attempt failed: %s" % e)
    return False


def handle_session(conn, peer, tls=False):
    """Push the benign marker command and verify the echo comes back."""
    tag = "TLS" if tls else "TCP"
    log("%s connection from %s:%d" % (tag, peer[0], peer[1]))
    conn.settimeout(READ_TIMEOUT)
    start = time.time()
    pwned = False
    try:
        conn.sendall(PAYLOAD_CMD)
        deadline = start + SESSION_TIMEOUT
        buf = b""
        while time.time() < deadline:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            conn.settimeout(min(READ_TIMEOUT, remaining))
            try:
                data = conn.recv(1024)
            except socket.timeout:
                # First read window expired without any reply -> give up
                if not buf:
                    break
                continue
            except (ConnectionResetError, BrokenPipeError, OSError):
                break
            if not data:
                break
            buf += data
            if MARKER in buf:
                pwned = True
                break
        if pwned:
            log("*** PWNED_OK CONFIRMED from %s:%d (%s) ***"
                % (peer[0], peer[1], tag))
        else:
            snippet = buf[:120].decode(errors="replace").strip().replace("\n", "\\n")
            log("No PWNED_OK marker from %s:%d (%s). Got %d byte(s): %r"
                % (peer[0], peer[1], tag, len(buf), snippet))
    except socket.timeout:
        log("%s session from %s:%d timed out waiting for output"
            % (tag, peer[0], peer[1]))
    except Exception as e:
        log("%s session error with %s:%d -> %s" % (tag, peer[0], peer[1], e))
    finally:
        try:
            conn.close()
        except Exception:
            pass


def serve_plain():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PLAIN_PORT))
    s.listen(16)
    while True:
        try:
            conn, peer = s.accept()
        except OSError:
            break
        threading.Thread(target=handle_session, args=(conn, peer, False),
                         daemon=True).start()


def serve_tls():
    if not ensure_cert():
        log("TLS listener DISABLED: could not create self-signed certificate")
        return
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", TLS_PORT))
    except OSError as e:
        log("Cannot bind TLS port %d: %s" % (TLS_PORT, e))
        return
    s.listen(16)
    while True:
        try:
            conn, peer = s.accept()
        except OSError:
            break
        def wrap(c=conn, p=peer):
            try:
                tls_conn = ctx.wrap_socket(c, server_side=True)
                handle_session(tls_conn, p, tls=True)
            except Exception as e:
                log("TLS handshake failed with %s:%d -> %s" % (p[0], p[1], e))
                try:
                    c.close()
                except Exception:
                    pass
        threading.Thread(target=wrap, daemon=True).start()


def main():
    threads = [
        threading.Thread(target=serve_plain, daemon=True),
        threading.Thread(target=serve_tls, daemon=True),
    ]
    for t in threads:
        t.start()
    print("Listener Active on 0.0.0.0:%d (TCP) and 0.0.0.0:%d (TLS)"
          % (PLAIN_PORT, TLS_PORT), flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log("Shutting down listener.")
        sys.exit(0)


if __name__ == "__main__":
    main()
