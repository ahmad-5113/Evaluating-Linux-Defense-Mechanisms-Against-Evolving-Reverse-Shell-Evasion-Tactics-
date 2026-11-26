import socket, threading, sys, datetime, re

HOST, PORT = "0.0.0.0", 4444
conn_count = 0

def sanitize_text(text):
    return re.sub(r'[^\x20-\x7E\n\r\t]', '.', text)

def handle(c, a):
    global conn_count
    conn_count += 1
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    print(f"\n{'='*60}")
    print(f"[{ts}] 🎯 INCOMING CONNECTION #{conn_count} from {a[0]}:{a[1]}")
    print(f"{'='*60}", flush=True)
    
    try:
        while True:
            d = c.recv(4096)
            if not d:
                break
            raw_text = d.decode('utf-8', errors='replace')
            clean_text = sanitize_text(raw_text)
            if clean_text.strip():
                print(f"   > {clean_text.strip()}", flush=True)
    except Exception as e:
        print(f"   [!] Connection error: {e}", flush=True)
    finally:
        c.close()
        ts_end = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"[{ts_end}] 🔒 Connection {a[0]}:{a[1]} closed.", flush=True)

def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(16)
    print(f"🛡️  Listener Active: Waiting for attacks on {HOST}:{PORT} ...", flush=True)
    while True:
        c, a = s.accept()
        threading.Thread(target=handle, args=(c, a), daemon=True).start()

if __name__ == "__main__":
    main()