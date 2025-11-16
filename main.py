import socket
import jwt
import sys

# Load keys
with open('rsaprivate.pem', 'rb') as f:
    PRIVATE_KEY = f.read()
with open('rsapublic.pem', 'rb') as f:
    PUBLIC_KEY = f.read()

FLAG = "BCT{jwtweb_token_c0mpromised_c0nfusion}"
PORT = 1000

def print_menu():
    return "\n" + "="*50 + "\n" + "          JWT Token Service\n" + "="*50 + "\n" + "1. Generate Token\n" + "2. Authorise\n" + "3. Exit\n" + "="*50 + "\n"

def create_session(username):
    try:
        encoded = jwt.encode({'username': username, 'admin': False}, PRIVATE_KEY, algorithm='RS256')
        return f"[+] Token generated successfully!\nUsername: {username}\nToken: {encoded}\n"
    except Exception as e:
        return f"[-] Error generating token: {e}\n"

def authorise(token):
    try:
        decoded = jwt.decode(token, PUBLIC_KEY, algorithms=['HS256', 'RS256'])
        if decoded.get("admin") is True and decoded.get("username") == "cua":
            return f"[+] Welcome admin!\n[+] Flag: {FLAG}\n"
        elif "username" in decoded:
            return f"[+] Welcome {decoded['username']}!\n[-] Regular user - no flag for you!\n"
        else:
            return "[-] Invalid token: missing username field or invalid admin status.\n"
    except jwt.ExpiredSignatureError:
        return "[-] Token has expired!\n"
    except jwt.InvalidTokenError as e:
        return f"[-] Invalid token: {e}\n"
    except Exception as e:
        return f"[-] Error: {e}\n"

def handle_client(conn, addr):
    try:
        conn.send(b"[*] Connected to JWT Token Service\n")
        conn.send(print_menu().encode())
        
        while True:
            conn.send(b"Select option (1-3): ")
            choice = conn.recv(1024).decode().strip()
            
            if choice == '1':
                conn.send(b"Enter username: ")
                username = conn.recv(1024).decode().strip()
                if not username:
                    conn.send(b"[-] Username cannot be empty!\n")
                else:
                    response = create_session(username)
                    conn.send(response.encode())
            elif choice == '2':
                conn.send(b"Enter JWT token: ")
                token = conn.recv(1024).decode().strip()
                if not token:
                    conn.send(b"[-] Token cannot be empty!\n")
                else:
                    response = authorise(token)
                    conn.send(response.encode())
            elif choice == '3':
                conn.send(b"[+] Goodbye!\n")
                break
            else:
                conn.send(b"[-] Invalid option! Please choose 1, 2, or 3.\n")
            
            conn.send(print_menu().encode())
    except Exception as e:
        print(f"[-] Error handling client {addr}: {e}", file=sys.stderr)
    finally:
        conn.close()

def main():
    print("[*] Initializing JWT Token Service on port 1000...", file=sys.stderr)
    
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('0.0.0.0', PORT))
    server.listen(5)
    print(f"[+] Server listening on port {PORT}", file=sys.stderr)
    
    try:
        while True:
            conn, addr = server.accept()
            print(f"[+] Connection from {addr}", file=sys.stderr)
            handle_client(conn, addr)
    except KeyboardInterrupt:
        print("\n[+] Server shutting down...", file=sys.stderr)
    finally:
        server.close()

if __name__ == "__main__":
    main()