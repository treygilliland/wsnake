import base64
import hashlib
import socket
from dataclasses import dataclass

# TCP socket server listening connections
# when connection is made, make a new TCP socket for the ws connection
# client sends GET /ws HTTP


HOST = "127.0.0.1"
PORT = 8006

MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


@dataclass
class WsSpec:
    key: str
    version: int


def validate_ws_handshake(data: bytes) -> WsSpec | None:
    lines = data.decode().split("\r\n")
    print(lines)
    start_line, header_lines = lines[0], lines[1:]
    method, endpoint, protocol = start_line.split(" ")
    print(start_line)
    print("method", method)
    print(endpoint)
    print(protocol)
    if method != "GET":
        print("Invalid method")
        return None

    headers = {}
    for header in header_lines[:-2]:
        key, value = header.split(": ", maxsplit=1)
        headers[key] = value

    required_headers = [
        ("Upgrade", "websocket"),
        ("Connection", "Upgrade"),
        ("Sec-WebSocket-Key", ""),
        ("Sec-WebSocket-Version", ""),
    ]

    for k, v in required_headers:
        if k not in headers:
            print(f"{k} not in headers")
            return None
        if v and headers[k] != v:
            print(f"{k} has invalid value {headers[k]}")
            return None

    # TODO: Key + Version
    key, version = headers["Sec-WebSocket-Key"], headers["Sec-WebSocket-Version"]
    return WsSpec(key, version)


def generate_handshake_response(key: str) -> str:
    key = key + MAGIC
    key_bytes = key.encode()
    hashed_key = hashlib.sha1(key_bytes).digest()

    response = "\r\n".join(
        [
            "HTTP/1.1 101 Switching Protocols",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Accept: {base64.b64encode(hashed_key).decode()}",
            "\r\n",
        ]
    )
    return response


def decode_frame(frame: bytes) -> bytes:
    pass


def encode_frame(data: bytes) -> bytes:
    pass


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, PORT))
        s.listen()
        print("Listening for connections...")

        # connections = []
        while True:
            print("Attempting new connection...")
            conn, addr = s.accept()  # blocking
            print(f"Connection accepted from {addr}")
            # connections.append(conn)

            with conn:
                data = conn.recv(1024)
                if not data:
                    print("no data received")
                    conn.close()
                    break

                print(str(data).split("\r\n"))

                spec = validate_ws_handshake(data)
                if not spec:
                    print("Invalid WS Handshake")
                    conn.close()
                    break

                print(spec)
                response = generate_handshake_response(spec.key)
                encoded_response = response.encode()
                print(encoded_response.decode().split("\r\n"))

                totalsent = 0
                while totalsent < len(encoded_response):
                    sent = conn.send(encoded_response[totalsent:])
                    if sent == 0:
                        raise RuntimeError("socket connection broken")
                    totalsent = totalsent + sent
                    print(f"sent totalsent {totalsent} bytes")

                # receive on a loop
                while True:
                    data = conn.recv(1024)
                    if not data:
                        print("Client closed the connection.")
                        break

                    decoded_data = decode_frame(data)
                    encoded_data = encode_frame(decoded_data)
                    conn.sendall(encoded_data)

                conn.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"An exception occurred: {e}")
        raise e
