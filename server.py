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
    print("\n\n---- decoding ----\n\n")
    print(f"\n{frame=}\n")
    # Bit 0 FIN: tells whether this is the last message in a series. If it's 0, then the server keeps listening for more parts of the message; otherwise, the server should consider the message delivered. More on this later.
    first_byte = frame[0]

    print(f"{first_byte=}")
    fin = first_byte & 0b0000_0001
    assert fin == 1, f"expect fin to be 1, got: {fin}"

    # Bit 1–3 RSV1, RSV2, RSV3: can be ignored, they are for extensions.

    # Bits 4-7 OPCODE: defines how to interpret the payload data: 0x0 for continuation, 0x1 for text (which is always encoded in UTF-8), 0x2 for binary, and other so-called "control codes" that will be discussed later. In this version of WebSockets, 0x3 to 0x7 and 0xB to 0xF have no meaning.
    op_code = (first_byte & 0b1111_0000) >> 4  # 0000_1000
    print(op_code)
    # assert op_code == 1, f"expect opcode to be 1 for text, got: {op_code}"

    second_byte = frame[1]
    print(f"{second_byte}")
    mask = second_byte & 0b0000_0001
    assert mask == 1, "expect client to send mask=1 (encrypted)"

    bytes_consumed, payload_length = parse_payload_length(
        frame[1 : min(10, len(frame))]
    )
    print(f"{bytes_consumed=},{payload_length=}")
    next_byte = bytes_consumed + 1

    masking_key = frame[next_byte :: next_byte + 4]

    decoded_payload = decode_payload(masking_key, frame[next_byte + 4 :])
    print(f"{decoded_payload=}")

    return decoded_payload


def parse_payload_length(frame: bytes) -> tuple[int, int]:
    # Read bits 9-15 (inclusive) and interpret that as an unsigned integer
    # If it's 125 or less, then that's the length; you're done. If it's 126, go to step 2. If it's 127, go to step 3.
    maybe_length = (frame[0] & 0b1111_1110) >> 1

    if maybe_length <= 125:
        return (1, int(maybe_length))

    elif maybe_length == 126:
        next_two_bytes = frame[1:3]
        print(f"{next_two_bytes=}")
        return (3, int.from_bytes(next_two_bytes))
    else:
        next_bytes = frame[1:]
        print(f"{next_bytes=}")
        return (9, int.from_bytes(next_bytes))


def decode_payload(masking_key: bytes, frame: bytes) -> bytes:
    assert len(masking_key) == 4, "mask should be len of 4"
    return bytes(map(lambda x: x[1] ^ masking_key[x[0] % 4], enumerate(frame)))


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

                    _ = decode_frame(data)
                    # encoded_data = encode_frame(decoded_data)
                    # conn.sendall(encoded_data)

                conn.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"An exception occurred: {e}")
        raise e
