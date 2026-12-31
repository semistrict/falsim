"""Submit a batch and retry the oldest requests before checking the total."""

import socket

client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
client.settimeout(0.2)


def request(data):
    client.sendto(data, ("10.0.0.1", 5050))
    return client.recv(64)


while True:
    try:
        if request(b"ready") == b"ok":
            break
    except TimeoutError:
        pass

orders = [101, 207, 305, 411, 513, 609, 713, 811, 929, 1003, 1107, 1211]
for order in orders + orders[:4]:
    assert request(f"{order} 25".encode()) == b"ok"
actual = int(request(b"?"))
expected = 25 * len(orders)
if actual != expected:
    raise SystemExit(f"reconciliation failed: expected {expected}, got {actual}")
