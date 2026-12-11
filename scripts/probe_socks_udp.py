#!/usr/bin/env python3
"""Verify a SOCKS5 UDP entrance from the machine running this command."""

import argparse
import getpass
import ipaddress
import json
import secrets
import socket
import struct
import sys
import time


def read_exact(conn, size):
    data = bytearray()
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise EOFError()
        data.extend(chunk)
    return bytes(data)


def probe(args, credentials, result):
    with socket.create_connection((args.host, args.port), timeout=args.timeout) as control:
        result["tcp_peer"] = control.getpeername()[0]
        result["stage"] = "socks_auth"
        method = 2 if credentials else 0
        control.sendall(bytes((5, 1, method)))
        if read_exact(control, 2) != bytes((5, method)):
            return "AUTH_METHOD_REJECTED"
        if credentials:
            user, password = credentials
            control.sendall(bytes((1, len(user))) + user + bytes((len(password),)) + password)
            if read_exact(control, 2) != b"\x01\x00":
                return "AUTH_REJECTED"

        result["stage"] = "udp_associate"
        with socket.socket(control.family, socket.SOCK_DGRAM) as udp:
            peer = control.getsockname()
            bind_addr = (peer[0], 0, 0, peer[3]) if control.family == socket.AF_INET6 else (peer[0], 0)
            udp.bind(bind_addr)
            udp.settimeout(args.timeout)
            # Ask for a wildcard source so NAT does not see a private address
            # or a local port that may differ from the public UDP source.
            wildcard = b"\x04" + bytes(18) if control.family == socket.AF_INET6 else b"\x01" + bytes(6)
            control.sendall(b"\x05\x03\x00" + wildcard)
            version, reply, rsv, kind = read_exact(control, 4)
            result["socks_reply"] = reply
            if version != 5 or rsv != 0 or reply != 0:
                return "ASSOCIATE_REJECTED"
            if kind in (1, 4):
                host = str(ipaddress.ip_address(read_exact(control, 4 if kind == 1 else 16)))
            elif kind == 3:
                host = read_exact(control, read_exact(control, 1)[0]).decode("ascii")
            else:
                return "INVALID_RELAY_ADDRESS"
            port = struct.unpack("!H", read_exact(control, 2))[0]
            result.update(relay_host=host, relay_port=port, stage="relay_address")
            if port == 0:
                return "INVALID_RELAY_PORT"
            if host in ("0.0.0.0", "::"):
                host = result["tcp_peer"]
            endpoints = socket.getaddrinfo(host, port, control.family, socket.SOCK_DGRAM)
            if args.public:
                endpoints = [entry for entry in endpoints if ipaddress.ip_address(entry[4][0]).is_global]
                if not endpoints:
                    return "NON_PUBLIC_RELAY_ADDRESS"
            endpoint = endpoints[0][4]
            result["relay_ip"] = endpoint[0]
            udp.connect(endpoint)
            result["stage"] = "udp_round_trip"
            ident = secrets.token_bytes(2)
            dns = ident + b"\x01\x00\x00\x01" + bytes(6) + b"\x07example\x03com\x00\x00\x01\x00\x01"
            header = b"\x00\x00\x00\x01" + socket.inet_aton(str(args.resolver)) + b"\x00\x35"
            started = time.monotonic()
            udp.send(header + dns)
            response = udp.recv(65535)
            result["udp_ms"] = round((time.monotonic() - started) * 1000, 3)
            if len(response) < len(header)+12 or response[:len(header)] != header:
                return "INVALID_RELAY_RESPONSE"
            payload = response[len(header):]
            if payload[:2] != ident or not payload[2] & 0x80:
                return "INVALID_DNS_RESPONSE"
            result["dns_rcode"] = payload[3] & 15
            return "OK" if result["dns_rcode"] == 0 else "DNS_REPLY_ERROR"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    parser.add_argument("port", type=int)
    parser.add_argument("--public", action="store_true", help="require a public SOCKS UDP relay address")
    parser.add_argument("--auth", action="store_true", help="prompt for SOCKS5 credentials")
    parser.add_argument("--resolver", type=ipaddress.IPv4Address, default="1.1.1.1")
    parser.add_argument("--timeout", type=float, default=5)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or not 0 < args.timeout <= 30:
        parser.error("require a valid port and timeout up to 30 seconds")
    credentials = None
    if args.auth:
        credentials = tuple(getpass.getpass(label).encode("utf-8") for label in ("SOCKS username: ", "SOCKS password: "))
        if any(not 1 <= len(item) <= 255 for item in credentials):
            parser.error("SOCKS credentials must each be 1–255 bytes")
    result = {"stage": "tcp_connect"}
    try:
        result["code"] = probe(args, credentials, result)
    except (OSError, EOFError, ValueError) as error:
        result["code"] = type(error).__name__
    result["ok"] = result["code"] == "OK"
    print(json.dumps(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
