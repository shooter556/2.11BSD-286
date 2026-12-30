#!/usr/bin/env python3
"""A small SSH server on the host for tests/network's checks of ssh,
which the system reaches at 10.0.2.2.

usage: sshd.py

It has one algorithm of each kind, the ones that the system's ssh has:
curve25519-sha256, ssh-ed25519 and chacha20-poly1305@openssh.com.  They
are written out here from their RFCs, with Python's integers, and share
nothing with the code they test.  It takes the user guest with the
password Gu3st-pw, and the user keyed with any ed25519 key.  It listens
on every interface, as nntpd.py does, on these ports:

    8222    a server that works
    8223    the same, with another host key
    8224    the signature of the key exchange is wrong
    8225    the first packet after the login began has one bit changed
    8226    the length of that packet is 0x10010: 16 in its low 16 bits

A command is answered by the server itself:

    hello       writes a line to the output and one to the errors
    cat         writes back what it reads
    status N    exits with the status N

It keeps to the window and the packet size the client gives, and writes
no more than they allow.  It runs until killed.
"""
import hashlib
import os
import socket
import struct
import threading

# Curve25519 and Ed25519 (RFC 7748, RFC 8032)
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P


def clamp(k):
    k = bytearray(k[:32])
    k[0] &= 248
    k[31] = k[31] & 127 | 64
    return int.from_bytes(k, "little")


def x25519(k, u):
    k, u = clamp(k), int.from_bytes(u, "little") % 2 ** 255
    x2, z2, x3, z3 = 1, 0, u, 1
    for t in range(254, -1, -1):
        if k >> t & 1:
            x2, x3, z2, z3 = x3, x2, z3, z2
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        e = a * a - b * b
        x3, z3 = (d * a + c * b) ** 2 % P, u * (d * a - c * b) ** 2 % P
        x2, z2 = a * a * b * b % P, e * (a * a + 121665 * e) % P
        if k >> t & 1:
            x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, -1, P) % P).to_bytes(32, "little")


def add(p, q):
    k = D * p[0] * q[0] * p[1] * q[1] % P
    return ((p[0] * q[1] + q[0] * p[1]) * pow(1 + k, -1, P) % P,
            (p[1] * q[1] + p[0] * q[0]) * pow(1 - k, -1, P) % P)


def mul(k, p):
    r = (0, 1)
    while k:
        if k & 1:
            r = add(r, p)
        p = add(p, p)
        k >>= 1
    return r


def decode(b):
    y = int.from_bytes(b, "little")
    sign, y = y >> 255, y % 2 ** 255
    xx = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - xx) % P:
        raise ValueError("not a point")
    return (P - x if x & 1 != sign else x, y)


def encode(p):
    return (p[1] | (p[0] & 1) << 255).to_bytes(32, "little")


BASE = decode((4 * pow(5, -1, P) % P).to_bytes(32, "little"))


def h512(*a):
    return int.from_bytes(hashlib.sha512(b"".join(a)).digest(), "little")


class Key:
    def __init__(self, seed):
        h = hashlib.sha512(seed).digest()
        self.a, self.prefix = clamp(h), h[32:]
        self.pub = encode(mul(self.a, BASE))
        self.blob = string(b"ssh-ed25519") + string(self.pub)

    def sign(self, m):
        r = h512(self.prefix, m) % L
        big_r = encode(mul(r, BASE))
        s = (r + h512(big_r, self.pub, m) * self.a) % L
        return big_r + s.to_bytes(32, "little")


def verify(pub, m, sig):
    s = int.from_bytes(sig[32:], "little")
    if len(sig) != 64 or s >= L:
        return False
    k = h512(sig[:32], pub, m) % L
    return mul(s, BASE) == add(decode(sig[:32]), mul(k, decode(pub)))


# ChaCha20 as OpenSSH uses it, with an 8-byte counter, and Poly1305
def chacha(key, seq, counter, data):
    m32 = 0xffffffff
    init = (list(struct.unpack("<4I", b"expand 32-byte k")) +
            list(struct.unpack("<8I", key)) + [counter, 0] +
            list(struct.unpack("<2I", struct.pack(">Q", seq))))
    out = bytearray()
    while len(out) < len(data):
        x = init[:]
        for _ in range(10):
            for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14),
                               (3, 7, 11, 15), (0, 5, 10, 15), (1, 6, 11, 12),
                               (2, 7, 8, 13), (3, 4, 9, 14)):
                x[a] = x[a] + x[b] & m32
                t = x[d] ^ x[a]
                x[d] = (t << 16 | t >> 16) & m32
                x[c] = x[c] + x[d] & m32
                t = x[b] ^ x[c]
                x[b] = (t << 12 | t >> 20) & m32
                x[a] = x[a] + x[b] & m32
                t = x[d] ^ x[a]
                x[d] = (t << 8 | t >> 24) & m32
                x[c] = x[c] + x[d] & m32
                t = x[b] ^ x[c]
                x[b] = (t << 7 | t >> 25) & m32
        out += struct.pack("<16I", *[p + q & m32 for p, q in zip(x, init)])
        init[12] += 1
    return bytes(p ^ q for p, q in zip(data, out))


def poly1305(key, m):
    r = int.from_bytes(key[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    h = 0
    for i in range(0, len(m), 16):
        h = (h + int.from_bytes(m[i:i + 16] + b"\1", "little")) * r
        h %= 2 ** 130 - 5
    h += int.from_bytes(key[16:], "little")
    return (h % 2 ** 128).to_bytes(16, "little")


def string(b):
    return struct.pack(">I", len(b)) + b


def mpint(b):
    b = b.lstrip(b"\0")
    return string(b"\0" + b if b and b[0] & 0x80 else b)


class Reader:
    def __init__(self, b):
        self.b = b

    def take(self, n):
        r, self.b = self.b[:n], self.b[n:]
        if len(r) != n:
            raise ValueError("short packet")
        return r

    def u32(self):
        return struct.unpack(">I", self.take(4))[0]

    def string(self):
        return self.take(self.u32())


class Session:
    def __init__(self, conn, port, key):
        self.conn, self.port, self.key = conn, port, key
        self.file = conn.makefile("rb")
        self.inkey = self.outkey = None
        self.inseq = self.outseq = 0
        self.session = None

    def read(self, n):
        b = self.file.read(n)
        if len(b) != n:
            raise EOFError
        return b

    def recv(self):
        while True:
            if self.inkey is None:
                n = struct.unpack(">I", self.read(4))[0]
                body = self.read(n)
            else:
                main, header = self.inkey
                head = self.read(4)
                n = struct.unpack(">I", chacha(header, self.inseq, 0, head))[0]
                if n > 40000:
                    raise ValueError("bad length")
                body, tag = self.read(n), self.read(16)
                once = chacha(main, self.inseq, 0, bytes(32))
                if poly1305(once, head + body) != tag:
                    raise ValueError("bad tag")
                body = chacha(main, self.inseq, 1, body)
            self.inseq += 1
            payload = body[1:len(body) - body[0]]
            if payload[0] == 1:
                raise EOFError
            if payload[0] not in (2, 3, 4):     # ignore, unimplemented, debug
                return payload

    def send(self, payload, bad=None):
        size = 8
        n = len(payload) + 1 + (0 if self.outkey else 4)
        pad = size - n % size
        if pad < 4:
            pad += size
        body = bytes([pad]) + payload + os.urandom(pad)
        if self.outkey is None:
            data = struct.pack(">I", len(body)) + body
        else:
            main, header = self.outkey
            length = 0x10010 if bad == "length" else len(body)
            data = (chacha(header, self.outseq, 0, struct.pack(">I", length)) +
                    chacha(main, self.outseq, 1, body))
            data += poly1305(chacha(main, self.outseq, 0, bytes(32)), data)
            if bad == "bit":
                data = data[:9] + bytes([data[9] ^ 1]) + data[10:]
        self.outseq += 1
        self.conn.sendall(data)

    def kex(self, first=None):
        """a key exchange; first is the client's KEXINIT, if it came"""
        def names(*a):
            return b"".join(string(x) for x in a)
        cipher, none = b"chacha20-poly1305@openssh.com", b"none"
        mac = b"hmac-sha2-256"
        mine = (b"\x14" + os.urandom(16) +
                names(b"curve25519-sha256,kex-strict-s-v00@openssh.com",
                      b"ssh-ed25519", cipher, cipher, mac, mac, none, none,
                      b"", b"") + b"\0" + bytes(4))
        self.send(mine)
        theirs = first or self.recv()
        strict = b"kex-strict-c-v00@openssh.com" in theirs
        r = Reader(theirs[17:])
        lists = [r.string().split(b",") for _ in range(10)]
        if r.take(1) != b"\0" and (lists[0][0] != b"curve25519-sha256" or
                                   lists[1][0] != b"ssh-ed25519"):
            self.recv()         # it guessed another exchange, and sent that
        r = Reader(self.recv())
        if r.take(1) != b"\x1e":
            raise ValueError("no ECDH_INIT")
        point = r.string()
        secret = os.urandom(32)
        mypoint = x25519(secret, bytes([9]) + bytes(31))
        shared = mpint(x25519(secret, point))
        h = hashlib.sha256(string(self.ident) + string(b"SSH-2.0-tests") +
                           string(theirs) + string(mine) +
                           string(self.key.blob) + string(point) +
                           string(mypoint) + shared).digest()
        sig = self.key.sign(h)
        if self.port == 8224:
            sig = sig[:40] + bytes([sig[40] ^ 1]) + sig[41:]
        self.send(b"\x1f" + string(self.key.blob) + string(mypoint) +
                  string(string(b"ssh-ed25519") + string(sig)))
        self.send(b"\x15")
        if self.recv() != b"\x15":
            raise ValueError("no NEWKEYS")
        self.session = self.session or h
        if strict:
            self.inseq = self.outseq = 0

        def derive(c):
            k1 = hashlib.sha256(shared + h + c + self.session).digest()
            return k1, hashlib.sha256(shared + h + k1).digest()
        self.inkey, self.outkey = derive(b"C"), derive(b"D")

    def auth(self):
        r = Reader(self.recv())
        if r.take(1) != b"\5" or r.string() != b"ssh-userauth":
            raise ValueError("no service request")
        if self.port in (8225, 8226):
            self.send(b"\6" + string(b"ssh-userauth"),
                      "bit" if self.port == 8225 else "length")
        else:
            self.send(b"\6" + string(b"ssh-userauth"))
        while True:
            packet = self.recv()
            r = Reader(packet[1:])
            user, _, method = r.string(), r.string(), r.string()
            if method == b"password" and user == b"guest":
                r.take(1)
                if r.string() == b"Gu3st-pw":
                    break
            elif method == b"publickey" and user == b"keyed":
                signed = r.take(1) != b"\0"
                r.string()
                blob = r.string()
                if not signed:
                    self.send(b"\x3c" + string(b"ssh-ed25519") + string(blob))
                    continue
                data = packet[:len(packet) - len(r.b)]
                s = Reader(r.string())
                s.string()
                b = Reader(blob)
                b.string()
                if verify(b.string(), string(self.session) + data, s.string()):
                    break
            can = b"password" if user == b"guest" else b"publickey"
            self.send(b"\x33" + string(can) + b"\0")
        self.send(b"\x34")

    def run(self):
        self.conn.sendall(b"SSH-2.0-tests\r\n")
        self.ident = self.file.readline().rstrip(b"\r\n")
        self.kex()
        self.auth()
        r = Reader(self.recv())
        if r.take(1) != b"\x5a" or r.string() != b"session":
            raise ValueError("no session")
        # a channel's number may need all 32 bits
        self.peer, self.window, self.most = r.u32(), r.u32(), r.u32()
        mine = 0x80010002
        credit = 20000
        self.send(b"\x5b" + struct.pack(">IIII", self.peer, mine, credit,
                                        5000))
        waiting, command, ended = b"", None, False
        while True:
            packet = self.recv()
            kind, r = packet[0], Reader(packet[1:])
            if kind == 20:
                self.kex(packet)
                continue
            if kind == 80:                      # a global request
                r.string()
                if r.take(1) != b"\0":
                    self.send(b"\x52")
                continue
            if r.u32() != mine:
                raise ValueError("not our channel")
            if kind == 93:                      # more window
                self.window += r.u32()
            elif kind == 98:                    # a request
                what, reply = r.string(), r.take(1) != b"\0"
                if reply:
                    self.send(b"\x63" + struct.pack(">I", self.peer))
                if what == b"exec":
                    command = r.string().decode()
                    if command == "hello":
                        self.send(b"\x5f" + struct.pack(">II", self.peer, 1) +
                                  string(b"an-error-from-the-host\n"))
                        self.window -= 23
                        waiting = b"hello-from-the-host\n"
                    ended = command != "cat"
            elif kind == 94:                    # data
                data = r.string()
                credit -= len(data)
                if credit < 0:
                    raise ValueError("past the window")
                waiting += data
                self.send(b"\x5d" + struct.pack(">II", self.peer, len(data)))
                credit += len(data)
            elif kind == 96:                    # end of the input
                ended = True
            elif kind == 97:
                return
            while waiting and self.window:
                n = min(len(waiting), self.window, self.most)
                self.send(b"\x5e" + struct.pack(">I", self.peer) +
                          string(waiting[:n]))
                waiting = waiting[n:]
                self.window -= n
            if command is not None and ended and not waiting:
                status = (int(command.split()[1])
                          if command.startswith("status ") else 0)
                peer = struct.pack(">I", self.peer)
                self.send(b"\x60" + peer)
                self.send(b"\x62" + peer + string(b"exit-status") + b"\0" +
                          struct.pack(">I", status))
                self.send(b"\x61" + peer)
                command = None


def serve(conn, port, key):
    try:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        Session(conn, port, key).run()
    except (EOFError, OSError, ValueError):
        pass
    finally:
        conn.close()


def listen(port, key):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", port))
    s.listen(5)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=serve, args=(conn, port, key),
                         daemon=True).start()


def main():
    key, other = Key(b"the server of tests/network"), Key(b"another server")
    threads = [threading.Thread(target=listen,
                                args=(port, other if port == 8223 else key))
               for port in range(8222, 8227)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
