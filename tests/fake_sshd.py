"""测试用的本机 SSH 服务器（只监听 127.0.0.1）：支持密码登录和反向端口转发（tcpip-forward）。

用户名 tester，密码 secret。启动后打印一行 "PORT <端口>"。
远程端口被占用时拒绝转发请求，用来测试 Relay 换下一个端口的逻辑。
"""
import json
import select
import socket
import threading

import paramiko

HOST_KEY = paramiko.RSAKey.generate(2048)
transports = []
authorized = set()  # 仅模拟本进程内的测试授权，从不执行客户端命令或写入系统。


def pipe(sock: socket.socket, channel: paramiko.Channel) -> None:
    try:
        while True:
            readable, _, _ = select.select([sock, channel], [], [], 1)
            if sock in readable:
                data = sock.recv(65536)
                if not data:
                    break
                channel.sendall(data)
            if channel in readable:
                data = channel.recv(65536)
                if not data:
                    break
                sock.sendall(data)
    except (OSError, EOFError):
        pass
    finally:
        sock.close()
        channel.close()


class Server(paramiko.ServerInterface):
    def __init__(self, transport: paramiko.Transport) -> None:
        self.transport = transport
        self.listeners: dict[int, socket.socket] = {}

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_password(self, username, password):
        ok = username in ("tester", "restricted", "noverify") and password == "secret"
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        ok = (username, key.get_base64()) in authorized
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        if not command.startswith(b"python3 -I -S -c '") or not command.endswith(b"'"):
            return False
        if b"authorized_keys" not in command or command.count(b"'") != 2:
            return False
        threading.Thread(target=self._simulate_install, args=(channel,), daemon=True).start()
        return True

    def _simulate_install(self, channel):
        try:
            raw = b""
            channel.settimeout(5)
            while chunk := channel.recv(1024):
                raw += chunk
                if len(raw) > 16384:
                    raise ValueError()
            request = json.loads(raw)
            user = self.transport.get_username()
            assert set(request) == {"user", "line", "old"}
            assert user == request["user"]
            alg, data, label = request["line"].split()
            assert alg == "ssh-ed25519" and label == "Relay"
            assert not request["old"] or (user, request["old"]) in authorized
            if (user, data) in authorized or user == "restricted":
                channel.send_exit_status(23)
            else:
                if user != "noverify":
                    authorized.add((user, data))
                channel.sendall(b"relay-key-added\n")
                channel.send_exit_status(0)
        except Exception:
            channel.send_exit_status(1)
        finally:
            channel.close()

    def check_global_request(self, kind, msg):
        return True  # keepalive / ping

    def check_port_forward_request(self, address, port):
        if address != "127.0.0.1":
            return False
        listener = socket.socket()
        try:
            listener.bind((address, port))
            listener.listen(16)
        except OSError:
            listener.close()
            return False
        self.listeners[port] = listener
        threading.Thread(target=self._accept, args=(listener, address, port), daemon=True).start()
        return port

    def cancel_port_forward_request(self, address, port):
        listener = self.listeners.pop(port, None)
        if listener:
            listener.close()

    def _accept(self, listener: socket.socket, address: str, port: int) -> None:
        while True:
            try:
                conn, origin = listener.accept()
            except OSError:
                return
            try:
                channel = self.transport.open_forwarded_tcpip_channel(origin, (address, port))
            except Exception:
                channel = None
            if channel is None:
                conn.close()
                continue
            threading.Thread(target=pipe, args=(conn, channel), daemon=True).start()


def main() -> None:
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    print("PORT", server.getsockname()[1], flush=True)
    while True:
        conn, _ = server.accept()
        transport = paramiko.Transport(conn)
        transport.add_server_key(HOST_KEY)
        transports.append(transport)
        try:
            transport.start_server(server=Server(transport))
        except Exception:
            pass


if __name__ == "__main__":
    main()
