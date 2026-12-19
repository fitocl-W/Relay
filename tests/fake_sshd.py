"""测试用的本机 SSH 服务器（只监听 127.0.0.1）：支持密码登录和反向端口转发（tcpip-forward）。

用户名 tester，密码 secret。启动后打印一行 "PORT <端口>"。
远程端口被占用时拒绝转发请求，用来测试 Relay 换下一个端口的逻辑。
"""
import select
import socket
import threading

import paramiko

HOST_KEY = paramiko.RSAKey.generate(2048)
transports = []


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
        return "password"

    def check_auth_password(self, username, password):
        ok = (username, password) == ("tester", "secret")
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_global_request(self, kind, msg):
        return True  # keepalive / ping

    def check_port_forward_request(self, address, port):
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
