"""用独立项目、临时卷和虚拟客户端检查 RP。只向指定 OP 请求公开 Discovery。"""
import http.client
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[1]
HOST = "rp.example.org"
ORIGIN = "https://" + HOST


def smoke(directory, issuer):
    project = "rp-test-" + os.urandom(6).hex()
    spec = (ROOT / "compose.yaml").read_text()
    spec = spec.replace("build: .", f'build: "{ROOT}"').replace(
        "${OIDC_DEMO_HOST_PORT:-8081}", "0")
    (directory / "compose.yaml").write_text(spec)
    config = directory / ".env"
    config.write_text(f"""OIDC_DEMO_ISSUER={issuer}
OIDC_DEMO_CLIENT_ID=fixture
OIDC_DEMO_CLIENT_SECRET_B64=Zml4dHVyZQ==
OIDC_DEMO_PUBLIC_URL={ORIGIN}
OIDC_DEMO_LISTEN_ADDR=:8080
OIDC_DEMO_DB_PATH=/data/demo.db
""")
    config.chmod(0o640)

    def compose(*args):
        return subprocess.check_output(
            ["docker", "compose", "-p", project, "-f", "compose.yaml", *args],
            cwd=directory, text=True).strip()

    def request(path, status, method="GET", cookie=""):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            conn.request(method, path, headers={"Host": HOST, "Origin": ORIGIN, "Cookie": cookie})
            res = conn.getresponse()
            res.read()
            if res.status != status:
                raise RuntimeError(f"{method} {path.split('?')[0]}: {res.status}, expected {status}")
            return res.headers
        finally:
            conn.close()

    def ready():
        for _ in range(30):
            try:
                request("/", 200)
                return
            except (OSError, http.client.HTTPException):
                time.sleep(0.5)
        raise RuntimeError("RP 启动超时")

    try:
        compose("up", "-d", "--build")
        port = int(compose("port", "demo", "8080").split(":")[-1])
        ready()
        compose("exec", "-T", "demo", "sh", "-ec",
                'test "$(id -u)" = 10001 && test -w /data/demo.db && test ! -w /run/ginkgoid-rp/config.env')
        request("/terms", 200)
        request("/static/session.js", 200)
        request("/session", 401)
        headers = request("/login", 303, "POST")
        location = urlsplit(headers["Location"])
        if "https://" + location.netloc != issuer or location.scheme != "https":
            raise RuntimeError("授权地址异常")
        state = parse_qs(location.query)["state"][0]
        cookie = headers["Set-Cookie"].split(";")[0]
        compose("restart", "demo")
        port = int(compose("port", "demo", "8080").split(":")[-1])
        ready()
        path = "/callback?" + urlencode(dict(state=state, iss=issuer, error="access_denied"))
        if "Set-Cookie" not in request(path, 400, cookie=cookie):
            raise RuntimeError("重启后未消费待办")
        if "Set-Cookie" in request(path, 400, cookie=cookie):
            raise RuntimeError("重复消费待办")
        compose("stop", "demo")
        if "收到退出信号" not in compose("logs", "demo"):
            raise RuntimeError("缺少停机记录")
        print("Compose smoke passed")
    except Exception:
        print(compose("logs", "--tail=5", "demo"), file=sys.stderr)
        raise
    finally:
        compose("down", "-v", "--rmi", "local")


if __name__ == "__main__":
    issuer = sys.argv[1]
    if not issuer.startswith("https://") or any(c in issuer for c in "\r\n "):
        raise SystemExit("请指定 HTTPS issuer")
    with tempfile.TemporaryDirectory() as tmp:
        smoke(Path(tmp), issuer)
