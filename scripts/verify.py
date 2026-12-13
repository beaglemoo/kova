"""Run a disposable, loopback-only acceptance test against a built Kova binary."""
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

BIN = str(Path(sys.argv[1] if len(sys.argv) > 1 else "./kova").resolve())
TOKEN = secrets.token_hex(32)


def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


admin, console, frontend, second, backend = [unused_port() for _ in range(5)]
assert len({admin, console, frontend, second, backend}) == 5


def request(port, path="/", payload=None, token=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    headers = {"Authorization": "Bearer " + token} if token else {}
    conn.request("POST" if payload else "GET", path, json.dumps(payload) if payload else None, headers)
    response = conn.getresponse()
    status, data = response.status, response.read()
    conn.close()
    return status, data


def api(action="state", **fields):
    payload = {"service": "demo", **fields} if action != "state" else None
    status, data = request(console, "/api/" + action, payload, TOKEN)
    assert status == 200, (action, status, data)
    return json.loads(data)


def run(directory):
    env = dict(os.environ, KOVA_TOKEN=TOKEN, XDG_DATA_HOME=directory, XDG_CONFIG_HOME=directory)
    conf = Path(directory, "Caddyfile")
    conf.write_text(f"""{{
 admin 127.0.0.1:{admin}
 auto_https off
 persist_config off
 order coraza_waf first
 kova_console {{
  data_dir {directory}/data
  listen 127.0.0.1:{console}
 }}
}}
http://127.0.0.1:{frontend} {{
 bind 127.0.0.1
 coraza_waf {{
  directives `
   SecRuleEngine On
   SecRule REQUEST_URI "@streq /deny-test" "id:10001,phase:1,deny,status:403,nolog"
  `
 }}
 kova demo 10
 reverse_proxy 127.0.0.1:{backend}
}}
http://127.0.0.1:{second} {{
 bind 127.0.0.1
 kova sibling 10
 reverse_proxy 127.0.0.1:{backend}
}}
http://127.0.0.1:{backend} {{
 bind 127.0.0.1
 respond /missing 404
 respond "ok"
}}
""")
    proc = subprocess.Popen([BIN, "run", "--config", str(conf)], env=env)
    try:
        for _ in range(200):
            assert proc.poll() is None
            try:
                if request(console)[0] == 200:
                    break
            except OSError:
                time.sleep(0.05)
        assert request(console, "/api/state")[0] == 401
        assert request(console, "/metrics")[0] == 401
        assert request(frontend, "/deny-test")[0] == 403
        assert request(frontend, "/missing")[0] == 404
        for i in range(400):
            assert request(frontend, "/api/demo?secret=synthetic")[0] == 200
        time.sleep(0.6)
        state = api()
        assert state["services"][0]["requests"] == 401
        assert state["dropped"] == 0 and state["events"]
        assert "synthetic" not in json.dumps(state)
        api("feedback", id=state["events"][0]["id"], label="benign")
        assert api()["events"][0]["label"] == "benign"
        api("train")
        candidate = api()["services"][0]["candidate"]
        assert candidate["test"] > 0
        print("replay", candidate)
        api("replay")
        api("promote")
        api("mode", mode="shadow")
        for _ in range(10):
            assert request(frontend, "/auth")[0] == 200
        api("mode", mode="limit")
        limited = [request(frontend, "/auth")[0] for _ in range(20)]
        assert 429 in limited, limited
        api("mode", mode="block")
        blocked = [request(frontend, "/auth")[0] for _ in range(20)]
        assert 403 in blocked, blocked
        assert request(second)[0] == 200
        api("mode", mode="observe")
        assert request(frontend)[0] == 200
        for _ in range(50):
            request(frontend, "/media.ts")
        api("train")
        api("promote")
        api("rollback")
        assert b'kova_requests_total{service="demo"}' in request(console, "/metrics", token=TOKEN)[1]
        subprocess.run([BIN, "reload", "--config", str(conf), "--address", f"127.0.0.1:{admin}", "--force"], env=env, check=True)
        assert request(frontend) == (200, b"ok")
        assert api()["services"][0]["version"] > 0
        # A subsequent probe must leave the response intact, but also cover
        # the preceding preview requests in the same service.
        assert request(frontend, "/.git/config")[0] == 200
        time.sleep(0.45)
        state = api()
        assert state["events"][0]["exclusion"] == "probe"
        assert state["services"][0]["training"]["eligible"] == 1  # Reviewed benign above.
        assert state["services"][1]["training"]["eligible"] == 1
        assert not state["crowdsec"]["configured"]
        snapshot = Path(directory, "bans.json")
        snapshot.write_text("[]")
        conf.write_text(conf.read_text().replace("kova_console {", "kova_console {\n  crowdsec_source " + str(snapshot)))
        subprocess.run([BIN, "reload", "--config", str(conf), "--address", f"127.0.0.1:{admin}", "--force"], env=env, check=True)
        assert request(second, "/ordinary") == (200,b"ok")
        snapshot.write_text(json.dumps([{"scope":"Ip","type":"ban","value":"127.0.0.1","duration":"1h"}]))
        # The pre-training refresh must catch the decision immediately.
        assert request(console,"/api/train",{"service":"sibling"},TOKEN)[0] == 409
        time.sleep(0.45)
        state = api()
        assert state["crowdsec"]["healthy"]
        assert state["services"][1]["training"]["reasons"]["crowdsec"] == 2
        assert state["events"][0]["exclusion"] == "crowdsec"
        assert state["events"][0]["action"] == "allow"
        snapshot.write_text("{")
        assert request(console,"/api/train",{"service":"sibling"},TOKEN)[0] == 503
        assert request(second, "/ordinary") == (200,b"ok")
        assert not api()["crowdsec"]["healthy"]
        print("PASS local quarantine, service boundaries, late ban, feed outage")
        print("PASS proxy, Coraza, privacy, feedback, replay, shadow, 429, 403, isolation, rollback, reload")
    finally:
        proc.terminate()
        proc.wait(timeout=15)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(directory)
