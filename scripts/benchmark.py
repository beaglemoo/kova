#!/usr/bin/env python3
"""Compare Kova and Coraza request overhead on a Linux loopback host.

The benchmark is deliberately sequential. It measures proxy work without hiding
tail latency behind client-side connection contention. Run it on the target LXC
with a released Kova binary, for example:

    scripts/benchmark.py --kova /usr/local/bin/kova --output benchmark.json

It starts a synthetic upstream on loopback and leaves no configuration behind.
"""

import argparse
import http.client
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


WARMUP = 500
REQUESTS = 1000


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Upstream(BaseHTTPRequestHandler):
    disable_nagle_algorithm = True
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def request(port_number, path="/api/benchmark", method="GET", body=None, token=None):
    headers = {"Connection": "close"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if body is not None:
        headers["Content-Type"] = "application/json"
    connection = http.client.HTTPConnection("127.0.0.1", port_number, timeout=15)
    started = time.perf_counter_ns()
    connection.request(method, path, body, headers)
    response = connection.getresponse()
    data = response.read()
    elapsed = (time.perf_counter_ns() - started) / 1_000_000
    status = response.status
    connection.close()
    return status, data, elapsed


def wait_ready(process, console):
    for _ in range(300):
        if process.poll() is not None:
            raise RuntimeError("Kova stopped during startup")
        try:
            if request(console, "/")[0] == 200:
                return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError("timed out waiting for Kova console")


def proc_usage(pid):
    """Return RSS KiB and cumulative user+system CPU seconds from procfs."""
    try:
        status = Path(f"/proc/{pid}/status").read_text()
        rss = next(int(line.split()[1]) for line in status.splitlines() if line.startswith("VmRSS:"))
        fields = Path(f"/proc/{pid}/stat").read_text().split()
        cpu = (int(fields[13]) + int(fields[14])) / os.sysconf("SC_CLK_TCK")
        return rss, cpu
    except (FileNotFoundError, StopIteration):
        return None, None


def percentile(values, fraction):
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round((len(ordered) - 1) * fraction)))
    return ordered[index]


def caddyfile(frontend, backend, console, directory, token, kova, coraza):
    global_options = ["admin off", "auto_https off", "persist_config off"]
    if coraza:
        global_options.append("order coraza_waf first")
    if kova:
        global_options.append("kova_console {\n  data_dir " + str(Path(directory, "data")) + "\n  listen 127.0.0.1:" + str(console) + "\n}")
    waf = ""
    if coraza:
        waf = """\n coraza_waf {
  load_owasp_crs
  directives `
   Include @coraza.conf-recommended
   SecRuleEngine On
   Include @crs-setup.conf.example
   Include @owasp_crs/*.conf
  `
 }"""
    handler = "\n kova benchmark 100000" if kova else ""
    return "{\n " + "\n ".join(global_options) + "\n}\n" + f"""http://127.0.0.1:{frontend} {{
 bind 127.0.0.1{waf}{handler}
 reverse_proxy 127.0.0.1:{backend}
}}
"""


def api(console, token, endpoint, payload=None):
    body = json.dumps(payload).encode() if payload is not None else None
    status, data, _ = request(console, "/api/" + endpoint, "POST" if body else "GET", body, token)
    if status != 200:
        raise RuntimeError(f"API {endpoint} returned {status}: {data[:200]!r}")
    return json.loads(data)


def run_case(binary, name, use_kova, use_coraza, upstream_port, output_dir):
    frontend, console = port(), port()
    token = secrets.token_hex(32)
    configuration = caddyfile(frontend, upstream_port, console, Path(output_dir, name), token, use_kova, use_coraza)
    config_path = Path(output_dir, f"{name}.Caddyfile")
    config_path.write_text(configuration)
    env = dict(os.environ, KOVA_TOKEN=token, XDG_DATA_HOME=output_dir, XDG_CONFIG_HOME=output_dir)
    log = Path(output_dir, f"{name}.log").open("wb")
    process = subprocess.Popen([binary, "run", "--config", str(config_path)], stdout=log, stderr=subprocess.STDOUT, env=env)
    try:
        if use_kova:
            wait_ready(process, console)
        else:
            for _ in range(400):
                try:
                    if request(frontend)[0] == 200:
                        break
                except OSError:
                    time.sleep(0.02)
            else:
                raise RuntimeError("timed out waiting for proxy")

        # Kova needs representative history before fitting. This is excluded
        # from the reported 500 warmup and 1000 measurement requests.
        if use_kova:
            for _ in range(400):
                if request(frontend)[0] != 200:
                    raise RuntimeError("training request failed")
            api(console, token, "train", {"service": "benchmark"})
            api(console, token, "promote", {"service": "benchmark"})
            api(console, token, "mode", {"service": "benchmark", "mode": "shadow"})

        for _ in range(WARMUP):
            if request(frontend)[0] != 200:
                raise RuntimeError("warmup request failed")
        rss_before, cpu_before = proc_usage(process.pid)
        started = time.monotonic()
        timings = []
        for _ in range(REQUESTS):
            status, _, elapsed = request(frontend)
            if status != 200:
                raise RuntimeError(f"measurement request returned {status}")
            timings.append(elapsed)
        elapsed = time.monotonic() - started
        rss_after, cpu_after = proc_usage(process.pid)
        dropped = 0
        if use_kova:
            state = api(console, token, "state")
            dropped = state["dropped"]
        return {
            "name": name,
            "requests": REQUESTS,
            "warmup": WARMUP,
            "p50_ms": round(percentile(timings, .50), 3),
            "p95_ms": round(percentile(timings, .95), 3),
            "p99_ms": round(percentile(timings, .99), 3),
            "throughput_rps": round(REQUESTS / elapsed, 1),
            "rss_kib": rss_after,
            "cpu_seconds": None if cpu_before is None or cpu_after is None else round(cpu_after - cpu_before, 3),
            "drops": dropped,
        }
    finally:
        process.send_signal(signal.SIGTERM)
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        log.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kova", default="./kova", help="Kova binary with Coraza compiled in")
    parser.add_argument("--output", default="benchmark.json", help="JSON report path")
    args = parser.parse_args()
    binary = str(Path(args.kova).resolve())
    if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
        parser.error("--kova must name an executable binary")
    server = ThreadingHTTPServer(("127.0.0.1", port()), Upstream)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    upstream_port = server.server_address[1]
    try:
        with tempfile.TemporaryDirectory(prefix="kova-benchmark-") as directory:
            cases = [
                ("caddy", False, False),
                ("kova-shadow", True, False),
                ("coraza-crs", False, True),
                ("kova-shadow-coraza-crs", True, True),
            ]
            results = [run_case(binary, *case, upstream_port, directory) for case in cases]
    finally:
        server.shutdown()
        server.server_close()
    report = {"platform": os.uname().sysname, "kernel": os.uname().release, "results": results}
    Path(args.output).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
