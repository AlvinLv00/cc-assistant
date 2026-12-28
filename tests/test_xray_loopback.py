"""Opt-in end-to-end fixture; no production credentials, listeners, or remote sites."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
from threading import Thread
import time
import unittest
from unittest.mock import patch
import uuid

import diagnostics as d
import domain_audit
import oneclick as o


def unused_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def server(protocol, settings, port, target):
    spec = {"log":{"loglevel":"warning"},
            "inbounds":[{"protocol":protocol,"settings":settings,"listen":"127.0.0.1","port":port}],
            "routing":{"rules":[{"type":"field","ip":["127.0.0.1"],"port":str(target),"outboundTag":"next"}]},
            "outbounds":[{"protocol":"blackhole","tag":"deny"},
                         {"protocol":"freedom","tag":"next","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1"]}]}}]}
    with subprocess.Popen([os.environ["CC_TEST_XRAY"],"run","-c","stdin:","-format","json"],
                          stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                          creationflags=o.NO_WINDOW) as proc:
        try:
            proc.stdin.write(json.dumps(spec).encode())
            proc.stdin.close()
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1",port),timeout=.1):
                        break
                except OSError:
                    time.sleep(.04)
            else:
                raise RuntimeError("loopback listener failed")
            yield
        finally:
            proc.terminate()
            proc.wait(timeout=6)


class Reply(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


@unittest.skipUnless(os.getenv("CC_TEST_XRAY"),"set CC_TEST_XRAY to the local Xray executable")
class LoopbackTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root/"bin").mkdir()
        self.enterContext(patch.object(d, "xray", return_value=Path(os.environ["CC_TEST_XRAY"])))
        self.enterContext(patch.object(o, "service_domains_file", return_value=self.root/"additions.json"))

    def test_vmess_socks_break_restart_and_no_fallback(self):
        service = HTTPServer(("127.0.0.1",0), Reply)
        self.addCleanup(service.server_close)
        Thread(target=service.serve_forever,daemon=True).start()
        self.addCleanup(service.shutdown)
        ident = str(uuid.uuid4())
        front = unused_port()
        vmess = {"clients":[{"id":ident}]}
        socks = unused_port()
        with server("vmess",vmess,front,socks):
            account = {"user":"fixture","pass":uuid.uuid4().hex}
            auth = {"auth":"password","accounts":[account]}
            hops = [{"tag":"proxy","protocol":"socks","settings":{"servers":[
                     {"address":"127.0.0.1","port":socks,"users":[account]}]},"streamSettings":{"sockopt":{"dialerProxy":"front"}}},
                    {"tag":"front","protocol":"vmess","settings":{"vnext":[
                     {"address":"127.0.0.1","port":front,"users":[{"id":ident,"security":"auto"}]}]}}]
            with d.local_probe(self.root, {"outbounds":hops}, auth=True) as (port, secret):
                def request():
                    out = subprocess.run(["curl.exe","-q","--max-time","4","-s","--noproxy","",
                            "--proxy",f"socks5h://127.0.0.1:{port}","--proxy-user","probe:"+secret,
                            "-w","%{http_code}",f"http://127.0.0.1:{service.server_port}/"],
                            capture_output=True,creationflags=o.NO_WINDOW,timeout=7)
                    return out.returncode == 0 and out.stdout == b"204"
                with server("socks", auth, socks, service.server_port):
                    self.assertTrue(request())
                self.assertFalse(request())
                with server("socks", auth, socks, service.server_port):
                    self.assertTrue(request())

    def test_offline_route_decisions(self):
        assets = Path(os.environ["CC_TEST_XRAY"]).parent.parent
        for name in ("geoip.dat","geosite.dat"):
            shutil.copyfile(assets/name,self.root/"bin"/name)
        shutil.copyfile(o.HERE/o.ASSET,self.root/"bin"/o.ASSET)
        fixed = "fixture-proxy-" + o.FIXED
        rules = []
        o.save_lan_entries(["domain:office.ccfixture.net", "wiki.ccfixture.net"], [])
        for rule in o.routing_rules():
            if rule.pop("enabled",True):
                rule.pop("remarks",None)
                if rule["outboundTag"] == o.FIXED:
                    rule["outboundTag"] = fixed
                rules.append(dict(rule,type="field"))
        config = {"routing":{"domainStrategy":"AsIs","rules":rules},
                  "inbounds":[{"listen":"127.0.0.1","protocol":"mixed","port":10808,"tag":"socks"}],
                  "outbounds":[{"tag":t} for t in ["proxy",fixed,"direct","block"]]}
        assigned = set(d.sample_hosts(d.service_samples(d.service_groups())))
        self.assertTrue({"api.anthropic.com", "statsig.anthropic.com", "http-intake.logs.us5.datadoghq.com",
                         "browser-intake-us5-datadoghq.com", "o1158394.ingest.us.sentry.io",
                         "cloudcode-pa.googleapis.com", "antigravity.google", "businessaicode.googleapis.com",
                         "gemini.google.com", "generativelanguage.googleapis.com", "gemini.gstatic.com",
                         "muse.ai", "api.meta.ai", "dev.meta.ai"} <= assigned)
        current = set(domain_audit.SHARED_HOSTS) | {"mail.google.com","accounts.google.com","www.google.com",
                     "www.gstatic.com","lh3.googleusercontent.com","clients2.google.com",
                     "oauth2.googleapis.com","www.facebook.com","www.instagram.com","www.meta.com"}
        domestic = {"www.baidu.com","www.qq.com","unlisted.example.cn","hr.office.ccfixture.net",
                    "wiki.ccfixture.net","portal.internal","office.home.arpa"}
        current.update({"notoffice.ccfixture.net", "other.wiki.ccfixture.net"})
        self.assertTrue(d.verify_split(self.root, config))
        matches = d.simulate_routes(self.root,config, sorted(assigned | current | domestic))
        for group, tag in ((assigned,fixed),(current,"proxy"),(domestic,"direct")):
            for host in group:
                self.assertEqual(matches[host],tag,host)
        config["routing"]["rules"].insert(0, {"type":"field","outboundTag":"block",
            "domain":["full:o1158394.ingest.us.sentry.io", "full:cdn.jsdelivr.net", "full:api.meta.ai"]})
        for node in config["outbounds"]:
            node["protocol"] = {"block":"blackhole", "direct":"freedom"}.get(node["tag"],"socks")
        with patch.object(d, "active_runtime", return_value=(self.root,config)):
            report, _ = d.audit_claude_domains()
        self.assertIn("Claude    43/44", report)
        self.assertIn("固定出口　153.61.224.1", report)
        self.assertIn("固定出口　160.79.104.1", report)
        self.assertIn("阻断　2607:6bc0::1", report)
        self.assertIn("当前代理　maps.googleapis.com", report)
        self.assertIn("42 个域名", report)
        self.assertIn("Meta Muse    5/6", report)
        self.assertIn("阻断　o1158394.ingest.us.sentry.io", report)
        self.assertIn("共享依赖受阻　cdn.jsdelivr.net", report)
        config["inbounds"][0]["tag"] = "socks2"
        dedicated = d.simulate_routes(self.root, config, domain_audit.REVIEW_HOSTS)
        self.assertEqual(dedicated, dict.fromkeys(domain_audit.REVIEW_HOSTS, fixed))
