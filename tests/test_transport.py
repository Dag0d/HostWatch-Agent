"""Protocol tests with temporary credentials only."""

import http.client
import http.server
import json
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent import hostwatch_agent as agent


class TransportTests(unittest.TestCase):
    def test_receipt_retry(self):
        config = agent.AgentConfig("node", "uid")
        with tempfile.TemporaryDirectory() as work, patch.object(
            agent, "DEFAULT_STATE_PATH", Path(work) / "state.json"
        ), patch.object(agent, "send_json", side_effect=[OSError(), {}]) as send:
            command = {"id": "a" * 32}
            self.assertTrue(agent.acknowledge_delivery(config, command))
            self.assertFalse(agent.acknowledge_delivery(config, command))
            self.assertEqual(send.call_count, 2)

    def test_encrypted_poll(self):
        secret = "b" * 64
        def server(url, payload):
            self.assertNotIn(secret, str(payload))
            if payload["challenge"] is True:
                return {"challenge": "a" * 64}
            data = agent.hw_transport.unseal(agent.hw_transport.transport_key(secret, "endpoint", "request"), "a"*64, payload)
            self.assertEqual(data, {"test": 1})
            return agent.hw_transport.seal(agent.hw_transport.transport_key(secret, "endpoint", "response"), payload["box"][:16], {"ok": True})

        with patch.object(agent.hw_transport, "_post_json", side_effect=server):
            self.assertTrue(agent.send_json("http://example.org/endpoint", {"node_secret": secret, "test": 1})["ok"])
        with patch.object(agent.hw_transport, "_post_json", return_value={"command": {}}):
            with self.assertRaises(agent.HostWatchRequestError):
                agent.send_json("http://example.org/endpoint", {"node_secret": secret})

    def test_pairing(self):
        with patch.object(agent, "ThreadingHTTPServer", side_effect=lambda addr, handler:
                          http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)), patch.object(
            agent, "detect_platform", return_value={}
        ), patch.object(agent, "save_config") as save:
            server = agent.PairingServer(agent.AgentConfig("node", "uid"), 0, "uid", 0)
            server.start()
            self.addCleanup(server.stop)
            code = server.session.code

            def call(path, body=None):
                client = http.client.HTTPSConnection("127.0.0.1", server._httpd.server_port,
                    context=ssl._create_unverified_context(), timeout=4)
                client.connect()
                cert = client.sock.getpeercert(binary_form=True)
                self.assertEqual(agent.hashlib.sha256(cert).hexdigest(), code.split(".")[0])
                client.request("POST" if body else "GET", "/api/hostwatch/pairing/" + path,
                               json.dumps(body) if body else None)
                response = client.getresponse()
                data = response.read()
                client.close()
                return response.status, json.loads(data) if response.status == 200 else {}

            self.assertNotIn("pairing_code", call("info")[1])
            base = {"ha_name": "Test", "ha_url": "http://example.org"}
            self.assertEqual(call("request", dict(base, pairing_code="wrong"))[0], 403)
            status, reply = call("request", dict(base, pairing_code=code))
            self.assertEqual(status, 200)
            self.assertEqual(call("request", dict(base, pairing_code=code))[0], 403)
            payload = dict(base, request_id=reply["request_id"], node_secret="a"*64, node_id="test")
            for i, key in enumerate(("heartbeat", "metrics", "command_result", "command_poll")):
                payload[key + "_webhook_url"] = base["ha_url"] + "/api/webhook/" + str(i)*32
            self.assertEqual(call("complete", payload)[0], 409)
            server.approve()
            self.assertEqual(call("complete", dict(payload, ha_url="https://other.invalid"))[0], 400)
            self.assertEqual(call("complete", payload)[0], 200)
            self.assertEqual(call("complete", payload)[0], 410)
            save.assert_called_once()
