import importlib.util
import pathlib
import unittest


path = pathlib.Path(__file__).with_name("authentik-reconcile.py")
spec = importlib.util.spec_from_file_location("authentik_reconcile", path)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

GROUP = "11111111-1111-4111-8111-111111111111"
UID = "0" * 64


class Source:
    def __init__(self, fault=None):
        self.fault = fault
        self.reads = 0

    def request(self, path):
        if path == f"/api/v3/core/groups/{GROUP}/?include_users=false":
            self.reads += 1
            if self.fault == "503":
                raise bridge.Unavailable()
            members = [123, 456]
            if self.fault == "drift" and self.reads == 2:
                members = [456]
            return {"pk": GROUP, "name": "Registry", "parents": [], "children": [], "users": members}
        if path == "/api/v3/core/users/123/?include_groups=false":
            return {"pk": 123, "type": "internal", "uid": UID, "name": "Synthetic",
                    "username": "synthetic", "is_active": False}
        if path == "/api/v3/core/users/456/?include_groups=false":
            return {"pk": 456, "type": "service_account"}
        raise AssertionError(path)


class Registry:
    def __init__(self):
        self.writes = []

    def request(self, path, method="GET", value=None):
        if path != bridge.RECONCILIATION:
            raise AssertionError(path)
        if method == "GET":
            return {"revision": 8}
        self.writes.append((method, value))


class ReconciliationTest(unittest.TestCase):
    def test_uses_stable_keys_and_excludes_service_identities(self):
        source = Source()
        registry = Registry()
        bridge.reconcile(source, registry, [GROUP])
        self.assertEqual(source.reads, 2)
        self.assertEqual(len(registry.writes), 1)
        method, payload = registry.writes[0]
        self.assertEqual(method, "PUT")
        self.assertEqual(payload["revision"], 8)
        self.assertEqual(payload["users"], [{"externalId": UID, "userName": "synthetic",
                                            "displayName": "Synthetic", "active": False}])
        self.assertEqual(payload["groups"], [{"externalId": GROUP, "displayName": "Registry",
                                             "members": [{"value": UID}]}])

    def test_faults_report_failure_without_submitting_an_empty_snapshot(self):
        for fault, exception, code in (
            ("503", bridge.Unavailable, "source_unavailable"),
            ("drift", bridge.Incomplete, "snapshot_incomplete"),
        ):
            with self.subTest(fault=fault):
                registry = Registry()
                with self.assertRaises(exception):
                    bridge.reconcile(Source(fault), registry, [GROUP])
                self.assertEqual(len(registry.writes), 1)
                method, payload = registry.writes[0]
                self.assertEqual((method, payload["revision"], payload["code"]), ("POST", 8, code))


if __name__ == "__main__":
    unittest.main()
