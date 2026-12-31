import contextlib
import io
import unittest
from uuid import UUID, uuid4

from dfsrlinux import adconfig, frstrans, probe
from tests.fakes import FrsServer


class Codec(unittest.TestCase):
    def test_guid_wire_format(self):
        sent = {}

        class Conn:
            def request(self, opnum, data):
                sent[opnum] = data
                return b"\0" * 4

        frstrans.FrsTransport(Conn()).check_connectivity(
            UUID("00112233-4455-6677-8899-aabbccddeeff"), UUID(int=1))
        self.assertEqual(sent[0].hex(),
                         "33221100554477668899aabbccddeeff" + "00" * 15 + "01")

    def test_short_response_is_an_error(self):
        class Conn:
            def request(self, opnum, data):
                return b"\0" * 4

        with self.assertRaises(ValueError):
            frstrans.FrsTransport(Conn()).establish_connection(uuid4(), uuid4())


class Probe(unittest.TestCase):
    def setUp(self):
        self.group, self.conn, self.folder = uuid4(), uuid4(), uuid4()
        self.partnership = adconfig.Partnership(
            "rg", self.group, [adconfig.Folder("data", self.folder)],
            [adconfig.Connection(self.conn, True)], [])

    def run_probe(self, server, connection=None, version=0x00050002):
        report = probe.Report(as_json=False)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            probe.run_calls(report, frstrans.FrsTransport(server),
                            self.partnership, connection or self.conn, version)
            code = report.finish()
        return code, out.getvalue()

    def test_success(self):
        code, out = self.run_probe(FrsServer(self.group, self.conn, self.folder))
        self.assertEqual(code, 0, out)
        self.assertIn("Windows Server 2012 R2 or later", out)

    def test_unknown_connection(self):
        code, out = self.run_probe(
            FrsServer(self.group, self.conn, self.folder), uuid4())
        self.assertEqual(code, 1)
        self.assertIn("FRS_ERROR_CONNECTION_INVALID", out)
        self.assertNotIn("EstablishSession", out)

    def test_incompatible_version(self):
        code, out = self.run_probe(
            FrsServer(self.group, self.conn, self.folder), version=0x00060000)
        self.assertEqual(code, 1)
        self.assertIn("FRS_ERROR_INCOMPATIBLE_VERSION", out)

    def test_disabled_connection_is_not_chosen(self):
        off = adconfig.Connection(uuid4(), False)
        self.assertEqual(probe.choose_connection(
            self.partnership._replace(inbound=[off] + self.partnership.inbound)),
            self.conn)
        with self.assertRaises(adconfig.DirectoryError):
            probe.choose_connection(self.partnership._replace(inbound=[off]))


if __name__ == "__main__":
    unittest.main()
