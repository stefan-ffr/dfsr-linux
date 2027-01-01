import logging
import unittest
from unittest import mock

from dfsrlinux import adconfig, config, sync
from dfsrlinux.directory import DirectoryError
from dfsrlinux.receiver import ReceiveError


class WatchConfig(unittest.TestCase):
    def watch(self, *answers):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        service = sync.Service(None)
        service.config = {}
        service._reload = mock.Mock()
        clock = iter(range(0, 10 ** 9, 3600))
        with mock.patch.object(service, "read_config", side_effect=answers), \
                mock.patch.object(sync.time, "monotonic", lambda: next(clock)):
            service._watch_config()
        return service._end.get_nowait()

    def test_a_clear_no_ends_the_service(self):
        with self.assertRaises(adconfig.NotConfigured):
            self.watch({}, adconfig.NotConfigured("not a member"))

    def test_a_change_ends_the_service(self):
        self.assertIs(self.watch(DirectoryError("no answer"), {}, {"new": 1}),
                      sync.RESTART)

    def test_no_answer_ends_the_service_in_the_end(self):
        with self.assertRaisesRegex(ReceiveError, "not confirmed"):
            self.watch(*[DirectoryError("no answer")] * 9)


class ReadConfig(unittest.TestCase):
    def read(self, *answers):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        service = sync.Service(None)
        service.settings = config.parse("".join(
            "[%s]\ngroup = RG\nfolder = %s\npath = /srv/%s\nshare = %s\n"
            % (name, name, name, name) for name in ("a", "b")))
        login = mock.Mock(), mock.MagicMock(), None, None
        with mock.patch.object(service, "_login", return_value=login), \
                mock.patch.object(sync, "Directory"), \
                mock.patch.object(adconfig, "subscriptions", return_value=[]), \
                mock.patch.object(service, "_read_folder", side_effect=answers):
            return service.read_config()

    def test_one_missing_folder_does_not_stop_the_others(self):
        no = adconfig.NotConfigured("no such group")
        self.assertEqual(self.read(no, "found"), {"b": "found"})
        with self.assertRaises(adconfig.NotConfigured):
            self.read(no, no)


if __name__ == "__main__":
    unittest.main()
