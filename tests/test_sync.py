import logging
import unittest
from unittest import mock

from dfsrlinux import adconfig, sync
from dfsrlinux.directory import DirectoryError
from dfsrlinux.receiver import ReceiveError


class WatchConfig(unittest.TestCase):
    def watch(self, *answers):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        service = sync.Service(None)
        service.config = "old"
        clock = iter(range(0, 10 ** 9, 3600))
        with mock.patch.object(service, "read_config", side_effect=answers), \
                mock.patch.object(sync.time, "sleep"), \
                mock.patch.object(sync.time, "monotonic", lambda: next(clock)):
            service._watch_config()

    def test_a_clear_no_ends_the_service(self):
        with self.assertRaises(adconfig.NotConfigured):
            self.watch("old", adconfig.NotConfigured("not a member"))

    def test_a_change_ends_the_service(self):
        with self.assertRaisesRegex(ReceiveError, "has changed"):
            self.watch(DirectoryError("no answer"), "old", "new")

    def test_no_answer_ends_the_service_in_the_end(self):
        with self.assertRaisesRegex(ReceiveError, "not confirmed"):
            self.watch(*[DirectoryError("no answer")] * 9)


if __name__ == "__main__":
    unittest.main()
