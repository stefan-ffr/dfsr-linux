import logging
import os
import shutil
import tempfile
import unittest
from unittest import mock

from dfsrlinux import adconfig, config, sync
from dfsrlinux.directory import DirectoryError
from dfsrlinux.receiver import ReceiveError, Result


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


class UnknownPartner(unittest.TestCase):
    def test_looks_into_the_directory_once(self):
        service = sync.Service(None)
        with mock.patch.object(sync.threading, "Timer") as timer:
            service._look_again()
            service._look_again()
            timer.assert_called_once()
            self.assertFalse(service._reload.is_set())
            timer.call_args.args[1]()
            self.assertTrue(service._reload.is_set())
            service._look_again()
            self.assertEqual(timer.call_count, 2)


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


class Synchronize(unittest.TestCase):
    def run_with(self, *failed):
        service = sync.Service(None)
        service.status = mock.Mock()
        member, transport, slept = mock.Mock(), mock.Mock(), []
        member.synchronize.side_effect = [
            (Result(1, 0, 0, n), "generation") for n in failed]
        with mock.patch.object(sync.time, "sleep", slept.append), \
                mock.patch("builtins.print"):
            try:
                service._synchronize("host", transport, None, None, "a", member)
            finally:
                self.assertEqual(member.synchronize.call_count, len(failed))
                self.slept, self.notify = slept, transport.notify

    def test_failed_objects_are_soon_asked_for_again(self):
        self.run_with(2, 1, 0)
        self.assertEqual(self.slept, [1, 2])
        self.notify.assert_called_once()

    def test_gives_the_other_folders_a_turn(self):
        with self.assertRaisesRegex(ReceiveError, "incomplete"):
            self.run_with(*[1] * (len(sync.SOON) + 1))
        self.notify.assert_not_called()


class Scan(unittest.TestCase):
    def test_looks_at_everything_first_and_from_time_to_time(self):
        service = sync.Service(None)
        service.status, clock = mock.Mock(), [0]
        service.settings = mock.Mock(scan_interval=10)
        member, scanner = mock.MagicMock(read_only=False), mock.Mock()
        scanner.more = scanner.failed = False
        events, calls = [True, False, True] + [False] * 200, []

        def wait(timeout):
            happened = events.pop(0)
            clock[0] += 0 if happened else timeout
            return happened

        def scan(partly):
            calls.append((partly, clock[0]))
            if len(calls) == 4:
                raise KeyboardInterrupt
            return 0
        scanner.wait, scanner.scan = wait, scan

        def sleep(seconds):
            clock[0] += seconds
        with mock.patch.object(sync, "Scanner", return_value=scanner), \
                mock.patch.object(sync.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(sync.time, "sleep", sleep), \
                self.assertRaises(KeyboardInterrupt):
            service._scan(mock.Mock(), member)
        self.assertEqual([partly for partly, _ in calls],
                         [False, True, True, False])
        self.assertLess(calls[1][1], 3)
        self.assertGreaterEqual(calls[3][1], sync.EVERYTHING)


class OpenBelow(unittest.TestCase):
    def test_links_are_not_followed(self):
        top = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, top)
        base, outside = top + "/base", top + "/outside"
        os.mkdir(base), os.makedirs(outside + "/sub")
        with self.assertRaises(FileNotFoundError):
            sync.open_below(base, base + "/a/b")
        fd = sync.open_below(base, base + "/a/b", create=True)
        self.addCleanup(os.close, fd)
        self.assertTrue(os.path.samestat(os.fstat(fd), os.stat(base + "/a/b")))
        os.symlink(outside, base + "/link")
        for path in ("/link", "/link/sub", "/link/new"):
            with self.assertRaises(OSError):
                sync.open_below(base, base + path, create=True)
        self.assertEqual(os.listdir(outside), ["sub"])
        for path in (base, outside):
            with self.assertRaises(ReceiveError):
                sync.open_below(base, path, create=True)


if __name__ == "__main__":
    unittest.main()
