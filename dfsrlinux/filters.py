"""Names that are not replicated: msDFSR-FileFilter and -DirectoryFilter.

What Windows Server 2022 does, see docs/windows-findings.md:

- A replicated file that gets a filtered name is deleted on the partners, and
  one that loses it is new to them.
- If a filter is added, every server forgets what matches and leaves it where it
  is. Nobody deletes anything. Without the filter these files are new.
"""

import fnmatch
import re


class Filter:
    """files, directories: comma-separated patterns with * and ?"""

    def __init__(self, files="", directories=""):
        self.files, self.directories = _patterns(files), _patterns(directories)
        self._file = _compile(self.files)
        self._directory = _compile(self.directories)

    def __call__(self, name, directory):
        pattern = self._directory if directory else self._file
        return pattern is not None and pattern.fullmatch(name) is not None

    def __str__(self):
        return "%s/%s" % (", ".join(self.files), ", ".join(self.directories))

    def __eq__(self, other):
        return str(self) == str(other)

    __hash__ = None


def _patterns(text):
    """Without duplicates and in a fixed order, so that they can be compared."""
    return sorted({p.strip().lower() for p in (text or "").split(",")} - {""})


def _compile(patterns):
    if not patterns:
        return None
    # Square brackets have no meaning on Windows.
    return re.compile("|".join(fnmatch.translate(p.replace("[", "[[]"))
                               for p in patterns), re.IGNORECASE)
