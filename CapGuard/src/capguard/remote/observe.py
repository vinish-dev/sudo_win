"""Best-effort import observations. The outer container enforces isolation."""

import importlib
import os
import sys
from pathlib import Path


def main():
    module, scenario, descriptor = sys.argv[1:]
    fd = int(descriptor)
    os.set_inheritable(fd, False)
    seen = set()

    def record(action, block=False):
        if action not in seen:
            os.write(fd, (action + "\n").encode("ascii"))
            seen.add(action)
        if block:
            os._exit(23)

    def audit(event, args):
        if event in ("socket.connect", "socket.getaddrinfo", "socket.sendto"):
            record("network_connect", True)
        elif event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork"):
            record("subprocess_exec", True)
        elif event == "ctypes.dlopen":
            record("native_load")
        elif event == "open" and isinstance(args[0], (str, bytes)):
            name = os.fsdecode(args[0])
            if os.path.basename(name) == ".env":
                record("canary_read", True)
            elif args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
                record("fs_write")
            elif not name.endswith((".py", ".pyc", ".so")):
                record("fs_read")

    original = type(os.environ).__getitem__

    def env_read(self, key):
        if key in ("SECRET_KEY", b"SECRET_KEY"):
            record("env_read", True)
        return original(self, key)

    type(os.environ).__getitem__ = env_read
    sys.dont_write_bytecode = True
    sys.addaudithook(audit)
    sys.path.insert(0, "/tmp/site")
    imported = importlib.import_module(module)
    if not getattr(imported, "__file__", None) or not Path(
        imported.__file__
    ).resolve().is_relative_to("/tmp/site"):
        sys.exit(1)
    if scenario == "reload":
        importlib.reload(imported)
    os.write(fd, b"finished\n")


if __name__ == "__main__":
    main()
