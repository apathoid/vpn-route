"""Cancellation for foreground diagnostic children only, not ordinary run."""
import contextlib
import signal
import subprocess
import threading


class CheckInterrupted(BaseException):
    def __init__(self, signum):
        self.signum = signum


class CheckCancellation:
    def __init__(self):
        self.signum = None
        self.deferred = 0
        self.previous = {}

    def record(self, signum, _frame=None):
        if self.signum is None:
            self.signum = signum

    def handler(self, signum, frame):
        # Repeated signals cannot interrupt already-owned cleanup. Explicit
        # boundaries observe a signal that was recorded while deferred.
        if self.signum is not None:
            return
        self.record(signum, frame)
        if not self.deferred:
            self.check()

    def check(self):
        if self.signum is not None:
            raise CheckInterrupted(self.signum)

    def __enter__(self):
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                self.previous[sig] = signal.signal(sig, self.handler)
        return self

    def __exit__(self, *_):
        for sig, previous in self.previous.items():
            signal.signal(sig, previous)

    @contextlib.contextmanager
    def defer(self):
        """Record interruption across small ownership/commit boundaries."""
        self.deferred += 1
        try:
            yield
        finally:
            self.deferred -= 1

    def foreground(self, argv, *, timeout=None, **kwargs):
        """Preserve inherited TTY; no pipes, process group or generic relay.

        A direct signal to the CLI may not reach the child. Deliver it to
        the owned foreground child if necessary and wait before unwinding.
        """
        self.check()
        child = None
        try:
            with self.defer():
                self.check()
                child = subprocess.Popen(argv, **kwargs)
            self.check()
            return child.wait(timeout=timeout) if timeout is not None else child.wait()
        except subprocess.TimeoutExpired:
            with self.defer():
                child.kill()
                child.wait()
            self.check()
            raise
        except CheckInterrupted:
            with self.defer():
                if child is not None:
                    if child.poll() is None:
                        try:
                            child.send_signal(self.signum)
                        except ProcessLookupError:
                            pass
                    child.wait()
            raise
