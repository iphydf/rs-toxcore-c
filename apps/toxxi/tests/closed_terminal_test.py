"""Check that toxxi saves the state and ends when the terminal is closed."""

import os
import pty
import signal
import sys
import termios
import time


def main(toxxi: str) -> int:
    home = os.environ["TEST_TMPDIR"]
    child, terminal = pty.fork()
    if child == 0:
        termios.tcsetwinsize(0, (40, 120))
        os.execve(toxxi, [toxxi], {"HOME": home, "TERM": "xterm"})
    shown = b""
    while b"Toxxi!" not in shown:
        shown += os.read(terminal, 4096)
    os.close(terminal)

    for _ in range(100):
        if os.waitpid(child, os.WNOHANG)[0]:
            if os.path.exists(f"{home}/.local/share/toxxi/state.json"):
                return 0
            print("toxxi ended without saving its state")
            return 1
        time.sleep(0.1)
    print("toxxi was still running 10 seconds later")
    os.kill(child, signal.SIGKILL)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
