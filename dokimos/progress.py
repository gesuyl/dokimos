"""Phase progress for long-running runs.

`dokimos run` prints only the final summary on stdout, so a multi-minute
boot/install/drive is indistinguishable from a hang (Python block-buffers
stdout when it is piped). Phase lines go to **stderr**, flushed, so stdout
stays machine-parseable (the fixture check reads the run dir from it).
"""

from __future__ import annotations

import sys


def progress(message: str) -> None:
    print(f"[dokimos] {message}", file=sys.stderr, flush=True)
