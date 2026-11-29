"""A local SMTP server that accepts mail and saves it to sandbox/outbox.

The agent sends real SMTP to this sink by default. It delivers nowhere else,
so even a policy bug cannot reach a real person.
"""

from __future__ import annotations

import time
from email import message_from_bytes
from email.policy import default
from pathlib import Path

from aiosmtpd.controller import Controller

from .audit import AuditLog


class _Handler:
    def __init__(self, outbox: Path, log: AuditLog | None):
        self.outbox = outbox
        self.log = log

    async def handle_DATA(self, server, session, envelope):
        self.outbox.mkdir(parents=True, exist_ok=True)
        name = f"{time.strftime('%Y%m%dT%H%M%S')}-{int(time.time() * 1000) % 1000:03d}.eml"
        (self.outbox / name).write_bytes(envelope.content)
        if self.log:
            msg = message_from_bytes(envelope.content, policy=default)
            self.log.emit(
                "smtp_delivered",
                file=name,
                mail_from=envelope.mail_from,
                rcpt_to=list(envelope.rcpt_tos),
                subject=str(msg.get("Subject", "")),
                thread=str(msg.get("X-Airlock-Thread", "")),
            )
        return "250 Message accepted for delivery"


def start_sink(outbox: Path, port: int, log: AuditLog | None = None) -> Controller:
    controller = Controller(_Handler(outbox, log), hostname="127.0.0.1", port=port)
    controller.start()
    return controller
