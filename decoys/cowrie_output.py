"""Cowrie output plugin. Persist only the metadata needed for internal alerts."""

import json
import re
from logging import INFO, LogRecord
from logging.handlers import RotatingFileHandler

from cowrie.core.output import Output as CowrieOutput


class Output(CowrieOutput):
    def start(self):
        self.target = RotatingFileHandler(
            "/events/cowrie.json", maxBytes=4194304, backupCount=1, encoding="utf-8"
        )

    def stop(self):
        self.target.close()

    def write(self, event):
        code = event.get("eventid")
        if (
            not isinstance(code, str)
            or not re.fullmatch(r"cowrie\.[a-z0-9_.-]{1,100}", code)
            or not event.get("src_ip")
            or not event.get("timestamp")
        ):
            return
        fields = ("timestamp", "eventid", "src_ip")
        data = {field: event[field] for field in fields}
        if event.get("protocol") in ("ssh", "telnet"):
            data["protocol"] = event["protocol"]
        if event.get("dst_port") in (2222, 2223):
            data["dst_port"] = event["dst_port"]
        self.target.emit(LogRecord("metadata", INFO, "", 0, json.dumps(data), (), None))
