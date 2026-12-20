"""OpenCanary logging handler. Discard logdata, URLs and credentials before rotation."""

import json
from logging import INFO, LogRecord
from logging.handlers import RotatingFileHandler


class MetadataHandler(RotatingFileHandler):
    def emit(self, record):
        try:
            event = json.loads(record.getMessage())
            if not isinstance(event, dict):
                return
            code = event.get("logtype")
            if (
                type(code) is not int
                or not 1007 <= code <= 999999
                or not event.get("src_host")
            ):
                return
            fields = ("utc_time", "logtype", "src_host", "dst_port")
            data = {field: event[field] for field in fields}
        except (ValueError, KeyError, TypeError, RecursionError):
            return
        super().emit(LogRecord("metadata", INFO, "", 0, json.dumps(data), (), None))
