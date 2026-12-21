"""Start only the three OpenCanary modules supported by this sensor."""

from opencanary.config import Config
from opencanary.logger import getLogger
from opencanary.modules.http import CanaryHTTP
from opencanary.modules.mysql import CanaryMySQL
from opencanary.modules.redis import CanaryRedis
from twisted.internet import reactor


config = Config()
if config.checkValues():
    raise SystemExit("Invalid OpenCanary configuration")
logger = getLogger(config)
services = []
for module in (CanaryHTTP, CanaryMySQL, CanaryRedis):
    result = module(config=config, logger=logger).getService()
    services.extend(result if isinstance(result, list) else [result])
for service in services:
    service.startService()
reactor.run()
