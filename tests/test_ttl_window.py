from datetime import datetime
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app


@pytest.mark.parametrize("minute", [16, 17, 20, 25])
def test_ttl_save_allowed_inside_graylog_window(minute):
    value = datetime(2026, 12, 4, 17, minute, tzinfo=app.YEKT)
    assert app.ttl_save_allowed(value) is True


@pytest.mark.parametrize("minute", [0, 15, 26, 59])
def test_ttl_save_deferred_outside_graylog_window(minute):
    value = datetime(2026, 12, 4, 17, minute, tzinfo=app.YEKT)
    assert app.ttl_save_allowed(value) is False
