import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import scheduler  # noqa: E402


def test_cron_star():
    assert scheduler.cron_matches("* * * * *", time.localtime())


def test_cron_exact():
    now = time.struct_time((2026, 11, 27, 20, 30, 0, 4, 331, 0))
    assert scheduler.cron_matches("30 20 * * *", now)
    assert not scheduler.cron_matches("31 20 * * *", now)


def test_cron_step():
    now = time.struct_time((2026, 11, 27, 20, 30, 0, 4, 331, 0))
    assert scheduler.cron_matches("*/10 * * * *", now)
    assert not scheduler.cron_matches("*/7 * * * *", now)


def test_weekday_friday():
    # 2026-11-27 is Friday: tm_wday=4 -> cron weekday 5
    now = time.struct_time((2026, 11, 27, 20, 30, 0, 4, 331, 0))
    assert scheduler.cron_matches("* * * * 5", now)
    assert not scheduler.cron_matches("* * * * 4", now)


def test_profiles():
    assert scheduler.PROFILES["Safe"] == []
    assert "--web" in scheduler.PROFILES["Normal"]
