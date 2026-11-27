#!/usr/bin/env python3
"""Deprecated shim — the GUI is now lanrecon_dashboard.py.

Kept for backward compatibility: launches the dashboard.
Use ./lanrecon-dashboard or ./lanrecon dashboard instead.
"""
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, "lanrecon_dashboard.py")
sys.argv = [TARGET] + sys.argv[1:]
runpy.run_path(TARGET, run_name="__main__")
