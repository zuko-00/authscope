#!/usr/bin/env python3
"""Thin wrapper so `python authscope.py ...` keeps working from the repo root."""

from authscope.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
