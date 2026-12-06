#!/bin/sh
socat tcp-l:8270,reuseaddr,fork exec:"python3 -u chall.py"