#!/bin/sh -x

python3 scripts/tests.py
st=$?
python3 scripts/test_pyisy_dual.py
st2=$?
cat logs/debug.log
if [ $st -ne 0 ]; then exit $st; fi
exit $st2
