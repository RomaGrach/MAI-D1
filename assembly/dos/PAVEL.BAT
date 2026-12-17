@echo off
cls
echo MAI-D1 / replay window / DOS x86
echo Input: 1, 2, 1, 3
window < demo.bin
echo.
echo 316 input records / output: ACTUAL.OUT
window < seq.bin > actual.out
echo Finished.
