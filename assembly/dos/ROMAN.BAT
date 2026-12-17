@echo off
cls
echo MAI-D1 / IPv4 header validation / DOS x86
echo.
echo CHECK.EXE / GOOD.PKT / 64 bytes
check < good.pkt
echo.
echo CHECK.EXE / BAD.PKT / TTL changed, checksum unchanged
check < bad.pkt
echo.
echo CHECK.EXE / SHORT.PKT / incomplete header
check < short.pkt
echo.
echo CHECK.EXE / VER6.PKT / wrong IP version
check < ver6.pkt
echo.
echo CHECK.EXE / FIXED.PKT / TTL changed, checksum recalculated
check < fixed.pkt
echo.
echo Finished. Commands can be entered at the C prompt.
