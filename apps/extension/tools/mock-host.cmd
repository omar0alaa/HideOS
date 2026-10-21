@echo off
rem Native messaging entry point for the mock host. Browsers on Windows can
rem launch .cmd hosts; node must be on PATH.
node "%~dp0mock-host.mjs" %*
