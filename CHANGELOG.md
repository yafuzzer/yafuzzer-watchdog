# Changelog

## 0.1

First release of the Yafuzzer watchdog for Linux.

- Run and monitor one libFuzzer process at a time.
- Limit total active fuzzing time and time without new coverage.
- Restart after target errors with the `on-crash` policy.
- Forward signals and stop the fuzzer process group gracefully, with a forced
  shutdown after the configured grace period.
- Save session configuration, logs, metrics and a final JSON result; print
  a summary on completion.
- Build and install the `yafwd` command on Arch Linux with `makepkg -si`.

AFL++, Go fuzz and external controller integration are planned.
