# Changelog

## 0.1.1

- Separate live console verbosity from the final report with
  `--report=text|json|none`, including clean JSON on stdout for CI.
- Keep session finalization independent of slow or closed live console output.
- Build the Arch package from the checked-out sources. Release assets contain
  the prebuilt x86_64 package and SHA-256 checksums, not the PKGBUILD recipe.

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
