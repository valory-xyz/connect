# OCB bundle

What Connect installs OCB (`olas-ocb-agent`) with. Connect installs OCB from
PyPI; no wheel is bundled:

- `install.sh` — the OCB team's installer, committed exactly as given, never
  edited here. Connect runs it as `sh install.sh <VERSION>`, without the
  variables the root README's "OCB" section lists as unset, so it installs
  `olas-ocb-agent[facilitator]==<VERSION>` from PyPI (contract, including
  the release-time pin the script must carry: that section)
- `VERSION` — the `olas-ocb-agent` release to install (a leading `v` is
  dropped). Keep it equal to install.sh's `DEFAULT_VERSION`
  (`test_this_build_bundles_ocb` checks)

Until both are here, every OCB install fails with `install_failed`. A release
with another `VERSION` makes Connect run the installer again.

## What is here now

- Source: `valory-xyz/olas-ocb-agent` tag `v0.1.3`; `install.sh` copied byte
  for byte from it
- `VERSION`: `v0.1.3`, published to PyPI on 2026-12-21; the release's code
  digest of the installed package is
  `498c086cc10354b4f4f6a2518c1cf76a9225847122d1f443c7da0dafd0743840`, for
  reference: nothing here checks it
- What pins the install: `install.sh` resolves `olas-ocb-agent` as PyPI stood
  at its `RELEASE_TIME` (`2026-12-21T19:20:00Z`) and its dependencies as PyPI
  stood at its `EXCLUDE_NEWER` (`2026-12-21T18:30:00Z`), so a file published
  for this version, or for a dependency, after those times is never installed
