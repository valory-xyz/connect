# OCB bundle

What Connect installs OCB (`olas-ocb-agent`) with. Connect installs OCB from
PyPI; no wheel is bundled:

- `install.sh` — the OCB team's installer, committed exactly as given, never
  edited here. Connect runs it as `sh install.sh <VERSION>`, without the
  variables the root README's "OCB" section lists as unset, so it installs
  `olas-ocb-agent[facilitator]==<VERSION>` from PyPI (contract: that section).
  Its `uv tool install` must give `olas-ocb-agent` a date of its own
  (`--exclude-newer-package olas-ocb-agent=<date>`, never `=false`):
  `test_the_bundled_script_pins_ocb_to_its_release_time` checks
- `VERSION` — the `olas-ocb-agent` release to install (a leading `v` is
  dropped). Keep it equal to install.sh's `DEFAULT_VERSION`
  (`test_this_build_bundles_ocb` checks)

Until both are here, every OCB install fails with `install_failed`. A release
with another `VERSION` makes Connect run the installer again.

## What is here now

- Source: `valory-xyz/olas-ocb-agent` tag `v0.1.2`; `install.sh` copied byte
  for byte from it
- `VERSION`: `v0.1.2`, published to PyPI on 2026-12-16; the release's code
  digest of the installed package is
  `7c454841a3258b5c368b25a53a9775066c30724538b7699b11f93266d3ef1dea`, for
  reference: nothing here checks it
- What pins the install: `install.sh` resolves `olas-ocb-agent` as PyPI stood
  at its `RELEASE_TIME` (`2026-12-16T12:00:00Z`) and its dependencies as PyPI
  stood at its `EXCLUDE_NEWER` (`2026-12-15T14:43:00Z`), so a file published
  for this version, or for a dependency, after those times is never installed
