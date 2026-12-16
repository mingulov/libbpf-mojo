<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# Vendored third-party license texts

These files are the canonical license texts that `tools/package`
stages into binary distributions under `licenses/`. They are
**third-party material**, not this repository's own license
(Apache-2.0 WITH LLVM-exception): do not move them to the repository
root or rename them to look like project license files.

| File | Text | Provenance |
|---|---|---|
| `GPL-3.0.txt` | GNU GPL version 3 | Byte copy of Debian `common-licenses/GPL-3`, itself the FSF text |
| `GCC-RUNTIME-LIBRARY-EXCEPTION-3.1.txt` | GCC Runtime Library Exception 3.1 | Byte copy of the pixi env text (both `gcc-libs` and `libstdc++` copies verified identical) |
| `ZLIB.txt` | zlib license | Exact `info/licenses/LICENSE` from the locked `libzlib-1.3.2-h25fd6f3_3.conda` archive |

For a zlib update, verify the archive against the SHA-256 in
`pixi.lock`, then compare the license from the matching Conda archive's
`info-*.tar.zst` with `ZLIB.txt`. The current notice's SHA-256 is
`e32ff4e00d9d94930537635291da39e7e612703334bf6fde8c7f1686fe8a45a2`.

For a GCC runtime update, verify both `libgcc` and `libstdcxx`
archives against `pixi.lock`. Read each `info/recipe/meta.yaml`:
check the exact source URL and SHA-256, the patch list, and the
feedstock revision. Update the reviewed package hashes and source
references in `tools/package_notices.py` together. If those recipes
differ, record them separately. An upstream reference does not by
itself provide a copy of the complete corresponding source.

Re-verify against the upstreams before use:

- `https://www.gnu.org/licenses/gpl-3.0.txt`
- `https://www.gnu.org/licenses/gcc-exception-3.1.txt`
- `https://zlib.net/zlib_license.html`

`tools/package` fails closed when the live pixi env's exception
texts differ from the vendored copy, so a toolchain upgrade that
changes the exception version breaks packaging loudly instead of
shipping stale notices.
