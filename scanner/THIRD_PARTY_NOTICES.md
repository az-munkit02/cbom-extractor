# Third-party notices

The cbom-extractor image ships these third-party programs unchanged.

## cipherscope v0.3.0

- Source: https://github.com/script3r/cipherscope
- Binary: release asset cipherscope-v0.3.0-x86_64-unknown-linux-gnu.tar.gz (sha256 pinned in Dockerfile)
- License: MIT
- Also: scanner/rules/crypto-imports.json copies the include and apis regexes from patterns.toml (commit 7d1852c), then adds our own entries. Same MIT license below.
- Also: the library and symbol lists in scanner/rules/crypto-asset/c/, cpp/ and go/ follow patterns.toml (same commit). The rules are our own opengrep rules.

```
Copyright 2025 Isaac Elbaz

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the “Software”), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

## opengrep v2.1.0

- Source: https://github.com/opengrep/opengrep
- License: GNU Lesser General Public License v2.1 (https://github.com/opengrep/opengrep/blob/main/LICENSE)
