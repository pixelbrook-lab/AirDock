# Third-Party Licenses & Notices

AirDock is licensed under the MIT License (see `LICENSE`). It incorporates or builds upon the following open-source projects and specifications.

---

## 1. AltKeeper (MIT License)

Early signing/renewal core structure and CLI/Web foundations were derived from [BartolomeoRusso9/AltKeeper](https://github.com/BartolomeoRusso9/AltKeeper).

```text
MIT License

Copyright (c) 2026 BartolomeoRusso9

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. isideload (MIT License)

Vendored under `vendor/isideload` (based on `isideload` 0.3.17 with local fixes for Apple client identity and certificate public-key matching).

```text
MIT License

Copyright (c) 2025 nab138

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 3. idevice & jktcp (MIT License)

Communication with iOS Remote Pairing, RSD, Misagent, AFC, InstallationProxy, Cryptex DDI, DVT, and DebugProxy is powered by [jkcoxson/idevice](https://github.com/jkcoxson/idevice) and [jkcoxson/jktcp](https://github.com/jkcoxson/jktcp) under the MIT License.

`vendor/jktcp` is vendored from `jktcp` 0.1.8 (MIT, Copyright (c) Jackson Coxson; full license text preserved in `vendor/jktcp/LICENSE`) with local fixes for Partial ACK trimming and Wi-Fi large-IPA retransmission backoff.

---

## 4. isideload-apple-codesign (MPL-2.0)

Code signing relies on unmodified crate `isideload-apple-codesign` (`0.29.11`), licensed under the Mozilla Public License 2.0 (MPL-2.0). Source code is publicly available on crates.io.

---

## 5. Protocol References (No Copied Code)

- The iOS 26 / 27 TXM JIT `brk #0xf00d` register convention (`x16 = 0` detach, `x16 = 1` prepare region) is implemented independently in pure Rust over the standard GDB Remote Serial Protocol via MIT-licensed `idevice`, referencing public community interface documentation (StikJIT Integration docs & Kernarium). No code from any AGPL-licensed project is copied or derived.
