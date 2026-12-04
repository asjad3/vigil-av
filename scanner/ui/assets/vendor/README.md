# Vendored third-party code

| File | Source | Version | License |
|---|---|---|---|
| `three.module.min.js` | `three/build/three.module.min.js` | three@0.170.0 | MIT |
| `RoomEnvironment.js` | `three/examples/jsm/environments/RoomEnvironment.js` | three@0.170.0 | MIT |

`RoomEnvironment.js` is unmodified except that its bare `from 'three'` import is rewritten to the
relative `./three.module.min.js` (the page's CSP forbids inline scripts, so an import map is not an
option).

Both files are served from the embedded `/assets/vendor/` path; nothing is loaded from a CDN.

## License (MIT)

Copyright © 2010-2024 three.js authors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge, publish, distribute,
sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial
portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
