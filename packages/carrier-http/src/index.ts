// SPDX-License-Identifier: Apache-2.0 OR MIT
// @nightside/carrier-http: the HTTP carrier (spec/carriers/http.md) over
// fetch. The code lives in @nightside/js/carrier, because it builds and
// reads every request in the WebAssembly modules @nightside/js loads, and
// @nightside/js must offer `send` itself (HTTP is the default inside send):
// a copy here would need @nightside/js, and @nightside/js would need it.

export * from "@nightside/js/carrier";
