// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside-carrier-http: the HTTP carrier (spec/carriers/http.md) over
// fetch. The code lives in @starside-io/nightside/carrier, because it builds and
// reads every request in the WebAssembly modules @starside-io/nightside loads, and
// @starside-io/nightside must offer `send` itself (HTTP is the default inside send):
// a copy here would need @starside-io/nightside, and @starside-io/nightside would need it.

export * from "@starside-io/nightside/carrier";
