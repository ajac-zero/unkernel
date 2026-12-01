// SPDX-License-Identifier: MIT
// Copyright (C) 2026 OpenAI
import http from "node:http";
import https from "node:https";
import dns from "node:dns/promises";
import { Readable } from "node:stream";
import { createBrotliDecompress, createGunzip, createInflate } from "node:zlib";
import type { NetBackend } from "../core/net.ts";
import { fetchRoutes as coreFetchRoutes, type FetchRoute, type FetchRoutesOptions } from "../core/net-fetch.ts";
import { wispBackend as coreWispBackend, type WispBackendOptions } from "../core/net-wisp.ts";

export const lookup = async (name: string) => (await dns.lookup(name, { all: true })).map((a) => a.address);

/** URL identity stays intact; only the socket's resolver is replaced. No redirect handling here. */
export const pinnedRequest: NonNullable<FetchRoutesOptions["request"]> = (url, ip, init) => new Promise((resolve, reject) => {
	const request = url.protocol === "https:" ? https.request : http.request;
	const req = request(url, {
		method: init.method, headers: Object.fromEntries(new Headers(init.headers)),
		family: ip.includes(":") ? 6 : 4,
		agent: false, signal: init.signal ?? undefined,
		lookup: (_name, _opts, cb) => cb(null, ip, ip.includes(":") ? 6 : 4),
	}, (res) => {
		const headers = new Headers();
		for (const [k, v] of Object.entries(res.headers)) if (v !== undefined) for (const value of Array.isArray(v) ? v : [v]) headers.append(k, value);
		const status = res.statusCode ?? 502;
		const noBody = init.method === "HEAD" || [204, 304].includes(status);
		let body: Readable = res;
		const coding = headers.get("content-encoding")?.toLowerCase();
		if (!noBody && coding && coding !== "identity") {
			const decoder = coding === "gzip" ? createGunzip() : coding === "deflate" ? createInflate() : coding === "br" ? createBrotliDecompress() : undefined;
			if (!decoder) { res.destroy(); reject(new Error(`unsupported content encoding: ${coding}`)); return; }
			res.on("error", (err) => decoder.destroy(err));
			decoder.on("close", () => res.destroy());
			body = res.pipe(decoder);
		}
		if (noBody) res.resume();
		resolve(new Response(noBody ? null : Readable.toWeb(body) as ReadableStream<Uint8Array>, { status, headers }));
	});
	req.setTimeout(20_000, () => req.destroy(new Error("HTTP request timeout")));
	req.on("error", reject);
	req.end();
});

export function fetchRoutes(inner: NetBackend | undefined, routes: Record<string, FetchRoute>, opts: FetchRoutesOptions = {}) {
	return coreFetchRoutes(inner, routes, { lookup, request: pinnedRequest, ...opts });
}
export function wispBackend(url: string | readonly string[], opts: WispBackendOptions = {}) {
	return coreWispBackend(url, { lookup: opts.egress === "open" ? undefined : lookup, ...opts });
}
