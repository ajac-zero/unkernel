// SPDX-License-Identifier: MIT
// Copyright (C) 2026 OpenAI
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, symlink, writeFile, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { wispBackend } from "../js/core/net-wisp.ts";
import { checkedFetch, fetchRoutes } from "../js/core/net-fetch.ts";
import { limitedBackend } from "../js/core/net-limits.ts";
import { nodeFs } from "../js/node/nodefs.ts";
import type { NetBackend, NetConnectionEvents } from "../js/core/net.ts";

const blocked = ["127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1"];
const events = (onClose: NetConnectionEvents["onClose"]): NetConnectionEvents => ({ onClose, onConnect() {}, onData() {}, onEnd() {}, onDrain() {} });
for (const ip of blocked) {
	test(`Wisp denies ${ip} and DNS answers pointing there`, async () => {
		const b = wispBackend("ws://unused.invalid", { lookup: async () => [ip] });
		await assert.rejects(b.lookup("evil.test"));
		const err = await new Promise<Error | null>((resolve) => b.connect({ host: ip, port: 80 }, events(resolve)));
		assert.match(err!.message, /egress/);
		b.close();
	});
	test(`fetch route denies ${ip}, including redirects`, async () => {
		let calls = 0;
		const opts = { lookup: async () => ["8.8.8.8"], request: async () => { calls++; return new Response(null, { status: 302, headers: { location: `http://${ip.includes(":") ? `[${ip}]` : ip}/` } }); } };
		await assert.rejects(checkedFetch(`http://${ip.includes(":") ? `[${ip}]` : ip}/`, {}, opts), /egress/);
		assert.equal(calls, 0);
		await assert.rejects(checkedFetch("http://public.test/", {}, opts), /egress/);
		assert.equal(calls, 1);
	});
}

test("fetch checks every hop, pins DNS, honors CIDRs and ports, and fails closed without a transport", async () => {
	const ips: string[] = [];
	const opts = { egress: { hosts: ["public.test"], cidrs: ["10.0.0.0/8"], ports: [80] }, lookup: async () => ["8.8.8.8"], request: async (_url: URL, ip: string) => {
		ips.push(ip);
		return ips.length === 1 ? new Response(null, { status: 302, headers: { location: "http://10.0.0.1/" } }) : new Response("ok");
	} };
	assert.equal(await (await checkedFetch("http://public.test/", {}, opts)).text(), "ok");
	assert.deepEqual(ips, ["8.8.8.8", "10.0.0.1"]);
	await assert.rejects(checkedFetch("http://unlisted.test/", {}, opts));
	await assert.rejects(checkedFetch("http://10.0.0.1:81/", {}, opts));
	await assert.rejects(checkedFetch("http://8.8.8.8/", {}, {}), /pinned/);
	const wisp = wispBackend("ws://unused.invalid", { egress: { hosts: ["allowed.test"], cidrs: ["10.0.0.0/8"] }, lookup: async () => ["10.0.0.2"] });
	assert.deepEqual(await wisp.lookup("allowed.test"), ["10.0.0.2"]);
	await assert.rejects(wisp.lookup("other.test"));
	wisp.close();
});

test("shared quotas cover pending connections, TCP, UDP, inbound bytes and release slots", async () => {
	let opened = 0, written = 0, destroyed = 0;
	let callbacks: NetConnectionEvents;
	const inner: NetBackend = { lookup: async () => [], connect(_addr, ev) { opened++; callbacks = ev; return { write(d) { written += d.length; }, end() {}, destroy() { destroyed++; }, pause() {}, resume() {}, buffered: 0 }; }, udp() { opened++; return { send(d) { written += d.length; }, close() { destroyed++; } }; } };
	const b = limitedBackend(inner, { connections: 1, bytes: 4, intervalMs: 20 });
	const errors: (Error | null)[] = [];
	const c = b.connect({ host: "8.8.8.8", port: 80 }, events((e) => errors.push(e)));
	b.udp!({ host: "8.8.8.8", port: 53 }, { onMessage() {}, onClose: (e) => errors.push(e) });
	await Promise.resolve(); assert.equal(opened, 1); assert.equal(errors.length, 1);
	c.write(new Uint8Array(3)); callbacks!.onData(new Uint8Array(2));
	assert.equal(destroyed, 1); assert.equal(errors.length, 2); assert.equal(written, 3);
	await new Promise((r) => setTimeout(r, 25));
	const u = b.udp!({ host: "8.8.8.8", port: 53 }, { onMessage() {}, onClose: (e) => errors.push(e) });
	u.send(new Uint8Array(4)); u.send(new Uint8Array(1));
	assert.equal(opened, 2); assert.equal(written, 7); assert.equal(errors.length, 3);
	b.close?.();
});

test("fetchRoutes enforces quotas on served connections", async () => {
	const b = fetchRoutes(undefined, { "route.test": () => new Response("hello") }, { limits: { connections: 1, bytes: 64 } });
	const errors: (Error | null)[] = [];
	const ev = events((e) => errors.push(e));
	const c = b.connect({ host: "route.test", port: 80 }, ev);
	b.connect({ host: "route.test", port: 80 }, ev);
	await Promise.resolve(); assert.equal(errors.length, 1);
	c.write(new Uint8Array(65)); assert.equal(errors.length, 2);
	b.close();
});

test("Linux nodeFs rejects traversal and symlink ancestors for every operation", { skip: process.platform !== "linux" }, async (t) => {
	const root = await mkdtemp(join(tmpdir(), "runtime-root-")), outside = await mkdtemp(join(tmpdir(), "runtime-out-"));
	t.after(async () => { await rm(root, { recursive: true, force: true }); await rm(outside, { recursive: true, force: true }); });
	await writeFile(join(outside, "secret"), "untouched");
	await symlink(outside, join(root, "escape"));
	await symlink(join(outside, "secret"), join(root, "final"));
	await mkdir(join(root, "safe"));
	const fs = nodeFs(root), flags = { read: true, write: true, truncate: false, append: false };
	for (const op of [() => fs.getattr("/../secret"), () => fs.getattr("/escape/secret"), () => fs.open("/escape/secret", flags), () => fs.create!("/escape/new", 0o600), () => fs.mkdir!("/escape/new", 0o700), () => fs.readdir("/escape"), () => fs.setattr!("/escape/secret", { size: 0 }), () => fs.rename!("/escape/secret", "/safe/new"), () => fs.link!("/escape/secret", "/safe/new"), () => fs.open("/final", flags)]) await assert.rejects(async () => op());
	assert.equal(await readFile(join(outside, "secret"), "utf8"), "untouched");
});

test("Node pinned HTTP transport keeps Host and never resolves the URL hostname again", async (t) => {
	const { createServer } = await import("node:http");
	const { pinnedRequest } = await import("../js/node/net-routes.ts");
	const server = createServer((req, res) => res.end(req.headers.host));
	await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
	t.after(() => server.close());
	const port = (server.address() as { port: number }).port;
	const res = await checkedFetch(`http://unresolvable.invalid:${port}/`, {}, {
		egress: { hosts: ["unresolvable.invalid"], cidrs: ["127.0.0.1"], ports: [port] },
		lookup: async () => ["127.0.0.1"], request: pinnedRequest,
	});
	assert.equal(await res.text(), `unresolvable.invalid:${port}`);
});

test("Wisp sends pinned IPs in TCP and UDP CONNECT packets, including explicit private CIDRs", async () => {
	const { withWisp, collect, until } = await import("./net-helpers.ts");
	await withWisp(async (_unused, seen, url) => {
		let answer = "8.8.8.8";
		const b = wispBackend(url, { egress: { hosts: ["allowed.test"], cidrs: ["10.0.0.0/8"], ports: [80] }, lookup: async () => [answer] });
		try {
			const [ip] = await b.lookup("allowed.test");
			await collect(b, ip!, 80).closed;
			answer = "10.0.0.2";
			const [privateIp] = await b.lookup("allowed.test");
			await collect(b, privateIp!, 80).closed;
			b.udp({ host: privateIp!, port: 80 }, { onMessage() {}, onClose() {} });
			await until(() => seen.hosts.length === 3);
			assert.deepEqual(seen.hosts, ["8.8.8.8:80", "10.0.0.2:80", "udp:10.0.0.2:80"]);
		} finally { b.close(); }
	});
});

test("fetchRoutes HTTP requests apply the policy to route bases and redirect targets", async () => {
	for (const ip of blocked) for (const redirect of [false, true]) {
		const target = `http://${ip.includes(":") ? `[${ip}]` : ip}/`;
		let calls = 0, output = "";
		const b = fetchRoutes(undefined, { "route.test": redirect ? "http://public.test" : target }, {
			lookup: async () => ["8.8.8.8"],
			request: async () => { calls++; return new Response(null, { status: 302, headers: { location: target } }); },
		});
		await new Promise<void>((resolve) => {
			const ev = { ...events(() => resolve()), onData(d: Uint8Array) { output += new TextDecoder().decode(d); } };
			const c = b.connect({ host: "route.test", port: 80 }, ev);
			c.write(new TextEncoder().encode("GET / HTTP/1.1\r\nHost: route.test\r\nConnection: close\r\n\r\n"));
		});
		assert.match(output, /^HTTP\/1.1 503/);
		assert.equal(calls, redirect ? 1 : 0);
		b.close();
	}
});

test("Linux nodeFs pins parent directories across a host symlink swap during open", { skip: process.platform !== "linux" }, async (t) => {
	const { createRequire, syncBuiltinESMExports } = await import("node:module");
	const { rename } = await import("node:fs/promises");
	const root = await mkdtemp(join(tmpdir(), "runtime-race-")), outside = await mkdtemp(join(tmpdir(), "runtime-secret-"));
	t.after(async () => { await rm(root, { recursive: true, force: true }); await rm(outside, { recursive: true, force: true }); });
	await mkdir(join(root, "dir"));
	await writeFile(join(root, "dir", "file"), "inside");
	await writeFile(join(outside, "file"), "outside secret");
	const fs = nodeFs(root);
	const promises: typeof import("node:fs/promises") = createRequire(import.meta.url)("node:fs/promises");
	const original = promises.open;
	let swapped = false;
	promises.open = async (...args: Parameters<typeof original>) => {
		if (!swapped && String(args[0]).endsWith("/file")) {
			swapped = true;
			await rename(join(root, "dir"), join(root, "held"));
			await symlink(outside, join(root, "dir"));
		}
		return original(...args);
	};
	syncBuiltinESMExports();
	t.after(() => { promises.open = original; syncBuiltinESMExports(); });
	const file = await fs.open("/dir/file", { read: true, write: false, truncate: false, append: false });
	try { assert.equal(new TextDecoder().decode(await file.read(0, 100)), "inside"); } finally { await file.close?.(); }
	assert.ok(swapped);
});

test("pending DNS and queued TCP payloads are bounded independently of the byte quota", async () => {
	let release!: (ips: string[]) => void;
	const b = limitedBackend({ lookup: () => new Promise((r) => { release = r; }), connect() { return { write() { assert.fail("overfull write reached transport"); }, end() {}, destroy() {}, pause() {}, resume() {}, buffered: 3 }; } }, { connections: 1, bytes: 100, bufferedBytes: 4 });
	const pending = b.lookup("one.test");
	await assert.rejects(b.lookup("two.test"), /limit/);
	release(["8.8.8.8"]); await pending;
	let error: Error | null = null;
	b.connect({ host: "8.8.8.8", port: 80 }, events((e) => { error = e; })).write(new Uint8Array(2));
	assert.match(error!.message, /limit/);
	b.close?.();
});

test("Linux nodeFs can restore owner permissions on a mode-000 file without following links", { skip: process.platform !== "linux" }, async (t) => {
	const root = await mkdtemp(join(tmpdir(), "runtime-mode-"));
	t.after(() => rm(root, { recursive: true, force: true }));
	await writeFile(join(root, "file"), "intact");
	const fs = nodeFs(root);
	await fs.setattr!("/file", { mode: 0 });
	await fs.setattr!("/file", { mode: 0o600 });
	assert.equal(((await fs.getattr("/file")).mode ?? 0) & 0o777, 0o600);
	assert.equal(await readFile(join(root, "file"), "utf8"), "intact");
});

test("pinned Node HTTP preserves fetch's decoded-body semantics", async (t) => {
	const { createServer } = await import("node:http");
	const { gzipSync } = await import("node:zlib");
	const { pinnedRequest } = await import("../js/node/net-routes.ts");
	const payload = gzipSync("decoded response");
	const server = createServer((_req, res) => res.writeHead(200, { "content-encoding": "gzip", "content-length": payload.length }).end(payload));
	await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
	t.after(() => server.close());
	const res = await pinnedRequest(new URL(`http://unresolvable.invalid:${(server.address() as { port: number }).port}/`), "127.0.0.1", {});
	assert.equal(await res.text(), "decoded response");
});
