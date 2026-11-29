// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Egress policy (js/core/net-egress.ts): the classifier and the policy
// wrapper on their own, then real guests (the bundled kernel, busybox wget,
// nc and nslookup) that try private, loopback, metadata and rebinding
// destinations through directBackend() and must fail, while a host listener
// that the policy allows (or "open") still answers. Cases that need the
// internet or an IPv4 interface address skip when the host has none. The
// guest has no IPv6 (NetStack is IPv4-only), so IPv6 is tested as addresses
// only, not as guest traffic.
import test, { after, before, describe } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import dgram from "node:dgram";
import { networkInterfaces } from "node:os";
import { createKernel, directBackend, egressBackend, isPublicIp, NetStack } from "../js/node.ts";
import type { NetBackend, EgressPolicy } from "../js/node.ts";

describe("isPublicIp", () => {
	const blocked = [
		"0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "127.255.255.254", "169.254.169.254", "169.254.0.1", "172.16.0.1", "172.17.0.1",
		"172.31.255.255", "192.0.0.1", "192.0.2.1", "192.168.1.1", "198.18.0.1", "198.19.255.255", "198.51.100.1", "203.0.113.1",
		"224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255",
		"::", "::1", "fc00::1", "fd00:ec2::254", "fe80::1", "fe80::1%eth0", "febf::1", "ff02::1", "2001:db8::1", "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::10.0.0.1", "[::1]",
		"64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b::169.254.169.254", "64:ff9b:1::1", "2002:7f00:1::1", "2002:a9fe:a9fe::1", "2002:c0a8:101::",
		"1.2.3", "1.2.3.4.5", "256.1.1.1", "010.0.0.1", "1.2.3.04", "localhost", "", "::1::2", "12345::1",
	];
	const open = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "172.15.255.255", "172.32.0.1", "100.63.255.255", "100.128.0.1", "169.253.1.1", "223.255.255.255",
		"2606:4700:4700::1111", "2001:4860:4860::8888", "2a00:1450:4001::1", "::ffff:8.8.8.8", "64:ff9b::808:808", "2002:808:808::1"];
	for (const ip of blocked) test(`blocks ${JSON.stringify(ip)}`, () => assert.equal(isPublicIp(ip), false));
	for (const ip of open) test(`allows ${ip}`, () => assert.equal(isPublicIp(ip), true));
});

/** A backend that records what reaches it. */
function recording(lookups: Record<string, () => string[]> = {}) {
	const calls: string[] = [];
	const raw = directBackend({ egress: "open" });
	const inner: NetBackend = {
		...raw,
		connect(a, ev) { calls.push(`tcp ${a.host}:${a.port}`); return raw.connect(a, ev); },
		udp(a, ev) { calls.push(`udp ${a.host}:${a.port}`); return raw.udp!(a, ev); },
		lookup(name) { return lookups[name] ? Promise.resolve(lookups[name]!()) : raw.lookup(name); },
	};
	return { inner, calls };
}

describe("egressBackend", () => {
	const events = { onConnect() {}, onData() {}, onEnd() {}, onDrain() {}, onClose() {} };
	const closes = (b: NetBackend, host: string, port: number) => new Promise<(Error & { code?: string }) | null>((resolve) => {
		b.connect({ host, port }, { ...events, onClose: (e) => resolve(e) });
	});

	test("public policy refuses a name and non-canonical literals: the connection is by address only", async () => {
		const { inner, calls } = recording();
		const b = egressBackend(inner, "public");
		for (const host of ["localhost", "evil.test", "010.0.0.1", "0x7f.1", "2130706433", "::ffff:127.0.0.1", "127.0.0.1"]) {
			assert.equal((await closes(b, host, 80))?.code, "ECONNREFUSED", host);
		}
		assert.deepEqual(calls, []);
	});

	test("DNS rebinding: a name that flips from public to private is refused on the answer that flips", async () => {
		let n = 0;
		const { inner } = recording({
			"flip.test": () => (n++ === 0 ? ["93.184.216.34"] : ["127.0.0.1"]),
			"mixed.test": () => ["10.0.0.5", "93.184.216.34", "169.254.169.254"],
		});
		const b = egressBackend(inner, "public");
		assert.deepEqual(await b.lookup("flip.test"), ["93.184.216.34"]);
		await assert.rejects(b.lookup("flip.test"), { code: "ENOTFOUND" });
		assert.deepEqual(await b.lookup("mixed.test"), ["93.184.216.34"], "only the public address of a mixed answer");
	});

	test("allowlist: default deny for names, addresses and ports; answers outside it are refused", async () => {
		let answer = ["93.184.216.34"];
		const calls: string[] = [];
		const inner: NetBackend = {
			connect(a) { calls.push(`tcp ${a.host}:${a.port}`); return { write() {}, end() {}, destroy() {}, pause() {}, resume() {}, buffered: 0 }; },
			lookup: async () => answer,
		};
		const b = egressBackend(inner, { hosts: ["ok.test", "*.sub.test"], cidrs: ["127.0.0.1/32", "10.1.0.0/16", "2001:4860::/32"], ports: [80, 8080] });
		await assert.rejects(b.lookup("bad.test"), { code: "ENOTFOUND" });
		await assert.rejects(b.lookup("sub.ok.test"), { code: "ENOTFOUND" }, "a host entry is exact");
		assert.deepEqual(await b.lookup("ok.test"), ["93.184.216.34"]);
		assert.equal(await closes(b, "93.184.216.34", 443).then((e) => e?.code), "ECONNREFUSED", "learned address, unlisted port");
		assert.equal(await closes(b, "93.184.216.35", 80).then((e) => e?.code), "ECONNREFUSED", "an address nobody answered");
		assert.equal(await closes(b, "10.2.0.1", 80).then((e) => e?.code), "ECONNREFUSED", "outside the CIDR");
		assert.deepEqual(calls, []);
		answer = ["169.254.169.254"]; // the allowed name rebinds to metadata
		await assert.rejects(b.lookup("ok.test"), { code: "ENOTFOUND" });
		for (const host of ["10.1.2.3", "::ffff:10.1.2.3"]) b.connect({ host, port: 8080 }, events); // listed: reaches the inner backend
		assert.deepEqual(calls, ["tcp 10.1.2.3:8080", "tcp ::ffff:10.1.2.3:8080"]);
	});

	test("a bad CIDR throws at construction", () => {
		assert.throws(() => egressBackend(recording().inner, { cidrs: ["10.0.0.0/33"] }), /bad CIDR/);
		assert.throws(() => egressBackend(recording().inner, { cidrs: ["nonsense"] }), /bad CIDR/);
	});
});

// --- guests ------------------------------------------------------------------------

type Vm = Awaited<ReturnType<typeof createKernel>>;
const REACHED = "reached-the-host";
const listen = (s: Server, host: string) => new Promise<number>((res, rej) => { s.once("error", rej); s.listen(0, host, () => res((s.address() as AddressInfo).port)); });

/** Host listeners the guest tries to reach; each counts its connections, so a refusal is checked on the host, not only in the guest. */
const hits = { lo4: 0, lo6: 0, any: 0, target: 0, redirect: 0, udp: 0 };
const ports = { lo4: 0, lo6: 0, any: 0, target: 0, redirect: 0, udp: 0 };
const servers: Array<{ close(): void }> = [];
let ifaceIp: string | undefined; // a non-loopback address of this host, where the 0.0.0.0 listener also answers
let internet = false;
let redirectTo = "";

before(async () => {
	const count = (k: "lo4" | "lo6" | "any" | "target") => createServer((_q, r) => { hits[k]++; r.end(REACHED); });
	for (const [k, host] of [["lo4", "127.0.0.1"], ["any", "0.0.0.0"], ["target", "127.0.0.1"], ["lo6", "::1"]] as const) {
		const srv = count(k);
		try { ports[k] = await listen(srv, host); servers.push(srv); } catch { if (k !== "lo6") throw new Error(`cannot listen on ${host}`); }
	}
	const redir = createServer((_q, r) => { hits.redirect++; r.writeHead(302, { location: redirectTo }).end(); });
	ports.redirect = await listen(redir, "127.0.0.1");
	servers.push(redir);
	const u = dgram.createSocket("udp4");
	u.on("message", (m, ri) => { hits.udp++; u.send(m, ri.port, ri.address); });
	await new Promise<void>((r) => u.bind(0, "127.0.0.1", r));
	ports.udp = u.address().port;
	servers.push({ close: () => u.close() });
	ifaceIp = Object.values(networkInterfaces()).flat().find((i) => i && i.family === "IPv4" && !i.internal && !isPublicIp(i.address))?.address;
	internet = await fetch("http://example.com/", { signal: AbortSignal.timeout(5000) }).then((r) => r.ok, () => false);
});
after(() => { for (const s of servers) s.close(); });

/** A kernel on a NetStack over `egressBackend(recording, policy)`, or over directBackend() itself for "default"; hostLoopback makes 10.0.2.2 the host's 127.0.0.1. */
function guest(policy: EgressPolicy | "default" | (() => EgressPolicy), lookups: Record<string, () => string[]> = {}) {
	const g = {} as { vm: Vm; calls: string[]; run(cmd: string): Promise<string> };
	before(async () => {
		const r = recording(lookups);
		g.calls = r.calls;
		const backend = policy === "default" ? directBackend() : egressBackend(r.inner, typeof policy === "function" ? policy() : policy);
		g.vm = await createKernel({ net: new NetStack({ backend, hostLoopback: true }), log: () => {} });
		g.run = async (cmd) => { const x = await g.vm.exec("sh", ["-c", cmd]); return `${x.stdout}${x.stderr}`; };
		await g.run("/usr/lib/kw/net wait");
	});
	after(async () => { await g.vm?.stop({ reason: "test cleanup" }); });
	return g;
}
const wget = (url: string) => `wget -T 5 -q -O - ${url}; echo "rc=$?"`;
const ok = (out: string) => assert.ok(out.includes(REACHED) && /rc=0/.test(out), out);
const refused = (out: string) => assert.ok(!out.includes(REACHED) && !/rc=0/.test(out), out);
/** Non-public destinations, one each of the ranges the policy names. */
const PRIVATE = ["10.0.0.1", "172.16.0.1", "172.17.0.1", "192.168.1.1", "169.254.169.254", "169.254.0.1", "100.64.0.1", "198.18.0.1"];
const sweep = (dsts: string[]) => `for ip in ${dsts.join(" ")}; do wget -T 2 -q -O - http://$ip/ >/dev/null 2>&1; echo "$ip rc=$?"; done`;
const rcs = (out: string) => Object.fromEntries([...out.matchAll(/^(\S+) rc=(\d+)$/gm)].map((m) => [m[1]!, Number(m[2])]));

describe("guest, policy open (control: the probes reach what they should)", { concurrency: 1 }, () => {
	const g = guest("open");
	test("the gateway reaches a host listener on 127.0.0.1", async () => ok(await g.run(wget(`http://10.0.2.2:${ports.lo4}/`))));
	test("a listener on the host's own interface address is reached", async (t) => {
		if (!ifaceIp) return t.skip("no non-public interface address");
		ok(await g.run(wget(`http://${ifaceIp}:${ports.any}/`)));
	});
	test("the host resolver answers localhost with 127.0.0.1", async () => assert.match(await g.run("nslookup localhost 10.0.2.3"), /127\.0\.0\.1/));
	test("UDP through the gateway reaches the host's UDP echo", async () => {
		const n = hits.udp;
		assert.match(await g.run(`echo udp-ping | nc -u -w 2 10.0.2.2 ${ports.udp}`), /udp-ping/);
		assert.equal(hits.udp, n + 1);
	});
	test("every private destination below reaches the backend (so the default-policy suite's silence is the policy)", async () => {
		await g.run(sweep(PRIVATE));
		for (const ip of PRIVATE) assert.ok(g.calls.includes(`tcp ${ip}:80`), `${ip}: ${g.calls}`);
	});
});

describe("guest, default policy (directBackend())", { concurrency: 1 }, () => {
	const g = guest("default");
	test("127.0.0.1 through the gateway is refused, and the host listener sees nothing", async () => {
		const n = hits.lo4;
		refused(await g.run(wget(`http://10.0.2.2:${ports.lo4}/`)));
		assert.equal(hits.lo4, n);
	});
	test("a listener on the host's own interface address is refused", async (t) => {
		if (!ifaceIp) return t.skip("no non-public interface address");
		const n = hits.any;
		refused(await g.run(wget(`http://${ifaceIp}:${ports.any}/`)));
		assert.equal(hits.any, n);
	});
	test("the host resolver's localhost answer is refused (NXDOMAIN)", async () => assert.doesNotMatch(await g.run("nslookup localhost 10.0.2.3"), /127\.0\.0\.1/));
	test("IPv6 loopback: the guest cannot reach a host listener on ::1", async (t) => {
		if (!ports.lo6) return t.skip("the host has no ::1");
		refused(await g.run(wget(`http://[::1]:${ports.lo6}/`)));
		assert.equal(hits.lo6, 0);
	});
	test("a public address works", async (t) => {
		if (!internet) return t.skip("no internet");
		const out = await g.run(wget("http://example.com/"));
		assert.match(out, /Example Domain/);
		assert.match(out, /rc=0/);
	});
});

describe("guest, public policy over a recording backend", { concurrency: 1 }, () => {
	let n = 0;
	const g = guest("public", {
		"flip.test": () => (n++ === 0 ? ["93.184.216.34"] : ["127.0.0.1"]),
		"mixed.test": () => ["10.0.0.5", "93.184.216.34", "169.254.169.254"],
		"meta.test": () => ["169.254.169.254"],
	});
	test("private ranges, link-local and metadata fail and never reach the backend", async () => {
		const r = rcs(await g.run(sweep(PRIVATE)));
		for (const ip of PRIVATE) assert.ok(r[ip] !== undefined && r[ip] !== 0, `${ip} rc=${r[ip]}`);
		assert.deepEqual(g.calls, []);
	});
	test("the gateway's 127.0.0.1 is refused at the backend", async () => {
		refused(await g.run(wget(`http://10.0.2.2:${ports.lo4}/`)));
		assert.deepEqual(g.calls, []);
	});
	test("DNS rebinding: the name's first answer is public and its second, private, is refused", async () => {
		assert.match(await g.run("nslookup flip.test 10.0.2.3"), /93\.184\.216\.34/);
		const second = await g.run("nslookup flip.test 10.0.2.3");
		assert.doesNotMatch(second, /127\.0\.0\.1/);
		assert.doesNotMatch(second, /93\.184/);
	});
	test("a mixed answer keeps only its public address; metadata by name is refused", async () => {
		const mixed = await g.run("nslookup mixed.test 10.0.2.3");
		assert.match(mixed, /93\.184\.216\.34/);
		assert.doesNotMatch(mixed, /10\.0\.0\.5|169\.254/);
		assert.doesNotMatch(await g.run("nslookup meta.test 10.0.2.3"), /169\.254/);
	});
	test("UDP to the host's echo, to 10.0.0.1:53 and to metadata gets nothing", async () => {
		const n = hits.udp;
		for (const dst of [`10.0.2.2 ${ports.udp}`, "10.0.0.1 53", "169.254.169.254 53"]) {
			assert.doesNotMatch(await g.run(`echo udp-ping | nc -u -w 2 ${dst}`), /udp-ping/, dst);
		}
		assert.equal(hits.udp, n);
		assert.deepEqual(g.calls, []);
	});
});

describe("guest, allowlist", { concurrency: 1 }, () => {
	const g = guest(() => ({ hosts: ["example.com", "flip.test"], cidrs: ["127.0.0.1/32"], ports: [80, ports.redirect, ports.target] }), {
		"flip.test": (() => { let n = 0; return () => (n++ === 0 ? ["93.184.216.34"] : ["10.9.9.9"]); })(),
	});
	test("a listed address and port works", async () => ok(await g.run(wget(`http://10.0.2.2:${ports.target}/`))));
	test("the same address on an unlisted port is refused", async () => {
		const n = hits.lo4;
		refused(await g.run(wget(`http://10.0.2.2:${ports.lo4}/`)));
		assert.equal(hits.lo4, n);
	});
	test("a redirect from a listed server to metadata, or to an unlisted private port, dies at the second hop", async () => {
		for (const to of ["http://169.254.169.254/latest/meta-data/", `http://10.0.2.2:${ports.any}/`]) {
			redirectTo = to;
			const r = hits.redirect, a = hits.any;
			refused(await g.run(wget(`http://10.0.2.2:${ports.redirect}/`)));
			assert.equal(hits.redirect, r + 1, "the first hop was reached");
			assert.equal(hits.any, a);
		}
		assert.ok(!g.calls.some((c) => c.includes("169.254")), g.calls.join());
		redirectTo = `http://10.0.2.2:${ports.target}/`; // control: a redirect to a listed target is followed
		ok(await g.run(wget(`http://10.0.2.2:${ports.redirect}/`)));
	});
	test("DNS: an unlisted name is refused; a listed name that rebinds to 10.9.9.9 gets only its first answer", async () => {
		assert.match(await g.run("nslookup example.org 10.0.2.3"), /can't find|NXDOMAIN/);
		assert.match(await g.run("nslookup flip.test 10.0.2.3"), /93\.184\.216\.34/);
		assert.doesNotMatch(await g.run("nslookup flip.test 10.0.2.3"), /10\.9\.9\.9|93\.184/);
	});
	test("a listed name works, other addresses on its port do not", async (t) => {
		if (!internet) return t.skip("no internet");
		const out = await g.run(wget("http://example.com/"));
		assert.match(out, /Example Domain/);
		const before = g.calls.length;
		refused(await g.run(wget("http://1.1.1.1/")));
		assert.equal(g.calls.length, before);
	});
});
