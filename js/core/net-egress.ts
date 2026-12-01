// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Egress policy for NetStack backends that use the host's own network
// (directBackend()): decides on the IP address, after DNS, never on the name.
//
//   "public"  (default) only public unicast addresses, IPv4 and IPv6
//   "open"    no checks: the guest reaches whatever this process can reach
//   { hosts, cidrs, ports }  allowlist, default deny: a destination is
//             reachable if its port is listed (when `ports` is) and its
//             address is in `cidrs` or was answered for a name in `hosts`
//
// The guest connects by address, so the check at connect time sees the
// address the host socket will use, and the connection goes to that very
// string (no second resolution). A name that rebinds, or a redirect to a
// private address, ends in a new connect that is checked again.

import type { NetBackend, NetConnection, NetDatagramSocket } from "./net.ts";

export interface EgressAllow {
	/** Host names: "example.com", or "*.example.com" for its subdomains (not the apex). */
	hosts?: string[];
	/** Addresses and ranges, IPv4 or IPv6 ("203.0.113.7", "10.1.0.0/16"); listed ranges are reachable even if private. */
	cidrs?: string[];
	/** Ports, for every destination. */
	ports?: number[];
}
export type EgressPolicy = "public" | "open" | EgressAllow;

type Bytes = number[]; // 4 or 16 octets

/** The octets of an IPv4 dotted quad or an IPv6 text address (brackets and zone id dropped), or undefined. */
export function parseIp(s: string): Bytes | undefined {
	s = s.replace(/^\[|\]$/g, "").replace(/%.*$/, "");
	const v4 = (t: string): Bytes | undefined => {
		const m = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/.exec(t); // no leading zeros: getaddrinfo reads them as octal
		const b = m?.slice(1).map(Number);
		return b?.every((x) => x < 256) ? b : undefined;
	};
	if (!s.includes(":")) return v4(s);
	let tail: Bytes | undefined;
	const last = s.slice(s.lastIndexOf(":") + 1);
	if (last.includes(".")) {
		tail = v4(last);
		if (!tail) return undefined;
		s = `${s.slice(0, s.length - last.length)}0:0`;
	}
	const halves = s.split("::");
	if (halves.length > 2) return undefined;
	const groups = (h: string): number[] | undefined => {
		const g = h === "" ? [] : h.split(":");
		return g.every((x) => /^[0-9a-f]{1,4}$/i.test(x)) ? g.map((x) => parseInt(x, 16)) : undefined;
	};
	const a = groups(halves[0]!), b = halves.length === 2 ? groups(halves[1]!) : [];
	if (!a || !b) return undefined;
	const gap = 8 - a.length - b.length;
	if (halves.length === 2 ? gap < 1 : gap !== 0) return undefined;
	const out = [...a, ...new Array<number>(halves.length === 2 ? gap : 0).fill(0), ...b].flatMap((x) => [x >> 8, x & 255]);
	if (tail) out.splice(12, 4, ...tail);
	return out;
}

const u32 = (b: Bytes): number => ((b[0]! << 24) | (b[1]! << 16) | (b[2]! << 8) | b[3]!) >>> 0;
const inV4 = (b: Bytes, net: number, bits: number): boolean => ((u32(b) ^ net) & ((~0 << (32 - bits)) >>> 0)) === 0;
/** IPv4 that is not public unicast: this-network, private, shared, loopback, link-local (metadata), documentation, benchmarking, multicast, reserved. */
const V4_NONPUBLIC = ([
	["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
	["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15],
	["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 3],
] as const).map(([ip, bits]) => [u32(parseIp(ip)!), bits] as const);

/** The IPv4 address an IPv6 one carries: ::ffff:0:0/96 (mapped), ::/96 (compatible), 64:ff9b::/96 (NAT64), 2002::/16 (6to4). */
function embeddedV4(b: Bytes): Bytes | undefined {
	const zero = (from: number, to: number) => b.slice(from, to).every((x) => x === 0);
	if (zero(0, 10) && b[10] === 255 && b[11] === 255) return b.slice(12);
	if (zero(0, 12)) return b.slice(12);
	if (b[0] === 0 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && zero(4, 12)) return b.slice(12);
	if (b[0] === 0x20 && b[1] === 0x02) return b.slice(2, 6);
	return undefined;
}

/** Is this a public unicast address? False for anything unparsable. */
export function isPublicIp(ip: string): boolean {
	const b = parseIp(ip);
	if (!b) return false;
	if (b.length === 4) return !V4_NONPUBLIC.some(([net, bits]) => inV4(b, net, bits));
	const v4 = embeddedV4(b);
	if (v4) return isPublicIp(v4.join("."));
	if ((b[0]! & 0xe0) !== 0x20) return false; // only 2000::/3 is global unicast: not ::1, fc00::/7, fe80::/10, ff00::/8, 64:ff9b:1::/48
	if (b[0] === 0x20 && b[1] === 0x01 && b[2]! < 2) return false;                          // 2001::/23: Teredo (embeds a v4 address), ORCHID, benchmarking
	if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return false;     // 2001:db8::/32 documentation
	if (b[0] === 0x3f && b[1] === 0xff && (b[2]! & 0xf0) === 0) return false;               // 3fff::/20 documentation
	return true;
}

/** `ip` in `net`/`bits`; an IPv4-mapped IPv6 address on either side counts as its IPv4. */
function inCidr(ip: Bytes, net: Bytes, bits: number): boolean {
	const plain = (b: Bytes) => (b.length === 16 && b.slice(0, 10).every((x) => x === 0) && b[10] === 255 && b[11] === 255 ? b.slice(12) : b);
	const mapped = net.length === 16 && plain(net).length === 4;
	ip = plain(ip); net = plain(net);
	if (mapped) bits -= 96;
	if (ip.length !== net.length || bits < 0) return false;
	for (let i = 0; i < ip.length && bits > 0; i++, bits -= 8) {
		if (((ip[i]! ^ net[i]!) & (bits >= 8 ? 255 : (255 << (8 - bits)) & 255)) !== 0) return false;
	}
	return true;
}

const hostMatch = (name: string, pats: string[]): boolean => {
	name = name.toLowerCase().replace(/\.$/, "");
	return pats.some((p) => {
		p = p.toLowerCase().replace(/\.$/, "");
		return p.startsWith("*.") ? name.endsWith(p.slice(1)) : name === p;
	});
};

const LEARN_TTL_MS = 10 * 60_000, LEARN_MAX = 4096;

/**
 * Wrap `inner` so that its lookups, TCP connections, UDP flows and pings
 * obey `policy`. A refused connection or flow fails like a refused connect
 * (RST, ICMP port unreachable) and a refused name is NXDOMAIN. `inner` must
 * connect to the address it is given. Direct and secure Wisp backends do so;
 * proxy-side DNS is available only under explicit open policy.
 */
export function egressBackend(inner: NetBackend, policy: EgressPolicy, log?: (msg: string) => void): NetBackend {
	if (policy === "open") return inner;
	const allow = policy === "public" ? undefined : policy;
	const cidrs = (allow?.cidrs ?? []).map((c) => {
		const [a, n] = c.split("/");
		const b = parseIp(a!);
		if (!b || (n !== undefined && !(/^\d+$/.test(n) && Number(n) <= b.length * 8))) throw new Error(`egress: bad CIDR "${c}"`);
		return [b, n === undefined ? b.length * 8 : Number(n)] as const;
	});
	const learned = new Map<string, number>(); // address -> expiry, answered for a name in `hosts`
	const listed = (b: Bytes) => cidrs.some(([net, bits]) => inCidr(b, net, bits));

	// Connections are by address only: a name would be a second resolution to rebind.
	const addrOk = (host: string): boolean => {
		const b = parseIp(host);
		if (!b) return false;
		if (!allow) return isPublicIp(host);
		return listed(b) || ((learned.get(host) ?? 0) > Date.now() && isPublicIp(host));
	};
	const permitted = (host: string, port: number): boolean => (!allow?.ports || allow.ports.includes(port)) && addrOk(host);
	const refuse = (ev: { onClose(err: Error | null): void }, host: string, port: number, what: string): void => {
		log?.(`[net] egress denied ${what} ${host}:${port}`);
		queueMicrotask(() => ev.onClose(Object.assign(new Error("egress policy"), { code: "ECONNREFUSED" })));
	};

	return {
		...inner,
		connect(addr, ev): NetConnection {
			if (permitted(addr.host, addr.port)) return inner.connect(addr, ev);
			refuse(ev, addr.host, addr.port, "tcp");
			return { write() {}, end() {}, destroy() {}, pause() {}, resume() {}, buffered: 0 };
		},
		udp: inner.udp && ((addr, ev): NetDatagramSocket => {
			if (permitted(addr.host, addr.port)) return inner.udp!(addr, ev);
			refuse(ev, addr.host, addr.port, "udp");
			return { send() {}, close() {} };
		}),
		ping: inner.ping && ((host, ms) => addrOk(host) ? inner.ping!(host, ms) : Promise.resolve(false)),
		async lookup(name) {
			const notFound = (why: string) => Object.assign(new Error(`egress policy: ${why}`), { code: "ENOTFOUND" });
			const named = !!allow?.hosts && hostMatch(name, allow.hosts);
			if (allow && !named) { log?.(`[net] egress denied dns ${name}`); throw notFound(`${name} not allowed`); }
			const ok = (await inner.lookup(name)).filter((a) => {
				const b = parseIp(a);
				return !!b && (allow ? listed(b) || isPublicIp(a) : isPublicIp(a));
			});
			if (!ok.length) { log?.(`[net] egress denied dns answer for ${name}`); throw notFound(`no allowed address for ${name}`); }
			if (named) {
				const until = Date.now() + LEARN_TTL_MS;
				for (const a of ok) { learned.delete(a); learned.set(a, until); }
				while (learned.size > LEARN_MAX) learned.delete(learned.keys().next().value!);
			}
			return ok;
		},
	};
}
