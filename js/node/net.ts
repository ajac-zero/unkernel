// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// NetStack backend for Node: real TCP and UDP sockets and the host resolver.
//
// By default the guest reaches only public addresses (core/net-egress.ts):
// not loopback, private ranges, link-local or cloud metadata. With
// `directBackend({ egress: "open" })` it reaches whatever this machine can,
// as this process; use that with `new NetStack({ backend, hostLoopback: true })`
// to let TCP and UDP to the gateway (10.0.2.2) reach 127.0.0.1.
import net from "node:net";
import dgram from "node:dgram";
import dns from "node:dns";
import { UDP_QUEUE, type NetBackend } from "../core/net.ts";
import { egressBackend, type EgressPolicy } from "../core/net-egress.ts";

import { limitedBackend, type NetworkLimits } from "../core/net-limits.ts";

const CONNECT_TIMEOUT_MS = 20000;

export function directBackend(opts: { egress?: EgressPolicy; limits?: NetworkLimits; log?: (msg: string) => void } = {}): NetBackend {
	return limitedBackend(egressBackend(socketBackend(), opts.egress ?? "public", opts.log), opts.limits);
}

function socketBackend(): NetBackend {
	const sockets = new Set<net.Socket>();
	const udps = new Set<() => void>();   // each open UDP flow's drop()
	return {
		connect({ host, port }, ev) {
			const s = net.connect({ host, port, allowHalfOpen: true, noDelay: true });
			sockets.add(s);
			let closed = false;
			const timer = setTimeout(() => s.destroy(new Error("connect timeout")), CONNECT_TIMEOUT_MS);
			s.on("connect", () => { clearTimeout(timer); ev.onConnect(); });
			s.on("data", (b: Buffer) => ev.onData(new Uint8Array(b.buffer, b.byteOffset, b.byteLength)));
			s.on("end", () => ev.onEnd());
			s.on("drain", () => ev.onDrain());
			s.on("error", () => {});
			s.on("close", () => {
				clearTimeout(timer);
				sockets.delete(s);
				if (closed) return;
				closed = true;
				ev.onClose(s.errored ?? null);
			});
			return {
				write: (u8) => { s.write(u8); },
				end: () => { s.end(); },
				destroy: () => { closed = true; s.destroy(); },
				pause: () => { s.pause(); },
				resume: () => { s.resume(); },
				get buffered() { return s.writableLength; },
			};
		},
		// One connected socket per flow: the host's kernel picks the source
		// port and drops datagrams from anyone but the flow's remote, and an
		// ICMP port unreachable from it surfaces as ECONNREFUSED.
		udp({ host, port }, ev) {
			const s = dgram.createSocket(host.includes(":") ? "udp6" : "udp4");
			let closed = false, ready = false;
			const queue: Uint8Array[] = [];
			const drop = () => {
				if (closed) return;
				closed = true;
				udps.delete(drop);
				try { s.close(); } catch { /* not running */ }
			};
			const fail = (err: Error) => {
				if (closed) return;
				drop();
				ev.onClose(err);
			};
			const send = (d: Uint8Array) => {
				try { s.send(d); } catch (e) { fail(e as Error); }
			};
			udps.add(drop);
			s.on("message", (b: Buffer) => { if (!closed) ev.onMessage(new Uint8Array(b.buffer, b.byteOffset, b.byteLength)); });
			s.on("error", fail);
			try {
				// A failed connect is reported only here, not as an "error" event.
				s.connect(port, host, (err?: Error) => {
					if (err) return fail(err);
					ready = true;
					for (const d of queue.splice(0)) if (!closed) send(d);
				});
			} catch (e) { fail(e as Error); } // throws at once for port 0
			return {
				send(data) {
					if (closed) return;
					if (ready) send(data);
					else if (queue.length < UDP_QUEUE) queue.push(data);
				},
				close: drop,
			};
		},
		lookup(name) {
			return new Promise((resolve, reject) => {
				dns.lookup(name, { all: true }, (err, addrs) => {
					if (err) reject(err);
					else resolve(addrs.map((a) => a.address));
				});
			});
		},
		/** Destroy every open socket. */
		close() {
			for (const s of sockets) s.destroy();
			sockets.clear();
			for (const drop of [...udps]) drop();
		},
	};
}
