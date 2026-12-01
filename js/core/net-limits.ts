// SPDX-License-Identifier: MIT
// Copyright (C) 2026 OpenAI
import type { NetBackend, NetConnection, NetConnectionEvents } from "./net.ts";

export interface NetworkLimits {
	/** Pending and established TCP/UDP flows combined. Default 64. */
	connections?: number;
	/** Aggregate payload bytes in either direction per interval. Default 16 MiB. Excess closes the flow. */
	bytes?: number;
	/** Quota interval in milliseconds. Default 1000. */
	intervalMs?: number;
	/** Maximum queued TCP payload per flow. Default 1 MiB. */
	bufferedBytes?: number;
}

/** Fail closed without buffering: quotas include pending DNS/connect and both directions. */
export function limitedBackend(inner: NetBackend, limits: NetworkLimits = {}): NetBackend {
	const max = limits.connections ?? 64, bytes = limits.bytes ?? 16 * 1024 * 1024, interval = limits.intervalMs ?? 1000;
	const buffered = limits.bufferedBytes ?? 1024 * 1024;
	for (const n of [max, bytes, interval, buffered]) if (!Number.isSafeInteger(n) || n < 1) throw new Error("invalid network limit");
	const active = new Set<() => void>();
	let start = performance.now(), used = 0, resolving = 0, closed = false;
	const charge = (n: number) => {
		if (performance.now() - start >= interval) { start = performance.now(); used = 0; }
		if (n > bytes - used) return false;
		used += n; return true;
	};
	const error = () => Object.assign(new Error("network limit exceeded"), { code: "ENOBUFS" });
	const empty: NetConnection = { write() {}, end() {}, destroy() {}, pause() {}, resume() {}, buffered: 0 };
	return {
		...inner,
		async lookup(name) {
			if (closed || resolving >= max) throw error();
			resolving++;
			try { return await inner.lookup(name); } finally { resolving--; }
		},
		connect(addr, ev) {
			if (closed || active.size >= max) { queueMicrotask(() => ev.onClose(error())); return empty; }
			let dead = false, conn: NetConnection | undefined;
			const drop = () => { if (dead) return; dead = true; active.delete(drop); conn?.destroy(); };
			const fail = () => { if (!dead) { drop(); ev.onClose(error()); } };
			active.add(drop);
			const events: NetConnectionEvents = {
				...ev,
				onClose(e) { if (!dead) { drop(); ev.onClose(e); } },
				onData(d) {
					if (dead) return;
					if (charge(d.length)) ev.onData(d);
					else fail();
				},
			};
			try { conn = inner.connect(addr, events); } catch (e) { drop(); throw e; }
			if (dead) conn.destroy();
			return {
				write(d) {
					if (dead) return;
					if (d.length <= buffered - conn!.buffered && charge(d.length)) conn!.write(d);
					else fail();
				},
				end() { if (!dead) conn!.end(); },
				destroy: drop,
				pause() { conn!.pause(); },
				resume() { conn!.resume(); },
				get buffered() { return conn!.buffered; },
			};
		},
		udp: inner.udp && ((addr, ev) => {
			if (closed || active.size >= max) { queueMicrotask(() => ev.onClose(error())); return { send() {}, close() {} }; }
			let dead = false, socket: ReturnType<NonNullable<NetBackend["udp"]>> | undefined;
			const drop = () => { if (dead) return; dead = true; active.delete(drop); socket?.close(); };
			const fail = () => { if (!dead) { drop(); ev.onClose(error()); } };
			active.add(drop);
			try {
				socket = inner.udp!(addr, {
					onClose(e) { if (!dead) { drop(); ev.onClose(e); } },
					onMessage(d) {
						if (dead) return;
						if (charge(d.length)) ev.onMessage(d);
						else fail();
					},
				});
			} catch (e) { drop(); throw e; }
			if (dead) socket.close();
			return { send(d) { if (!dead) { if (charge(d.length)) socket!.send(d); else fail(); } }, close: drop };
		}),
		close() { closed = true; if (inner.close) inner.close(); else for (const drop of [...active]) drop(); },
	};
}
