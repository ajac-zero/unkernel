// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// The Node device kinds (core/devices.ts): "file" disks and "direct"
// networking over host sockets. Used by the Node platform on the caller's
// thread and by the kernel worker (worker-entry.ts).

import { coreDevices, extendDevices, type DeviceContext, type DeviceRegistry, type FileDiskSpec, type NetBackendSpec } from "../core/devices.ts";
import { CowDisk } from "../core/block.ts";
import { FileBase, FileDisk } from "./disk.ts";
import { directBackend } from "./net.ts";

import { lookup, pinnedRequest, wispBackend } from "./net-routes.ts";

export const nodeDevices: DeviceRegistry = extendDevices(coreDevices, {
	fetchOptions: { lookup, request: pinnedRequest },
	disks: {
		file: (spec: FileDiskSpec, ctx: DeviceContext) =>
			spec.snapshot && !spec.readOnly ? new CowDisk(new FileBase(spec.path), { log: ctx.log }) : new FileDisk(spec.path, { readOnly: spec.readOnly }),
	},
	backends: {
	wisp: (spec: Extract<NetBackendSpec, { kind: "wisp" }>, ctx: DeviceContext) => wispBackend(spec.servers, { headers: spec.headers, egress: spec.egress, limits: spec.limits, log: ctx.log }),
		direct: (spec: Extract<NetBackendSpec, { kind: "direct" }>, ctx: DeviceContext) => directBackend({ egress: spec.egress, limits: spec.limits, log: ctx.log }),
	},
});
