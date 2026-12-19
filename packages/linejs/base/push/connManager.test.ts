import { assertEquals, assertRejects, assertStrictEquals } from "@std/assert";
import { TCompactProtocol } from "thrift";
import { BaseClient } from "../core/mod.ts";
import { Conn } from "./conn.ts";
import { ConnManager } from "./connManager.ts";

Deno.test("completed syncs retain only pending ids, including across wrap", async () => {
	const success = {
		data: { success: { operationResponse: { operations: [] } } },
	};
	const manager = new ConnManager({
		log() {},
		emit() {},
		poll: { sync: { talk: {} } },
		thrift: {
			writeThrift: () => new Uint8Array(),
			readThrift: () => success,
			rename_data(parsed: typeof success) {
				parsed.data = success.data;
			},
		},
	} as never);
	const conn = new Conn(manager);
	manager.conns.push(conn);
	conn.writeRequest = () => Promise.resolve();
	const start = () =>
		manager.buildAndSendSignOnRequest(conn, 8, { request: { count: 100 } });
	const { id } = await start();
	await manager._OnSignOnResponse(id, false, new Uint8Array());
	await start();
	// Leave id 1 outstanding. A finished response schedules one successor.
	for (let i = 2; i <= 0x7fff; i++) {
		await manager._OnSignOnResponse(i, true, new Uint8Array());
		if (i === 100 || i === 2000) {
			assertEquals(Object.keys(manager.signOnRequests), ["1", String(i + 1)]);
		}
	}
	assertEquals(Object.keys(manager.signOnRequests), ["1", "2"]);
	conn.writeRequest = () => Promise.reject(new Error("write failed"));
	await assertRejects(start, Error, "write failed");
	assertEquals(Object.keys(manager.signOnRequests), ["1", "2"]);
	manager.releaseConn(conn);
	assertEquals(manager.signOnRequests, {});
});

for (const failure of [false, true]) {
	Deno.test(`direct InitAndRead releases both streams (failure=${failure})`, async () => {
		const body = new ReadableStream<Uint8Array>({
			start(c) {
				if (failure) c.error(new Error("read failed"));
				else c.close();
			},
		});
		const base = new BaseClient({
			device: "IOSIPAD",
			fetch: () => new Response(body),
		});
		const conn = await base.push.initializeConn();
		if (failure) {
			await assertRejects(
				() => base.push.InitAndRead([8]),
				Error,
				"read failed",
			);
		} else await base.push.InitAndRead([8]);
		assertEquals(conn.reqStream?.abort.signal.aborted, true);
		assertEquals(base.push.conns.length, 0);
		assertEquals(base.push.signOnRequests, {});
	});
}

Deno.test("maintenance ends the failed Talk stream before a trailing ping", async () => {
	const base = new BaseClient({
		device: "IOSIPAD",
		fetch: () => new Response(new ReadableStream()),
	});
	const conn = await base.push.initializeConn();
	try {
		const { id } = await base.push.buildAndSendSignOnRequest(conn, 8, {
			request: { count: 100 },
		});
		const result = base.thrift.writeThrift(
			[[12, 1, [[8, 1, 33]]]],
			"sync",
			TCompactProtocol,
		);
		const failure = base.push.buildRequest(
			3,
			new Uint8Array([0x80, id, ...result]),
		);
		const ping = base.push.buildRequest(1, new Uint8Array([2, 0, 1]));
		conn.onDataReceived(new Uint8Array([...failure, ...ping]));
		assertEquals(conn.reqStream?.abort.signal.aborted, true);
		assertEquals(base.push.currPingId, 0);
		assertEquals(base.push.signOnRequests, {});
	} finally {
		base.push.releaseConn(conn);
	}
});

Deno.test("non-restricted Talk sync refusals grow the retry delay, capped at a minute", async () => {
	for (const code of [33, 20]) { // MAINTENANCE_ERROR, INTERNAL_ERROR
		const base = new BaseClient({
			device: "IOSIPAD",
			fetch: () => new Response(new ReadableStream()),
		});
		for (const delay of [4000, 8000, 16000, 32000, 60000, 60000]) {
			const conn = await base.push.initializeConn();
			base.push.signOnRequests[1] = [8, "sync", null];
			const data = base.thrift.writeThrift(
				[[12, 1, [[8, 1, code]]]],
				"sync",
				TCompactProtocol,
			);
			await base.push._OnSignOnResponse(1, true, data);
			assertEquals(base.push.maintenanceRetryMs, delay);
			assertEquals(conn.reqStream?.abort.signal.aborted, true);
			assertEquals(base.push.consumeTokenRefresh(), false);
			base.push.releaseConn(conn);
		}
	}
});

Deno.test("MUST_REFRESH_V3_TOKEN schedules a single token refresh and grows backoff", async () => {
	const base = new BaseClient({
		device: "IOSIPAD",
		fetch: () => new Response(new ReadableStream()),
	});
	const conn = await base.push.initializeConn();
	base.push.signOnRequests[1] = [8, "sync", null];
	const data = base.thrift.writeThrift(
		[[12, 1, [[8, 1, 119]]]],
		"sync",
		TCompactProtocol,
	);
	await base.push._OnSignOnResponse(1, true, data);
	assertEquals(base.push.maintenanceRetryMs, 4000);
	assertEquals(conn.reqStream?.abort.signal.aborted, true);
	assertEquals(base.push.consumeTokenRefresh(), true);
	assertEquals(base.push.consumeTokenRefresh(), false);
	base.push.releaseConn(conn);
});

Deno.test("permanent auth sign-on refusals clear authToken without backoff", async () => {
	for (const [code, expectEnd] of [[8, true], [1, false]] as const) {
		const base = new BaseClient({
			device: "IOSIPAD",
			fetch: () => new Response(new ReadableStream()),
		});
		base.authToken = "token";
		base.profile = { mid: "u1" } as never;
		let ended = 0;
		base.on("end", () => {
			ended++;
		});
		const conn = await base.push.initializeConn();
		base.push.signOnRequests[1] = [8, "sync", null];
		const data = base.thrift.writeThrift(
			[[12, 1, [[8, 1, code]]]],
			"sync",
			TCompactProtocol,
		);
		await base.push._OnSignOnResponse(1, true, data);
		assertEquals(base.push.maintenanceRetryMs, 0);
		assertEquals(base.push.consumeTokenRefresh(), false);
		assertEquals(base.authToken, undefined);
		assertEquals(conn.reqStream?.abort.signal.aborted, true);
		assertEquals(ended, expectEnd ? 1 : 0);
		base.push.releaseConn(conn);
	}
});

Deno.test("restricted Talk sign-on refusals keep zero retry delay and no refresh", async () => {
	for (const code of [35, 107, 4]) { // ABUSE_BLOCK, BANNED, EXCESSIVE_ACCESS
		const base = new BaseClient({
			device: "IOSIPAD",
			fetch: () => new Response(new ReadableStream()),
		});
		base.authToken = "token";
		const conn = await base.push.initializeConn();
		base.push.signOnRequests[1] = [8, "sync", null];
		const data = base.thrift.writeThrift(
			[[12, 1, [[8, 1, code]]]],
			"sync",
			TCompactProtocol,
		);
		await base.push._OnSignOnResponse(1, true, data);
		assertEquals(base.push.maintenanceRetryMs, 0);
		assertEquals(base.push.consumeTokenRefresh(), false);
		assertEquals(base.authToken, "token");
		base.push.releaseConn(conn);
	}
});

Deno.test("a malformed final sync cannot leave a ping-only connection", async () => {
	const base = new BaseClient({
		device: "IOSIPAD",
		fetch: () => new Response(new ReadableStream()),
	});
	const conn = await base.push.initializeConn();
	base.push.signOnRequests[1] = [8, "sync", null];
	await base.push._OnSignOnResponse(1, true, new Uint8Array([0]));
	assertEquals(conn.reqStream?.abort.signal.aborted, true);
	assertEquals(base.push.signOnRequests, {});
});

interface LogEntry {
	type: string;
	data: Record<string, unknown>;
}

function timeoutError(): DOMException {
	return new DOMException(
		"The operation was aborted due to timeout",
		"TimeoutError",
	);
}

function stubClient(options: {
	noop?: () => Promise<unknown>;
	fetchMyEvents?: () => Promise<unknown>;
	onLog?: (type: string) => void;
}) {
	const logs: LogEntry[] = [];
	const emitted: string[] = [];
	let settle!: () => void;
	// The handlers report asynchronously, so tests wait for the report rather
	// than guessing at a number of microtask turns.
	const logged = new Promise<void>((resolve) => {
		settle = resolve;
	});
	const client = {
		authToken: null,
		talk: {
			noop: options.noop ?? (() => Promise.resolve()),
		},
		square: {
			fetchMyEvents: options.fetchMyEvents ??
				(() => Promise.reject(new Error("unexpected fetchMyEvents"))),
		},
		thrift: {
			readThriftStruct: () => ({ 1: 1 }),
		},
		poll: {
			sync: { square: "before" } as Record<string, unknown>,
		},
		emit(event: string) {
			emitted.push(event);
		},
		log(type: string, data: Record<string, unknown>) {
			logs.push({ type, data });
			if (type.endsWith(" failed") || type.endsWith("SQ_fetchMyEvents")) {
				settle();
			}
			options.onLog?.(type);
		},
	};
	return { client, logs, emitted, logged };
}

// A listener that breaks only on the failure report, the log call the fix
// guards.
function throwOnFailureReport(type: string): void {
	if (type.endsWith(" failed")) {
		throw new Error("log listener failed");
	}
}

// Gives a stray rejection a macrotask turn to surface, so Deno.test's
// sanitizers can report it as "Uncaught (in promise)" before the test ends.
function nextTask(): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, 0));
}

const squarePush = {
	serviceType: 3,
	pushPayload: new Uint8Array([0]),
} as never;

// `_OnPingCallback` fires `talk.noop()` every third ping and nothing awaits
// it. A timed-out noop used to reject with nobody watching, which Deno
// reports as "Uncaught (in promise) TimeoutError" and which takes the host
// process down.
Deno.test("_OnPingCallback reports a failed noop instead of crashing", async () => {
	const error = timeoutError();
	const stub = stubClient({ noop: () => Promise.reject(error) });
	const manager = new ConnManager(stub.client as never);

	manager._OnPingCallback(3);
	await stub.logged;
	await nextTask();

	assertEquals(stub.logs.map((entry) => entry.type), [
		"[LEGY/PUSH] noop failed",
	]);
	assertStrictEquals(stub.logs[0].data.error, error);
});

// `log` fans out to user-supplied listeners, so it can throw. That throw must
// not reject the handler that exists to stop an unhandled rejection.
Deno.test("_OnPingCallback survives a log listener that throws", async () => {
	const stub = stubClient({
		noop: () => Promise.reject(timeoutError()),
		onLog: throwOnFailureReport,
	});
	const manager = new ConnManager(stub.client as never);

	manager._OnPingCallback(3);
	await stub.logged;
	await nextTask();

	assertEquals(stub.logs.map((entry) => entry.type), [
		"[LEGY/PUSH] noop failed",
	]);
});

// Conn calls `_OnPushResponse` without awaiting it, so a failed
// fetchMyEvents used to become an unhandled rejection as well.
Deno.test("_OnPushResponse reports a failed fetchMyEvents instead of crashing", async () => {
	const error = timeoutError();
	const stub = stubClient({ fetchMyEvents: () => Promise.reject(error) });
	const manager = new ConnManager(stub.client as never);

	manager._OnPushResponse(squarePush);
	await stub.logged;
	await nextTask();

	assertEquals(stub.logs.map((entry) => entry.type), [
		"[LEGY/PUSH] _OnPushResponse",
		"[LEGY/PUSH] fetchMyEvents failed",
	]);
	assertStrictEquals(stub.logs[1].data.error, error);
	// The sync state is left as it was, so the next push retries from there.
	assertEquals(stub.client.poll.sync.square, "before");
	assertEquals(manager.subscriptionId, 1);
	assertEquals(stub.emitted, []);
});

Deno.test("_OnPushResponse survives a log listener that throws", async () => {
	const stub = stubClient({
		fetchMyEvents: () => Promise.reject(timeoutError()),
		onLog: throwOnFailureReport,
	});
	const manager = new ConnManager(stub.client as never);

	manager._OnPushResponse(squarePush);
	await stub.logged;
	await nextTask();

	assertEquals(stub.logs.map((entry) => entry.type), [
		"[LEGY/PUSH] _OnPushResponse",
		"[LEGY/PUSH] fetchMyEvents failed",
	]);
});

Deno.test("_OnPushResponse still delivers events when fetchMyEvents succeeds", async () => {
	const event = { type: "NOTIFICATION_MESSAGE" };
	const stub = stubClient({
		fetchMyEvents: () =>
			Promise.resolve({
				events: [event],
				syncToken: "after",
				subscription: { subscriptionId: 42 },
			}),
	});
	const manager = new ConnManager(stub.client as never);
	const reader = manager.sqStream.stream.getReader();

	manager._OnPushResponse(squarePush);
	await stub.logged;

	assertEquals(await reader.read(), { value: event as never, done: false });
	reader.releaseLock();
	assertEquals(stub.client.poll.sync.square, "after");
	assertEquals(manager.subscriptionId, 42);
	assertEquals(stub.emitted, ["update:syncdata"]);
	assertEquals(stub.logs.map((entry) => entry.type), [
		"[LEGY/PUSH] _OnPushResponse",
		"[LEGY/PUSH] SQ_fetchMyEvents",
	]);
});

// Restored talk sync cursors are bigints. The diagnostic log used to
// `JSON.stringify` the sign-on request, which throws on bigint and kept the
// talk fetcher from ever starting.
Deno.test("InitAndRead sends bigint talk sync cursors without throwing", async () => {
	const sync = {
		revision: 9007199254740993n,
		globalRev: 2n,
		individualRev: 3n,
	};
	const stub = stubClient({});
	stub.client.poll.sync.talk = sync;
	const manager = new ConnManager(stub.client as never);
	const requests: { service: number; args: unknown }[] = [];
	let reads = 0;
	manager.conns = [
		{
			writeRequest: () => Promise.resolve(),
			read: () => {
				reads++;
				return Promise.resolve();
			},
			close: () => {},
		},
	] as never;
	manager.buildAndSendSignOnRequest = (
		(_conn: unknown, service: number, args: unknown) => {
			requests.push({ service, args });
			return Promise.resolve({ payload: new Uint8Array(0), id: 1 });
		}
	) as never;

	await manager.InitAndRead([3, 8]);

	assertEquals(reads, 1);
	assertEquals(
		requests.map((r) => r.service),
		[3, 8],
	);
	assertEquals(requests[1].args, {
		request: {
			lastRevision: sync.revision,
			count: 100,
			lastGlobalRevision: sync.globalRev,
			lastIndividualRevision: sync.individualRev,
		},
	});
});
