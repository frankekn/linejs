import {
	assert,
	assertEquals,
	assertInstanceOf,
	assertRejects,
} from "@std/assert";
import { Conn } from "./conn.ts";

function stubManager(
	fetch: () => Promise<Response>,
	onLog?: () => void,
) {
	const logs: { type: string; data: Record<string, unknown> }[] = [];
	const manager = {
		client: {
			config: { timeout: 3000 },
			fetch,
			log(type: string, data: Record<string, unknown>) {
				logs.push({ type, data });
				onLog?.();
			},
		},
		log() {},
	};
	return { manager, logs };
}

Deno.test("push waits for headers beyond the old read deadline", async () => {
	const headers = Promise.withResolvers<Response>();
	const { manager } = stubManager(() => headers.promise);
	const conn = new Conn(manager as never);
	await conn.new("example.invalid", 443, "/PUSH");
	const chunks: Uint8Array[] = [];
	conn.onDataReceived = (data) => chunks.push(data);
	const read = conn.read();
	const bytes = new Uint8Array([1, 2, 3]);
	const timer = setTimeout(() => headers.resolve(new Response(bytes)), 600);
	try {
		await read;
		assertEquals(chunks, [bytes]);
	} finally {
		clearTimeout(timer);
		await conn.close();
	}
});

Deno.test("timeout aborts a pending fetch and cancels a late response", async () => {
	const headers = Promise.withResolvers<Response>();
	const { manager } = stubManager(() => headers.promise);
	manager.client.config.timeout = 10;
	const conn = new Conn(manager as never);
	await conn.new("example.invalid", 443, "/PUSH");
	await assertRejects(() => conn.read(), Error, "no resStream");
	assert(conn.reqStream?.abort.signal.aborted);
	const cancelled = Promise.withResolvers<void>();
	headers.resolve(
		new Response(new ReadableStream({ cancel: cancelled.resolve })),
	);
	await cancelled.promise;
	assertEquals(conn.resStream, undefined);
});

Deno.test("closing wakes a blocked reader and cancels the body once", async () => {
	let cancelled = 0;
	const body = new ReadableStream<Uint8Array>({
		cancel() {
			cancelled++;
		},
	});
	const { manager } = stubManager(() => Promise.resolve(new Response(body)));
	const conn = new Conn(manager as never);
	await conn.new("example.invalid", 443, "/PUSH");
	const read = conn.read();
	assert(body.locked);
	await conn.close();
	await conn.close();
	await read;
	assert(!body.locked);
	assertEquals(cancelled, 1);
});

// A transport failure used to reject the floating IIFE inside `new`, which
// nobody awaited: Deno tore the whole process down with "Uncaught (in
// promise) TypeError: fetch failed". Deno.test's default sanitizers turn
// that same unhandled rejection into a test failure.
Deno.test("Conn.new reports a transport failure instead of crashing", async () => {
	const { manager, logs } = stubManager(() =>
		Promise.reject(new TypeError("fetch failed"))
	);
	const conn = new Conn(manager as never);

	await conn.new("example.invalid", 443, "/PUSH/1/subs?m=1");

	assertEquals(conn.resStream, undefined);
	assertEquals(logs.map((entry) => entry.type), ["LegyPusherError"]);
	assertInstanceOf(logs[0].data.error, TypeError);
	// `reqStream` is still handed back so the caller can shut the conn down.
	assert(conn.reqStream);
	await conn.close();
});

// `log` is a user-supplied listener, so it can throw. Reporting the error
// before resolving, and outside any guard, would let that throw reject the
// very handler that exists to stop an unhandled rejection.
Deno.test("Conn.new survives a log listener that throws", async () => {
	const { manager, logs } = stubManager(
		() => Promise.reject(new TypeError("fetch failed")),
		() => {
			throw new Error("log listener failed");
		},
	);
	const conn = new Conn(manager as never);

	await conn.new("example.invalid", 443, "/PUSH/1/subs?m=1");

	assertEquals(conn.resStream, undefined);
	// The listener was still called; only its own failure was swallowed.
	assertEquals(logs.map((entry) => entry.type), ["LegyPusherError"]);
	assertInstanceOf(logs[0].data.error, TypeError);
	assert(conn.reqStream);
	await conn.close();
});

Deno.test("Conn.new reports a response without a body", async () => {
	const { manager, logs } = stubManager(() =>
		Promise.resolve(new Response(null, { status: 204 }))
	);
	const conn = new Conn(manager as never);

	await conn.new("example.invalid", 443, "/PUSH/1/subs?m=1");

	assertEquals(conn.resStream, undefined);
	assertEquals(logs.map((entry) => entry.type), ["LegyPusherError"]);
	assertInstanceOf(logs[0].data.error, Error);
	assertEquals((logs[0].data.error as Error).message, "no body");
	await conn.close();
});

Deno.test("Conn.new keeps the response stream on success", async () => {
	const { manager, logs } = stubManager(() =>
		Promise.resolve(new Response(new Uint8Array([1, 2, 3])))
	);
	const conn = new Conn(manager as never);

	await conn.new("example.invalid", 443, "/PUSH/1/subs?m=1");

	assert(conn.resStream);
	assertEquals(logs, []);
	await conn.resStream.cancel();
	await conn.close();
});
