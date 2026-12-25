import {
	assert,
	assertEquals,
	assertRejects,
	assertStrictEquals,
} from "@std/assert";
import { BaseClient, InternalError } from "../../core/mod.ts";
import { sendNeverDispatched } from "../../core/utils/error.ts";
import { writeCompactI32, writeCompactI64 } from "./compact.ts";
import {
	type NestedArray,
	Protocols,
} from "../../thrift/readwrite/declares.ts";
import { readThrift } from "../../thrift/readwrite/read.ts";
import { writeThrift } from "../../thrift/readwrite/write.ts";
import { TalkService } from "./mod.ts";

interface RequestCall {
	value: unknown;
	methodName: string;
	args: unknown[];
}

function makeStubClient(respond: (call: number) => Promise<unknown>) {
	const calls: RequestCall[] = [];
	const encryptedFor: string[] = [];
	const reqseqBuckets: (string | undefined)[] = [];
	return {
		calls,
		encryptedFor,
		reqseqBuckets,
		client: {
			getReqseq: (name?: string) => {
				reqseqBuckets.push(name);
				return Promise.resolve(7);
			},
			e2ee: {
				// No record: the automatic mode starts plain, as sends always did.
				peerSendMode: () => Promise.resolve("plain"),
				rememberPeerE2EE: () => Promise.resolve(),
				forgetPeerE2EE: () => Promise.resolve(),
				encryptE2EEMessage: (to: string) => {
					encryptedFor.push(to);
					return Promise.resolve([new Uint8Array([1, 2, 3])]);
				},
			},
			request: {
				request(value: unknown, methodName: string, ...args: unknown[]) {
					calls.push({ value, methodName, args });
					return respond(calls.length);
				},
			},
		},
	};
}

Deno.test("negotiateE2EEPublicKey forwards the caller's abort signal", async () => {
	const stub = makeStubClient(() => Promise.resolve({}));
	Object.assign(stub.client, { config: { timeout: 1234 } });
	const signal = new AbortController().signal;
	await new TalkService(stub.client as never).negotiateE2EEPublicKey(
		{ mid: "u-peer" },
		signal,
	);

	assertEquals(stub.calls[0]?.methodName, "negotiateE2EEPublicKey");
	assertStrictEquals(stub.calls[0]?.args[5], signal);
});

Deno.test("getE2EEPublicKeys forwards the caller's abort signal", async () => {
	const stub = makeStubClient(() => Promise.resolve([]));
	Object.assign(stub.client, { config: { timeout: 1234 } });
	const signal = new AbortController().signal;
	await new TalkService(stub.client as never).getE2EEPublicKeys(signal);

	assertEquals(stub.calls[0]?.methodName, "getE2EEPublicKeys");
	assertStrictEquals(stub.calls[0]?.args[5], signal);
});

for (
	const method of [
		"getE2EEGroupSharedKey",
		"getLastE2EEGroupSharedKey",
		"getLastE2EEPublicKeys",
		"registerE2EEGroupKey",
	] as const
) {
	Deno.test(`${method} forwards the caller's abort signal`, async () => {
		const stub = makeStubClient(() => Promise.resolve({}));
		Object.assign(stub.client, { config: { timeout: 1234 } });
		const signal = new AbortController().signal;
		await new TalkService(stub.client as never)[method]({}, signal);

		assertEquals(stub.calls[0]?.methodName, method);
		assertStrictEquals(stub.calls[0]?.args[5], signal);
	});
}

function decodeReactRequest(value: unknown) {
	return readThrift(
		writeThrift(value as NestedArray, "react", Protocols[4]),
		Protocols[4],
	).data;
}

// `InternalError.data` defaults to `{}`, and throw sites such as the
// client-closed guard never fill in a code. Reading `.toString()` off it threw
// "Cannot read properties of undefined" from inside this handler, so the caller
// got a TypeError about the retry decision instead of the error that stopped
// the send.
Deno.test("sendMessage rethrows an error that carries no code", async () => {
	const failure = new InternalError(
		"ClientClosed",
		"Request aborted: client has been disabled (logged out)",
	);
	const stub = makeStubClient(() => Promise.reject(failure));
	const talk = new TalkService(stub.client as never);

	const error = await assertRejects(() =>
		talk.sendMessage({ to: "u0", text: "hi" })
	);

	assertStrictEquals(error, failure);
	assertEquals(stub.calls.length, 1);
	assertEquals(stub.encryptedFor, []);
});

Deno.test("concurrent reactions allocate distinct persisted sequences on a fresh client", async () => {
	const base = new BaseClient({ device: "IOSIPAD" });
	const sequences: number[] = [];
	base.request.request = ((value: unknown) => {
		const decoded = decodeReactRequest(value);
		sequences.push(decoded[1][1]);
		return Promise.resolve();
	}) as typeof base.request.request;
	await Promise.all(
		Array.from(
			{ length: 5 },
			() => base.talk.react({ id: 42n, reaction: "NICE" }),
		),
	);
	assertEquals(sequences, [0, 1, 2, 3, 4]);
	assertEquals(JSON.parse(String(await base.storage.get("reqseq"))), {
		talk: 5,
	});
});

Deno.test("sendMessage retries with E2EE when the server asks for it", async () => {
	const stub = makeStubClient((call) =>
		call === 1
			? Promise.reject(
				new InternalError("RequestError", "e2ee required", {
					code: "E2EE_RETRY_ENCRYPT",
				}),
			)
			: Promise.resolve({ id: "1" })
	);
	const talk = new TalkService(stub.client as never);

	await talk.sendMessage({ to: "u0", text: "hi" });

	assertEquals(
		stub.calls.map((call) => call.methodName),
		["sendMessage", "sendMessage"],
	);
	assertEquals(stub.encryptedFor, ["u0"]);
});

Deno.test("sendMessage rethrows a non-E2EE code without retrying", async () => {
	const failure = new InternalError("RequestError", "not found", {
		code: "NOT_FOUND",
	});
	const stub = makeStubClient(() => Promise.reject(failure));
	const talk = new TalkService(stub.client as never);

	const error = await assertRejects(() =>
		talk.sendMessage({ to: "u0", text: "hi" })
	);

	assertStrictEquals(error, failure);
	assertEquals(stub.calls.length, 1);
	assertEquals(stub.encryptedFor, []);
});

// `reqSeq` was hardcoded to 0, so every reaction of a session carried the
// sequence number of the first one.
Deno.test("react takes its sequence number from the talk bucket", async () => {
	const stub = makeStubClient(() => Promise.resolve({}));
	const talk = new TalkService(stub.client as never);

	await talk.react({ id: 42n, reaction: "NICE" });

	assertEquals(stub.reqseqBuckets, [undefined]);
	assertEquals(
		stub.calls.map((call) => call.methodName),
		["react"],
	);
	assertEquals(decodeReactRequest(stub.calls[0]!.value), {
		1: { 1: 7, 2: 42, 3: { 1: 2 } },
	});
});

Deno.test("react uses a caller-supplied sequence number", async () => {
	const stub = makeStubClient(() => Promise.resolve({}));
	const talk = new TalkService(stub.client as never);

	await talk.react({ id: 42n, reaction: "NICE", reqSeq: 1234 });

	// The caller owns the sequence; the client's own one is left untouched.
	assertEquals(stub.reqseqBuckets, []);
	assertEquals(decodeReactRequest(stub.calls[0]!.value), {
		1: { 1: 1234, 2: 42, 3: { 1: 2 } },
	});
});

Deno.test("react sends a LINE emoji in place of a predefined reaction", async () => {
	const stub = makeStubClient(() => Promise.resolve({}));
	await new TalkService(stub.client as never).react({
		id: 42n,
		reaction: {
			productId: "670e0cce840a8236ddd4ee4c",
			emojiId: "064",
			resourceType: 1,
			version: 3,
		},
	});
	assertEquals(decodeReactRequest(stub.calls[0]!.value), {
		1: {
			1: 7,
			2: 42,
			3: { 2: { 1: "670e0cce840a8236ddd4ee4c", 2: "064", 3: 1, 4: 3 } },
		},
	});
});

for (const code of [undefined, null, 5]) {
	Deno.test(`sendMessage preserves non-E2EE error code ${code}`, async () => {
		const failure = new InternalError("RequestError", "original", { code });
		const stub = makeStubClient(() => Promise.reject(failure));
		const error = await assertRejects(() =>
			new TalkService(stub.client as never).sendMessage({
				to: "u0",
				text: "hi",
			})
		);
		assertStrictEquals(error, failure);
		assertEquals(stub.calls.length, 1);
	});
}

for (const e2ee of [false, true]) {
	Deno.test(`sendMessage does not retry indefinitely with explicit e2ee=${e2ee}`, async () => {
		const failure = new InternalError("RequestError", "original", {
			code: "E2EE_RETRY_ENCRYPT",
		});
		const stub = makeStubClient(() => Promise.reject(failure));
		const error = await assertRejects(() =>
			new TalkService(stub.client as never).sendMessage({
				to: "u0",
				text: "hi",
				e2ee,
			})
		);
		assertStrictEquals(error, failure);
		assertEquals(stub.calls.length, 1);
	});
}

Deno.test("react preserves an explicit zero sequence and a large message ID", async () => {
	const stub = makeStubClient(() => Promise.resolve({}));
	await new TalkService(stub.client as never).react({
		id: 9007199254740993n,
		reaction: "NICE",
		reqSeq: 0,
	});
	assertEquals(stub.reqseqBuckets, []);
	assertEquals(decodeReactRequest(stub.calls[0].value), {
		1: { 1: 0, 2: 9007199254740993n, 3: { 1: 2 } },
	});
});

Deno.test("sequence allocation recovers from failed persistence without reusing an allocated ID", async () => {
	const base = new BaseClient({ device: "IOSIPAD" });
	const set = base.storage.set.bind(base.storage);
	base.storage.set = () => Promise.reject(new Error("storage unavailable"));
	await assertRejects(() => base.getReqseq(), Error, "storage unavailable");
	base.storage.set = set;
	assertEquals(await base.getReqseq(), 1);
	assertEquals(await base.getReqseq("square"), 0);
	assertEquals(JSON.parse(String(await base.storage.get("reqseq"))), {
		talk: 2,
		square: 1,
	});
});

Deno.test("compact send passes pre-request authToken to tryRefreshToken on code 119", async () => {
	const refreshTokensSeen: Array<string | undefined> = [];
	const authHeaders: Array<string | null> = [];
	let sends = 0;
	const base: BaseClient = new BaseClient({
		device: "IOSIPAD",
		fetch: (req: Request): Promise<Response> => {
			authHeaders.push(req.headers.get("x-line-access"));
			sends++;
			if (sends === 1) {
				// Concurrent refresh rotates authToken while this request is in flight.
				base.authToken = "at-rotated";
				const body: number[] = [2];
				writeCompactI32(body, 119);
				return Promise.resolve(new Response(Uint8Array.from(body)));
			}
			const ok: number[] = [1];
			writeCompactI32(ok, 0);
			writeCompactI64(ok, 99n);
			writeCompactI64(ok, 1710000000000n);
			return Promise.resolve(new Response(Uint8Array.from(ok)));
		},
	});
	base.authToken = "at-initial";
	await base.storage.set("refreshToken", "rt-1");
	const origTryRefresh = base.auth.tryRefreshToken.bind(base.auth);
	base.auth.tryRefreshToken = (signal, failedAuthToken) => {
		refreshTokensSeen.push(failedAuthToken);
		return origTryRefresh(signal, failedAuthToken);
	};

	const result = await base.talk.sendCompactPlainMessage({
		to: "u" + "00".repeat(16),
		text: "hi",
	});
	assertEquals(result.messageId, 99n);
	assertEquals(sends, 2);
	assertEquals(refreshTokensSeen, ["at-initial"]);
	assertEquals(authHeaders, ["at-initial", "at-rotated"]);
});

Deno.test("sendCompactE2EEMessage marks GroupKeyUnsafe as sendNeverDispatched", async () => {
	let fetches = 0;
	const base = new BaseClient({
		device: "IOSIPAD",
		fetch: () => {
			fetches++;
			return Promise.resolve(new Response(new Uint8Array([1])));
		},
	});
	base.e2ee.guardGroupSends = true;
	base.e2ee.groupSendKey = () =>
		Promise.reject(
			new InternalError("GroupKeyUnsafe", "Incompatible group key"),
		);

	const error = await assertRejects(() =>
		base.talk.sendCompactE2EEMessage({
			to: "c" + "00".repeat(16),
			chunks: [
				new Uint8Array(16),
				new Uint8Array(16),
				new Uint8Array(12),
				new Uint8Array(4),
				new Uint8Array([0, 0, 0, 1]),
			],
		})
	);
	assert(error instanceof InternalError && error.type === "GroupKeyUnsafe");
	assert(sendNeverDispatched(error));
	assertEquals(fetches, 0);
});

Deno.test("compact sends mark ClientClosed aborts before dispatch as sendNeverDispatched", async () => {
	let fetches = 0;
	const newClient = () => {
		const base = new BaseClient({
			device: "IOSIPAD",
			fetch: () => {
				fetches++;
				return Promise.resolve(new Response(new Uint8Array([1])));
			},
		});
		base.getReqseq = () => {
			base.disabled = true;
			return Promise.resolve(1);
		};
		return base;
	};

	const plainErr = await assertRejects(() =>
		newClient().talk.sendCompactPlainMessage({
			to: "u" + "00".repeat(16),
			text: "hi",
		})
	);
	assert(plainErr instanceof InternalError && plainErr.type === "ClientClosed");
	assert(sendNeverDispatched(plainErr));

	const e2eeErr = await assertRejects(() =>
		newClient().talk.sendCompactE2EEMessage({
			to: "u" + "00".repeat(16),
			chunks: [
				new Uint8Array(16),
				new Uint8Array(16),
				new Uint8Array(12),
				new Uint8Array(4),
				new Uint8Array([0, 0, 0, 1]),
			],
		})
	);
	assert(e2eeErr instanceof InternalError && e2eeErr.type === "ClientClosed");
	assert(sendNeverDispatched(e2eeErr));
	assertEquals(fetches, 0);
});
