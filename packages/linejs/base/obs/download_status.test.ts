import { assertEquals, assertRejects, assertStrictEquals } from "@std/assert";
import { Buffer } from "node:buffer";
import { InternalError } from "../core/mod.ts";
import { LineObs, readRestrictionCode } from "./mod.ts";

/** Serves `responses` in order and records what was asked for, so a test can
 *  assert both the error and that the follow-up request never fired. */
function stubClient(responses: Response[]) {
	const urls: string[] = [];
	const decryptedSizes: number[] = [];
	const client = {
		authToken: "token",
		request: {
			systemType: "TEST\t0.0.0\tTEST\t0",
			getHeader: () => ({}),
		},
		fetch(url: string) {
			urls.push(url);
			const response = responses.shift();
			if (!response) {
				return Promise.reject(new Error(`unexpected fetch: ${url}`));
			}
			return Promise.resolve(response);
		},
		e2ee: {
			decryptE2EEDataMessage() {
				return Promise.resolve({
					keyMaterial: Buffer.alloc(32),
					fileName: "photo.jpg",
				});
			},
			decryptByKeyMaterial(rawData: Buffer) {
				decryptedSizes.push(rawData.length);
				return Buffer.alloc(0);
			},
		},
	};
	return { client, urls, decryptedSizes };
}

Deno.test("downloadObjectForService — a 404 is an ObsError, not a blob", async () => {
	const { client, urls } = stubClient([new Response(null, { status: 404 })]);
	const obs = new LineObs(client as never);

	const error = await assertRejects(
		() =>
			obs.downloadObjectForService({
				obsPath: "talk/emi",
				oid: "OBJ-1",
			}),
		InternalError,
	);

	assertEquals(error.name, "ObsError");
	assertEquals(error.message, "Object download failed: HTTP 404");
	assertEquals(error.data.status, 404);
	assertEquals(urls.length, 1);
});

// An object past LINE's retention window (contentMetadata.FILE_EXPIRE_TIMESTAMP)
// answers 404 with an empty body. That body used to reach the decryptor as if
// it were the ciphertext, so the caller saw "E2EEMediaError: encrypted data too
// short (0 bytes) to contain HMAC" and had no way to tell an expired object
// from a wrong key.
Deno.test("downloadMediaByE2EE — an expired object fails before the decryptor", async () => {
	const { client, decryptedSizes } = stubClient([
		new Response(null, { status: 404 }),
	]);
	const obs = new LineObs(client as never);

	const error = await assertRejects(
		() =>
			obs.downloadMediaByE2EE({
				id: "1",
				to: "u-recipient",
				chunks: [new Uint8Array()],
				contentMetadata: { OID: "OBJ-1", SID: "emi" },
			} as never),
		InternalError,
	);

	assertEquals(error.message, "Object download failed: HTTP 404");
	assertEquals(decryptedSizes, []);
});

Deno.test("downloadMediaByE2EE — cancellation reaches E2EE preparation", async () => {
	const controller = new AbortController();
	const reason = new DOMException("caller stopped", "AbortError");
	let receivedSignal: AbortSignal | undefined;
	let downloads = 0;
	const client = {
		e2ee: {
			decryptE2EEDataMessage(
				_message: unknown,
				_isSelf: boolean,
				signal?: AbortSignal,
			) {
				receivedSignal = signal;
				return new Promise((_resolve, reject) => {
					signal?.addEventListener(
						"abort",
						() => reject(signal.reason),
						{ once: true },
					);
				});
			},
		},
	};
	const obs = new LineObs(client as never);
	obs.downloadObjectForService = (() => {
		downloads++;
		return Promise.resolve(new Blob());
	}) as typeof obs.downloadObjectForService;
	const pending = obs.downloadMediaByE2EE({
		id: "1",
		to: "u-recipient",
		chunks: [new Uint8Array([1])],
		contentMetadata: { OID: "OBJ-1", SID: "emi" },
	} as never, controller.signal);
	await Promise.resolve();
	assertStrictEquals(receivedSignal, controller.signal);
	controller.abort(reason);
	try {
		await pending;
		throw new Error("E2EE preparation resolved after cancellation");
	} catch (error) {
		assertStrictEquals(error, reason);
	}
	assertEquals(downloads, 0);
});

Deno.test("downloadMediaByE2EE — abort rejects a hung body read", async () => {
	const controller = new AbortController();
	const reason = new DOMException("caller stopped", "AbortError");
	let bodyStarted = false;
	let decryptions = 0;
	const client = {
		e2ee: {
			decryptE2EEDataMessage: () =>
				Promise.resolve({
					keyMaterial: Buffer.alloc(32),
					fileName: "photo.jpg",
				}),
			decryptByKeyMaterial() {
				decryptions++;
				return Promise.resolve(Buffer.alloc(0));
			},
		},
	};
	const obs = new LineObs(client as never);
	obs.downloadObjectForService = (() =>
		Promise.resolve({
			arrayBuffer() {
				bodyStarted = true;
				return new Promise<never>(() => {});
			},
		})) as never;
	const pending = obs.downloadMediaByE2EE({
		id: "1",
		to: "u-recipient",
		chunks: [new Uint8Array([1])],
		contentMetadata: { OID: "OBJ-1", SID: "emi" },
	} as never, controller.signal);
	for (let i = 0; i < 10 && !bodyStarted; i++) await Promise.resolve();
	controller.abort(reason);
	try {
		await pending;
		throw new Error("body read resolved after cancellation");
	} catch (error) {
		assertStrictEquals(error, reason);
	}
	assertEquals(decryptions, 0);
});

Deno.test("downloadMediaByE2EE — abort rejects hung local decryption", async () => {
	const controller = new AbortController();
	const reason = new DOMException("caller stopped", "AbortError");
	let decryptStarted = false;
	const client = {
		e2ee: {
			decryptE2EEDataMessage: () =>
				Promise.resolve({
					keyMaterial: Buffer.alloc(32),
					fileName: "photo.jpg",
				}),
			decryptByKeyMaterial() {
				decryptStarted = true;
				return new Promise<never>(() => {});
			},
		},
	};
	const obs = new LineObs(client as never);
	obs.downloadObjectForService =
		(() => Promise.resolve(new Blob([new Uint8Array([1])]))) as never;
	const pending = obs.downloadMediaByE2EE({
		id: "1",
		to: "u-recipient",
		chunks: [new Uint8Array([1])],
		contentMetadata: { OID: "OBJ-1", SID: "emi" },
	} as never, controller.signal);
	for (let i = 0; i < 10 && !decryptStarted; i++) await Promise.resolve();
	controller.abort(reason);
	try {
		await pending;
		throw new Error("local decrypt resolved after cancellation");
	} catch (error) {
		assertStrictEquals(error, reason);
	}
});

// An unsent message keeps its id but no object, so obs answers the data url
// with an error page. Reading the metadata afterwards is pointless work on a
// download that has already failed.
Deno.test("downloadMessageData — a 410 stops before the metadata request", async () => {
	const { client, urls } = stubClient([
		new Response("<html><body>expired</body></html>", {
			status: 410,
			headers: { "content-type": "text/html" },
		}),
	]);
	const obs = new LineObs(client as never);

	const error = await assertRejects(
		() => obs.downloadMessageData({ messageId: "1" }),
		InternalError,
	);

	// The error page itself stays out of the message: obs embeds signed urls.
	assertEquals(error.message, "Message data download failed: HTTP 410");
	assertEquals(error.data.status, 410);
	assertEquals(urls.length, 1);
});

// `r.json()` on an empty 403 body raised "SyntaxError: Unexpected end of JSON
// input", which pointed at the parser rather than at the refused request.
Deno.test("getMessageObsMetadata — an empty 403 is an ObsError, not a SyntaxError", async () => {
	const { client } = stubClient([new Response(null, { status: 403 })]);
	const obs = new LineObs(client as never);

	const error = await assertRejects(
		() => obs.getMessageObsMetadata({ messageId: "1" }),
		InternalError,
	);

	assertEquals(error.name, "ObsError");
	assertEquals(error.message, "Message metadata request failed: HTTP 403");
	assertEquals(error.data.status, 403);
});

Deno.test("downloadMessageData — a 2xx download still yields the file", async () => {
	const { client, urls } = stubClient([
		new Response(new Uint8Array([1, 2, 3]), {
			headers: { "content-type": "image/jpeg" },
		}),
		new Response(JSON.stringify({ name: "photo.jpg" }), {
			headers: { "content-type": "application/json" },
		}),
	]);
	const obs = new LineObs(client as never);

	const file = await obs.downloadMessageData({ messageId: "1" });

	assertEquals(file.name, "photo.jpg");
	assertEquals(file.size, 3);
	assertEquals(file.type, "image/jpeg");
	assertEquals(urls.length, 2);
});

// Only a non-2xx status throws, so a preview that legitimately answers with an
// empty body keeps working.
Deno.test("downloadObjectForService — an empty 2xx body is still returned", async () => {
	const { client } = stubClient([new Response(null, { status: 204 })]);
	const obs = new LineObs(client as never);

	const blob = await obs.downloadObjectForService({
		obsPath: "talk/emi",
		oid: "OBJ-1",
	});

	assertEquals(blob.size, 0);
});

Deno.test("downloadMediaByE2EE — reads arrayBuffer directly without Response.blob()", async () => {
	const payload = new Uint8Array([9, 8, 7, 6]);
	const response = new Response(payload);
	let blobCalls = 0;
	response.blob = () => {
		blobCalls++;
		return Promise.reject(new Error("blob() should not be called"));
	};
	const decryptedSizes: number[] = [];
	const client = {
		authToken: "token",
		request: {
			systemType: "TEST\t0.0.0\tTEST\t0",
			getHeader: () => ({}),
		},
		fetch: () => Promise.resolve(response),
		e2ee: {
			decryptE2EEDataMessage() {
				return Promise.resolve({
					keyMaterial: Buffer.alloc(32),
					fileName: "clip.mp4",
				});
			},
			decryptByKeyMaterial(rawData: Buffer) {
				decryptedSizes.push(rawData.length);
				return Buffer.from([1, 2, 3]);
			},
		},
	};
	const obs = new LineObs(client as never);
	const file = await obs.downloadMediaByE2EE({
		id: "1",
		to: "u-recipient",
		chunks: [new Uint8Array([1])],
		contentMetadata: { OID: "OBJ-1", SID: "emv" },
	} as never);

	assertStrictEquals(file !== null, true);
	assertEquals(file!.name, "clip.mp4");
	assertEquals(
		new Uint8Array(await file!.arrayBuffer()),
		new Uint8Array([1, 2, 3]),
	);
	assertEquals(decryptedSizes, [4]);
	assertEquals(blobCalls, 0);
});

Deno.test("obs #ensureOk extracts allowlisted restriction codes while scrubbing bodies and capping reads", async () => {
	const signedUrl = "https://obs.line-apps.com/secret?sig=SIGNED_SECRET";
	for (const code of ["ABUSE_BLOCK", "BANNED", "EXCESSIVE_ACCESS"] as const) {
		const { client } = stubClient([
			new Response(`${code} detail ${signedUrl}`, { status: 429 }),
		]);
		const obs = new LineObs(client as never);
		const error = await assertRejects(
			() => obs.downloadMessageData({ messageId: "1" }),
			InternalError,
		);
		assertEquals(error.data.status, 429);
		assertEquals(error.data.code, code);
		assertEquals(
			error.message,
			`Message data download failed: HTTP 429 / ${code}`,
		);
		assertStrictEquals(error.message.includes(signedUrl), false);
		assertStrictEquals(JSON.stringify(error.data).includes(signedUrl), false);
	}

	// Plain HTTP 429 without an allowlisted restriction code must NOT invent code.
	const plain429 = stubClient([
		new Response(`rate limited ${signedUrl}`, { status: 429 }),
	]);
	const obsPlain = new LineObs(plain429.client as never);
	const err429 = await assertRejects(
		() => obsPlain.downloadMessageData({ messageId: "1" }),
		InternalError,
	);
	assertEquals(err429.message, "Message data download failed: HTTP 429");
	assertEquals(err429.data, { status: 429 });

	// Response bodies > 8 KiB are capped cleanly without consuming the tail.
	let chunksPulled = 0;
	let cancelled = false;
	const hugeStream = new ReadableStream<Uint8Array>({
		pull(controller) {
			chunksPulled++;
			if (chunksPulled > 20) {
				controller.close();
				return;
			}
			controller.enqueue(new Uint8Array(4096).fill(0x41));
		},
		cancel() {
			cancelled = true;
		},
	});
	const hugeStub = stubClient([new Response(hugeStream, { status: 500 })]);
	const obsHuge = new LineObs(hugeStub.client as never);
	const errHuge = await assertRejects(
		() => obsHuge.downloadObjectForService({ obsPath: "talk/emi", oid: "1" }),
		InternalError,
	);
	assertEquals(errHuge.message, "Object download failed: HTTP 500");
	assertEquals(errHuge.data, { status: 500 });
	assertStrictEquals(chunksPulled <= 3, true);
	assertStrictEquals(cancelled, true);
});

Deno.test("obs #ensureOk resolves immediately on stalled stream once restriction code arrives, even if cancel hangs", async () => {
	const encoder = new TextEncoder();
	for (
		const chunksToSend of [
			[encoder.encode('{"code":"ABUSE_BLOCK"}')],
			[encoder.encode('{"code":"EXCESS'), encoder.encode('IVE_ACCESS"}')],
		]
	) {
		let sent = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				if (sent < chunksToSend.length) {
					controller.enqueue(chunksToSend[sent++]);
					return;
				}
				return new Promise<void>(() => {});
			},
			cancel() {
				return new Promise<void>(() => {});
			},
		});
		const { client } = stubClient([new Response(stalled, { status: 429 })]);
		const obs = new LineObs(client as never);
		const error = await assertRejects(
			() => obs.downloadObjectForService({ obsPath: "talk/emi", oid: "1" }),
			InternalError,
		);
		const expectedCode = chunksToSend.length === 1
			? "ABUSE_BLOCK"
			: "EXCESSIVE_ACCESS";
		assertEquals(error.data.code, expectedCode);
		assertEquals(
			error.message,
			`Object download failed: HTTP 429 / ${expectedCode}`,
		);
	}
});

Deno.test("obs readRestrictionCode stops after timeout on stalled stream with no code", async () => {
	const stalled = new ReadableStream<Uint8Array>({
		pull() {
			return new Promise<void>(() => {});
		},
		cancel() {
			return new Promise<void>(() => {});
		},
	});
	const code = await readRestrictionCode(
		new Response(stalled, { status: 429 }),
		undefined,
		20,
	);
	assertEquals(code, undefined);
});

Deno.test("obs #ensureOk ignores URL path segments and truncated 8 KiB identifier tails", async () => {
	// URL path segment must not match as an account restriction code.
	const urlStub = stubClient([
		new Response("missing https://example.invalid/BANNED/video.mp4", {
			status: 404,
		}),
	]);
	const obsUrl = new LineObs(urlStub.client as never);
	const errUrl = await assertRejects(
		() => obsUrl.downloadObjectForService({ obsPath: "talk/emv", oid: "1" }),
		InternalError,
	);
	assertEquals(errUrl.message, "Object download failed: HTTP 404");
	assertEquals(errUrl.data, { status: 404 });

	// Escaped URL inside JSON with a non-restriction code must not trigger.
	const jsonEscapedUrlStub = stubClient([
		new Response(
			'{"code":"NOT_FOUND","url":"https:\\/\\/example.invalid\\/BANNED\\/video.mp4"}',
			{ status: 404 },
		),
	]);
	const obsEscaped = new LineObs(jsonEscapedUrlStub.client as never);
	const errEscaped = await assertRejects(
		() =>
			obsEscaped.downloadObjectForService({ obsPath: "talk/emv", oid: "1" }),
		InternalError,
	);
	assertEquals(errEscaped.message, "Object download failed: HTTP 404");
	assertEquals(errEscaped.data, { status: 404 });

	// JSON `code` wins over `message` even when split right after `message`.
	let splitIdx = 0;
	const jsonParts = [
		new TextEncoder().encode('{"message":"BANNED",'),
		new TextEncoder().encode('"code":"ABUSE_BLOCK"}'),
	];
	const splitJsonStream = new ReadableStream<Uint8Array>({
		pull(controller) {
			if (splitIdx < jsonParts.length) {
				controller.enqueue(jsonParts[splitIdx++]);
				return;
			}
			controller.close();
		},
	});
	const splitJsonStub = stubClient([
		new Response(splitJsonStream, { status: 429 }),
	]);
	const obsSplitJson = new LineObs(splitJsonStub.client as never);
	const errSplitJson = await assertRejects(
		() =>
			obsSplitJson.downloadObjectForService({ obsPath: "talk/emv", oid: "1" }),
		InternalError,
	);
	assertEquals(errSplitJson.data.code, "ABUSE_BLOCK");

	// Split JSON arrays must wait for subsequent chunks before concluding.
	for (
		const tc of [
			{
				chunks: ['[{"message":"BANNED",', '"code":"NOT_FOUND"}]'],
				status: 404,
				expectedCode: undefined,
			},
			{
				chunks: ['[{"message":"BANNED",', '"code":"ABUSE_BLOCK"}]'],
				status: 429,
				expectedCode: "ABUSE_BLOCK",
			},
		]
	) {
		let arrayIdx = 0;
		const arrayParts = tc.chunks.map((c) => new TextEncoder().encode(c));
		const splitArrayStream = new ReadableStream<Uint8Array>({
			pull(controller) {
				if (arrayIdx < arrayParts.length) {
					controller.enqueue(arrayParts[arrayIdx++]);
					return;
				}
				controller.close();
			},
		});
		const splitArrayStub = stubClient([
			new Response(splitArrayStream, { status: tc.status }),
		]);
		const obsSplitArray = new LineObs(splitArrayStub.client as never);
		const errSplitArray = await assertRejects(
			() =>
				obsSplitArray.downloadObjectForService({
					obsPath: "talk/emv",
					oid: "1",
				}),
			InternalError,
		);
		if (tc.expectedCode) {
			assertEquals(errSplitArray.data.code, tc.expectedCode);
		} else {
			assertEquals(errSplitArray.message, "Object download failed: HTTP 404");
			assertEquals(errSplitArray.data, { status: 404 });
		}
	}

	// 8 KiB truncation ending right at " BANNED" from "BANNED_USER" must not match.
	const prefix = new Uint8Array(8192 - 6).fill(0x20);
	const part1 = new Uint8Array(8192);
	part1.set(prefix, 0);
	part1.set(new TextEncoder().encode("BANNED"), prefix.length);
	const part2 = new TextEncoder().encode("_USER");
	let idx = 0;
	const truncatedStream = new ReadableStream<Uint8Array>({
		pull(controller) {
			if (idx === 0) controller.enqueue(part1);
			else if (idx === 1) controller.enqueue(part2);
			else controller.close();
			idx++;
		},
	});
	const truncStub = stubClient([
		new Response(truncatedStream, { status: 404 }),
	]);
	const obsTrunc = new LineObs(truncStub.client as never);
	const errTrunc = await assertRejects(
		() => obsTrunc.downloadObjectForService({ obsPath: "talk/emi", oid: "1" }),
		InternalError,
	);
	assertEquals(errTrunc.message, "Object download failed: HTTP 404");
	assertEquals(errTrunc.data, { status: 404 });

	// A complete short body ending with EOF still recognizes "BANNED".
	const eofStub = stubClient([new Response("BANNED", { status: 429 })]);
	const obsEof = new LineObs(eofStub.client as never);
	const errEof = await assertRejects(
		() => obsEof.downloadObjectForService({ obsPath: "talk/emi", oid: "1" }),
		InternalError,
	);
	assertEquals(errEof.data.code, "BANNED");
});

Deno.test("obs #ensureOk handles unclosed JSON at EOF, JSON strings, and quoted/network-path URLs", async () => {
	// P2-1: Unclosed/truncated JSON and trailing text after JSON must not fall back to `message`.
	for (
		const tc of [
			{ body: '[{"message":"BANNED","code":"NOT_FOUND"}', status: 404 },
			{ body: '[{"message":"BANNED"', status: 404 },
			{ body: '[[{"message":"BANNED","code":"NOT_FOUND"}', status: 404 },
			{ body: '{"message":"BANNED"', status: 404 },
			{ body: '{"message":"BANNED"} trailing', status: 404 },
			{
				body: '[{"message":"BANNED","code":"ABUSE_BLOCK"',
				status: 429,
				expectedCode: "ABUSE_BLOCK",
			},
		]
	) {
		const { client } = stubClient([
			new Response(tc.body, { status: tc.status }),
		]);
		const obs = new LineObs(client as never);
		const err = await assertRejects(
			() => obs.downloadObjectForService({ obsPath: "talk/emv", oid: "1" }),
			InternalError,
		);
		if (tc.expectedCode) {
			assertEquals(err.data.code, tc.expectedCode);
		} else {
			assertEquals(err.message, `Object download failed: HTTP ${tc.status}`);
			assertEquals(err.data, { status: tc.status });
		}
	}

	// P2-2: Top-level JSON strings must stay consistent regardless of chunk boundaries or EOF truncation.
	for (
		const chunks of [
			['"BANNED details"'],
			['"BANNED ', 'details"'],
			['"BANNED details'],
		]
	) {
		let idx = 0;
		const parts = chunks.map((c) => new TextEncoder().encode(c));
		const stream = new ReadableStream<Uint8Array>({
			pull(controller) {
				if (idx < parts.length) {
					controller.enqueue(parts[idx++]);
					return;
				}
				controller.close();
			},
		});
		const { client } = stubClient([new Response(stream, { status: 404 })]);
		const obs = new LineObs(client as never);
		const err = await assertRejects(
			() => obs.downloadObjectForService({ obsPath: "talk/emv", oid: "1" }),
			InternalError,
		);
		assertEquals(err.message, "Object download failed: HTTP 404");
		assertEquals(err.data, { status: 404 });
	}

	// P2-3: Network-path URLs and single quotes in URLs/delimiters must scrub accurately.
	for (
		const tc of [
			{
				body: "missing //cdn.invalid/BANNED/file",
				status: 404,
				expectedCode: undefined,
			},
			{
				body: "missing https://cdn.invalid/a'/BANNED/file",
				status: 404,
				expectedCode: undefined,
			},
			{
				body: "missing //cdn.invalid/a'/BANNED/file",
				status: 404,
				expectedCode: undefined,
			},
			{
				body: "{'url':'https://cdn.invalid/ok','error':'BANNED'}",
				status: 429,
				expectedCode: "BANNED",
			},
			{
				body: "{'url':'https://cdn.invalid/BANNED/ok','error':'NOT_FOUND'}",
				status: 404,
				expectedCode: undefined,
			},
		]
	) {
		const { client } = stubClient([
			new Response(tc.body, { status: tc.status }),
		]);
		const obs = new LineObs(client as never);
		const err = await assertRejects(
			() => obs.downloadObjectForService({ obsPath: "talk/emv", oid: "1" }),
			InternalError,
		);
		if (tc.expectedCode) {
			assertEquals(err.data.code, tc.expectedCode);
		} else {
			assertEquals(err.message, `Object download failed: HTTP ${tc.status}`);
			assertEquals(err.data, { status: tc.status });
		}
	}
});

Deno.test("obs readRestrictionCode recognizes bracket-prefixed plain text under stall, error, and EOF", async () => {
	const encoder = new TextEncoder();

	// P2-4 stalled streams: non-JSON `[OBS] ...` and `[BANNED]` resolve via fallback and cancel; JSON waits safely.
	for (
		const tc of [
			{ chunk: "[OBS] EXCESSIVE_ACCESS detail", expected: "EXCESSIVE_ACCESS" },
			{ chunk: "[BANNED]", expected: "BANNED" },
			{ chunk: '[{"errorCode":"BANNED"', expected: "BANNED" },
			{ chunk: '[{"message":"BANNED"', expected: undefined },
		]
	) {
		let sent = false;
		let cancelled = false;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				if (!sent) {
					sent = true;
					controller.enqueue(encoder.encode(tc.chunk));
					return;
				}
				return new Promise<void>(() => {});
			},
			cancel() {
				cancelled = true;
			},
		});
		const code = await readRestrictionCode(
			new Response(stalled, { status: 429 }),
			undefined,
			20,
		);
		assertEquals(code, tc.expected);
		assertStrictEquals(cancelled, true);
	}

	// Read failure after bracket-prefixed plain text still extracts restriction code.
	let erroredSent = false;
	const errorAfterFirstChunk = new ReadableStream<Uint8Array>({
		pull(controller) {
			if (!erroredSent) {
				erroredSent = true;
				controller.enqueue(encoder.encode("[OBS] EXCESSIVE_ACCESS detail"));
				return;
			}
			controller.error(new Error("read boom"));
		},
	});
	assertEquals(
		await readRestrictionCode(
			new Response(errorAfterFirstChunk, { status: 429 }),
			undefined,
			500,
		),
		"EXCESSIVE_ACCESS",
	);

	// Normal EOF bracket-prefixed plain text extracts restriction code.
	for (
		const tc of [
			{ body: "[OBS] EXCESSIVE_ACCESS detail", expected: "EXCESSIVE_ACCESS" },
			{ body: "[BANNED]", expected: "BANNED" },
		]
	) {
		assertEquals(
			await readRestrictionCode(new Response(tc.body, { status: 429 })),
			tc.expected,
		);
	}
});

Deno.test("obs readRestrictionCode covers single-quoted URL apostrophes, bare network-path query/fragment, malformed JSON chunk invariance, 8 KiB EOF probe, and O(n) chunking", async () => {
	const encoder = new TextEncoder();
	const chunkStream = (parts: Uint8Array[]) => {
		let idx = 0;
		return new ReadableStream<Uint8Array>({
			pull(controller) {
				if (idx < parts.length) {
					controller.enqueue(parts[idx++]);
					return;
				}
				controller.close();
			},
		});
	};

	// P2-1 & P2-2: single-quoted URLs with internal `'`, network-path `?`/`#` URLs, and plain `//BANNED`.
	for (
		const tc of [
			{
				body: "missing 'https://cdn.invalid/a'/BANNED/file'",
				expected: undefined,
			},
			{
				body: "missing '//cdn.invalid/a'/BANNED/file'",
				expected: undefined,
			},
			{
				body: "{'url':'https://cdn.invalid/a'/ok','error':'BANNED'}",
				expected: "BANNED",
			},
			{
				body: "{'url':'https://cdn.invalid/a'/BANNED/ok','error':'NOT_FOUND'}",
				expected: undefined,
			},
			{
				body: "<img src='https://cdn.invalid/ok'alt='BANNED'>",
				expected: "BANNED",
			},
			{ body: "missing //cdn?reason=BANNED", expected: undefined },
			{ body: "missing //cdn#BANNED", expected: undefined },
			{ body: "missing '//cdn?reason=BANNED'", expected: undefined },
			{ body: "missing '//cdn#BANNED'", expected: undefined },
			{ body: "{'url':'//cdn?a=1','error':'BANNED'}", expected: "BANNED" },
			{ body: "//BANNED", expected: "BANNED" },
		]
	) {
		assertEquals(
			await readRestrictionCode(new Response(tc.body, { status: 404 })),
			tc.expected,
		);
	}

	// P2-3: Malformed JSON must give identical outcomes across whole, split, and 1-byte chunks.
	const splitAt = (text: string, idx: number): Uint8Array[] => [
		encoder.encode(text.slice(0, idx)),
		encoder.encode(text.slice(idx)),
	];
	const toOneByteChunks = (text: string): Uint8Array[] =>
		Array.from(encoder.encode(text), (b) => new Uint8Array([b]));

	for (
		const tc of [
			{
				body: '{"code":"ABUSE_\\u0042LOCK","n":01}',
				split: 27,
				expected: "ABUSE_BLOCK",
			},
			{
				body: '{"message":"BANNED","n":1e+}',
				split: 20,
				expected: undefined,
			},
			{
				body: '{"message":"BANNED","code":"NOT_FOUND",}',
				split: 39,
				expected: undefined,
			},
			{
				body: '{"message":"BANNED\\x"}',
				split: 19,
				expected: undefined,
			},
			{ body: '["BANNED", invalid]', split: 11, expected: undefined },
			{ body: '["BANNED",]', split: 10, expected: undefined },
			{
				body: "[01] EXCESSIVE_ACCESS detail",
				split: 3,
				expected: "EXCESSIVE_ACCESS",
			},
			{ body: "[true_story] BANNED", split: 5, expected: "BANNED" },
		]
	) {
		for (
			const parts of [
				[encoder.encode(tc.body)],
				splitAt(tc.body, tc.split),
				toOneByteChunks(tc.body),
			]
		) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 429 }),
				),
				tc.expected,
			);
		}
	}

	// P2-4: Exact 8192-byte plain text restriction code vs truncated `BANNED_USER` + non-stalling non-match.
	assertEquals(
		await readRestrictionCode(
			new Response(" ".repeat(8185) + "BANNED", { status: 429 }),
		),
		"BANNED",
	);
	for (
		const parts of [
			[encoder.encode(" ".repeat(8186) + "BANNED")],
			[
				encoder.encode(" ".repeat(4096)),
				encoder.encode(" ".repeat(4090) + "BANNED"),
			],
			[
				encoder.encode(" ".repeat(8186) + "BANNED"),
				new Uint8Array(0),
			],
		]
	) {
		assertEquals(
			await readRestrictionCode(
				new Response(chunkStream(parts), { status: 429 }),
			),
			"BANNED",
		);
	}
	for (
		const parts of [
			[encoder.encode(" ".repeat(8186) + "BANNED_USER")],
			[
				encoder.encode(" ".repeat(8186) + "BANNED"),
				encoder.encode("_USER"),
			],
		]
	) {
		assertEquals(
			await readRestrictionCode(
				new Response(chunkStream(parts), { status: 404 }),
			),
			undefined,
		);
	}

	let sent8k = false;
	const stalled8k = new ReadableStream<Uint8Array>({
		pull(controller) {
			if (!sent8k) {
				sent8k = true;
				controller.enqueue(new Uint8Array(8192).fill(0x61));
				return;
			}
			return new Promise<void>(() => {});
		},
		cancel() {},
	});
	const tStall0 = performance.now();
	assertEquals(
		await readRestrictionCode(
			new Response(stalled8k, { status: 404 }),
			undefined,
			200,
		),
		undefined,
	);
	assertStrictEquals(performance.now() - tStall0 < 100, true);

	// P2-5: 8192 single-byte `[` chunks complete in linear time (no O(n^2) rescan).
	let sentBytes = 0;
	const oneByteJson = new ReadableStream<Uint8Array>({
		pull(controller) {
			if (sentBytes < 8192) {
				sentBytes++;
				controller.enqueue(new Uint8Array([0x5b]));
				return;
			}
			controller.close();
		},
	});
	const tFast0 = performance.now();
	assertEquals(
		await readRestrictionCode(
			new Response(oneByteJson, { status: 404 }),
			undefined,
			500,
		),
		undefined,
	);
	assertStrictEquals(performance.now() - tFast0 < 200, true);

	// Slow 1-byte chunks abort promptly when bodyTimeoutMs expires.
	let slowCancelled = false;
	const slowOneByte = new ReadableStream<Uint8Array>({
		async pull(controller) {
			await new Promise((r) => setTimeout(r, 8));
			if (!slowCancelled) controller.enqueue(new Uint8Array([0x5b]));
		},
		cancel() {
			slowCancelled = true;
		},
	});
	const tSlow0 = performance.now();
	assertEquals(
		await readRestrictionCode(
			new Response(slowOneByte, { status: 404 }),
			undefined,
			25,
		),
		undefined,
	);
	assertStrictEquals(slowCancelled, true);
	assertStrictEquals(performance.now() - tSlow0 < 250, true);
});
