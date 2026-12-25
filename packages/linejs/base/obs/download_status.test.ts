import { assertEquals, assertRejects, assertStrictEquals } from "@std/assert";
import { Buffer } from "node:buffer";
import { SquareMessage } from "../../client/features/message/square.ts";
import { TalkMessage } from "../../client/features/message/talk.ts";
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

Deno.test("getData — an error page behind a media URL is refused", async () => {
	const contentMetadata = {
		DOWNLOAD_URL: "https://media.example/original",
		PREVIEW_URL: "https://media.example/preview",
	};
	const raw = { id: "1", contentType: "IMAGE", contentMetadata };
	for (const preview of [false, true]) {
		for (const square of [false, true]) {
			const { client, urls } = stubClient([
				new Response("<html>404 Not Found</html>", { status: 404 }),
				new Response("picture"),
			]);
			const base = { ...client, obs: new LineObs(client as never) };
			const message = square
				? new SquareMessage(
					{ client: { base }, raw: { message: raw } } as never,
				)
				: new TalkMessage({ client: { base }, raw } as never);

			const error = await assertRejects(
				() => message.getData(preview),
				InternalError,
			);
			assertEquals(error.data.status, 404);
			assertEquals(await (await message.getData(preview)).text(), "picture");
			const url = preview
				? contentMetadata.PREVIEW_URL
				: contentMetadata.DOWNLOAD_URL;
			assertEquals(urls, [url, url]);
		}
	}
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
	assertStrictEquals(sentBytes, 8192);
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

Deno.test("obs readRestrictionCode covers Round 7 edge cases: single-quote apostrophes, netpath hostnames, Unicode whitespace, O(n) single-quoted segments, malformed early abort, and post-await deadline", async () => {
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
	const toOneByteChunks = (text: string): Uint8Array[] =>
		Array.from(encoder.encode(text), (b) => new Uint8Array([b]));

	// P2-1 & P2-2: single-quote context boundaries and network-path hostnames.
	for (
		const tc of [
			{
				body: "missing 'https://cdn.invalid/a'b=BANNED/file'",
				expected: undefined,
			},
			{ body: "missing '//cdn?q=O'Neil=BANNED'", expected: undefined },
			{
				body: "missing 'https://cdn/a';v/BANNED/file'",
				expected: undefined,
			},
			{
				body: "{'url':'https://cdn/a',v/BANNED/ok','error':'NOT_FOUND'}",
				expected: undefined,
			},
			{
				body: "{'url':'https://cdn.invalid/ok','error':'EXCESSIVE_ACCESS'}",
				expected: "EXCESSIVE_ACCESS",
			},
			{
				body: "<img src='https://cdn.invalid/ok'alt='ABUSE_BLOCK'>",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "{'https://cdn.invalid/ok':'BANNED'}",
				expected: "BANNED",
			},
			{
				body: "('https://cdn.invalid/ok')BANNED",
				expected: "BANNED",
			},
			{
				body: "missing O'Neil=BANNED",
				expected: "BANNED",
			},
			{
				body: "'EXCESSIVE_ACCESS'",
				expected: "EXCESSIVE_ACCESS",
			},
			{
				body: "'ABUSE_BLOCK'",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "'BANNED_USER'",
				expected: undefined,
			},
			{ body: "missing //BANNED-cdn.invalid/file", expected: undefined },
			{ body: "missing //BANNED-cdn?x=y", expected: undefined },
			{ body: "missing //BANNED-cdn#x", expected: undefined },
			{ body: "//BANNED", expected: "BANNED" },
			{ body: "//BANNED detail", expected: "BANNED" },
			{ body: "//cdn.invalid,BANNED", expected: "BANNED" },
			{ body: "missing '//BANNED'", expected: "BANNED" },
		]
	) {
		for (
			const parts of [
				[encoder.encode(tc.body)],
				toOneByteChunks(tc.body),
			]
		) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 404 }),
				),
				tc.expected,
			);
		}
	}

	// P2-3: Unicode whitespace (`\u00a0` NBSP, `\f` form feed) resets unquoted URL state & 8191/8192/8193 EOF boundaries.
	for (const ws of ["\u00a0", "\f"]) {
		assertEquals(
			await readRestrictionCode(
				new Response(`missing https://cdn/BANNED/file${ws}ABUSE_BLOCK detail`, {
					status: 429,
				}),
			),
			"ABUSE_BLOCK",
		);
		const suffix8191 = `https://cdn/BANNED/file${ws}ABUSE_BLOCK`;
		const suffixBytes = encoder.encode(suffix8191).byteLength;
		for (const targetLen of [8191, 8192]) {
			const pad = " ".repeat(targetLen - suffixBytes);
			assertEquals(
				await readRestrictionCode(
					new Response(pad + suffix8191, { status: 429 }),
				),
				"ABUSE_BLOCK",
			);
		}
		const truncSuffix = `https://cdn/BANNED/file${ws}ABUSE_BLOCK_USER`;
		const padTrunc = " ".repeat(8192 - suffixBytes);
		assertEquals(
			await readRestrictionCode(
				new Response(padTrunc + truncSuffix, { status: 404 }),
			),
			undefined,
		);
	}

	// P2-4: Single-quoted long segment with repeated candidates is strictly O(n).
	const sqPayload = "'https://cdn/" + "BANNED/".repeat(1000) + "'";
	const sqBytes = encoder.encode(sqPayload);
	let sqIdx = 0;
	const sqOneByte = new ReadableStream<Uint8Array>({
		pull(controller) {
			if (sqIdx < sqBytes.length) {
				controller.enqueue(new Uint8Array([sqBytes[sqIdx++]]));
				return;
			}
			controller.close();
		},
	});
	const tSq0 = performance.now();
	assertEquals(
		await readRestrictionCode(
			new Response(sqOneByte, { status: 404 }),
			undefined,
			500,
		),
		undefined,
	);
	assertStrictEquals(sqIdx, sqBytes.length);
	assertStrictEquals(performance.now() - tSq0 < 150, true);

	// P2-5: Irrecoverable malformed_json stops reading immediately without waiting for timeout.
	let badJsonPulls = 0;
	let badJsonCancelled = false;
	const stalledBadJson = new ReadableStream<Uint8Array>(
		{
			pull(controller) {
				badJsonPulls++;
				if (badJsonPulls === 1) {
					controller.enqueue(encoder.encode('{"n":01}'));
					return;
				}
				return new Promise<void>(() => {});
			},
			cancel() {
				badJsonCancelled = true;
			},
		},
		{ highWaterMark: 0 },
	);
	const tBad0 = performance.now();
	assertEquals(
		await readRestrictionCode(
			new Response(stalledBadJson, { status: 400 }),
			undefined,
			200,
		),
		undefined,
	);
	assertStrictEquals(badJsonPulls, 1);
	assertStrictEquals(badJsonCancelled, true);
	assertStrictEquals(performance.now() - tBad0 < 100, true);

	// P2-6: Busy event loop that overruns deadline invalidates post-await chunk or EOF.
	const busyWait = (ms: number) => {
		const until = performance.now() + ms;
		while (
			performance.now() < until
		) { /* intentional busy spin for event-loop block */ }
	};
	const overdueChunkStream = new ReadableStream<Uint8Array>({
		pull(controller) {
			busyWait(15);
			controller.enqueue(encoder.encode("BANNED "));
			controller.close();
		},
	});
	assertEquals(
		await readRestrictionCode(
			new Response(overdueChunkStream, { status: 429 }),
			undefined,
			5,
		),
		undefined,
	);

	// P2-6 (second post-await deadline check): disable prefetch so pull #2 runs inside EOF probe.
	let overdueEofPulls = 0;
	const overdueEofStream = new ReadableStream<Uint8Array>(
		{
			pull(controller) {
				overdueEofPulls++;
				if (overdueEofPulls === 1) {
					controller.enqueue(encoder.encode(" ".repeat(8186) + "BANNED"));
					return;
				}
				busyWait(35);
				controller.close();
			},
		},
		{ highWaterMark: 0 },
	);
	assertEquals(
		await readRestrictionCode(
			new Response(overdueEofStream, { status: 429 }),
			undefined,
			20,
		),
		undefined,
	);
	assertStrictEquals(overdueEofPulls, 2);
});

Deno.test("obs readRestrictionCode covers Round 8 edge cases: whitespace-preserved quotes, consecutive paren apostrophes, 8 KiB netpath/colon boundaries, and Unicode IRI hosts", async () => {
	const encoder = new TextEncoder();
	const chunkStream = (parts: Uint8Array[]) => {
		let idx = 0;
		return new ReadableStream<Uint8Array>(
			{
				pull(controller) {
					if (idx < parts.length) {
						controller.enqueue(parts[idx++]);
						return;
					}
					controller.close();
				},
			},
			{ highWaterMark: 0 },
		);
	};
	const toOneByteChunks = (text: string): Uint8Array[] =>
		Array.from(encoder.encode(text), (b) => new Uint8Array([b]));

	// P2-1, P2-2, P2-5: formatted quotes, tentative closes, consecutive `''`, and Unicode IRI hosts.
	for (
		const tc of [
			{
				body: "{'url': 'https://cdn/ok','error':'BANNED'}",
				expected: "BANNED",
			},
			{
				body: "{'url': 'https://cdn/ok', 'error': 'BANNED'}",
				expected: "BANNED",
			},
			{ body: "( 'https://cdn/a')BANNED", expected: "BANNED" },
			{ body: "'https://cdn/a',BANNED", expected: "BANNED" },
			{ body: "'https://cdn/a','BANNED'", expected: "BANNED" },
			{
				body: "{'url': 'https://cdn/a',v/BANNED/ok','error':'NOT_FOUND'}",
				expected: undefined,
			},
			{ body: "{'url':'https://cdn/a',BANNED}", expected: "BANNED" },
			{
				body: "<img src = 'https://cdn/ok'alt='BANNED'>",
				expected: "BANNED",
			},
			{ body: "('https://cdn/a'')BANNED", expected: "BANNED" },
			{ body: "( 'https://cdn/a'')BANNED", expected: "BANNED" },
			{ body: "missing //例子.invalid/BANNED", expected: undefined },
			{ body: "missing '//例子.invalid/BANNED'", expected: undefined },
			{ body: "missing //münchen.de/BANNED", expected: undefined },
			{ body: "missing //例子?q=BANNED", expected: undefined },
			{ body: "//BANNED，請聯絡客服", expected: "BANNED" },
		]
	) {
		for (
			const parts of [
				[encoder.encode(tc.body)],
				toOneByteChunks(tc.body),
			]
		) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 404 }),
				),
				tc.expected,
			);
		}
	}

	// P2-3: 8 KiB truncation inside unconfirmed netpath/sq prefix must not misclassify.
	for (
		const body of [
			"//BANNED-".padStart(8192) + "cdn.invalid/file",
			"'//BANNED-".padStart(8192) + "cdn.invalid/file'",
		]
	) {
		for (
			const parts of [
				[encoder.encode(body)],
				[
					encoder.encode(body.slice(0, 8192)),
					encoder.encode(body.slice(8192)),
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
	}
	assertEquals(
		await readRestrictionCode(
			new Response("//BANNED-".padStart(8192), { status: 429 }),
		),
		"BANNED",
	);

	// P2-4: `#colonWord` across 8 KiB boundary disambiguates non-URL text vs `://` / `:\/\/` URLs.
	for (
		const tc of [
			{ body: "BANNED:".padStart(8191) + "X", expected: "BANNED" },
			{ body: "BANNED:".padStart(8192) + "X", expected: "BANNED" },
			{ body: "BANNED:".padStart(8192) + " detail", expected: "BANNED" },
			{ body: "BANNED:/".padStart(8192) + "detail", expected: "BANNED" },
			{ body: "BANNED:".padStart(8192) + "/detail", expected: "BANNED" },
			{ body: "BANNED:".padStart(8192) + "/", expected: "BANNED" },
			{
				body: "BANNED:".padStart(8192) + "//cdn.invalid/ok",
				expected: undefined,
			},
			{
				body: "BANNED:".padStart(8192) + "\\/\\/cdn.invalid/ok",
				expected: undefined,
			},
			{
				body: "BANNED:/".padStart(8192) + "/cdn.invalid",
				expected: undefined,
			},
		]
	) {
		const raw = encoder.encode(tc.body);
		const variants: Uint8Array[][] = [[raw]];
		for (const cut of [8192, 8193, 8194, 8195]) {
			if (raw.byteLength > cut) {
				variants.push([raw.subarray(0, cut), raw.subarray(cut)]);
			}
		}
		if (raw.byteLength > 8192) {
			variants.push([
				raw.subarray(0, 8192),
				...Array.from(raw.subarray(8192), (b) => new Uint8Array([b])),
			]);
		}
		for (const parts of variants) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 429 }),
				),
				tc.expected,
			);
		}
	}

	// Round 9 P2-2..P2-7: regressions vs HEAD, supplementary-plane Unicode, and split UTF-8 at 8 KiB.
	for (
		const tc of [
			{ body: "url='https://cdn/a',error='BANNED'", expected: "BANNED" },
			{ body: "url='https://cdn/a';error=BANNED", expected: "BANNED" },
			{ body: "'https://cdn/a':BANNED", expected: "BANNED" },
			{ body: "'https://cdn/a',BANNED,'more'", expected: "BANNED" },
			{ body: "['https://cdn/a',BANNED,'more']", expected: "BANNED" },
			{
				body: "{'url':'https://cdn/a',BANNED,'more':1}",
				expected: "BANNED",
			},
			{
				body: "'https://cdn/a',https://cdn/BANNED/file",
				expected: undefined,
			},
			{
				body: "'https://cdn/a',//cdn.invalid/BANNED",
				expected: undefined,
			},
			{
				body: "missing 'https://cdn/a';'//cdn.invalid/BANNED/file'",
				expected: undefined,
			},
			{ body: "//\u{20000}.invalid/BANNED", expected: undefined },
			{ body: "'//\u{20000}.invalid/BANNED'", expected: undefined },
			{
				body: "//BANNED".padStart(8191) + "例.invalid/file",
				expected: undefined,
			},
			{
				body: "//BANNED".padStart(8191) + "\\/file",
				expected: undefined,
			},
		]
	) {
		const raw = encoder.encode(tc.body);
		const variants: Uint8Array[][] = [
			[raw],
			toOneByteChunks(tc.body),
		];
		if (raw.byteLength > 8192) {
			variants.push([raw.subarray(0, 8192), raw.subarray(8192)]);
		}
		for (const parts of variants) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 429 }),
				),
				tc.expected,
			);
		}
	}
});

Deno.test("obs readRestrictionCode covers Round 10 P2 fixes: colon keys, unquoted HTML attrs, pipe delimiters, IPv6 zone IDs, 8 KiB trailing backslash, stalled-stream 1-pull, and linear slash handling", async () => {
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
	const toOneByteChunks = (text: string): Uint8Array[] =>
		Array.from(encoder.encode(text), (b) => new Uint8Array([b]));

	// P2-1..P2-5: single-chunk, 1-byte chunked, and 8192-byte split coverage.
	for (
		const tc of [
			// P2-1: unquoted object/key assignment with `:`
			{
				body: "{url:'https://cdn/a',error:'BANNED'}",
				expected: "BANNED",
			},
			{
				body: "{'url':'https://cdn/a',error:'BANNED'}",
				expected: "BANNED",
			},
			{
				body: "{url:'https://cdn/a',error:BANNED}",
				expected: "BANNED",
			},
			{
				body: "{url:'https://cdn/a',error:'//cdn.invalid/BANNED'}",
				expected: undefined,
			},
			// P2-2: unquoted HTML attribute values after single-quoted URL
			{
				body: "<img src='https://cdn/a'alt=BANNED>",
				expected: "BANNED",
			},
			{
				body: "<img src='https://cdn/a'alt=BANNED/>",
				expected: "BANNED",
			},
			{
				body: "missing 'https://cdn.invalid/a'b=BANNED+x/file'",
				expected: undefined,
			},
			{
				body: "missing 'https://cdn.invalid/a'b=BANNED,x/file'",
				expected: undefined,
			},
			// P2-3: pipe & general punctuation delimiters
			{
				body: "|'//cdn.invalid/BANNED/file'|",
				expected: undefined,
			},
			{
				body: "|'https://cdn/a',BANNED",
				expected: "BANNED",
			},
			{
				body: "|'https://cdn/a'|BANNED",
				expected: "BANNED",
			},
			{
				body: "|'https://cdn/a'|https://cdn/BANNED/file",
				expected: undefined,
			},
			{
				body: "|'https://cdn/a'|//cdn.invalid/BANNED/file",
				expected: undefined,
			},
			{
				body: "|//cdn.invalid/BANNED/file|",
				expected: undefined,
			},
			{
				body: "|//cdn.invalid|BANNED",
				expected: "BANNED",
			},
			{
				body: "!'https://cdn/a',BANNED",
				expected: "BANNED",
			},
			// P2-4: IPv6 zone identifiers (RFC 6874)
			{
				body: "//[fe80::1%25eth0]/BANNED",
				expected: undefined,
			},
			{
				body: "'//[fe80::1%25eth0]/BANNED'",
				expected: undefined,
			},
			{
				body: "//[fe80::1%25eth0]:8080/BANNED",
				expected: undefined,
			},
			{
				body: "//[fe80::1%25eth0],BANNED",
				expected: "BANNED",
			},
			{
				body: "//[fe80::1%25en-BANNED".padStart(8192) + "]/file",
				expected: undefined,
			},
			{
				body: "//[fe80::1%25en-BANNED".padStart(8192),
				expected: "BANNED",
			},
			{
				body: "//[BANNED%25eth0]/ok",
				expected: "BANNED",
			},
			// P2-5: trailing backslash at 8 KiB
			{
				body: "BANNED\\".padStart(8192) + "x",
				expected: "BANNED",
			},
			{
				body: "BANNED\\".padStart(8192) + "/file",
				expected: "BANNED",
			},
			{
				body: "//BANNED\\".padStart(8192) + "/file",
				expected: undefined,
			},
			{
				body: "//BANNED\\".padStart(8192),
				expected: "BANNED",
			},
			{
				body: "BANNED:\\".padStart(8192) + "/\\/cdn.invalid/ok",
				expected: undefined,
			},
			{
				body: "BANNED:\\".padStart(8192) + "x",
				expected: "BANNED",
			},
			// P2-6 chunk invariance & non-BMP safety
			{
				body: "//BANNED\u{20000}.invalid/file",
				expected: undefined,
			},
			{
				body: "missing 'https://cdn/a',BANNED+x/file'",
				expected: undefined,
			},
		]
	) {
		const raw = encoder.encode(tc.body);
		const variants: Uint8Array[][] = [
			[raw],
		];
		if (raw.byteLength <= 128) {
			variants.push(toOneByteChunks(tc.body));
		}
		if (raw.byteLength > 8192) {
			variants.push([raw.subarray(0, 8192), raw.subarray(8192)]);
		}
		for (const parts of variants) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 429 }),
				),
				tc.expected,
			);
		}
	}

	// P2-6: immediate stalled-stream 1-pull detection (`highWaterMark: 0`).
	for (
		const payload of [
			"url='https://cdn/a',error='BANNED'",
			"{url:'https://cdn/a',error:'BANNED'}",
			"'https://cdn/a',BANNED!",
			"BANNED:detail!",
			"BANNED:/detail",
			"<img src='https://cdn/a'alt=BANNED>",
			"BANNED\\".padStart(8192),
		]
	) {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				25,
			),
			"BANNED",
		);
		assertEquals(pulls, 1);
	}

	// P2-6 + P2-7: adversarial repeated-`!` and repeated-`/` performance bounds.
	for (
		const fastCase of [
			{
				parts: [encoder.encode("'https://cdn/" + "BANNED!".repeat(1000) + "'")],
			},
			{
				parts: [encoder.encode("https://cdn/" + "BANNED!".repeat(1000))],
			},
			{
				parts: toOneByteChunks("/".repeat(2048)),
			},
		]
	) {
		const t0 = performance.now();
		assertEquals(
			await readRestrictionCode(
				new Response(chunkStream(fastCase.parts), { status: 429 }),
			),
			undefined,
		);
		assertStrictEquals(performance.now() - t0 < 250, true);
	}

	// P2-8: 10 separate 8 KiB `/` responses confirm linear bounded work & heap.
	const slash8k = encoder.encode("/".repeat(8192));
	await readRestrictionCode(
		new Response(chunkStream([slash8k]), { status: 429 }),
	);
	const heapBefore = Deno.memoryUsage().heapUsed;
	const slashT0 = performance.now();
	for (let r = 0; r < 10; r++) {
		assertEquals(
			await readRestrictionCode(
				new Response(chunkStream([slash8k]), { status: 429 }),
			),
			undefined,
		);
	}
	assertStrictEquals(performance.now() - slashT0 < 250, true);
	assertStrictEquals(
		Deno.memoryUsage().heapUsed - heapBefore < 32 * 1024 * 1024,
		true,
	);
});

Deno.test("obs readRestrictionCode covers Round 11 P2 fixes: extended assignment keys, unquoted HTML attrs with ?/#, bare token terminators, stalled separator/open-quote pulls, 8 KiB trailing backslash continuation, and !// netpath openers", async () => {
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
	const toOneByteChunks = (text: string): Uint8Array[] =>
		Array.from(encoder.encode(text), (b) => new Uint8Array([b]));

	for (
		const tc of [
			// P2-1: `$`, Unicode, and dotted assignment keys after single-quoted URL
			{
				body: "{url:'https://cdn/a',$error:'BANNED'}",
				expected: "BANNED",
			},
			{
				body: "{url:'https://cdn/a',錯誤:'BANNED'}",
				expected: "BANNED",
			},
			{
				body: "url='https://cdn/a',error.code='BANNED'",
				expected: "BANNED",
			},
			// P2-2: unquoted HTML attribute values with `?` or `#`
			{
				body: "<img src='https://cdn/a'alt=BANNED?>",
				expected: "BANNED",
			},
			{
				body: "<img src='https://cdn/a'alt=BANNED#1>",
				expected: "BANNED",
			},
			{
				body: "missing 'https://cdn.invalid/a'b=BANNED?x=1'",
				expected: undefined,
			},
			{
				body: "missing 'https://cdn.invalid/a'b=BANNED#frag'",
				expected: undefined,
			},
			// P2-3: bare restriction codes ending in `?`, `#`, `.`, vs internal apostrophe negative cases
			{
				body: "'https://cdn/a',BANNED?",
				expected: "BANNED",
			},
			{
				body: "'https://cdn/a',BANNED#1",
				expected: "BANNED",
			},
			{
				body: "'https://cdn/a',BANNED.",
				expected: "BANNED",
			},
			{
				body: "missing 'https://cdn/a',v.txt/BANNED/file'",
				expected: undefined,
			},
			{
				body: "missing 'https://cdn/a',v?x/BANNED/file'",
				expected: undefined,
			},
			{
				body: "missing 'https://cdn/a',v#x/BANNED/file'",
				expected: undefined,
			},
			{
				body: "missing 'https://cdn/a',v!x/BANNED/file'",
				expected: undefined,
			},
			// P2-5: trailing backslash at 8192 with continuation bytes
			{
				body: "//BANNED\\".padStart(8192) + "x",
				expected: "BANNED",
			},
			{
				body: "//BANNED\\".padStart(8192) + "/file",
				expected: undefined,
			},
			{
				body: "//BANNED\\".padStart(8192),
				expected: "BANNED",
			},
			// P2-6: `!//` netpath openers
			{
				body: "!//cdn.invalid/BANNED/file",
				expected: undefined,
			},
			{
				body: "!//[fe80::1%25eth0]/BANNED",
				expected: undefined,
			},
			{
				body: "!//BANNED",
				expected: "BANNED",
			},
			{
				body: "BANNED!//cdn.invalid/ok",
				expected: "BANNED",
			},
		]
	) {
		const raw = encoder.encode(tc.body);
		const variants: Uint8Array[][] = [[raw]];
		if (raw.byteLength <= 128) {
			variants.push(toOneByteChunks(tc.body));
		}
		if (raw.byteLength > 8192) {
			variants.push([raw.subarray(0, 8192), raw.subarray(8192)]);
		}
		for (const parts of variants) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 429 }),
				),
				tc.expected,
			);
		}
	}

	// P2-1..P2-4, P2-6: immediate 1-pull stalled-stream detection (`highWaterMark: 0`).
	for (
		const tc of [
			{
				payload: "{url:'https://cdn/a',$error:'BANNED'}",
				expected: "BANNED",
			},
			{
				payload: "{url:'https://cdn/a',錯誤:'BANNED'}",
				expected: "BANNED",
			},
			{
				payload: "url='https://cdn/a',error.code='BANNED'",
				expected: "BANNED",
			},
			{
				payload: "<img src='https://cdn/a'alt=BANNED?>",
				expected: "BANNED",
			},
			{
				payload: "<img src='https://cdn/a'alt=BANNED#1>",
				expected: "BANNED",
			},
			{ payload: "'https://cdn/a',BANNED?", expected: "BANNED" },
			{ payload: "'https://cdn/a',BANNED#1", expected: "BANNED" },
			{ payload: "'https://cdn/a',BANNED.", expected: "BANNED" },
			{ payload: "BANNED/detail", expected: "BANNED" },
			{ payload: "BANNED?detail", expected: "BANNED" },
			{ payload: "BANNED#detail", expected: "BANNED" },
			{ payload: "BANNED-detail", expected: "BANNED" },
			{
				payload: "'https://cdn/" + "BANNED!".repeat(100) +
					"',error='ABUSE_BLOCK'",
				expected: "ABUSE_BLOCK",
			},
			{ payload: "BANNED!//cdn.invalid/ok", expected: "BANNED" },
		]
	) {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(tc.payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				25,
			),
			tc.expected,
		);
		assertEquals(pulls, 1);
	}

	// P2-5: `"//BANNED\\".padStart(8192)` stalled permanently after byte 8192 resolves `undefined`.
	let bsFirst = true;
	const stalledBs = new ReadableStream<Uint8Array>({
		pull(controller) {
			if (bsFirst) {
				bsFirst = false;
				controller.enqueue(encoder.encode("//BANNED\\".padStart(8192)));
				return;
			}
			return new Promise(() => {});
		},
	}, { highWaterMark: 0 });
	assertEquals(
		await readRestrictionCode(
			new Response(stalledBs, { status: 429 }),
			undefined,
			25,
		),
		undefined,
	);
});

Deno.test("obs readRestrictionCode covers Round 12 P2 fixes: slash bare codes, un-suppressed stalled separators after //, internal-apostrophe quote suspension, and 8192 colon lookahead non-final HTML attr", async () => {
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
	const toOneByteChunks = (text: string): Uint8Array[] =>
		Array.from(encoder.encode(text), (b) => new Uint8Array([b]));

	const prefix8kHtml = "'https://cdn/a'b=BANNED:";
	const suffix8kHtml = "x/file'";
	const prefix8kBare = "'https://cdn/a',foo+BANNED:";

	for (
		const tc of [
			// P2-1: slash-separated bare restriction codes after single-quoted URL
			{ body: "'https://cdn/a',BANNED/detail", expected: "BANNED" },
			{ body: "'https://cdn/a',BANNED/detail ", expected: "BANNED" },
			{
				body: "'https://cdn/a',BANNED/detail,error=1",
				expected: "BANNED",
			},
			{
				body: "'https://cdn/a',v/file',BANNED/detail",
				expected: "BANNED",
			},
			// P2-2 negative preservation
			{ body: "//BANNED-cdn.invalid/file", expected: undefined },
			{ body: "//BANNED/file", expected: undefined },
			{ body: "//BANNED\u{20000}.invalid/file", expected: undefined },
			{ body: "'https://cdn/a',BANNED+x/file'", expected: undefined },
			// P2-4: 8192 colon lookahead must not close tentative HTML attrs / bare tokens
			{ body: prefix8kHtml + suffix8kHtml, expected: undefined },
			{
				body: prefix8kHtml.padStart(8191) + suffix8kHtml,
				expected: undefined,
			},
			{
				body: prefix8kHtml.padStart(8192) + suffix8kHtml,
				expected: undefined,
			},
			{
				body: prefix8kHtml.padStart(8193) + suffix8kHtml,
				expected: undefined,
			},
			{ body: prefix8kHtml.padStart(8192), expected: "BANNED" },
			{
				body: prefix8kBare.padStart(8192) + suffix8kHtml,
				expected: undefined,
			},
			{ body: prefix8kBare.padStart(8192), expected: "BANNED" },
			{
				body: "url='https://cdn/a',error='BANNED:".padStart(8192) +
					"detail'",
				expected: "BANNED",
			},
			{
				body: "url='https://cdn/a',error='BANNED:".padStart(8192) +
					"//cdn.invalid/ok'",
				expected: undefined,
			},
		]
	) {
		const raw = encoder.encode(tc.body);
		const variants: Uint8Array[][] = [[raw]];
		if (raw.byteLength <= 128) {
			variants.push(toOneByteChunks(tc.body));
		}
		if (raw.byteLength > 8192) {
			variants.push([raw.subarray(0, 8192), raw.subarray(8192)]);
		}
		for (const parts of variants) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 429 }),
				),
				tc.expected,
			);
		}
	}

	// P2-1, P2-2, P2-3: immediate 1-pull stalled-stream detection (`highWaterMark: 0`).
	for (
		const tc of [
			{ payload: "'https://cdn/a',BANNED/detail", expected: "BANNED" },
			{
				payload: "'https://cdn/a',BANNED/detail,error=1",
				expected: "BANNED",
			},
			{
				payload: "'https://cdn/a',v/file',BANNED/detail",
				expected: "BANNED",
			},
			{ payload: "'https://cdn/a',BANNED-detail", expected: "BANNED" },
			{
				payload: "'https://cdn/a',error=BANNED/detail",
				expected: "BANNED",
			},
			{
				payload: "'https://cdn/a',error=BANNED-detail",
				expected: "BANNED",
			},
			{ payload: "//cdn.invalid,BANNED/detail", expected: "BANNED" },
			{ payload: "//cdn.invalid,BANNED-detail", expected: "BANNED" },
			{
				payload: "'https://cdn/a'b=1/file/" +
					"BANNED!".repeat(100) +
					"',error='ABUSE_BLOCK'",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'https://cdn/a',v/file/" +
					"BANNED!".repeat(100) +
					"',ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'https://cdn/a',BANNED+x,ABUSE_BLOCK!",
				expected: "BANNED",
			},
			{
				payload: "'https://cdn/a',foo+bar,ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'https://cdn/a'b=1,ABUSE_BLOCK>",
				expected: "ABUSE_BLOCK",
			},
		]
	) {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(tc.payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				25,
			),
			tc.expected,
		);
		assertEquals(pulls, 1);
	}
});

Deno.test("obs readRestrictionCode covers Round 13 P2 fixes: delayed disambiguators and repeated internal apostrophes in stalled streams", async () => {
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
	const toOneByteChunks = (text: string): Uint8Array[] =>
		Array.from(encoder.encode(text), (b) => new Uint8Array([b]));

	// P2-1 & P2-2: 1-pull stalled streams (`highWaterMark: 0`, `bodyTimeoutMs = 25`).
	for (
		const tc of [
			{ payload: "'https://cdn/a',BANNED+x,", expected: "BANNED" },
			{ payload: "'https://cdn/a',BANNED+x]", expected: "BANNED" },
			{ payload: "'https://cdn/a',BANNED+x}", expected: "BANNED" },
			{ payload: "//BANNED-cdn,", expected: "BANNED" },
			{ payload: "//BANNED-cdn!", expected: "BANNED" },
			{
				payload: "'https://cdn/" + "'BANNED!".repeat(90) +
					"',ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'https://cdn/" + "a'b/BANNED!".repeat(120) +
					"',error='ABUSE_BLOCK'",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'https://cdn/" + "'BANNED'".repeat(90) +
					",ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'https://cdn/a',foo" + "+BANNED".repeat(120) +
					",ABUSE_BLOCK!",
				expected: "BANNED",
			},
			{ payload: "'https://cdn/BANNED')BANNED ", expected: "BANNED" },
		]
	) {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(tc.payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				25,
			),
			tc.expected,
		);
		assertEquals(pulls, 1);
	}

	// P2-1 multi-chunk stalled stream: Chunk 1 tentative, Chunk 2 `,`, then stall (2 pulls, immediate).
	{
		let pulls = 0;
		const multiStalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(
						encoder.encode("'https://cdn/a',BANNED+x"),
					);
					return;
				}
				if (pulls === 2) {
					controller.enqueue(encoder.encode(","));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(multiStalled, { status: 429 }),
				undefined,
				25,
			),
			"BANNED",
		);
		assertEquals(pulls, 2);
	}

	// P2-1 & P2-2 negative preservation + 1-byte chunked + 8192 preservation.
	for (
		const tc of [
			{ body: "//BANNED-cdn.invalid/file", expected: undefined },
			{ body: "'https://cdn/a',BANNED+x/file'", expected: undefined },
			{ body: "'https://cdn/a',BANNED+x'", expected: undefined },
			{
				body: "'https://cdn/a'b=BANNED:".padStart(8192) + "x/file'",
				expected: undefined,
			},
		]
	) {
		const raw = encoder.encode(tc.body);
		const variants: Uint8Array[][] = [[raw]];
		if (raw.byteLength <= 128) {
			variants.push(toOneByteChunks(tc.body));
		}
		if (raw.byteLength > 8192) {
			variants.push([raw.subarray(0, 8192), raw.subarray(8192)]);
		}
		for (const parts of variants) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 429 }),
				),
				tc.expected,
			);
		}
	}

	// P2-2: 1-byte chunked repeated apostrophe URL resolves fast.
	{
		const payload = "'https://cdn/" + "'BANNED!".repeat(90) +
			"',ABUSE_BLOCK!";
		const t0 = performance.now();
		assertEquals(
			await readRestrictionCode(
				new Response(chunkStream(toOneByteChunks(payload)), {
					status: 429,
				}),
			),
			"ABUSE_BLOCK",
		);
		assertStrictEquals(performance.now() - t0 < 250, true);
	}
});

Deno.test("obs readRestrictionCode covers Round 14 P2 fixes: bare // codes after single-quoted URL and 200+ repeated candidates/punctuation in stalled streams", async () => {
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
	const toOneByteChunks = (text: string): Uint8Array[] =>
		Array.from(encoder.encode(text), (b) => new Uint8Array([b]));

	// P2-1: bare `//` restriction codes after `'...url...',` + negative preservation.
	for (
		const tc of [
			{ body: "'https://cdn/a',//BANNED-cdn,", expected: "BANNED" },
			{ body: "'https://cdn/a',//BANNED!", expected: "BANNED" },
			{ body: "'https://cdn/a',//BANNED-cdn!", expected: "BANNED" },
			{
				body: "'https://cdn/a',//BANNED-cdn,ABUSE_BLOCK!",
				expected: "BANNED",
			},
			{ body: "'https://cdn/a',//BANNED-cdn+", expected: "BANNED" },
			{
				body: "'https://cdn/a',//BANNED-cdn.invalid/file",
				expected: undefined,
			},
			{ body: "'https://cdn/a',//BANNED/file'", expected: undefined },
			{ body: "'https://cdn/a',///BANNED/file'", expected: undefined },
			{ body: "'https://cdn/a',//BANNED'", expected: undefined },
			{
				body: "//BANNED" + "-BANNED".repeat(200) + ".invalid/file",
				expected: undefined,
			},
			{
				body: "'https://cdn/a',//BANNED" + "-BANNED".repeat(200) +
					".invalid/file",
				expected: undefined,
			},
		]
	) {
		const raw = encoder.encode(tc.body);
		const variants: Uint8Array[][] = [
			[raw],
			[
				raw.subarray(0, Math.max(0, raw.byteLength - 1)),
				raw.subarray(Math.max(0, raw.byteLength - 1)),
			],
		];
		if (raw.byteLength <= 128) {
			variants.push(toOneByteChunks(tc.body));
		}
		for (const parts of variants) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 429 }),
				),
				tc.expected,
			);
		}
	}

	// P2-1 & P2-2: immediate 1-pull stalled streams (`highWaterMark: 0`, `bodyTimeoutMs = 25`).
	for (
		const tc of [
			{ payload: "'https://cdn/a',//BANNED-cdn,", expected: "BANNED" },
			{ payload: "'https://cdn/a',//BANNED!", expected: "BANNED" },
			{ payload: "'https://cdn/a',//BANNED-cdn!", expected: "BANNED" },
			{
				payload: "'https://cdn/a',//BANNED-cdn,ABUSE_BLOCK!",
				expected: "BANNED",
			},
			// Note: `'//BANNED-cdn+'` can continue to `'//BANNED-cdn+v@[::1]/ok'` (`undefined`), so stalled
			// 1-pull checks non-userinfo `^` while EOF/chunk-invariance above keeps `'//BANNED-cdn+'` -> `BANNED`.
			{ payload: "'https://cdn/a',//BANNED-cdn^", expected: "BANNED" },
			{
				payload: "//BANNED" + "-BANNED".repeat(200) + ",",
				expected: "BANNED",
			},
			{
				payload: "'https://cdn/a',foo" + "-BANNED".repeat(200) + ",",
				expected: "BANNED",
			},
			{
				payload: "'https://cdn/a',BANNED+x" + "!".repeat(200) + ",",
				expected: "BANNED",
			},
			{
				payload: "'https://cdn/a',//BANNED" + "-BANNED".repeat(200) +
					",",
				expected: "BANNED",
			},
			{
				payload: "'https://cdn/a'b=BANNED" + ",".repeat(200) +
					"'error='ABUSE_BLOCK'",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'https://cdn/a',BANNED+x" + ":".repeat(200) + ",",
				expected: "BANNED",
			},
		]
	) {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(tc.payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				25,
			),
			tc.expected,
		);
		assertEquals(pulls, 1);
	}
});

Deno.test("obs readRestrictionCode covers Round 15 P2 fixes: repeated BANNED:/BANNED\\ inside tentative quotes, compound scheme pending colon wakeup, and //host' negative preservation", async () => {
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
	const toOneByteChunks = (text: string): Uint8Array[] =>
		Array.from(encoder.encode(text), (b) => new Uint8Array([b]));

	// P2-1, P2-2, P2-3: immediate 1-pull stalled streams (`highWaterMark: 0`, `bodyTimeoutMs = 25`).
	for (
		const tc of [
			{
				payload: "'https://cdn/a',foo+" + "BANNED:".repeat(220) + ",",
				expected: "BANNED",
			},
			{
				payload: "'https://cdn/a'b=" + "BANNED:".repeat(220) +
					"'error='ABUSE_BLOCK'",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'https://cdn/a',foo+" + "BANNED\\".repeat(220) + ",",
				expected: "BANNED",
			},
			{
				payload: "'https://cdn/a'b=" + "BANNED\\".repeat(220) +
					"'error='ABUSE_BLOCK'",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'https://cdn/a',foo-BANNED-x:detail",
				expected: "BANNED",
			},
			{
				payload: "'https://cdn/a',foo-BANNED-x:/detail",
				expected: "BANNED",
			},
			{
				payload: "'https://cdn/a',foo-BANNED-x:\\/detail",
				expected: "BANNED",
			},
			{
				payload: "'https://cdn/a',//BANNED',ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'https://cdn/a',//BANNED-cdn',ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
		]
	) {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(tc.payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				25,
			),
			tc.expected,
		);
		assertEquals(pulls, 1);
	}

	// P2-2: last-byte-separate resolves on pull 1 (`d`), multi-chunk resolves on pull 2.
	{
		let pulls = 0;
		const stalledLast = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(
						encoder.encode("'https://cdn/a',foo-BANNED-x:detai"),
					);
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalledLast, { status: 429 }),
				undefined,
				25,
			),
			"BANNED",
		);
		assertEquals(pulls, 1);
	}
	{
		let pulls = 0;
		const multiColon = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(
						encoder.encode("'https://cdn/a',foo-BANNED-x:"),
					);
					return;
				}
				if (pulls === 2) {
					controller.enqueue(encoder.encode("d"));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(multiColon, { status: 429 }),
				undefined,
				25,
			),
			"BANNED",
		);
		assertEquals(pulls, 2);
	}

	// P2-2 & P2-3: 1-chunk, 1-byte, last-char-split, and 8192-byte colon lookahead checks.
	for (
		const tc of [
			{
				body: "'https://cdn/a',foo-BANNED-x://cdn.invalid",
				expected: undefined,
			},
			{
				body: "'https://cdn/a',foo-BANNED-x:\\/\\/cdn.invalid",
				expected: undefined,
			},
			{
				body: "'https://cdn/a',foo-BANNED-x:".padStart(8192) + "detail",
				expected: "BANNED",
			},
			{
				body: "'https://cdn/a',foo-BANNED-x:".padStart(8192) +
					"//cdn.invalid",
				expected: undefined,
			},
			{ body: "'https://cdn/a',//BANNED'", expected: undefined },
			{ body: "'https://cdn/a',//BANNED-cdn'", expected: undefined },
			{
				body: "'https://cdn/a',//BANNED-cdn\u{20000}'",
				expected: undefined,
			},
			{
				body: "'https://cdn/a',//BANNED',ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "'https://cdn/a',//BANNED-cdn',ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
		]
	) {
		const raw = encoder.encode(tc.body);
		const variants: Uint8Array[][] = [
			[raw],
			[
				raw.subarray(0, Math.max(0, raw.byteLength - 1)),
				raw.subarray(Math.max(0, raw.byteLength - 1)),
			],
		];
		if (raw.byteLength <= 128) {
			variants.push(toOneByteChunks(tc.body));
		}
		if (raw.byteLength > 8192) {
			variants.push([raw.subarray(0, 8192), raw.subarray(8192)]);
		}
		for (const parts of variants) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 429 }),
				),
				tc.expected,
			);
		}
	}
});

Deno.test("obs readRestrictionCode covers Round 16 P2-2 unquoted URL host compaction & P2-1 parity", async () => {
	const encoder = new TextEncoder();
	const chunkStream = (parts: Uint8Array[]) => {
		let index = 0;
		return new ReadableStream<Uint8Array>({
			pull(controller) {
				if (index >= parts.length) {
					controller.close();
					return;
				}
				controller.enqueue(parts[index++]);
			},
		});
	};
	const toOneByteChunks = (text: string): Uint8Array[] =>
		Array.from(encoder.encode(text), (b) => Uint8Array.of(b));

	// P2-2 / P2-1: immediate 1-pull stalled-stream detection (`highWaterMark: 0`).
	for (
		const tc of [
			{
				payload: "'https://cdn/' + " + "a".repeat(1200) + " + ',//" +
					"BANNED.".repeat(16) + "invalid,ABUSE_BLOCK!'",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'https://cdn/" + "a".repeat(1200) + "',//" +
					"BANNED.".repeat(16) + "invalid,ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'https://cdn/a',//" + "BANNED.".repeat(220) +
					"invalid,ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "//BANNED:8080,ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "//BANNED.invalid\\ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "//BANNED.invalid\\\\ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "//BANNED.invalid\\\\/ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "//BANNED.invalid\\\\,ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "//[::1]:8080,ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "BANNED-detail",
				expected: "BANNED",
			},
		]
	) {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(tc.payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				25,
			),
			tc.expected,
		);
		assertEquals(pulls, 1);
	}

	// Chunk invariance for unquoted URL host exit, escape transitions, and compaction.
	for (
		const tc of [
			{
				body: "'https://cdn/'" + "a".repeat(1200) + ",//" +
					"BANNED.".repeat(16) + "invalid,ABUSE_BLOCK!",
				expected: undefined,
			},
			{
				body: "'https://cdn/" + "a".repeat(1200) + "',//" +
					"BANNED.".repeat(16) + "invalid,ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "'https://cdn/a',//" + "BANNED.".repeat(220) +
					"invalid,ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "//" + "a.".repeat(1000) + "invalid,ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "//BANNED:8080,ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "//BANNED.invalid/ABUSE_BLOCK",
				expected: undefined,
			},
			{
				body: "//BANNED.invalid\\/ABUSE_BLOCK",
				expected: undefined,
			},
			{
				body: "//BANNED.invalid\\ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "//BANNED.invalid\\\\/ABUSE_BLOCK",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "//BANNED.invalid?ABUSE_BLOCK",
				expected: undefined,
			},
			{
				body: "//BANNED.invalid#ABUSE_BLOCK",
				expected: undefined,
			},
			{
				body: "//BANNED.invalid'//ABUSE_BLOCK/x",
				expected: undefined,
			},
			{
				body: "//BANNED.invalid'ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
		]
	) {
		const raw = encoder.encode(tc.body);
		const variants: Uint8Array[][] = [[raw]];
		if (raw.byteLength <= 2200) {
			variants.push(toOneByteChunks(tc.body));
		}
		for (const sep of [":", "\\", "\\/", "'"]) {
			const idx = tc.body.indexOf(sep);
			if (idx !== -1) {
				const splitAt = idx + 1;
				variants.push([
					encoder.encode(tc.body.slice(0, splitAt)),
					encoder.encode(tc.body.slice(splitAt)),
				]);
			}
		}
		for (const parts of variants) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 429 }),
				),
				tc.expected,
			);
		}
	}

	// Stalled host-with-colon and 8192-byte backslash inside unquoted host resolve `undefined`.
	for (
		const stalledPayload of [
			"//BANNED:",
			"//BANNED.invalid\\",
			"//BANNED." + "a".repeat(8192 - 10) + "\\",
		]
	) {
		let first = true;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				if (first) {
					first = false;
					controller.enqueue(encoder.encode(stalledPayload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				25,
			),
			undefined,
		);
	}
});

Deno.test("obs readRestrictionCode covers Round 17 P1-1, P2-1, and P2-2 fixes: 8 KiB underscored colon codes, userinfo+IPv6 netpaths, and html_name/ipv6 pending scan budgets", async () => {
	const encoder = new TextEncoder();
	const chunkStream = (parts: Uint8Array[]) => {
		let index = 0;
		return new ReadableStream<Uint8Array>({
			pull(controller) {
				if (index >= parts.length) {
					controller.close();
					return;
				}
				controller.enqueue(parts[index++]);
			},
		});
	};
	const toOneByteChunks = (text: string): Uint8Array[] =>
		Array.from(encoder.encode(text), (b) => Uint8Array.of(b));

	// P1-1 & P2-1 & P2-2: chunk invariance across full-body, 1-byte, 8192-split, and separator splits.
	for (
		const tc of [
			// P1-1: underscored restriction codes across 8 KiB colon boundary
			{
				body: "ABUSE_BLOCK:".padStart(8192) + "d",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "EXCESSIVE_ACCESS:".padStart(8192) + "d",
				expected: "EXCESSIVE_ACCESS",
			},
			{
				body: "//BANNED.x,ABUSE_BLOCK:".padStart(8192) + "d",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "ABUSE_BLOCK:/".padStart(8192) + "d",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "ABUSE_BLOCK:\\".padStart(8192) + "d",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "ABUSE_BLOCK:/\\".padStart(8192) + "d",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "ABUSE_BLOCK:".padStart(8192) + "/",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "ABUSE_BLOCK:".padStart(8192),
				expected: "ABUSE_BLOCK",
			},
			{
				body: "EXCESSIVE_ACCESS:".padStart(8192),
				expected: "EXCESSIVE_ACCESS",
			},
			{
				body: "ABUSE_BLOCK:".padStart(8192) + "//cdn.invalid/ok",
				expected: undefined,
			},
			{
				body: "ABUSE_BLOCK:".padStart(8192) + "\\/\\/cdn.invalid/ok",
				expected: undefined,
			},
			{
				body: "EXCESSIVE_ACCESS:".padStart(8192) + "//cdn.invalid/ok",
				expected: undefined,
			},
			{
				body: "ABUSE_BLOCK:/\\".padStart(8192) + "/cdn",
				expected: undefined,
			},
			{
				body: "ABUSE_BLOCK://cdn.invalid/ok",
				expected: undefined,
			},
			{
				body: "foo_http://cdn/BANNED",
				expected: undefined,
			},
			// P2-1: IPv6 netpath with userinfo and edge cases
			{ body: "//u@[::1]/BANNED!", expected: undefined },
			{ body: "//@[::1]/BANNED!", expected: undefined },
			{ body: "//u:p@[::1]/BANNED!", expected: undefined },
			{ body: "//BANNED@[::1]/ok", expected: undefined },
			{ body: "//BANNED@[::1]", expected: undefined },
			{ body: "//u@[fe80::1%25eth0]:8080/BANNED!", expected: undefined },
			{ body: "'//u@[::1]/BANNED'", expected: undefined },
			{ body: "'//BANNED@[::1]/ok'", expected: undefined },
			{ body: "//u@[::1],ABUSE_BLOCK!", expected: "ABUSE_BLOCK" },
			{ body: "//u@[::1]:8080,ABUSE_BLOCK!", expected: "ABUSE_BLOCK" },
			{ body: "//BANNED@[", expected: "BANNED" },
			{ body: "//BANNED@[invalid", expected: "BANNED" },
			{ body: "//[BANNED.detail", expected: "BANNED" },
			{ body: "'a://BANNED',//[BANNED.detail", expected: "BANNED" },
			{ body: "'a://BANNED',//[BANNED.detail'", expected: undefined },
			{ body: "'a://BANNED',//[BANNED.detail,", expected: "BANNED" },
			{ body: "'a://BANNED',//[BANNED]", expected: "BANNED" },
			// P2-2 & IPv6 pending-netpath budget cases
			{
				body: "'a://BANNED'a" + "-".repeat(177) + "='ABUSE_BLOCK'",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "'a://BANNED'" + "BANNED-".repeat(200) + "='ABUSE_BLOCK'",
				expected: "BANNED",
			},
			{
				body: "'a://BANNED'a" + ":".repeat(200) + "='ABUSE_BLOCK'",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "'a://BANNED',//[" + ":".repeat(200) + "],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "'a://BANNED',//u@[" + ":".repeat(200) + "],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "'a://BANNED',//[fe80::1%25" + "BANNED.".repeat(200) +
					"],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "//BANNED@[" + ":".repeat(200) + "],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
		]
	) {
		const raw = encoder.encode(tc.body);
		const variants: Uint8Array[][] = [[raw]];
		if (raw.byteLength <= 512) {
			variants.push(toOneByteChunks(tc.body));
		} else {
			variants.push([
				raw.subarray(0, raw.byteLength - 1),
				raw.subarray(raw.byteLength - 1),
			]);
		}
		if (raw.byteLength > 8192) {
			variants.push([raw.subarray(0, 8192), raw.subarray(8192)]);
		}
		for (const sep of [":", "[", "@", "=", "'", "%25"]) {
			const idx = tc.body.lastIndexOf(sep);
			if (idx > 0 && idx + sep.length < tc.body.length) {
				const cut = idx + sep.length;
				variants.push([
					encoder.encode(tc.body.slice(0, cut)),
					encoder.encode(tc.body.slice(cut)),
				]);
			}
		}
		for (const parts of variants) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 429 }),
				),
				tc.expected,
			);
		}
	}

	// Immediate 1-pull stalled-stream detection (`highWaterMark: 0`) for P1-1 / P2-1 / P2-2.
	for (
		const tc of [
			{ payload: "ABUSE_BLOCK:detail", expected: "ABUSE_BLOCK" },
			{ payload: "EXCESSIVE_ACCESS:detail", expected: "EXCESSIVE_ACCESS" },
			{ payload: "ABUSE_BLOCK:/detail", expected: "ABUSE_BLOCK" },
			{ payload: "//u@[::1],ABUSE_BLOCK!", expected: "ABUSE_BLOCK" },
			{ payload: "//u@[::1]:8080,ABUSE_BLOCK!", expected: "ABUSE_BLOCK" },
			{ payload: "//BANNED@[invalid", expected: "BANNED" },
			{ payload: "//[BANNED.detail", expected: "BANNED" },
			{
				payload: "'a://BANNED',//[BANNED.detail,",
				expected: "BANNED",
			},
			{
				payload: "'a://BANNED',//[BANNED]",
				expected: "BANNED",
			},
			{
				payload: "'a://BANNED'a" + "-".repeat(177) + "='ABUSE_BLOCK'",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'a://BANNED'" + "BANNED-".repeat(200) +
					"='ABUSE_BLOCK'",
				expected: "BANNED",
			},
			{
				payload: "'a://BANNED'a" + ":".repeat(200) + "='ABUSE_BLOCK'",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'a://BANNED',//[" + ":".repeat(200) + "],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'a://BANNED',//u@[" + ":".repeat(200) +
					"],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'a://BANNED',//[fe80::1%25" + "BANNED.".repeat(200) +
					"],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "//BANNED@[" + ":".repeat(200) + "],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
		]
	) {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(tc.payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				25,
			),
			tc.expected,
		);
		assertEquals(pulls, 1);
	}

	// Chunk-invariance tradeoff vs HEAD (`cef672b` scans eagerly on `:`): bare trailing `ABUSE_BLOCK:` / `EXCESSIVE_ACCESS:` without non-`/` byte stalls as `undefined` so `["ABUSE_BLOCK:", "//cdn"]` matches `"ABUSE_BLOCK://cdn"`.
	for (
		const stalledPayload of [
			"ABUSE_BLOCK:",
			"EXCESSIVE_ACCESS:",
			"ABUSE_BLOCK:".padStart(8192),
			"ABUSE_BLOCK:/",
		]
	) {
		let first = true;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				if (first) {
					first = false;
					controller.enqueue(encoder.encode(stalledPayload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				25,
			),
			undefined,
		);
	}
});

Deno.test("obs readRestrictionCode covers Round 18 P2-1 and P2-2 fixes: RFC 3986 userinfo IPv6 netpaths and pending-netpath prefix compaction", async () => {
	const encoder = new TextEncoder();
	const chunkStream = (parts: Uint8Array[]) => {
		let index = 0;
		return new ReadableStream<Uint8Array>({
			pull(controller) {
				if (index >= parts.length) {
					controller.close();
					return;
				}
				controller.enqueue(parts[index++]);
			},
		});
	};
	const toOneByteChunks = (text: string): Uint8Array[] =>
		Array.from(encoder.encode(text), (b) => Uint8Array.of(b));

	// P2-1 & P2-2: chunk invariance across full body, 1-byte, and boundary splits.
	for (
		const tc of [
			{ body: "//+@[::1]/BANNED!", expected: undefined },
			{ body: "//u+v@[::1]/BANNED!", expected: undefined },
			{ body: "//u:p+v@[::1]/BANNED!", expected: undefined },
			{ body: "//u$v@[::1]/BANNED!", expected: undefined },
			{ body: "'//+@[::1]/BANNED'", expected: undefined },
			{ body: "'//u+v@[::1]/BANNED'", expected: undefined },
			{ body: "//BANNED+v@[::1]/ok", expected: undefined },
			{ body: "//u:p+BANNED@[::1]/ok", expected: undefined },
			{ body: "//BANNED.v+foo", expected: undefined },
			{ body: "//u@[BANNED.detail", expected: "BANNED" },
			{ body: "//u:p@[BANNED.detail", expected: "BANNED" },
			{ body: "//u.v@[BANNED.detail", expected: "BANNED" },
			{ body: "//u+v@[BANNED.detail", expected: "BANNED" },
			{ body: "//u+v/BANNED!", expected: "BANNED" },
			{ body: "//u:p+v/BANNED!", expected: "BANNED" },
			{ body: "//[::1]@foo/BANNED!", expected: "BANNED" },
			{ body: "//u@host.com@foo/BANNED!", expected: "BANNED" },
			{ body: "//u:p@@example.com/BANNED!", expected: "BANNED" },
			{ body: "//BANNED.v+ABUSE_BLOCK!", expected: "ABUSE_BLOCK" },
			{ body: "//BANNED.v+ABUSE_BLOCK", expected: "ABUSE_BLOCK" },
			{ body: "//+BANNED://cdn", expected: "BANNED" },
			{ body: "//+a,BANNED://cdn", expected: undefined },
			{ body: "//u@,BANNED://cdn", expected: undefined },
			{
				body: "'https://cdn/a',//BANNED-cdn+v@[::1]/ok",
				expected: undefined,
			},
			{ body: "'https://cdn/a',//BANNED-cdn+v", expected: "BANNED" },
			{ body: "//+BANNED:/d", expected: "BANNED" },
			{
				body: "//" + "a".repeat(4083) +
					"-BANNED@[::1%25a],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "//" + "a".repeat(5450) + "-BANNED@[::1],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "//" + "a".repeat(6000) +
					"-BANNED+a:b@[::1%25a],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "'a://BANNED',//" + "a".repeat(6000) +
					"-BANNED@[::1%25a],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "'//" + "a".repeat(6000) +
					"-BANNED@[::1%25a]',ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "//" + "a".repeat(6000) + "-BANNED@[invalid",
				expected: "BANNED",
			},
			{
				body: "//[fe80::" + "0".repeat(7000) + "%25a],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "//BANNED:8080+" + "a".repeat(70) + "+@invalid",
				expected: undefined,
			},
			{
				body: "//a:8080+" + "a".repeat(70) + "+BANNED@[::1]/ok",
				expected: undefined,
			},
			{
				body: "//a:8080+" + "a".repeat(70) + "+BANNED@[invalid",
				expected: "BANNED",
			},
		]
	) {
		const raw = encoder.encode(tc.body);
		const variants: Uint8Array[][] = [[raw]];
		if (raw.byteLength <= 512) {
			variants.push(toOneByteChunks(tc.body));
		} else {
			variants.push([
				raw.subarray(0, raw.byteLength - 1),
				raw.subarray(raw.byteLength - 1),
			]);
		}
		for (const sep of ["+", "$", "@", "[", "%25", "'", ","]) {
			const idx = tc.body.indexOf(sep);
			if (idx > 0 && idx + sep.length < tc.body.length) {
				const cut = idx + sep.length;
				variants.push([
					encoder.encode(tc.body.slice(0, cut)),
					encoder.encode(tc.body.slice(cut)),
				]);
			}
			const lastIdx = tc.body.lastIndexOf(sep);
			if (lastIdx > 0 && lastIdx + sep.length < tc.body.length) {
				const cut = lastIdx + sep.length;
				variants.push([
					encoder.encode(tc.body.slice(0, cut)),
					encoder.encode(tc.body.slice(cut)),
				]);
			}
		}
		for (const parts of variants) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 429 }),
				),
				tc.expected,
			);
		}
	}

	// P2-1 & P2-2: immediate 1-pull stalled-stream detection (`highWaterMark: 0`).
	for (
		const tc of [
			{ payload: "//u@[BANNED.detail", expected: "BANNED" },
			{ payload: "//u:p@[BANNED.detail", expected: "BANNED" },
			{ payload: "//u.v@[BANNED.detail", expected: "BANNED" },
			{ payload: "//u+v@[BANNED.detail", expected: "BANNED" },
			{ payload: "//u+v/BANNED!", expected: "BANNED" },
			{ payload: "//u:p+v/BANNED!", expected: "BANNED" },
			{ payload: "//[::1]@foo/BANNED!", expected: "BANNED" },
			{ payload: "//u@host.com@foo/BANNED!", expected: "BANNED" },
			{ payload: "//u:p@@example.com/BANNED!", expected: "BANNED" },
			{ payload: "//BANNED.v+ABUSE_BLOCK!", expected: "ABUSE_BLOCK" },
			{ payload: "//+BANNED:/d", expected: "BANNED" },
			{
				payload: "//" + "a".repeat(4083) +
					"-BANNED@[::1%25a],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "//" + "a".repeat(5450) + "-BANNED@[::1],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "//" + "a".repeat(7000) +
					"-BANNED@[::1%25a],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'a://BANNED',//" + "a".repeat(6000) +
					"-BANNED@[::1%25a],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'//" + "a".repeat(6000) +
					"-BANNED@[::1%25a]',ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "//" + "a".repeat(6000) +
					"-BANNED+a:b@[::1%25a],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "//" + "a".repeat(6000) + "-BANNED@[invalid",
				expected: "BANNED",
			},
			{
				payload: "//[fe80::" + "0".repeat(7000) + "%25a],ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
		]
	) {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(tc.payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				35,
			),
			tc.expected,
		);
		assertEquals(pulls, 1);
	}
});

Deno.test("obs readRestrictionCode covers Round 19 P2-1..P2-4 fixes: compaction state parity, EOF @[ fallback, and long ipv6_zone stalled streams", async () => {
	const encoder = new TextEncoder();
	const chunkStream = (parts: Uint8Array[]) => {
		let index = 0;
		return new ReadableStream<Uint8Array>({
			pull(controller) {
				if (index >= parts.length) {
					controller.close();
					return;
				}
				controller.enqueue(parts[index++]);
			},
		});
	};
	const toOneByteChunks = (text: string): Uint8Array[] =>
		Array.from(encoder.encode(text), (b) => Uint8Array.of(b));

	// P2-1, P2-2, P2-3: chunk invariance across full-body, 1-byte, and boundary splits.
	for (
		const tc of [
			// P2-1: post-@ host compaction preserves @
			{
				body: "//BANNED@" + "a".repeat(54) + "-@h/ok",
				expected: "BANNED",
			},
			{
				body: "//BANNED@" + "a".repeat(55) + "-@h/ok",
				expected: "BANNED",
			},
			{
				body: "//BANNED@" + "a".repeat(70) + "-@h/ok",
				expected: "BANNED",
			},
			{
				body: "//u:BANNED@" + "a".repeat(54) + "-@h/ok",
				expected: undefined,
			},
			{
				body: "//u:BANNED@" + "a".repeat(70) + "-@h/ok",
				expected: undefined,
			},
			{
				body: "//u:BANNED@" + "a".repeat(54) + "-ABUSE_BLOCK-@h/ok",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "//u:BANNED@" + "a".repeat(70) + "-ABUSE_BLOCK-@h/ok",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "//u:BANNED@" + "a".repeat(54) +
					"-ABUSE_BLOCK-.invalid/ok",
				expected: undefined,
			},
			{
				body: "//u:BANNED@" + "a".repeat(70) +
					"-ABUSE_BLOCK-.invalid/ok",
				expected: undefined,
			},
			// P2-2: after_at compaction preserves fallbackHost() semantics
			{
				body: "'//" + "a".repeat(54) + ":BANNED@h,ABUSE_BLOCK!'",
				expected: undefined,
			},
			{
				body: "'//" + "a".repeat(55) + ":BANNED@h,ABUSE_BLOCK!'",
				expected: undefined,
			},
			{
				body: "'//" + "a".repeat(70) + ":BANNED@h,ABUSE_BLOCK!'",
				expected: undefined,
			},
			{
				body: "'a://x',//" + "a".repeat(54) + ":BANNED@/ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "'a://x',//" + "a".repeat(55) + ":BANNED@/ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "'a://x',//" + "a".repeat(70) + ":BANNED@/ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			// P2-3: incomplete @[...] at EOF falls back to fallbackHost()
			{ body: "//u:BANNED@[", expected: undefined },
			{ body: "//u.BANNED@[", expected: undefined },
			{ body: "//u:BANNED@[::1", expected: undefined },
			{
				body: "//" + "a".repeat(54) + ":BANNED@[",
				expected: undefined,
			},
			{
				body: "//" + "a".repeat(55) + ":BANNED@[",
				expected: undefined,
			},
			{ body: "//u:BANNED@[fe80::1%25-ABUSE_BLOCK", expected: "ABUSE_BLOCK" },
			{ body: "//u:BANNED@[fe80::1%ABUSE_BLOCK", expected: "ABUSE_BLOCK" },
			{ body: "//BANNED@[", expected: "BANNED" },
			// P2-4: long ipv6_zone & colon sequences
			{
				body: "'a://x',//[::%" + "a".repeat(5500) +
					"-BANNED-!',ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "'a://x',//[::%" + "a".repeat(6000) +
					"-BANNED-!',ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "'a://x',//[" + ":".repeat(6000) + "BANNED-!',ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				body: "'a://x',//u:BANNED@[::%" + "a".repeat(6000) +
					"-ok-!',EXCESSIVE_ACCESS!",
				expected: "EXCESSIVE_ACCESS",
			},
		]
	) {
		const raw = encoder.encode(tc.body);
		const variants: Uint8Array[][] = [[raw]];
		if (raw.byteLength <= 256) {
			variants.push(toOneByteChunks(tc.body));
		} else {
			variants.push([
				raw.subarray(0, raw.byteLength - 1),
				raw.subarray(raw.byteLength - 1),
			]);
		}
		for (const sep of ["@", "[", "%", "-", "+"]) {
			const idx = tc.body.indexOf(sep);
			if (idx > 0 && idx + 1 < tc.body.length) {
				variants.push([
					encoder.encode(tc.body.slice(0, idx + 1)),
					encoder.encode(tc.body.slice(idx + 1)),
				]);
			}
			const lastIdx = tc.body.lastIndexOf(sep);
			if (lastIdx > 0 && lastIdx + 1 < tc.body.length) {
				variants.push([
					encoder.encode(tc.body.slice(0, lastIdx + 1)),
					encoder.encode(tc.body.slice(lastIdx + 1)),
				]);
			}
		}
		for (const parts of variants) {
			assertEquals(
				await readRestrictionCode(
					new Response(chunkStream(parts), { status: 429 }),
				),
				tc.expected,
			);
		}
	}

	// Short-vs-long compaction parity (n = 40 vs n = 70 vs n = 1200) across states and quote-close shapes.
	for (
		const build of [
			(n: number) => "'a://x',//BANNED-" + "a".repeat(n) + "+!'",
			(n: number) => "'a://x',//a-BANNED-" + "a".repeat(n) + "-!'",
			(n: number) => "'a://x',//BANNED-+" + "a".repeat(n) + "@!'",
			(n: number) => "'a://x',//BANNED-@" + "a".repeat(n) + "-!'",
			(n: number) =>
				"'a://x',//u:BANNED@" + "a".repeat(n) + "-ABUSE_BLOCK-.invalid/ok",
			(n: number) =>
				"'a://x',//[::%" + "a".repeat(n) + "-BANNED-!',ABUSE_BLOCK!",
			(n: number) =>
				"'a://x',//u:BANNED@[::%" + "a".repeat(n) + "-!',ABUSE_BLOCK!",
			(n: number) => "//" + "a".repeat(n) + "-BANNED@" + "b".repeat(n) + "-ok",
			(n: number) => "//u:8080+BANNED-" + "a".repeat(n) + "-end",
		]
	) {
		const shortRes = await readRestrictionCode(
			new Response(build(40), { status: 429 }),
		);
		const longRes = await readRestrictionCode(
			new Response(build(70), { status: 429 }),
		);
		const veryLongRes = await readRestrictionCode(
			new Response(build(1200), { status: 429 }),
		);
		assertEquals(longRes, shortRes);
		assertEquals(veryLongRes, shortRes);
	}

	// P2-1, P2-2, P2-4: immediate 1-pull stalled-stream detection (`highWaterMark: 0`, `bodyTimeoutMs = 35`).
	for (
		const tc of [
			{
				payload: "//BANNED@" + "a".repeat(55) + "-@h/ok",
				expected: "BANNED",
			},
			{
				payload: "//u:BANNED@" + "a".repeat(70) + "-ABUSE_BLOCK-@h/ok",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'a://x',//" + "a".repeat(55) +
					":BANNED@/ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'a://x',//[::%" + "a".repeat(5500) +
					"-BANNED-!',ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'a://x',//[::%" + "a".repeat(6000) +
					"-BANNED-!',ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'a://x',//[" + ":".repeat(6000) +
					"BANNED-!',ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'a://x',//u:BANNED@[::%" + "a".repeat(6000) +
					"-ABUSE_BLOCK-!',EXCESSIVE_ACCESS!",
				expected: "ABUSE_BLOCK",
			},
			{
				payload: "'a://x',//u:BANNED@[::%" + "a".repeat(6000) +
					"-ok-!',EXCESSIVE_ACCESS!",
				expected: "EXCESSIVE_ACCESS",
			},
		]
	) {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(tc.payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				35,
			),
			tc.expected,
		);
		assertEquals(pulls, 1);
	}
});

Deno.test("obs readRestrictionCode covers Round 20 P2-1..P2-3 fixes: surrogate compaction, scheme boundaries, and pending netpath prefix trimming", async () => {
	const encoder = new TextEncoder();
	const runChunks = async (chunks: string[]) => {
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				for (const chunk of chunks) {
					controller.enqueue(encoder.encode(chunk));
				}
				controller.close();
			},
		});
		return await readRestrictionCode(
			new Response(stream, { status: 429 }),
			undefined,
			500,
		);
	};

	const cases: Array<{ chunks: string[]; expected: string | undefined }> = [
		// P2-1: supplementary-plane UTF-16 separator before long ASCII word tail
		{
			chunks: ["//BANNED-𠮷" + "a".repeat(1013), "!"],
			expected: "BANNED",
		},
		{
			chunks: ["//BANNED-𠮷" + "a".repeat(1013), "+://ABUSE_BLOCK"],
			expected: "BANNED",
		},
		{
			chunks: ["//BANNED-𠮷" + "a".repeat(1013), "://ABUSE_BLOCK"],
			expected: undefined,
		},
		{
			chunks: ["//BANNED-𠮷" + "a".repeat(1013), "/"],
			expected: undefined,
		},
		{
			chunks: ["//u+BANNED-𠮷" + "a".repeat(1013), "://ABUSE_BLOCK"],
			expected: "BANNED",
		},
		{
			chunks: ["//u+BANNED-𠮷" + "a".repeat(1013), "@h/ok"],
			expected: undefined,
		},
		{
			chunks: ["//u@BANNED-𠮷" + "a".repeat(1013), " EXCESSIVE_ACCESS"],
			expected: "BANNED",
		},
		{
			chunks: ["//x-𠮷" + "a".repeat(1025), "://ABUSE_BLOCK"],
			expected: undefined,
		},
		// P2-2: scheme-boundary preservation across pending netpath compaction
		{
			chunks: ["//BANNED~" + "a".repeat(55) + "+", "://ABUSE_BLOCK"],
			expected: "BANNED",
		},
		{
			chunks: ["//BANNED~" + "a".repeat(55) + "+", "@h/ABUSE_BLOCK"],
			expected: undefined,
		},
		{
			chunks: ["//BANNED+" + "a".repeat(55) + "+", "://ABUSE_BLOCK"],
			expected: undefined,
		},
		{
			chunks: ["//a:b+BANNED~" + "a".repeat(55) + "+", "://ABUSE_BLOCK"],
			expected: "BANNED",
		},
		{
			chunks: ["//a:b+~BANNED+" + "a".repeat(55) + "+", "://ABUSE_BLOCK"],
			expected: undefined,
		},
		{
			chunks: ["//+" + "1".repeat(1025), "://ABUSE_BLOCK"],
			expected: "ABUSE_BLOCK",
		},
		{
			chunks: [
				"//BANNED~" + "a".repeat(10) + "-" + "a".repeat(1025),
				"x+://ABUSE_BLOCK",
			],
			expected: "BANNED",
		},
		{
			chunks: [
				"//BANNED~" + "a".repeat(10) + "-" + "a".repeat(50),
				"x+://ABUSE_BLOCK",
			],
			expected: "BANNED",
		},
		{
			chunks: ["//+" + "a".repeat(1025) + "_", "://ABUSE_BLOCK"],
			expected: "ABUSE_BLOCK",
		},
		{
			chunks: ["//+" + "a".repeat(1025) + "_", "b://ABUSE_BLOCK"],
			expected: undefined,
		},
		{
			chunks: [
				"'x://y',//BANNED-+" + "a".repeat(50) + "~" + "b".repeat(10) + "+",
				"://ABUSE_BLOCK",
			],
			expected: "BANNED",
		},
		{
			chunks: [
				"'x://y',//BANNED-" + "a".repeat(1025) + "~" + "b".repeat(10) + "-",
				"+://ABUSE_BLOCK",
			],
			expected: "BANNED",
		},
		{
			chunks: ["//u@BANNED~" + "a".repeat(1025) + "-", "+://ABUSE_BLOCK"],
			expected: "BANNED",
		},
		{
			chunks: ["//[::%BANNED~" + "a".repeat(55) + "-", "://ABUSE_BLOCK"],
			expected: "BANNED",
		},
		{
			chunks: ["//[::%" + "1".repeat(1025), "://ABUSE_BLOCK"],
			expected: "ABUSE_BLOCK",
		},
		// P2-3: trim code-free prefix before uncompacted pending netpaths
		{
			chunks: [
				"x".repeat(5451) + ",",
				..."//BANNED-@[::1,ABUSE_BLOCK!".split(""),
			],
			expected: "BANNED",
		},
		{
			chunks: ["x".repeat(5451) + ",", ..."//BANNED-+@!".split("")],
			expected: "BANNED",
		},
		{
			chunks: ["x".repeat(5451) + "'", ..."//BANNED-@[::1'!".split("")],
			expected: "BANNED",
		},
	];

	for (const tc of cases) {
		const single = await runChunks([tc.chunks.join("")]);
		const streamed = await runChunks(tc.chunks);
		assertEquals(single, tc.expected);
		assertEquals(streamed, tc.expected);
	}
});

Deno.test("obs readRestrictionCode covers Round 21 P2-1..P2-3 fixes: probe marker collisions, userinfo left scheme boundaries, and repeated completed netpaths", async () => {
	const encoder = new TextEncoder();
	const runChunks = async (chunks: string[]) => {
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				for (const chunk of chunks) {
					controller.enqueue(encoder.encode(chunk));
				}
				controller.close();
			},
		});
		return await readRestrictionCode(
			new Response(stream, { status: 429 }),
			undefined,
			500,
		);
	};
	const splitEvery = (s: string, size: number): string[] => {
		const parts: string[] = [];
		for (let i = 0; i < s.length; i += size) {
			parts.push(s.slice(i, i + size));
		}
		return parts;
	};

	const chunkCases: Array<{
		payloads?: string[];
		chunks?: string[];
		expected: string | undefined;
	}> = [
		// P2-1: analyzeSchemeBoundary probe marker collision with content substrings
		{
			payloads: [
				"//BANNED.a+~ABUSE_BLOCKED~" + "a".repeat(1030) +
				"://EXCESSIVE_ACCESS!",
				"//BANNED.a+~ABUSE_BLOCKED~" + "a".repeat(40) + "://EXCESSIVE_ACCESS!",
				"//BANNED.a+~EXCESSIVE_ACCESS_X~" + "a".repeat(1030) +
				"://ABUSE_BLOCK!",
			],
			expected: undefined,
		},
		// P2-2: left-side scheme boundary preserved in fallback / userinfo compaction
		{
			payloads: [
				"//a:b+" + "~".repeat(52) + "BANNED-://cdn",
				"//a:b+" + "~".repeat(51) + "BANNED-://cdn",
				"//a:b+" + "~".repeat(52) + "BANNED+://cdn",
				"//a:b+" + "~".repeat(51) + "BANNED+://cdn",
				"//BANNED.a+" + "~".repeat(40) + "a+" + "c".repeat(1025) +
				"://ABUSE_BLOCK",
				"//BANNED.a+" + "~".repeat(40) + "a+" + "c".repeat(40) +
				"://ABUSE_BLOCK",
				"//BANNED.b+" + "~".repeat(40) + "a+" + "c".repeat(1025) +
				"://ABUSE_BLOCK",
			],
			expected: undefined,
		},
		{
			chunks: [
				"//BANNED.b",
				"+" + "~".repeat(40) + "a+" + "c".repeat(1025) + "://ABUSE_BLOCK",
			],
			expected: undefined,
		},
		{
			payloads: ["//a:b+" + "1".repeat(52) + "+BANNED-://cdn"],
			expected: "BANNED",
		},
		// safeTrimCut preserves tentative single-quote state across url_host trim
		{
			chunks: ["x".repeat(100) + ",//BANNED:,'a://x',", "y'ABUSE_BLOCK!"],
			expected: undefined,
		},
		{
			chunks: ["x".repeat(100) + ",//BANNED:,'a://x',", "ABUSE_BLOCK!"],
			expected: "ABUSE_BLOCK",
		},
	];

	for (const tc of chunkCases) {
		if (tc.payloads) {
			for (const payload of tc.payloads) {
				assertEquals(await runChunks([payload]), tc.expected);
				assertEquals(await runChunks(splitEvery(payload, 7)), tc.expected);
				assertEquals(await runChunks([...payload]), tc.expected);
			}
		} else if (tc.chunks) {
			assertEquals(await runChunks([tc.chunks.join("")]), tc.expected);
			assertEquals(await runChunks(tc.chunks), tc.expected);
		}
	}

	// P2-1 stalled stream stays undefined (no false positive on trailing marker collision)
	{
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(
						encoder.encode(
							"//BANNED.a+~ABUSE_BLOCKED~" +
								"a".repeat(1030) +
								"://EXCESSIVE_ACCESS!",
						),
					);
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				35,
			),
			undefined,
		);
	}

	// P2-3: repeated completed netpaths do not starve terminal delimiter early scan on stalled streams
	for (
		const payload of [
			"//BANNED@[::%a],".repeat(350) + "ABUSE_BLOCK!",
			"//BANNED@[::%a],".repeat(500) + "ABUSE_BLOCK!",
			"//BANNED-+@[:%a],".repeat(480) + "ABUSE_BLOCK!",
			"'a://BANNED',//BANNED-+@[:%a],".repeat(260) + "ABUSE_BLOCK!",
			"x".repeat(4000) + ",//BANNED:,".repeat(20) + "ABUSE_BLOCK!",
			",//BANNED:,".repeat(500) + "ABUSE_BLOCK!",
		]
	) {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				60,
			),
			"ABUSE_BLOCK",
		);
		assertEquals(pulls, 1);
	}
});

Deno.test("obs readRestrictionCode covers Round 22 P2-1..P2-2 fixes: tentative double-@ single-quote netpaths and invalid scheme left boundaries", async () => {
	const encoder = new TextEncoder();
	const runChunks = async (chunks: string[]) => {
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				for (const chunk of chunks) {
					controller.enqueue(encoder.encode(chunk));
				}
				controller.close();
			},
		});
		return await readRestrictionCode(
			new Response(stream, { status: 429 }),
			undefined,
			500,
		);
	};
	const splitEvery = (s: string, size: number): string[] => {
		const parts: string[] = [];
		for (let i = 0; i < s.length; i += size) {
			parts.push(s.slice(i, i + size));
		}
		return parts;
	};

	// P2-1: double-@ inside single quotes remains tentative until delimiter/EOF
	for (
		const tc of [
			{ payload: "'a://x',//BANNED-@@'", expected: undefined },
			{
				payload: "'a://x',//BANNED-@@'|ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{ payload: "'a://x',//BANNED-@@=1'", expected: undefined },
			{ payload: "'a://x',//BANNED-a@b@c'", expected: undefined },
			{ payload: "'a://x',//BANNED-@@!", expected: "BANNED" },
			{ payload: "'a://x',//BANNED-@@", expected: "BANNED" },
			{
				payload: "'a://x',//BANNED-@@" + "a".repeat(2000) + "'|ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
		]
	) {
		assertEquals(await runChunks([tc.payload]), tc.expected);
		assertEquals(await runChunks(splitEvery(tc.payload, 7)), tc.expected);
		assertEquals(await runChunks([...tc.payload]), tc.expected);
	}

	assertEquals(
		await runChunks(["'a://BANNED',//x@@'", "|ABUSE_BLOCK!"]),
		"ABUSE_BLOCK",
	);
	assertEquals(
		await runChunks(["'a://BANNED',//x@@'|ABUSE_BLOCK!"]),
		"ABUSE_BLOCK",
	);

	// Stalled checks for P2-1
	{
		let pulls = 0;
		const stalledClosed = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode("'a://x',//BANNED-@@'"));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalledClosed, { status: 429 }),
				undefined,
				35,
			),
			undefined,
		);
	}
	for (
		const tc of [
			{
				payload: "'a://x',//BANNED-@@'|ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
			{ payload: "'a://x',//BANNED-@@!", expected: "BANNED" },
			{
				payload: "'a://x',//BANNED-@@" + "a".repeat(2000) + "'|ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
		]
	) {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(tc.payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				60,
			),
			tc.expected,
		);
		assertEquals(pulls, 1);
	}

	// P2-2: invalid scheme left boundaries flush in 1 pull on `://` without starving `'scheme://` trim
	for (
		const tc of [
			{ payload: ".BANNED://cdn", expected: "BANNED" },
			{ payload: "1-BANNED://cdn", expected: "BANNED" },
			{ payload: "//+BANNED://cdn", expected: "BANNED" },
			{ payload: "//a.b+BANNED://cdn", expected: "BANNED" },
			{ payload: "//[::%1-BANNED://cdn", expected: "BANNED" },
			{
				payload: "'BANNED://a')".repeat(500) + ",ABUSE_BLOCK!",
				expected: "ABUSE_BLOCK",
			},
		]
	) {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(tc.payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		assertEquals(
			await readRestrictionCode(
				new Response(stalled, { status: 429 }),
				undefined,
				60,
			),
			tc.expected,
		);
		assertEquals(pulls, 1);
	}

	// Valid scheme controls remain scrubbed
	for (
		const payload of [
			"a.BANNED://cdn",
			"BANNED://cdn",
			"'BANNED://cdn'",
			"//BANNED://cdn",
			"//a.b+~BANNED://cdn",
		]
	) {
		assertEquals(await runChunks([payload]), undefined);
		assertEquals(await runChunks(splitEvery(payload, 7)), undefined);
		assertEquals(await runChunks([...payload]), undefined);
	}
});

Deno.test("obs readRestrictionCode covers Round 23 P2-1..P2-2 fixes: invalid scheme left boundaries at colon/slash and tentative netpath backslash probes", async () => {
	const encoder = new TextEncoder();
	const runChunks = async (chunks: string[]) => {
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				for (const chunk of chunks) {
					controller.enqueue(encoder.encode(chunk));
				}
				controller.close();
			},
		});
		return await readRestrictionCode(
			new Response(stream, { status: 429 }),
			undefined,
			500,
		);
	};
	const splitEvery = (s: string, size: number): string[] => {
		const parts: string[] = [];
		for (let i = 0; i < s.length; i += size) {
			parts.push(s.slice(i, i + size));
		}
		return parts;
	};
	const runStalled = async (payload: string, timeoutMs = 60) => {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		const code = await readRestrictionCode(
			new Response(stalled, { status: 429 }),
			undefined,
			timeoutMs,
		);
		return { code, pulls };
	};

	// P2-1: invalid scheme left boundaries at `:` / `:/` halt in 1 pull
	for (
		const payload of [
			".BANNED:",
			".BANNED:/",
			"1-BANNED:",
			"1-BANNED:/",
			"//+BANNED:/",
		]
	) {
		assertEquals(await runStalled(payload, 60), {
			code: "BANNED",
			pulls: 1,
		});
	}

	// Valid scheme prefixes keep waiting while stalled, return "BANNED" at EOF, and scrub `//cdn`
	for (
		const payload of ["a-BANNED:", "a.BANNED:/", "BANNED:", "BANNED:/"]
	) {
		assertEquals(await runStalled(payload, 35), {
			code: undefined,
			pulls: 2,
		});
		assertEquals(await runChunks([payload]), "BANNED");
		assertEquals(await runChunks([payload + "//cdn"]), undefined);
	}
	assertEquals(await runChunks(["a-BANNED://cdn"]), undefined);

	// P2-2: unambiguous backslash termination inside pending netpaths / tentative quotes resolves in 1 pull
	const p22Payloads = [
		"'a://x',//BANNED-@@\\",
		"//BANNED+\\",
		"//+BANNED-\\",
		"//[::%BANNED.\\",
		"//+BANNED:\\",
		"//BANNED-@[::1\\",
	];
	for (const payload of p22Payloads) {
		assertEquals(await runStalled(payload, 60), {
			code: "BANNED",
			pulls: 1,
		});
		for (const suffix of ["", "/cdn", "x", "/'", "//cdn"]) {
			const full = payload + suffix;
			assertEquals(await runChunks([full]), "BANNED");
			assertEquals(await runChunks(splitEvery(full, 7)), "BANNED");
			assertEquals(await runChunks([...full]), "BANNED");
		}
	}

	// Genuinely ambiguous backslash cases wait while stalled
	for (
		const tc of [
			{ payload: "//BANNED-\\", urlSuffix: "/cdn" },
			{ payload: "'a://x',//BANNED-\\", urlSuffix: "/cdn'" },
			{ payload: "//a.b+~BANNED:\\", urlSuffix: "//cdn" },
		]
	) {
		assertEquals(await runStalled(tc.payload, 35), {
			code: undefined,
			pulls: 2,
		});
		assertEquals(await runChunks([tc.payload]), "BANNED");
		assertEquals(await runChunks([tc.payload + tc.urlSuffix]), undefined);
	}
});

Deno.test("obs readRestrictionCode covers Round 24 P2-1 fix: pending userinfo netpath colon/backslash lookahead at 8 KiB boundary", async () => {
	const encoder = new TextEncoder();
	const runChunks = async (chunks: string[]) => {
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				for (const chunk of chunks) {
					controller.enqueue(encoder.encode(chunk));
				}
				controller.close();
			},
		});
		return await readRestrictionCode(
			new Response(stream, { status: 429 }),
			undefined,
			500,
		);
	};
	const runSplitAt8K = async (payload: string) => {
		const bytes = encoder.encode(payload);
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				if (bytes.byteLength > 8192) {
					controller.enqueue(bytes.subarray(0, 8192));
					controller.enqueue(bytes.subarray(8192));
				} else {
					controller.enqueue(bytes);
				}
				controller.close();
			},
		});
		return await readRestrictionCode(
			new Response(stream, { status: 429 }),
			undefined,
			500,
		);
	};

	const p = "//a.b+~BANNED:";
	const p2 = "//BANNED~+a:";
	const p3 = "//a.b+BANNED:";
	const sq1Pad = "'a://x',//BANNED-+:".padStart(8192);
	const sq2Pad = "'a://x',//a+~BANNED:".padStart(8192);

	const cases: Array<{ payload: string; expected: string | undefined }> = [
		{ payload: p.padStart(8192) + "/!", expected: "BANNED" },
		{ payload: p.padStart(8191) + "\\/!", expected: "BANNED" },
		{ payload: p.padStart(8191) + "\\//cdn", expected: undefined },
		{ payload: p.padStart(8192) + "//cdn", expected: undefined },
		{ payload: p.padStart(8192) + "\\/\\/cdn", expected: undefined },
		{ payload: p.padStart(8192) + "\\/\\!", expected: "BANNED" },
		{ payload: p.padStart(8192) + "@h/ok", expected: undefined },
		{ payload: p.padStart(8192) + "a@h/ok", expected: undefined },
		{ payload: p.padStart(8192) + "!", expected: "BANNED" },
		{ payload: p.padStart(8192) + "/𠮷", expected: "BANNED" },
		{ payload: p.padStart(8192) + "𠮷@h/ok", expected: undefined },
		{ payload: p2.padStart(8192) + "//cdn", expected: "BANNED" },
		{ payload: p2.padStart(8192) + "@h/ok", expected: undefined },
		{ payload: p3.padStart(8192) + "/!", expected: "BANNED" },
		{ payload: p3.padStart(8192) + "//cdn", expected: "BANNED" },
		{ payload: p3.padStart(8192) + "@h/ok", expected: undefined },
		{ payload: sq1Pad + "/!", expected: "BANNED" },
		{ payload: sq1Pad + "//cdn", expected: undefined },
		{ payload: sq1Pad + "@h/ok", expected: undefined },
		{ payload: sq2Pad + "'", expected: undefined },
		{ payload: sq2Pad + "/!", expected: undefined },
	];

	for (const tc of cases) {
		assertEquals(await runChunks([tc.payload]), tc.expected);
		assertEquals(await runSplitAt8K(tc.payload), tc.expected);
		assertEquals(await runChunks([...tc.payload]), tc.expected);
	}
});

Deno.test("obs readRestrictionCode covers Round 25 P2-1..P2-3 fixes: quoted netpath EOF after slash, ASCII boundaries, and UTF-8 whitespace at 8 KiB", async () => {
	const encoder = new TextEncoder();
	const runByteChunks = async (chunks: Uint8Array[]) => {
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				for (const chunk of chunks) {
					controller.enqueue(chunk);
				}
				controller.close();
			},
		});
		return await readRestrictionCode(
			new Response(stream, { status: 429 }),
			undefined,
			500,
		);
	};
	const runAllSplits = async (
		payload: string,
		expected: string | undefined,
	) => {
		const bytes = encoder.encode(payload);
		assertEquals(await runByteChunks([bytes]), expected);
		if (bytes.byteLength > 8192) {
			assertEquals(
				await runByteChunks([
					bytes.subarray(0, 8192),
					bytes.subarray(8192),
				]),
				expected,
			);
		}
		assertEquals(
			await runByteChunks(Array.from(bytes, (b) => new Uint8Array([b]))),
			expected,
		);
	};
	const runStalled = async (payload: string, timeoutMs = 60) => {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		const code = await readRestrictionCode(
			new Response(stalled, { status: 429 }),
			undefined,
			timeoutMs,
		);
		return { code, pulls };
	};

	const p = "//a.b+~BANNED:";
	const q = "'a://x',//a+~BANNED:";

	// P2-1: quoted netpath_userinfo reading `/` / `\/` before EOF must reject bare close
	for (
		const tc of [
			{ payload: q.padStart(8191) + "/", expected: undefined },
			{ payload: q.padStart(8192) + "/", expected: undefined },
			{ payload: q.padStart(8192) + "\\/", expected: undefined },
			{ payload: q.padStart(8191) + "\\/", expected: undefined },
			{ payload: p.padStart(8192) + "/", expected: "BANNED" },
		]
	) {
		await runAllSplits(tc.payload, tc.expected);
	}
	assertEquals(await runStalled(p.padStart(8192) + "/", 35), {
		code: undefined,
		pulls: 2,
	});

	// P2-2: quoted netpath_userinfo ASCII boundaries & EOF `!` at 8 KiB
	for (const boundary of [" ", "\n", "<", ">", '"']) {
		const payload = q.padStart(8192) + boundary;
		await runAllSplits(payload, "BANNED");
		assertEquals(await runStalled(payload, 60), {
			code: "BANNED",
			pulls: 1,
		});
	}
	await runAllSplits(q.padStart(8191) + "!", "BANNED");
	await runAllSplits(q.padStart(8192) + "!", "BANNED");
	await runAllSplits(q.padStart(8192) + "!'", undefined);
	await runAllSplits(q.padStart(8191) + "\u00a0", "BANNED");
	await runAllSplits(q.padStart(8192) + "\u00a0", "BANNED");

	// P2-3: UTF-8 Unicode whitespace (`U+00A0`, `U+3000`) vs valid IRI userinfo (`𠮷@h/ok`) at 8 KiB
	for (
		const tc of [
			{ payload: p.padStart(8190) + "\u00a0", expected: "BANNED" },
			{ payload: p.padStart(8191) + "\u00a0", expected: "BANNED" },
			{ payload: p.padStart(8192) + "\u00a0", expected: "BANNED" },
			{ payload: p.padStart(8188) + "\u3000", expected: "BANNED" },
			{ payload: p.padStart(8190) + "\u3000", expected: "BANNED" },
			{ payload: p.padStart(8192) + "\u3000", expected: "BANNED" },
			{ payload: p.padStart(8192) + "𠮷@h/ok", expected: undefined },
		]
	) {
		await runAllSplits(tc.payload, tc.expected);
	}
});

Deno.test("obs readRestrictionCode covers Round 26 P2-1..P2-2 fixes: backslash + multi-byte UTF-8 and tentative html/bare colon lookahead at 8 KiB", async () => {
	const encoder = new TextEncoder();
	const runByteChunks = async (chunks: Uint8Array[]) => {
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				for (const chunk of chunks) {
					controller.enqueue(chunk);
				}
				controller.close();
			},
		});
		return await readRestrictionCode(
			new Response(stream, { status: 429 }),
			undefined,
			500,
		);
	};
	const runAllSplits = async (
		payload: string,
		expected: string | undefined,
	) => {
		const bytes = encoder.encode(payload);
		assertEquals(await runByteChunks([bytes]), expected);
		if (bytes.byteLength > 8192) {
			assertEquals(
				await runByteChunks([
					bytes.subarray(0, 8192),
					bytes.subarray(8192),
				]),
				expected,
			);
		}
		assertEquals(
			await runByteChunks(Array.from(bytes, (b) => new Uint8Array([b]))),
			expected,
		);
	};
	const runStalled = async (payload: string, timeoutMs = 60) => {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		const code = await readRestrictionCode(
			new Response(stalled, { status: 429 }),
			undefined,
			timeoutMs,
		);
		return { code, pulls };
	};

	const p = "//a.b+~BANNED:";
	const q = "'a://x',//a+~BANNED:";
	const q2 = "'a://x',//BANNED-+:";
	const html = "'https://cdn/a'b=BANNED:";
	const bare = "'https://cdn/a',foo+BANNED:";

	// P2-1: backslash + multi-byte UTF-8 at 8 KiB
	for (
		const payload of [
			p.padStart(8192) + "\\𠮷",
			p.padStart(8192) + "/\\\u3000",
			p.padStart(8192) + "\\/\\\u00a0",
			q2.padStart(8192) + "\\𠮷",
			q.padStart(8192) + "\\\u00a0",
		]
	) {
		await runAllSplits(payload, "BANNED");
		assertEquals(await runStalled(payload, 60), {
			code: "BANNED",
			pulls: 1,
		});
	}
	await runAllSplits(q.padStart(8192) + "\\𠮷'", undefined);

	// P2-2: tentative html_val and bare_tail colon lookahead at 8 KiB
	for (
		const payload of [
			html.padStart(8192) + " ",
			html.padStart(8192) + "\n",
			html.padStart(8192) + "\u00a0",
			html.padStart(8192) + "\u3000",
			html.padStart(8192) + "/ ",
			html.padStart(8192) + "\\/\u3000",
			bare.padStart(8192) + " ",
			bare.padStart(8192) + "\n",
			bare.padStart(8192) + "\u00a0",
			bare.padStart(8192) + ",",
		]
	) {
		await runAllSplits(payload, "BANNED");
	}
	for (
		const payload of [
			html.padStart(8192) + " ",
			html.padStart(8192) + "\u00a0",
			bare.padStart(8192) + " ",
			bare.padStart(8192) + ",",
		]
	) {
		assertEquals(await runStalled(payload, 60), {
			code: "BANNED",
			pulls: 1,
		});
	}
	await runAllSplits(html.padStart(8192) + "!", "BANNED");
	await runAllSplits(bare.padStart(8192) + "!", "BANNED");

	for (
		const payload of [
			html.padStart(8192) + "x/file'",
			bare.padStart(8192) + "x/file'",
			html.padStart(8192) + "!'",
			bare.padStart(8192) + "!'",
			html.padStart(8192) + "//cdn",
			html.padStart(8192) + "/x",
		]
	) {
		await runAllSplits(payload, undefined);
	}
});

Deno.test("obs readRestrictionCode covers Round 27 P2-1 bare_tail :/ trailing-slash lookahead and pins html_val comma invariants", async () => {
	const encoder = new TextEncoder();
	const runByteChunks = async (chunks: Uint8Array[]) => {
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				for (const chunk of chunks) {
					controller.enqueue(chunk);
				}
				controller.close();
			},
		});
		return await readRestrictionCode(
			new Response(stream, { status: 429 }),
			undefined,
			500,
		);
	};
	const runAllSplits = async (
		payload: string,
		expected: string | undefined,
	) => {
		const bytes = encoder.encode(payload);
		assertEquals(await runByteChunks([bytes]), expected);
		if (bytes.byteLength > 8192) {
			assertEquals(
				await runByteChunks([
					bytes.subarray(0, 8192),
					bytes.subarray(8192),
				]),
				expected,
			);
		}
		assertEquals(
			await runByteChunks(Array.from(bytes, (b) => new Uint8Array([b]))),
			expected,
		);
	};
	const runStalled = async (payload: string, timeoutMs = 60) => {
		let pulls = 0;
		const stalled = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls++;
				if (pulls === 1) {
					controller.enqueue(encoder.encode(payload));
					return;
				}
				return new Promise(() => {});
			},
		}, { highWaterMark: 0 });
		const code = await readRestrictionCode(
			new Response(stalled, { status: 429 }),
			undefined,
			timeoutMs,
		);
		return { code, pulls };
	};

	const bare = "'https://cdn/a',foo+BANNED:";
	const bareSemi = "'https://cdn/a';foo+BANNED:";
	const html = "'https://cdn/a'b=BANNED:";
	const q = "'a://x',//a+~BANNED:";

	// Positive bare_tail / html_val `:/` + boundary: 1 pull & chunk-invariant
	for (
		const payload of [
			bare + "/ ",
			bare + "\\/\u3000",
			bare.padStart(8192) + "/ ",
			bare.padStart(8192) + "\\/\u3000",
			(bare + "/").padStart(8192) + " ",
			(bare + "\\/").padStart(8192) + "\u3000",
			(bare + "\\").padStart(8192) + "/ ",
			(bare + "\\").padStart(8192) + "/\u3000",
			bareSemi.padStart(8192) + "/ ",
			(bareSemi + "/").padStart(8192) + " ",
			(html + "/").padStart(8192) + " ",
			(html + "\\/").padStart(8192) + "\u3000",
		]
	) {
		await runAllSplits(payload, "BANNED");
		assertEquals(await runStalled(payload, 60), {
			code: "BANNED",
			pulls: 1,
		});
	}

	// Trailing `/` EOF vs stalled (must wait when stalled to stay invariant with `/x`, `//cdn`, `/'`)
	for (
		const payload of [
			bare + "/",
			bare.padStart(8192) + "/",
			bare.padStart(8192) + "\\/",
			(bare + "/").padStart(8192),
		]
	) {
		await runAllSplits(payload, "BANNED");
	}
	assertEquals(await runStalled(bare.padStart(8192) + "/", 40), {
		code: undefined,
		pulls: 2,
	});

	// Negative controls
	for (
		const payload of [
			bare + "/x",
			bare.padStart(8192) + "/x",
			bare.padStart(8192) + "//cdn",
			bare.padStart(8192) + "/'",
			bare.padStart(8192) + "/x/file'",
			bare.padStart(8192) + "/,",
			bare.padStart(8192) + "/\\ ",
			bare.padStart(8192) + "\\/\\/",
			q.padStart(8192) + "/ ",
		]
	) {
		await runAllSplits(payload, undefined);
	}

	// Pinned html_val comma invariants
	for (const payload of [html + ",", html.padStart(8192) + ","]) {
		await runAllSplits(payload, "BANNED");
		assertEquals(await runStalled(payload, 40), {
			code: undefined,
			pulls: 2,
		});
	}
	for (
		const payload of [
			html + ",'",
			html.padStart(8192) + ",'",
			html.padStart(8192) + ",x/file'",
			html.padStart(8192) + ", ",
			html.padStart(8191) + ", ",
		]
	) {
		await runAllSplits(payload, undefined);
	}
});
