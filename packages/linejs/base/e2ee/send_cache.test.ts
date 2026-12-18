import { assert, assertEquals, assertRejects } from "@std/assert";
import { Buffer } from "node:buffer";
import nacl from "tweetnacl";
import { InternalError, sendNeverDispatched } from "../core/utils/error.ts";
import { TalkService } from "../service/talk/mod.ts";
import { RequestClient } from "../request/mod.ts";
import { MemoryStorage } from "../storage/memory.ts";
import { E2EE } from "./mod.ts";

/**
 * Sends used to go plaintext first and, once LINE refused, negotiate the
 * peer's key and send again: every message to a Letter Sealing chat put its
 * text on the wire unencrypted and cost three requests. The LINE app keeps a
 * per-peer record and only refreshes it when a send fails with an E2EE code.
 */

const SECRET = "plain-sentinel-text";

type Reply = "ok" | string;

function makeLine(options: {
	specVersion?: number;
	sendReplies?: Reply[];
	/** How LINE answers getLastE2EEGroupSharedKey: a key, no key, or an error code. */
	groupKey?: "found" | "empty" | string;
	/** Runs while the group key request waits for LINE. */
	duringGroupKey?: (store: Map<string, string>) => void;
} = {}) {
	const store = new Map<string, string>();
	const self = nacl.box.keyPair();
	store.set(
		"e2eeKeys:u-self",
		JSON.stringify({
			keyId: 5,
			privKey: Buffer.from(self.secretKey).toString("base64"),
			pubKey: Buffer.from(self.publicKey).toString("base64"),
		}),
	);
	const peerKeyIds = new Map<string, number>();
	const rpc: string[] = [];
	const sends: { plaintext: boolean; encrypted: boolean }[] = [];
	const replies = [...(options.sendReplies ?? [])];
	const base: Record<string, unknown> = {
		profile: { mid: "u-self" },
		storage: {
			get: (k: string) => Promise.resolve(store.get(k) ?? null),
			set: (k: string, v: string) => {
				store.set(k, v);
				return Promise.resolve();
			},
			delete: (k: string) => {
				store.delete(k);
				return Promise.resolve();
			},
		},
		talk: {
			negotiateE2EEPublicKey({ mid }: { mid: string }) {
				rpc.push("negotiateE2EEPublicKey");
				const keyId = peerKeyIds.get(mid) ?? 1;
				return Promise.resolve({
					specVersion: options.specVersion ?? 2,
					allowedTypes: [],
					publicKey: {
						keyId,
						keyData: Buffer.from(nacl.box.keyPair().publicKey),
					},
				});
			},
			getLastE2EEGroupSharedKey() {
				rpc.push("getLastE2EEGroupSharedKey");
				options.duringGroupKey?.(store);
				const answer = options.groupKey;
				if (answer === "empty") return Promise.resolve(undefined);
				if (answer === "found") {
					return Promise.resolve({ keyVersion: 2, groupKeyId: 3 });
				}
				if (answer) {
					return Promise.reject(
						new InternalError("RequestError", answer, { code: answer }),
					);
				}
				return Promise.reject(new Error("unexpected group key RPC"));
			},
			registerE2EEGroupKey() {
				rpc.push("registerE2EEGroupKey");
				return Promise.reject(new Error("unexpected group key RPC"));
			},
			getLastE2EEPublicKeys() {
				rpc.push("getLastE2EEPublicKeys");
				return Promise.reject(new Error("unexpected group key RPC"));
			},
		},
		getToType: (mid: string) =>
			mid.startsWith("u") ? 0 : mid.startsWith("r") ? 1 : 2,
		getReqseq: () => Promise.resolve(1),
		log() {},
		request: {
			request(value: unknown, methodName: string) {
				rpc.push(methodName);
				const wire = JSON.stringify(value);
				sends.push({
					plaintext: wire.includes(SECRET),
					encrypted: wire.includes("e2eeMark"),
				});
				const reply = replies.shift() ?? "ok";
				if (reply === "ok") return Promise.resolve({ id: "1" });
				return Promise.reject(
					new InternalError("RequestError", reply, { code: reply }),
				);
			},
		},
	};
	const e2ee = new E2EE(base as never);
	base.e2ee = e2ee;
	const talk = new TalkService(base as never);
	return {
		base,
		store,
		rpc,
		sends,
		e2ee,
		talk,
		peerKeyIds,
		record: (mid: string) => {
			const raw = store.get(`e2eePeer:${mid}`);
			return raw === undefined ? undefined : JSON.parse(raw);
		},
		send: (to = "u-peer") => talk.sendMessage({ to, text: SECRET }),
	};
}

Deno.test("send: a Letter Sealing contact is negotiated once and never sent plaintext", async () => {
	const line = makeLine();
	await line.send();
	await line.send();
	assertEquals(line.rpc, [
		"negotiateE2EEPublicKey",
		"sendMessage",
		"sendMessage",
	]);
	assertEquals(line.sends, [
		{ plaintext: false, encrypted: true },
		{ plaintext: false, encrypted: true },
	]);
	assertEquals(line.record("u-peer"), {
		supported: true,
		keyId: 1,
		specVersion: 2,
	});
});

Deno.test("send: a remembered contact needs no key request at all", async () => {
	const first = makeLine();
	await first.send();
	const line = makeLine();
	for (const [k, v] of first.store) line.store.set(k, v);
	await line.send();
	assertEquals(line.rpc, ["sendMessage"]);
	assertEquals(line.sends[0], { plaintext: false, encrypted: true });
});

Deno.test("send: E2EE_UPDATE_RECEIVER_KEY renews the key and sends once more", async () => {
	const line = makeLine({ sendReplies: ["ok", "E2EE_UPDATE_RECEIVER_KEY"] });
	await line.send();
	line.peerKeyIds.set("u-peer", 2);
	await line.send();
	assertEquals(line.rpc, [
		"negotiateE2EEPublicKey",
		"sendMessage",
		"sendMessage",
		"negotiateE2EEPublicKey",
		"sendMessage",
	]);
	assert(line.sends.every((s) => s.encrypted && !s.plaintext));
	assertEquals(line.record("u-peer")?.keyId, 2);
});

Deno.test("send: a contact without Letter Sealing goes plain and is remembered", async () => {
	const line = makeLine({ specVersion: -1 });
	await line.send();
	await line.send();
	assertEquals(line.rpc, [
		"negotiateE2EEPublicKey",
		"sendMessage",
		"sendMessage",
	]);
	assertEquals(line.sends, [
		{ plaintext: true, encrypted: false },
		{ plaintext: true, encrypted: false },
	]);
	assertEquals(line.record("u-peer"), { supported: false });
});

Deno.test("send: E2EE_RETRY_PLAIN on an encrypted send resends plain and remembers it", async () => {
	const line = makeLine({ sendReplies: ["E2EE_RETRY_PLAIN"] });
	await line.send();
	assertEquals(line.sends, [
		{ plaintext: false, encrypted: true },
		{ plaintext: true, encrypted: false },
	]);
	assertEquals(line.record("u-peer"), { supported: false });
});

Deno.test("send: a stale plain record is corrected by LINE's refusal", async () => {
	const line = makeLine({ sendReplies: ["E2EE_RETRY_ENCRYPT"] });
	line.store.set("e2eePeer:u-peer", JSON.stringify({ supported: false }));
	await line.send();
	assertEquals(line.rpc, [
		"sendMessage",
		"negotiateE2EEPublicKey",
		"sendMessage",
	]);
	assertEquals(line.sends.map((s) => s.encrypted), [false, true]);
	assertEquals(line.record("u-peer")?.supported, true);
});

Deno.test("send: any E2EE refusal of a plain send moves to encrypted", async () => {
	const line = makeLine({ sendReplies: ["E2EE_RETRY_PLAIN"] });
	line.store.set("e2eePeer:u-peer", JSON.stringify({ supported: false }));
	await line.send();
	assertEquals(line.sends.map((s) => s.encrypted), [false, true]);
	assertEquals(line.record("u-peer")?.supported, true);
});

Deno.test("send: plain, then encrypted, then plain again stops instead of bouncing", async () => {
	const line = makeLine({
		sendReplies: ["E2EE_RETRY_ENCRYPT", "E2EE_RETRY_PLAIN"],
	});
	line.store.set("e2eePeer:u-peer", JSON.stringify({ supported: false }));
	const error = await assertRejects(() => line.send(), InternalError);
	assertEquals(error.data.code, "E2EE_RETRY_PLAIN");
	assertEquals(line.sends.length, 2);
	assertEquals(line.record("u-peer"), undefined);
});

Deno.test("send: one message is sent at most three times", async () => {
	const line = makeLine({
		sendReplies: [
			"E2EE_RETRY_ENCRYPT",
			"E2EE_UPDATE_RECEIVER_KEY",
			"E2EE_RECEIVER_DISABLED",
			"ok",
		],
	});
	line.store.set("e2eePeer:u-peer", JSON.stringify({ supported: false }));
	const error = await assertRejects(() => line.send(), InternalError);
	assertEquals(error.data.code, "E2EE_RECEIVER_DISABLED");
	assertEquals(line.sends.length, 3);
	assertEquals(line.record("u-peer"), undefined);
});

Deno.test("send: an E2EE code the app does not resend on is not retried and leaves no record", async () => {
	const line = makeLine({ sendReplies: ["E2EE_UPDATE_SENDER_KEY"] });
	await assertRejects(() => line.send(), InternalError);
	assertEquals(line.sends.length, 1);
	assertEquals(line.record("u-peer"), undefined);
});

Deno.test("send: the sender's own Letter Sealing being off sends plain without blaming the peer", async () => {
	const line = makeLine({ sendReplies: ["E2EE_SENDER_DISABLED"] });
	await line.send();
	assertEquals(line.sends.map((s) => s.encrypted), [true, false]);
	assertEquals(line.record("u-peer")?.supported, true);
});

Deno.test("send: a restriction passes through untouched", async () => {
	const line = makeLine({ sendReplies: ["ABUSE_BLOCK"] });
	const error = await assertRejects(() => line.send(), InternalError);
	assertEquals(error.data.code, "ABUSE_BLOCK");
	assertEquals(line.sends.length, 1);
	assertEquals(line.record("u-peer")?.supported, true);
});

Deno.test("a missing group key never registers a replacement during reads or sends", async () => {
	const line = makeLine({ groupKey: "NOT_FOUND" });
	await assertRejects(() => line.e2ee.getE2EELocalPublicKey("c-group"));
	assertEquals(line.rpc, ["getLastE2EEGroupSharedKey"]);
});

Deno.test("strict groups never trust a plain record, register a key, or mask restrictions", async () => {
	for (const code of ["NOT_FOUND", "ABUSE_BLOCK"]) {
		const line = makeLine({ groupKey: code });
		line.e2ee.guardGroupSends = true;
		await line.e2ee.rememberPeerE2EE("c-group", false);
		const error = await assertRejects(
			() => line.send("c-group"),
			InternalError,
		);
		assert(sendNeverDispatched(error));
		assertEquals(
			error.type,
			code === "NOT_FOUND" ? "GroupKeyUnsafe" : "RequestError",
		);
		assertEquals(line.rpc, ["getLastE2EEGroupSharedKey"]);
	}
});

Deno.test("a sealed room envelope blocks plain sends even before the self-key lookup completes", async () => {
	const line = makeLine();
	line.e2ee.guardGroupSends = true;
	const wait = Promise.withResolvers<never>();
	line.e2ee.getE2EESelfKeyData = () => wait.promise;
	const incoming = line.e2ee.decryptE2EEMessage(
		{
			from: "u-peer",
			to: "r-room",
			toType: "ROOM",
			contentType: "NONE",
			contentMetadata: { e2eeVersion: "2" },
			chunks: Array.from({ length: 5 }, () => Buffer.alloc(4, 1)),
		} as never,
	);
	const during = await line.e2ee.requiresGroupKey("r-room");
	wait.reject(new Error("synthetic key unavailable"));
	await assertRejects(() => incoming);
	assert(during && await line.e2ee.requiresGroupKey("r-room"));
});

Deno.test("refresh cannot replay a plain room send after sealing starts", async () => {
	const line = makeLine();
	line.e2ee.guardGroupSends = true;
	line.store.set("refreshToken", "synthetic");
	let sends = 0;
	Object.assign(line.base, {
		deviceDetails: {
			device: "TEST",
			appVersion: "1",
			systemName: "TEST",
			systemVersion: "1",
		},
		config: { timeout: 10000 },
		legy: { encrypted: false },
		log() {},
		thrift: {
			writeThrift: () => new Uint8Array([1]),
			readThrift: () => ({ data: { 1: { code: "MUST_REFRESH_V3_TOKEN" } } }),
			rename_data: (res: { data: Record<string, unknown> }) => {
				res.data.e = res.data[1];
			},
		},
		fetch: () => {
			sends++;
			return Promise.resolve(new Response(new Uint8Array([1])));
		},
		auth: { tryRefreshToken: () => line.e2ee.rememberPeerE2EE("r-room", true) },
	});
	line.base.request = new RequestClient(line.base as never);
	const error = await assertRejects(() => line.send("r-room"), InternalError);
	assertEquals(sends, 1);
	assertEquals(error.type, "GroupKeyUnsafe");
	assert(sendNeverDispatched(error));
});

Deno.test("a retained generation enforces sealing even without the current alias", async () => {
	const line = makeLine({ groupKey: "NOT_FOUND" });
	line.e2ee.guardGroupSends = true;
	line.base.storage = new MemoryStorage({
		...Object.fromEntries(line.store),
		"e2eeGroupKeys:r-room:7": JSON.stringify({ keyId: 7 }),
	});
	assert(!await line.e2ee.requiresGroupKey("r-ro"));
	assert(
		sendNeverDispatched(
			await assertRejects(() => line.send("r-room"), InternalError),
		),
	);
	assertEquals(line.sends, []);
	assertEquals(line.rpc, ["getLastE2EEGroupSharedKey"]);
});

Deno.test("a room key arriving during the final peer lookup forbids plain text", async () => {
	const line = makeLine();
	line.e2ee.guardGroupSends = true;
	let reserved = false;
	line.base.getReqseq = () => {
		reserved = true;
		return Promise.resolve(1);
	};
	const storage = line.base.storage as {
		get(k: string): Promise<string | null>;
	};
	const get = storage.get;
	storage.get = (key) => {
		if (reserved && key === "e2eePeer:r-room") {
			line.store.set("e2eeGroupKeys:r-room", JSON.stringify({ keyId: 7 }));
		}
		return get(key);
	};
	assert(sendNeverDispatched(await assertRejects(() => line.send("r-room"))));
	assertEquals(line.sends, []);
});

Deno.test("a stale final key read cannot override a concurrent sealing decision", async () => {
	const line = makeLine();
	line.e2ee.guardGroupSends = true;
	let reserved = false;
	line.base.getReqseq = () => {
		reserved = true;
		return Promise.resolve(1);
	};
	const storage = line.base.storage as {
		get(k: string): Promise<string | null>;
	};
	const get = storage.get;
	storage.get = async (key) => {
		const value = await get(key);
		if (reserved && key === "e2eeGroupKeys:r-room") {
			await line.e2ee.rememberPeerE2EE("r-room", true);
			await line.e2ee.forgetPeerE2EE("r-room");
		}
		return value;
	};
	assert(sendNeverDispatched(await assertRejects(() => line.send("r-room"))));
	assertEquals(line.sends, []);
});

Deno.test("room gaining a key while reserving the sequence cannot dispatch plain", async () => {
	const line = makeLine();
	line.e2ee.guardGroupSends = true;
	line.base.getReqseq = () => {
		line.store.set("e2eeGroupKeys:r-room", JSON.stringify({ keyId: 7 }));
		return Promise.resolve(1);
	};
	assert(sendNeverDispatched(await assertRejects(() => line.send("r-room"))));
	assertEquals(line.sends, []);
});

Deno.test("guard applies to encrypted rooms even with a stale plain record", async () => {
	const room = makeLine();
	room.e2ee.guardGroupSends = true;
	await room.send("r-room");
	await room.e2ee.rememberPeerE2EE("r-room", false);
	const key = { keyId: 7, privKey: Buffer.alloc(32, 1).toString("base64") };
	room.store.set("e2eeGroupKeys:r-room", JSON.stringify(key));
	room.e2ee.getE2EELocalPublicKey = () => Promise.resolve(key);
	const error = await assertRejects(() => room.send("r-room"), InternalError);
	assertEquals(error.type, "GroupKeyUnsafe");
	assert(sendNeverDispatched(error));
	assertEquals(room.sends, [{ plaintext: true, encrypted: false }]);
});

Deno.test("strict group checks every send, including stickers, media and key rotation", async () => {
	const line = makeLine({ sendReplies: ["E2EE_RETRY_PLAIN"] });
	line.e2ee.guardGroupSends = true;
	const to = "c-group", raw = Buffer.alloc(32, 1);
	let keyId = 4;
	line.e2ee.getE2EELocalPublicKey = () =>
		Promise.resolve({ keyId, privKey: raw.toString("base64") });
	for (
		const attempt of [
			() => line.send(to),
			() => line.talk.sendMessage({ to, contentType: "STICKER" }),
			() => line.talk.sendCompactPlainMessage({ to, text: SECRET }),
		]
	) {
		const error = await assertRejects(attempt, InternalError);
		assert(sendNeverDispatched(error));
		assertEquals(error.type, "GroupKeyUnsafe");
	}
	await assertRejects(
		() => line.e2ee.encryptE2EEMessage(to, { fileName: "file" }),
		InternalError,
	);
	assertEquals(line.sends, []);
	raw[0] = 8;
	raw[31] = 64;
	keyId++;
	const chunks = await line.e2ee.encryptE2EEMessage(to, { fileName: "file" });
	keyId++;
	assert(
		sendNeverDispatched(
			await assertRejects(
				() => line.talk.sendMessage({ to, chunks }),
				InternalError,
			),
		),
	);
	const refused = await assertRejects(() => line.send(to), InternalError);
	assertEquals(refused.data.code, "E2EE_RETRY_PLAIN");
	assertEquals(line.sends, [{ plaintext: false, encrypted: true }]);
	await line.send(to);
	assertEquals(line.sends[1], { plaintext: false, encrypted: true });
});

Deno.test("send: an unknown group is asked for its key before the first send", async () => {
	const line = makeLine({ groupKey: "found" });
	assertEquals(await line.e2ee.peerSendMode("c-group"), "encrypt");
	assertEquals(line.rpc, ["getLastE2EEGroupSharedKey"]);
	assertEquals(line.record("c-group"), undefined);
	// A group whose key this client holds is not asked again.
	line.store.set("e2eeGroupKeys:c-group", JSON.stringify({ keyId: 3 }));
	assertEquals(await line.e2ee.peerSendMode("c-group"), "encrypt");
	assertEquals(line.rpc.length, 1);
});

Deno.test("send: a group without a key goes plain once asked, registers none, and is remembered", async () => {
	const line = makeLine({ groupKey: "NOT_FOUND" });
	await line.send("c-group");
	await line.send("c-group");
	assertEquals(line.rpc, [
		"getLastE2EEGroupSharedKey",
		"sendMessage",
		"sendMessage",
	]);
	assertEquals(line.sends[0], { plaintext: true, encrypted: false });
	assertEquals(line.record("c-group"), { supported: false });
});

Deno.test("send: a key unwrapped while LINE answers NOT_FOUND wins over it", async () => {
	const line = makeLine({
		groupKey: "NOT_FOUND",
		// An incoming message unwrapped the group's key in the meantime.
		duringGroupKey: (store) =>
			store.set("e2eeGroupKeys:c-group", JSON.stringify({ keyId: 3 })),
	});
	assertEquals(await line.e2ee.peerSendMode("c-group"), "encrypt");
	assertEquals(line.record("c-group"), undefined);
});

Deno.test("send: a group key answer without a key ends the send", async () => {
	const line = makeLine({ groupKey: "empty" });
	const error = await assertRejects(() => line.send("c-group"), InternalError);
	assertEquals(error.type, "E2EEGroupKey");
	assert(sendNeverDispatched(error));
	assertEquals(line.rpc, ["getLastE2EEGroupSharedKey"]);
	assertEquals(line.record("c-group"), undefined);
});

Deno.test("send: a room is not asked for a group key and starts plain", async () => {
	const line = makeLine({ groupKey: "NOT_FOUND" });
	assertEquals(await line.e2ee.peerSendMode("r-room"), "plain");
	assertEquals(line.rpc, []);
	assertEquals(line.record("r-room"), undefined);
	line.store.set("e2eeGroupKeys:r-room", JSON.stringify({ keyId: 3 }));
	assertEquals(await line.e2ee.peerSendMode("r-room"), "encrypt");
});

Deno.test("send: any other answer to the group key request ends the send unchanged", async () => {
	for (const code of ["ABUSE_BLOCK", "INTERNAL_ERROR"]) {
		const line = makeLine({ groupKey: code });
		const error = await assertRejects(
			() => line.send("c-group"),
			InternalError,
		);
		assertEquals(error.data.code, code);
		assertEquals(line.rpc, ["getLastE2EEGroupSharedKey"]);
		assertEquals(line.record("c-group"), undefined);
	}
});

Deno.test("media preflight: a lookup without key id always asks LINE", async () => {
	const line = makeLine();
	line.store.set("e2eePeer:u-peer", JSON.stringify({ supported: false }));
	await line.e2ee.getE2EELocalPublicKey("u-peer");
	await line.e2ee.getE2EELocalPublicKey("u-peer");
	assertEquals(line.rpc, ["negotiateE2EEPublicKey", "negotiateE2EEPublicKey"]);
	assertEquals(line.record("u-peer")?.supported, true);
	// The encryption that follows reuses the key the preflight fetched.
	await line.e2ee.encryptE2EEMessage("u-peer", SECRET);
	assertEquals(line.rpc.length, 2);
});

Deno.test("media preflight: a refusal keeps the error shape callers allow plain on", async () => {
	const line = makeLine({ specVersion: -1 });
	const error = await assertRejects(
		() => line.e2ee.getE2EELocalPublicKey("u-peer"),
		InternalError,
	);
	assertEquals(error.type, "Not support E2EE");
	assertEquals(error.message, "u-peer");
});

// A caller that keeps a requestId per send needs to know when no attempt
// could have stored the message, so it can say "not sent" instead of
// "unknown". The marker never changes the error itself.

Deno.test("send: a failure before the request leaves is marked never dispatched", async () => {
	const line = makeLine();
	const failure = new Error("reqseq store unavailable");
	line.base.getReqseq = () => Promise.reject(failure);
	const error = await assertRejects(() => line.send());
	assert(error === failure);
	assert(sendNeverDispatched(error));
	assertEquals(line.rpc, ["negotiateE2EEPublicKey"]);
});

Deno.test("send: a closed client is marked never dispatched", async () => {
	const line = makeLine();
	line.base.request = {
		request() {
			return Promise.reject(
				new InternalError("ClientClosed", "client has been disabled"),
			);
		},
	};
	const error = await assertRejects(() => line.send());
	assert(error instanceof InternalError && error.type === "ClientClosed");
	assert(sendNeverDispatched(error));
});

Deno.test("send: an answer or a lost reply from LINE is not marked", async () => {
	for (const reply of ["ABUSE_BLOCK", "INTERNAL_ERROR"]) {
		const line = makeLine({ sendReplies: [reply] });
		const error = await assertRejects(() => line.send());
		assert(error instanceof InternalError);
		assertEquals(error.data.code, reply);
		assert(!sendNeverDispatched(error));
	}
	const line = makeLine();
	const lost = new TypeError("connection reset");
	line.base.request = { request: () => Promise.reject(lost) };
	const error = await assertRejects(() => line.send());
	assert(error === lost);
	assert(!sendNeverDispatched(error));
});

Deno.test("send: a restriction on the group key lookup stays unchanged and is marked", async () => {
	const line = makeLine({ groupKey: "ABUSE_BLOCK" });
	const error = await assertRejects(() => line.send("c-group"));
	assert(error instanceof InternalError);
	assertEquals(error.type, "RequestError");
	assertEquals(error.data.code, "ABUSE_BLOCK");
	assert(sendNeverDispatched(error));
	assertEquals(line.rpc, ["getLastE2EEGroupSharedKey"]);
});

Deno.test("send: after a refused attempt, a local failure is marked and a lost reply is not", async () => {
	// LINE refuses the encrypted attempt and asks for plain; the plain
	// attempt then fails before it leaves.
	const line = makeLine({ sendReplies: ["E2EE_RETRY_PLAIN"] });
	let seq = 0;
	const failure = new Error("reqseq store unavailable");
	line.base.getReqseq = () =>
		++seq === 1 ? Promise.resolve(1) : Promise.reject(failure);
	const error = await assertRejects(() => line.send());
	assert(error === failure);
	assert(sendNeverDispatched(error));
	assertEquals(line.rpc, ["negotiateE2EEPublicKey", "sendMessage"]);

	// The same refusal followed by a plain attempt whose reply is lost.
	const other = makeLine();
	const lost = new TypeError("connection reset");
	let attempt = 0;
	other.base.request = {
		request(_value: unknown, methodName: string) {
			other.rpc.push(methodName);
			return ++attempt === 1
				? Promise.reject(
					new InternalError("RequestError", "E2EE_RETRY_PLAIN", {
						code: "E2EE_RETRY_PLAIN",
					}),
				)
				: Promise.reject(lost);
		},
	};
	const second = await assertRejects(() => other.send());
	assert(second === lost);
	assert(!sendNeverDispatched(second));
	assertEquals(other.rpc, [
		"negotiateE2EEPublicKey",
		"sendMessage",
		"sendMessage",
	]);
});
