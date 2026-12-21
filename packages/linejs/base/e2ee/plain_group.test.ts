import { assert, assertEquals, assertRejects } from "@std/assert";
import { Buffer } from "node:buffer";
import nacl from "tweetnacl";
import { InternalError, sendNeverDispatched } from "../core/utils/error.ts";
import { TalkService } from "../service/talk/mod.ts";
import { E2EE } from "./mod.ts";

/** Offline harness: synthetic keys, in-memory store, no network. */
const SECRET = "plain-sentinel-text";
const G = "c-plain", S = "c-sealed";

function makeLine(groupKey: Record<string, string>, opts: {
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
	const rpc: string[] = [];
	const sends: { to: string; plaintext: boolean; encrypted: boolean }[] = [];
	const base: Record<string, unknown> = {
		profile: { mid: "u-self" },
		storage: {
			get: (k: string) => Promise.resolve(store.get(k) ?? null),
			set: (k: string, v: string) => (store.set(k, v), Promise.resolve()),
			delete: (k: string) => (store.delete(k), Promise.resolve()),
			hasKeyPrefix: (p: string) =>
				Promise.resolve([...store.keys()].some((k) => k.startsWith(p))),
		},
		talk: {
			getLastE2EEGroupSharedKey({ chatMid }: { chatMid: string }) {
				rpc.push("getLastE2EEGroupSharedKey:" + chatMid);
				opts.duringGroupKey?.(store);
				const a = groupKey[chatMid];
				if (a === "found") {
					return Promise.resolve({ keyVersion: 2, groupKeyId: 3 });
				}
				if (a === "empty") return Promise.resolve(undefined);
				return Promise.reject(
					new InternalError("RequestError", a, { code: a }),
				);
			},
			registerE2EEGroupKey() {
				rpc.push("registerE2EEGroupKey");
				return Promise.reject(new Error("must never register"));
			},
			negotiateE2EEPublicKey() {
				rpc.push("negotiateE2EEPublicKey");
				return Promise.reject(new Error("unexpected"));
			},
		},
		getToType: (mid: string) =>
			mid.startsWith("u") ? 0 : mid.startsWith("r") ? 1 : 2,
		getReqseq: () => Promise.resolve(1),
		log() {},
		request: {
			request(value: unknown, methodName: string, ..._rest: unknown[]) {
				rpc.push(methodName);
				const wire = JSON.stringify(value);
				const before = _rest[_rest.length - 1];
				if (typeof before === "function") (before as () => void)();
				sends.push({
					to: wire.includes(G) ? G : S,
					plaintext: wire.includes(SECRET),
					encrypted: wire.includes("e2eeMark"),
				});
				return Promise.resolve({ id: "1" });
			},
		},
	};
	const e2ee = new E2EE(base as never);
	base.e2ee = e2ee;
	e2ee.guardGroupSends = true;
	const talk = new TalkService(base as never);
	return {
		store,
		rpc,
		sends,
		e2ee,
		talk,
		send: (to: string) => talk.sendMessage({ to, text: SECRET }),
	};
}

Deno.test("default: an empty allowlist keeps every group strict (current behaviour)", async () => {
	const line = makeLine({ [G]: "NOT_FOUND" });
	const e = await assertRejects(() => line.send(G), InternalError);
	assertEquals(e.type, "GroupKeyUnsafe");
	assertEquals(e.message, "Group key unavailable");
	assert(sendNeverDispatched(e));
	assertEquals(line.sends, []);
});

Deno.test("allowlisted never-sealed group sends plain once LINE says NOT_FOUND", async () => {
	const line = makeLine({ [G]: "NOT_FOUND" });
	line.e2ee.plainGroups = new Set([G]);
	await line.e2ee.rememberPeerE2EE(G, false);
	await line.send(G);
	assertEquals(line.sends, [{ to: G, plaintext: true, encrypted: false }]);
	assert(!line.rpc.includes("registerE2EEGroupKey"));
	// every send re-asks LINE, never trusts a cache
	assert(line.rpc.filter((r) => r.startsWith("getLast")).length >= 1);
});

Deno.test("allowlisted group with a key on LINE is sealed: encrypted or refused, never plain", async () => {
	const line = makeLine({ [G]: "found" });
	line.e2ee.plainGroups = new Set([G]);
	await line.e2ee.rememberPeerE2EE(G, false);
	await assertRejects(() => line.send(G));
	assert(line.sends.every((s) => !s.plaintext));
	assert(line.e2ee.sealingKnown(G));
});

Deno.test("allowlisted group with a local key is sealed without asking LINE", async () => {
	const line = makeLine({ [G]: "NOT_FOUND" });
	line.e2ee.plainGroups = new Set([G]);
	line.store.set(`e2eeGroupKeys:${G}:3`, "{}");
	await assertRejects(() => line.send(G));
	assert(line.sends.every((s) => !s.plaintext));
	assert(line.e2ee.sealingKnown(G));
});

Deno.test("a key unwrapped while LINE answers NOT_FOUND still blocks plain", async () => {
	const line = makeLine({ [G]: "NOT_FOUND" }, {
		duringGroupKey: (st) => st.set(`e2eeGroupKeys:${G}`, "{}"),
	});
	line.e2ee.plainGroups = new Set([G]);
	await line.e2ee.rememberPeerE2EE(G, false);
	await assertRejects(() => line.send(G));
	assert(line.sends.every((s) => !s.plaintext));
});

Deno.test("an incoming sealed envelope flips an allowlisted group to strict", async () => {
	const line = makeLine({ [G]: "NOT_FOUND" });
	line.e2ee.plainGroups = new Set([G]);
	await line.e2ee.rememberPeerE2EE(G, false);
	await line.e2ee.decryptE2EEMessage(
		{ to: G, chunks: [Buffer.alloc(1)], contentType: "NONE" } as never,
	)
		.catch(() => {});
	assert(line.e2ee.sealingKnown(G));
	const e = await assertRejects(() => line.send(G), InternalError);
	assertEquals(e.type, "GroupKeyUnsafe");
	assertEquals(line.sends, []);
});

Deno.test("any other answer than NOT_FOUND ends the send unchanged", async () => {
	for (const code of ["ABUSE_BLOCK", "INTERNAL_ERROR", "empty"]) {
		const line = makeLine({ [G]: code });
		line.e2ee.plainGroups = new Set([G]);
		await line.e2ee.rememberPeerE2EE(G, false);
		const e = await assertRejects(() => line.send(G), InternalError);
		assert(sendNeverDispatched(e));
		assertEquals(line.sends, []);
	}
});

Deno.test("allowlist never weakens another (sealed) group", async () => {
	const line = makeLine({ [G]: "NOT_FOUND", [S]: "NOT_FOUND" });
	line.e2ee.plainGroups = new Set([G]);
	await line.e2ee.rememberPeerE2EE(S, false);
	const e = await assertRejects(() => line.send(S), InternalError);
	assertEquals(e.type, "GroupKeyUnsafe");
	assertEquals(line.sends, []);
	assert(line.e2ee.sealingKnown(S));
});

Deno.test("compact plain path honours the allowlist and the strict default", async () => {
	const strict = makeLine({ [G]: "NOT_FOUND" });
	await assertRejects(
		() => strict.talk.sendCompactPlainMessage({ to: G, text: SECRET }),
		InternalError,
	);
	const line = makeLine({ [G]: "found" });
	line.e2ee.plainGroups = new Set([G]);
	await assertRejects(
		() => line.talk.sendCompactPlainMessage({ to: G, text: SECRET }),
		InternalError,
	);
	assertEquals(line.sends, []);
});

Deno.test("a persisted encrypt record keeps a listed group strict, even with e2ee:false", async () => {
	const line = makeLine({ [G]: "NOT_FOUND" });
	line.e2ee.plainGroups = new Set([G]);
	await line.e2ee.rememberPeerE2EE(G, true);
	// a fresh client (restart) sees only the stored record
	line.e2ee.plainGroups = new Set([G]);
	for (
		const attempt of [
			() => line.send(G),
			() => line.talk.sendMessage({ to: G, text: SECRET, e2ee: false }),
			() => line.talk.sendCompactPlainMessage({ to: G, text: SECRET }),
		]
	) {
		await assertRejects(attempt);
	}
	assert(line.sends.every((s) => !s.plaintext));
});

Deno.test("restart: a fresh client with only a stored encrypt record stays strict", async () => {
	const first = makeLine({ [G]: "NOT_FOUND" });
	await first.e2ee.rememberPeerE2EE(G, true);
	const second = makeLine({ [G]: "NOT_FOUND" });
	second.store.set(`e2eePeer:${G}`, first.store.get(`e2eePeer:${G}`)!);
	second.e2ee.plainGroups = new Set([G]);
	await assertRejects(() =>
		second.talk.sendMessage({ to: G, text: SECRET, e2ee: false })
	);
	assertEquals(second.sends, []);
});

Deno.test("restart after an unreadable sealed envelope stays strict", async () => {
	const first = makeLine({ [G]: "NOT_FOUND" });
	first.e2ee.plainGroups = new Set([G]);
	await first.e2ee.decryptE2EEMessage(
		{ to: G, chunks: [Buffer.alloc(1)], contentType: "NONE" } as never,
	).catch(() => {});
	const second = makeLine({ [G]: "NOT_FOUND" });
	for (const [k, v] of first.store) second.store.set(k, v);
	second.e2ee.plainGroups = new Set([G]);
	await assertRejects(() => second.send(G));
	await assertRejects(() =>
		second.talk.sendMessage({ to: G, text: SECRET, e2ee: false })
	);
	assertEquals(second.sends, []);
	assert(!second.rpc.includes("registerE2EEGroupKey"));
});

Deno.test("an unlisted group's envelope writes nothing new to storage", async () => {
	const line = makeLine({ [S]: "NOT_FOUND" });
	line.e2ee.plainGroups = new Set([G]);
	const before = [...line.store.keys()].sort();
	await line.e2ee.decryptE2EEMessage(
		{ to: S, chunks: [Buffer.alloc(1)], contentType: "NONE" } as never,
	).catch(() => {});
	assertEquals([...line.store.keys()].sort(), before);
});

Deno.test("an envelope arriving during the NOT_FOUND lookup is not downgraded to plain", async () => {
	let fired = false;
	const holder: { e2ee?: E2EE } = {};
	const line = makeLine({ [G]: "NOT_FOUND" }, {
		duringGroupKey: () => {
			if (fired || !holder.e2ee) return;
			fired = true;
			holder.e2ee.decryptE2EEMessage(
				{ to: G, chunks: [Buffer.alloc(1)], contentType: "NONE" } as never,
			).catch(() => {});
		},
	});
	holder.e2ee = line.e2ee;
	line.e2ee.plainGroups = new Set([G]);
	assertEquals(await line.e2ee.peerSendMode(G), "encrypt");
	await new Promise((r) => setTimeout(r, 0));
	assertEquals(JSON.parse(line.store.get(`e2eePeer:${G}`)!), {
		supported: true,
	});
});
