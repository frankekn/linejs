import {
	assert,
	assertEquals,
	assertNotEquals,
	assertThrows,
} from "@std/assert";
import { Buffer } from "node:buffer";
import crypto from "node:crypto";
import { sharedKey } from "curve25519-js";
import { InternalError } from "../core/mod.ts";
import { clampX25519, E2EE, isClampedX25519, x25519Unclamped } from "./mod.ts";

// #301: the LINE apps run X25519 over all 256 bits of a group key without
// clamping. linejs used to register unclamped random group keys, so the apps
// and linejs derived different message keys from the same group key.

const BASE = Buffer.alloc(32);
BASE[0] = 9;

function unclampedKey(): Buffer {
	for (;;) {
		const key = crypto.randomBytes(32);
		if (!isClampedX25519(key)) return key;
	}
}

Deno.test("x25519Unclamped — RFC 7748 vector on a clamped scalar", () => {
	const scalar = clampX25519(
		Buffer.from(
			"a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
			"hex",
		),
	);
	const u = Buffer.from(
		"e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
		"hex",
	);
	assertEquals(
		Buffer.from(x25519Unclamped(scalar, u)).toString("hex"),
		"c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
	);
});

Deno.test("x25519Unclamped — equals X25519 for clamped keys", () => {
	for (let i = 0; i < 8; i++) {
		const priv = clampX25519(crypto.randomBytes(32));
		const pub = sharedKey(clampX25519(crypto.randomBytes(32)), BASE);
		assertEquals(x25519Unclamped(priv, pub), sharedKey(priv, pub));
	}
});

Deno.test("x25519Unclamped — an unclamped key agrees with its unclamped public key", () => {
	const groupKey = unclampedKey();
	const member = clampX25519(crypto.randomBytes(32));
	const memberPub = sharedKey(member, BASE);
	const groupPub = x25519Unclamped(groupKey, BASE);
	const fromGroup = x25519Unclamped(groupKey, memberPub);
	assertEquals(fromGroup, sharedKey(member, groupPub));
	assertNotEquals(fromGroup, sharedKey(groupKey, memberPub));
});

function fakeE2EE(
	store = new Map<string, string>(),
	talk: Record<string, unknown> = {},
) {
	const base = {
		profile: { mid: "u-self" },
		getToType: (mid: string) => mid.startsWith("c") ? 2 : 0,
		storage: {
			get: (k: string) => Promise.resolve(store.get(k) ?? null),
			set: (k: string, v: string) => (store.set(k, v), Promise.resolve()),
		},
		talk,
		log() {},
	};
	return new E2EE(base as never);
}

function groupMessage(
	e2ee: E2EE,
	secret: Uint8Array,
	aad: Buffer,
	text: string,
): Buffer[] {
	const salt = crypto.randomBytes(16);
	const nonce = crypto.randomBytes(12);
	const gcmKey = e2ee.getSHA256Sum(Buffer.from(secret), salt, "Key");
	const body = e2ee.encryptE2EEMessageV2(
		Buffer.from(JSON.stringify({ text })),
		gcmKey,
		nonce,
		aad,
	);
	return [
		salt,
		body,
		nonce,
		Buffer.from([0, 0, 0, 3]),
		Buffer.from([0, 0, 0, 7]),
	];
}

Deno.test("decryptE2EEMessageV2 — an unclamped group key reads both conventions", () => {
	const e2ee = fakeE2EE();
	const groupKey = unclampedKey();
	const senderPub = Buffer.from(
		sharedKey(clampX25519(crypto.randomBytes(32)), BASE),
	);
	const aad = e2ee.generateAAD("c-group", "u-sender", 3, 7, 2, 0);

	// Sent by a LINE app: the raw 256-bit ladder.
	const fromApp = groupMessage(
		e2ee,
		x25519Unclamped(groupKey, senderPub),
		aad,
		"app",
	);
	// Sent by linejs before #301: clamped X25519.
	const fromLinejs = groupMessage(
		e2ee,
		sharedKey(groupKey, senderPub),
		aad,
		"linejs",
	);

	const read = (chunks: Buffer[], isGroupKey: boolean) =>
		e2ee.decryptE2EEMessageV2(
			"c-group",
			"u-sender",
			chunks,
			groupKey,
			senderPub,
			2,
			0,
			isGroupKey,
		)
			.text;
	const warnings: (string | undefined)[] = [];
	e2ee.onGroupKeyWarning = (_chat, warning) => {
		warnings.push(warning);
	};
	const observe = (chunks: Buffer[], at: number) =>
		e2ee.decryptE2EEMessageV2(
			"c-group",
			"u-sender",
			chunks,
			groupKey,
			senderPub,
			2,
			0,
			true,
			at,
		);
	observe(fromApp, 10);
	const damaged = fromLinejs.map((b) => Buffer.from(b));
	damaged[1][0] ^= 1;
	assertThrows(() => observe(damaged, 11));
	assertEquals(warnings, ["legacy"]);
	observe(fromLinejs, 9);
	assertEquals(warnings, ["legacy", "mixed"]);
	const safe = clampX25519(crypto.randomBytes(32));
	const next = groupMessage(
		e2ee,
		sharedKey(safe, senderPub),
		e2ee.generateAAD("c-group", "u-sender", 3, 8, 2, 0),
		"next",
	);
	next[4][3] = 8;
	e2ee.decryptE2EEMessageV2(
		"c-group",
		"u-sender",
		next,
		safe,
		senderPub,
		2,
		0,
		true,
		12,
	);
	observe(fromApp, 10);
	assertEquals(warnings, ["legacy", "mixed", undefined]);
	assertEquals(read(fromApp, true), "app");
	assertEquals(read(fromLinejs, true), "linejs");
	assertThrows(() => read(fromApp, false));
});

Deno.test("group text send uses LINE's convention and the text reader accepts both V1 conventions", async () => {
	const e2ee = fakeE2EE();
	const group = unclampedKey();
	const self = clampX25519(crypto.randomBytes(32));
	const pub = Buffer.from(sharedKey(self, BASE));
	e2ee.getE2EESelfKeyData = () =>
		Promise.resolve({
			keyId: 3,
			privKey: self.toString("base64"),
			pubKey: pub.toString("base64"),
		});
	e2ee.getE2EELocalPublicKey = () =>
		Promise.resolve({
			keyId: 7,
			privKey: group.toString("base64"),
		});
	const to = "c-group";
	const from = "u-self";
	const appSecret = Buffer.from(sharedKey(self, x25519Unclamped(group, BASE)));
	const chunks = await e2ee.encryptE2EEMessage(to, "fixture");
	const [salt, body, iv] = chunks;
	const cipherKey = e2ee.getSHA256Sum(appSecret, salt, "Key");
	const reader = crypto.createDecipheriv("aes-256-gcm", cipherKey, iv);
	reader.setAuthTag(body.subarray(-16));
	reader.setAAD(e2ee.generateAAD(to, from, 3, 7, 2, 0));
	assertEquals(
		JSON.parse(
			Buffer.concat([reader.update(body.subarray(0, -16)), reader.final()])
				.toString(),
		),
		{ text: "fixture" },
	);
	const envelope = {
		to,
		from,
		toType: "GROUP",
		contentType: 0,
		chunks,
		contentMetadata: { e2eeVersion: "2" },
	};
	assertEquals(
		(await e2ee.decryptE2EETextMessage(envelope as never))[0],
		"fixture",
	);
	for (const secret of [appSecret, Buffer.from(sharedKey(group, pub))]) {
		const key = e2ee.getSHA256Sum(secret, salt, "Key");
		const ivV1 = e2ee.xor(e2ee.getSHA256Sum(secret, salt, "IV"));
		const cipher = crypto.createCipheriv("aes-256-cbc", key, ivV1);
		const v1 = Buffer.concat([
			cipher.update(JSON.stringify({ text: "legacy" })),
			cipher.final(),
		]);
		const message = {
			...envelope,
			chunks: [salt, v1, ...chunks.slice(2)],
			contentMetadata: { e2eeVersion: "1" },
		};
		assertEquals(
			(await e2ee.decryptE2EETextMessage(message as never))[0],
			"legacy",
		);
	}
});

Deno.test("tryRegisterE2EEGroupKey — registers a clamped group key", async () => {
	const store = new Map<string, string>();
	const self = clampX25519(crypto.randomBytes(32));
	const selfPub = Buffer.from(sharedKey(self, BASE));
	store.set(
		"e2eeKeys:5",
		JSON.stringify({
			privKey: self.toString("base64"),
			pubKey: selfPub.toString("base64"),
		}),
	);
	let registered:
		| { members: string[]; encryptedSharedKeys: Buffer[] }
		| undefined;
	const e2ee = fakeE2EE(store, {
		getLastE2EEPublicKeys: () =>
			Promise.resolve({ "u-self": { keyId: 5, keyData: selfPub } }),
		registerE2EEGroupKey: (
			args: typeof registered,
		) => ((registered = args), Promise.resolve({})),
	});

	for (let i = 0; i < 8; i++) {
		await e2ee.tryRegisterE2EEGroupKey("c-group");
		const secret = Buffer.from(e2ee.generateSharedSecret(self, selfPub));
		const decipher = crypto.createDecipheriv(
			"aes-256-cbc",
			e2ee.getSHA256Sum(secret, "Key"),
			e2ee.xor(e2ee.getSHA256Sum(secret, "IV")),
		);
		const groupKey = Buffer.concat([
			decipher.update(registered!.encryptedSharedKeys[0]),
			decipher.final(),
		]);
		assert(isClampedX25519(groupKey));
	}
});

Deno.test("onGroupKeyWarning false veto leaves groupStatus uncommitted and clock skew stays accurate", async () => {
	const groupKey = unclampedKey();
	const safeKey = clampX25519(crypto.randomBytes(32));
	const self = clampX25519(crypto.randomBytes(32));
	const senderPub = Buffer.from(sharedKey(self, BASE));
	const e2ee = fakeE2EE();
	const aad7 = e2ee.generateAAD("c-group", "u-self", 3, 7, 2, 0);
	const legacyMsg = groupMessage(
		e2ee,
		x25519Unclamped(groupKey, senderPub),
		aad7,
		"legacy",
	);

	let suppress = true;
	const delivered: (string | undefined)[] = [];
	e2ee.onGroupKeyWarning = (_chat, warning) => {
		if (suppress) return false;
		delivered.push(warning);
	};

	// Declined callback must not lock groupStatus to "legacy".
	e2ee.decryptE2EEMessageV2(
		"c-group",
		"u-self",
		legacyMsg,
		groupKey,
		senderPub,
		2,
		0,
		true,
		1000,
	);
	assertEquals(delivered, []);
	suppress = false;
	e2ee.decryptE2EEMessageV2(
		"c-group",
		"u-self",
		legacyMsg,
		groupKey,
		senderPub,
		2,
		0,
		true,
		1000,
	);
	assertEquals(delivered, ["legacy"]);

	// Clock skew behind server createdTime: future server time must not block authoritative groupSendKey clearing warning.
	e2ee.guardGroupSends = true;
	const futureServerTime = Date.now() + 60 * 60 * 1000;
	e2ee.decryptE2EEMessageV2(
		"c-group",
		"u-self",
		legacyMsg,
		groupKey,
		senderPub,
		2,
		0,
		true,
		futureServerTime,
	);
	e2ee.getE2EELocalPublicKey = () =>
		Promise.resolve({ keyId: 8, privKey: safeKey.toString("base64") });
	await e2ee.groupSendKey("c-group");
	assertEquals(delivered, ["legacy", undefined]);

	// Clock skew ahead of server createdTime: rotating to a newer legacy keyId (9 > 8) still warns even with an older server timestamp.
	const aad9 = e2ee.generateAAD("c-group", "u-self", 3, 9, 2, 0);
	const newerLegacy = groupMessage(
		e2ee,
		x25519Unclamped(groupKey, senderPub),
		aad9,
		"newer-legacy",
	);
	newerLegacy[4][3] = 9;
	e2ee.decryptE2EEMessageV2(
		"c-group",
		"u-self",
		newerLegacy,
		groupKey,
		senderPub,
		2,
		0,
		true,
		100,
	);
	assertEquals(delivered, ["legacy", undefined, "legacy"]);
});

Deno.test("decryptE2EELocationMessage and decryptE2EEDataMessage report group key warnings", async () => {
	const groupKey = unclampedKey();
	const self = clampX25519(crypto.randomBytes(32));
	const selfPub = Buffer.from(sharedKey(self, BASE));
	const e2ee = fakeE2EE();
	e2ee.getE2EESelfKeyData = () =>
		Promise.resolve({
			keyId: 3,
			privKey: self.toString("base64"),
			pubKey: selfPub.toString("base64"),
		});
	e2ee.getE2EELocalPublicKey = () =>
		Promise.resolve({ keyId: 7, privKey: groupKey.toString("base64") });

	const warnings: { chat: string; warning: string | undefined }[] = [];
	e2ee.onGroupKeyWarning = (chat, warning) => {
		warnings.push({ chat, warning });
	};

	const locSalt = crypto.randomBytes(16);
	const locNonce = crypto.randomBytes(12);
	const locAad = e2ee.generateAAD("c-loc", "u-self", 3, 7, 2, 15);
	const locSecret = Buffer.from(
		sharedKey(self, x25519Unclamped(groupKey, BASE)),
	);
	const locBody = e2ee.encryptE2EEMessageV2(
		Buffer.from(JSON.stringify({ location: { latitude: 1, longitude: 2 } })),
		e2ee.getSHA256Sum(locSecret, locSalt, "Key"),
		locNonce,
		locAad,
	);
	await e2ee.decryptE2EELocationMessage({
		to: "c-loc",
		from: "u-self",
		toType: "GROUP",
		contentType: "LOCATION",
		createdTime: 2000,
		chunks: [
			locSalt,
			locBody,
			locNonce,
			Buffer.from([0, 0, 0, 3]),
			Buffer.from([0, 0, 0, 7]),
		],
		contentMetadata: { e2eeVersion: "2" },
	} as never);

	const dataSalt = crypto.randomBytes(16);
	const dataNonce = crypto.randomBytes(12);
	const dataAad = e2ee.generateAAD("c-data", "u-self", 3, 7, 2, 1);
	const dataSecret = Buffer.from(
		sharedKey(self, x25519Unclamped(groupKey, BASE)),
	);
	const dataBody = e2ee.encryptE2EEMessageV2(
		Buffer.from(JSON.stringify({ keyMaterial: "abc" })),
		e2ee.getSHA256Sum(dataSecret, dataSalt, "Key"),
		dataNonce,
		dataAad,
	);
	await e2ee.decryptE2EEDataMessage({
		to: "c-data",
		from: "u-self",
		toType: "GROUP",
		contentType: "IMAGE",
		createdTime: 3000,
		chunks: [
			dataSalt,
			dataBody,
			dataNonce,
			Buffer.from([0, 0, 0, 3]),
			Buffer.from([0, 0, 0, 7]),
		],
		contentMetadata: { e2eeVersion: "2" },
	} as never);

	assertEquals(warnings, [
		{ chat: "c-loc", warning: "legacy" },
		{ chat: "c-data", warning: "legacy" },
	]);
});

Deno.test("groupSendKey on an unsealed room with NOT_FOUND emits no warning and keeps room unsealed", async () => {
	const e2ee = fakeE2EE();
	e2ee.guardGroupSends = true;
	const warnings: (string | undefined)[] = [];
	e2ee.onGroupKeyWarning = (_chat, warning) => {
		warnings.push(warning);
	};
	const notFound = new InternalError("RequestError", "NOT_FOUND", {
		code: "NOT_FOUND",
	});
	e2ee.getE2EELocalPublicKey = () => Promise.reject(notFound);

	let caught: unknown;
	try {
		await e2ee.groupSendKey("r-plain");
	} catch (error) {
		caught = error;
	}
	assertEquals(caught, notFound);
	assertEquals(warnings, []);
	assertEquals(e2ee.sealingKnown("r-plain"), false);
});
