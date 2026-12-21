import { sharedKey } from "curve25519-js";
import crypto from "node:crypto";
import { Buffer } from "node:buffer";
import type { Location, Message } from "@frankekn/linejs-types";
import nacl from "tweetnacl";
import { InternalError } from "../core/utils/error.ts";
import * as LINETypes from "@frankekn/linejs-types";
import type { BaseClient } from "../core/mod.ts";
import { ContentType } from "../thrift/readwrite/struct.ts";
import CryptoJS from "crypto-js";
import { gcmsiv } from "@noble/ciphers/aes.js";
import { abortable } from "../core/utils/abort.ts";

export interface GroupKey {
	privKey: string;
	keyId: number;
}

/**
 * What this client last learned about a chat's Letter Sealing, persisted as
 * `e2eePeer:<mid>`. The LINE app keeps the same per-peer record (supported
 * flag, current key id) and sends with it, refreshing only when the server
 * answers a send with an E2EE error code. Asking LINE before every send, or
 * sending the plaintext first to see whether it is refused, is traffic the
 * official clients never produce.
 */
export interface PeerE2EERecord {
	supported: boolean;
	keyId?: number;
	specVersion?: number;
}

export type PeerSendMode = "encrypt" | "plain";

interface PeerPublicKey {
	keyId: number;
	key: Buffer;
	specVersion: number;
}

function isPeerE2EERecord(value: unknown): value is PeerE2EERecord {
	if (typeof value !== "object" || value === null) return false;
	if (!("supported" in value) || typeof value.supported !== "boolean") {
		return false;
	}
	if ("keyId" in value && typeof value.keyId !== "number") return false;
	if ("specVersion" in value && typeof value.specVersion !== "number") {
		return false;
	}
	return true;
}

/**
 * Self E2EE key material as linejs persists it (storage key
 * `e2eeKeys:*`). `privKey`/`pubKey` are base64 strings; `keyId` is the
 * integer id LINE assigns to the key.
 */
export interface E2EESelfKeyData {
	keyId: number;
	privKey: string;
	pubKey: string;
	e2eeVersion?: number | string;
}

/**
 * Raw server keychain payload — the LF1 `metadata` object, or the
 * `e2eeInfo` field of a QR login response. Wire boundary: the values are
 * base64 strings on the wire and are guarded, never trusted.
 */
export interface E2EEKeyChainPayload {
	/** Presence (truthiness) gates decoding, exactly as before. */
	encryptedKeyChain: string;
	publicKey: string;
	keyId: number | string;
	e2eeVersion: number | string;
}

export interface E2EEKeyChainDecodeResult {
	keyId: number | string;
	privKey: Buffer;
	pubKey: Buffer;
	e2eeVersion: number | string;
}

/**
 * Decodes a keychain payload only when it carries a truthy
 * `encryptedKeyChain` — the exact check the pre-typed code performed
 * with `if (data.encryptedKeyChain)`. Everything else (primitives,
 * objects without the field, null) yields `false` and the caller falls
 * back to registering a fresh key pair.
 */
function isE2EEKeyChainPayload(data: unknown): data is E2EEKeyChainPayload {
	return typeof data === "object" && data !== null &&
		"encryptedKeyChain" in data && Boolean(data.encryptedKeyChain);
}

/** `Buffer.from(x, "base64")` copies buffers as-is (encoding ignored),
 * so both branches are byte-identical to the old single expression. */
function keyChainBytes(value: string | Buffer): Buffer {
	return typeof value === "string"
		? Buffer.from(value, "base64")
		: Buffer.from(value);
}

/** Decrypted location payloads are JSON objects; anything else counts as
 * absent — the same outcome `decrypted.location || undefined` produced
 * for every value the decryptor can emit. */
function isLocationValue(value: unknown): value is Location {
	return typeof value === "object" && value !== null;
}

/**
 * The LINE app tags E2EE videos differently from other media: the trailing
 * HMAC covers the SHA-256 of each 128 KiB ciphertext chunk, concatenated,
 * not the ciphertext itself (verified against videos sent from the app).
 * Encryption and the key derivation are the same, so only the tag differs.
 *
 * decryptByKeyMaterial accepts either tag for any media; in practice only
 * app-sent videos use this one. Accepting both is a deliberate trade-off:
 * with no domain separation, one tag can verify two inputs (a valid
 * `enc || tag` and `chunkDigests(enc) || tag`). Forging the second needs
 * write access to the OBS object and only yields 32·n bytes of garbage,
 * never chosen plaintext.
 */
export const MEDIA_TAG_CHUNK = 128 * 1024;

export function chunkDigests(encData: Buffer): Buffer {
	const digests: Buffer[] = [];
	for (let at = 0; at < encData.length; at += MEDIA_TAG_CHUNK) {
		digests.push(
			crypto.createHash("sha256")
				.update(encData.subarray(at, at + MEDIA_TAG_CHUNK))
				.digest(),
		);
	}
	return Buffer.concat(digests);
}

/** Clamps an X25519 private key in place (RFC 7748) and returns it. */
export function clampX25519(key: Buffer): Buffer {
	key[0] &= 248;
	key[31] &= 127;
	key[31] |= 64;
	return key;
}

/** Whether an X25519 private key is already clamped. */
export function isClampedX25519(key: Uint8Array): boolean {
	return (key[0] & 7) === 0 && (key[31] & 192) === 64;
}

const P25519 = (1n << 255n) - 19n;

function modP(n: bigint): bigint {
	const r = n % P25519;
	return r < 0n ? r + P25519 : r;
}

function powP(base: bigint, exp: bigint): bigint {
	let result = 1n;
	let b = modP(base);
	while (exp > 0n) {
		if (exp & 1n) result = (result * b) % P25519;
		b = (b * b) % P25519;
		exp >>= 1n;
	}
	return result;
}

function leToBigInt(bytes: Uint8Array): bigint {
	let n = 0n;
	for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
	return n;
}

/**
 * X25519 over all 256 bits of the scalar, without clamping: how the LINE apps
 * compute ECDH (#301). Not constant time; it is only used for group keys that
 * linejs created unclamped before #301.
 */
export function x25519Unclamped(
	privateKey: Uint8Array,
	publicKey: Uint8Array,
): Uint8Array {
	const k = leToBigInt(privateKey);
	const u = leToBigInt(publicKey) & ((1n << 255n) - 1n);
	const x1 = modP(u);
	let x2 = 1n;
	let z2 = 0n;
	let x3 = x1;
	let z3 = 1n;
	let swap = 0n;
	for (let t = 255n; t >= 0n; t--) {
		const bit = (k >> t) & 1n;
		swap ^= bit;
		if (swap) {
			[x2, x3] = [x3, x2];
			[z2, z3] = [z3, z2];
		}
		swap = bit;
		const a = modP(x2 + z2);
		const aa = (a * a) % P25519;
		const b = modP(x2 - z2);
		const bb = (b * b) % P25519;
		const e = modP(aa - bb);
		const c = modP(x3 + z3);
		const d = modP(x3 - z3);
		const da = (d * a) % P25519;
		const cb = (c * b) % P25519;
		x3 = modP((da + cb) ** 2n);
		z3 = modP(x1 * modP((da - cb) ** 2n));
		x2 = (aa * bb) % P25519;
		z2 = modP(e * (aa + 121665n * e));
	}
	if (swap) {
		[x2, x3] = [x3, x2];
		[z2, z3] = [z3, z2];
	}
	let x = (x2 * powP(z2, P25519 - 2n)) % P25519;
	const out = new Uint8Array(32);
	for (let i = 0; i < 32; i++) {
		out[i] = Number(x & 0xffn);
		x >>= 8n;
	}
	return out;
}

export class E2EE {
	readonly client: BaseClient;
	/** Require a usable current key before sending to a group. */
	public guardGroupSends = false;
	/**
	 * Groups an operator verified as never sealed (no local key, all-plain
	 * history). Only these may send plain while guardGroupSends is on, and only
	 * while LINE still answers NOT_FOUND for the group key and no sealing
	 * evidence has been seen. Empty by default: every group stays strict.
	 */
	public plainGroups: ReadonlySet<string> = new Set<string>();
	/** A notification carries no key material or message text. */
	public onGroupKeyWarning?: (
		chat: string,
		warning: "legacy" | "mixed" | "missing" | undefined,
	) => boolean | void;
	// Track only the latest generation seen per chat, within this client.
	private groupStatus = new Map<
		string,
		{
			id: number;
			at: number;
			modes: number;
			warning?: "legacy" | "mixed" | "missing";
		}
	>();

	private observeGroup(
		mid: string,
		id: number,
		at: number,
		legacy: boolean,
		mode = 0,
		authoritative = false,
	): void {
		if (!this.onGroupKeyWarning || !Number.isFinite(at)) return;
		const last = this.groupStatus.get(mid);
		if (last && last.id !== id && !authoritative) {
			if (id >= 0 && last.id >= 0) {
				if (id < last.id) return;
			} else if (at <= last.at) {
				return;
			}
		}
		const same = last?.id === id;
		const modes = (same ? last.modes : 0) | mode;
		const warning = id < 0
			? "missing"
			: legacy
			? (modes === 3 ? "mixed" : "legacy")
			: undefined;
		if (last?.warning !== warning) {
			if (this.onGroupKeyWarning(mid, warning) === false) return;
		}
		this.groupStatus.set(mid, {
			id,
			at: last && (same || authoritative) ? Math.max(last.at, at) : at,
			modes,
			warning,
		});
	}

	// A room can start plain. Once this client learns otherwise, neither a
	// stale storage read nor forgetting a peer record can make it plain again.
	private readonly sealedRooms = new Set<string>();

	/** Synchronous final check after the last await before dispatch. */
	public sealingKnown(mid: string): boolean {
		if (!this.guardGroupSends) return false;
		if (mid.startsWith("c")) {
			// A verified plain group stays plain only without sealing evidence.
			return !this.plainGroups.has(mid) || this.sealedRooms.has(mid) ||
				(this.groupStatus.get(mid)?.id ?? -1) >= 0;
		}
		return mid.startsWith("r") &&
			(this.sealedRooms.has(mid) || this.groupStatus.has(mid));
	}

	/** Legacy rooms start plain only when there is no evidence of sealing. */
	public async requiresGroupKey(mid: string): Promise<boolean> {
		if (!this.guardGroupSends) return false;
		if (this.sealingKnown(mid)) return true;
		if (mid.startsWith("c")) return await this.plainGroupSealed(mid);
		if (!mid.startsWith("r")) return false;
		if (
			(await this.readPeerRecord(mid))?.supported ||
			// A cancelled unwrap can commit the generation but skip the alias.
			await this.client.storage.hasKeyPrefix?.(`e2eeGroupKeys:${mid}:`) ||
			await this.client.storage.get(`e2eeGroupKeys:${mid}`)
		) {
			this.sealedRooms.add(mid);
		}
		return this.sealingKnown(mid);
	}

	/**
	 * A listed plain group is re-checked on every send: any local key or a key
	 * on LINE makes it sealed for the rest of this client. Only NOT_FOUND keeps
	 * it plain; any other answer ends the send. Never registers a key.
	 */
	private async plainGroupSealed(mid: string): Promise<boolean> {
		if (
			// LINE refusing a plain send persists this; it survives restarts.
			(await this.readPeerRecord(mid))?.supported ||
			await this.client.storage.hasKeyPrefix?.(`e2eeGroupKeys:${mid}:`) ||
			await this.client.storage.get(`e2eeGroupKeys:${mid}`)
		) {
			this.sealedRooms.add(mid);
			return true;
		}
		try {
			const shared = await this.client.talk.getLastE2EEGroupSharedKey({
				keyVersion: 2,
				chatMid: mid,
			});
			if (!shared) {
				throw new InternalError(
					"E2EEGroupKey",
					"LINE answered the group key request without a key",
				);
			}
			this.sealedRooms.add(mid);
			return true;
		} catch (error) {
			if (
				!(error instanceof InternalError && error.data?.code === "NOT_FOUND")
			) throw error;
		}
		// A key unwrapped while LINE answered still wins.
		return this.sealingKnown(mid) ||
			Boolean(await this.client.storage.get(`e2eeGroupKeys:${mid}`));
	}

	/** Check the actual generation used by this send, never a history cache hint. */
	public async groupSendKey(mid: string): Promise<GroupKey> {
		let group: GroupKey;
		try {
			group = await this.getE2EELocalPublicKey(mid) as GroupKey;
		} catch (error) {
			if (
				this.sealingKnown(mid) &&
				error instanceof InternalError && error.data?.code === "NOT_FOUND"
			) {
				this.observeGroup(mid, -1, Date.now(), false, 0, true);
				throw new InternalError("GroupKeyUnsafe", "Group key unavailable");
			}
			throw error;
		}
		if (this.guardGroupSends && /^[cr]/.test(mid)) {
			const raw = Buffer.from(group.privKey, "base64");
			const unsafe = raw.length !== 32 || !isClampedX25519(raw);
			this.observeGroup(mid, group.keyId, Date.now(), unsafe, 0, true);
			if (unsafe) {
				throw new InternalError("GroupKeyUnsafe", "Incompatible group key");
			}
		}
		return group;
	}

	private loginKey?: { keyId: number | string; privKey: Buffer };
	constructor(client: BaseClient) {
		this.client = client;
	}
	public verifyE2EEKeyPair(
		privKey: Buffer,
		registeredPubKey: Buffer,
	): boolean {
		const derivedPub = nacl.scalarMult.base(new Uint8Array(privKey));
		return Buffer.from(derivedPub).equals(registeredPubKey);
	}

	public async verifyStoredKeyAgainstServer(
		keyId: number | string,
		privKey: Buffer,
	): Promise<boolean> {
		return (await this.checkStoredKeyAgainstServer(keyId, privKey)) === true;
	}

	private async checkStoredKeyAgainstServer(
		keyId: number | string,
		privKey: Buffer,
	): Promise<boolean | undefined> {
		try {
			const registeredKeys = await this.client.talk.getE2EEPublicKeys();
			for (const key of registeredKeys) {
				const regKeyId = key.keyId ??
					(key as unknown as { "2"?: number })[2];
				if (String(regKeyId) === String(keyId)) {
					const regKeyData = key.keyData ??
						(key as unknown as { "4"?: string })[4];
					if (!regKeyData) continue;
					const registeredPubKey = Buffer.from(regKeyData);
					return this.verifyE2EEKeyPair(privKey, registeredPubKey);
				}
			}
		} catch (_e) {
			this.e2eeLog("verifyStoredKeyAgainstServerFailed", _e);
		}
		// An unavailable/missing server key is not evidence of a match.
		return undefined;
	}

	/** Run only after login has installed the token. Never rotate keys on failure. */
	public async verifyLoginKey(): Promise<void> {
		const key = this.loginKey;
		if (!key) return;
		const verified = await this.checkStoredKeyAgainstServer(
			key.keyId,
			key.privKey,
		);
		if (verified === false) {
			throw new InternalError(
				"E2EEKeyMismatch",
				"Login key does not match the server-registered public key; no replacement key was registered",
			);
		}
		this.loginKey = undefined;
	}

	public async getE2EESelfKeyData(
		mid: string,
		signal?: AbortSignal,
	): Promise<E2EESelfKeyData> {
		signal?.throwIfAborted();
		try {
			const keyData = JSON.parse(
				await abortable(
					() => this.client.storage.get("e2eeKeys:" + mid),
					signal,
				) as string,
			);
			signal?.throwIfAborted();
			if (keyData && keyData.privKey && keyData.pubKey) {
				// A new QR login can repair an old mislabelled key without deleting storage.
				const refreshed = keyData.keyId === undefined
					? undefined
					: await this.getE2EESelfKeyDataByKeyId(keyData.keyId, signal);
				signal?.throwIfAborted();
				if (refreshed?.privKey && refreshed?.pubKey) return refreshed;
				return keyData;
			}
		} catch (_e) {
			signal?.throwIfAborted();
			/* Do Nothing */
		}
		const keys = await this.client.talk.getE2EEPublicKeys(signal);
		signal?.throwIfAborted();
		for (let i = 0; i < keys.length; i++) {
			const key = keys[i];
			const keyId = key.keyId ?? (key as unknown as { "2"?: string })[2];
			const _keyData = await this.getE2EESelfKeyDataByKeyId(keyId, signal);
			signal?.throwIfAborted();
			if (_keyData) {
				await this.saveE2EESelfKeyData(_keyData, signal);
				signal?.throwIfAborted();
				return _keyData;
			}
		}
		throw new InternalError(
			"NoE2EEKey",
			"E2EE Key has not been saved, try register `saveE2EESelfKeyDataByKeyId` or use E2EE Login",
		);
	}
	public async getE2EESelfKeyDataByKeyId(
		keyId: string | number,
		signal?: AbortSignal,
	): Promise<E2EESelfKeyData | undefined> {
		try {
			return JSON.parse(
				await abortable(
					() => this.client.storage.get("e2eeKeys:" + keyId),
					signal,
				) as string,
			);
		} catch (_e) {
			signal?.throwIfAborted();
			/* Do Nothing */
		}
	}
	public async saveE2EESelfKeyDataByKeyId(
		keyId: string | number,
		value: E2EESelfKeyData,
	) {
		await this.client.storage.set(
			"e2eeKeys:" + keyId,
			JSON.stringify(value),
		);
	}
	public async saveE2EESelfKeyData(
		value: E2EESelfKeyData,
		signal?: AbortSignal,
	) {
		await abortable(
			() =>
				this.client.storage.set(
					"e2eeKeys:" + this.client.profile?.mid,
					JSON.stringify(value),
				),
			signal,
		);
	}
	private async readPeerRecord(
		mid: string,
	): Promise<PeerE2EERecord | undefined> {
		const raw = await this.client.storage.get(`e2eePeer:${mid}`);
		if (typeof raw !== "string") return undefined;
		let value: unknown;
		try {
			value = JSON.parse(raw);
		} catch {
			return undefined;
		}
		return isPeerE2EERecord(value) ? value : undefined;
	}

	private async writePeerRecord(
		mid: string,
		record: PeerE2EERecord,
		signal?: AbortSignal,
	): Promise<void> {
		await abortable(
			() => this.client.storage.set(`e2eePeer:${mid}`, JSON.stringify(record)),
			signal,
		);
		signal?.throwIfAborted();
	}

	/** Records whether a chat takes encrypted messages, as the server said. */
	public async rememberPeerE2EE(
		mid: string,
		supported: boolean,
	): Promise<void> {
		if (supported && /^[cr]/.test(mid)) this.sealedRooms.add(mid);
		await this.writePeerRecord(mid, { supported });
	}

	/** Drops the record so the next send or lookup asks LINE again. */
	public async forgetPeerE2EE(mid: string): Promise<void> {
		await this.client.storage.delete(`e2eePeer:${mid}`);
	}

	/**
	 * The only caller of negotiateE2EEPublicKey. It stores the peer's current
	 * key and the record, and throws the same refusals as before ("Not support
	 * E2EE" with the mid, or LINE's own E2EE_RETRY_PLAIN), which callers use to
	 * decide that a plain send is allowed.
	 */
	private async negotiatePeer(
		mid: string,
		signal?: AbortSignal,
	): Promise<PeerPublicKey> {
		let result: LINETypes.E2EENegotiationResult;
		try {
			result = await this.client.talk.negotiateE2EEPublicKey({ mid }, signal);
		} catch (error) {
			if (
				error instanceof InternalError &&
				error.data?.code === "E2EE_RETRY_PLAIN"
			) {
				await this.writePeerRecord(mid, { supported: false }, signal);
			}
			throw error;
		}
		signal?.throwIfAborted();
		if (result.specVersion === -1) {
			await this.writePeerRecord(mid, { supported: false }, signal);
			throw new InternalError("Not support E2EE", `${mid}`);
		}
		const keyId = result.publicKey.keyId;
		const key = Buffer.from(result.publicKey.keyData);
		await abortable(
			() =>
				this.client.storage.set(
					`e2eePublicKeys:${mid}:${keyId}`,
					key.toString("base64"),
				),
			signal,
		);
		await this.writePeerRecord(mid, {
			supported: true,
			keyId,
			specVersion: result.specVersion,
		}, signal);
		return { keyId, key, specVersion: result.specVersion };
	}

	/**
	 * The peer's current key for encrypting, from the record when it has one.
	 * A negative record is not trusted here: only the plain/encrypt decision
	 * in sendMessage reads it, where LINE refuses a wrong plain send.
	 */
	private async peerPublicKey(
		mid: string,
		signal?: AbortSignal,
	): Promise<PeerPublicKey> {
		const record = await this.readPeerRecord(mid);
		if (
			record?.supported && record.keyId !== undefined &&
			record.specVersion !== undefined
		) {
			const key = await this.client.storage.get(
				`e2eePublicKeys:${mid}:${record.keyId}`,
			);
			if (typeof key === "string" && key) {
				return {
					keyId: record.keyId,
					key: Buffer.from(key, "base64"),
					specVersion: record.specVersion,
				};
			}
		}
		return await this.negotiatePeer(mid, signal);
	}

	/**
	 * Whether an automatic send to `to` starts encrypted. A user with no
	 * record is asked once (that request also fetches the key the encrypted
	 * send needs). A group with no record counts as encrypted when this client
	 * has unwrapped one of its keys before. Otherwise LINE is asked for the
	 * group's current key before the first send, as the LINE app does
	 * (26.14: jg8/c4.f builds the message through kg8/b.a, which calls
	 * md8/f0.l -> getLastE2EEGroupSharedKey for a group without a local
	 * record, before TalkServiceClient.m0 sends it). A group without a key is
	 * remembered as plain until this client unwraps one of its keys. Unlike
	 * the app, no key is registered for it here (md8/f0.b), and this client
	 * has no Letter Sealing switch (md8/c.d). A room is not asked: how LINE
	 * answers this request for a room is unverified, and an unexpected answer
	 * would end every send to it.
	 */
	public async peerSendMode(
		to: string,
		signal?: AbortSignal,
	): Promise<PeerSendMode> {
		const record = await this.readPeerRecord(to);
		if (record) return record.supported ? "encrypt" : "plain";
		const toType = this.client.getToType(to);
		if (toType === LINETypes.enums.MIDType.USER) {
			try {
				await this.negotiatePeer(to, signal);
				return "encrypt";
			} catch (error) {
				if (
					error instanceof InternalError &&
					((error.type === "Not support E2EE" && error.message === to) ||
						error.data?.code === "E2EE_RETRY_PLAIN")
				) {
					return "plain";
				}
				throw error;
			}
		}
		if (
			toType === LINETypes.enums.MIDType.GROUP ||
			toType === LINETypes.enums.MIDType.ROOM
		) {
			const groupKey = await this.client.storage.get(`e2eeGroupKeys:${to}`);
			if (groupKey) return "encrypt";
			if (toType === LINETypes.enums.MIDType.ROOM) return "plain";
			try {
				const shared = await this.client.talk.getLastE2EEGroupSharedKey({
					keyVersion: 2,
					chatMid: to,
				}, signal);
				if (shared) return "encrypt";
				// No key and no NOT_FOUND is not an answer that allows plain.
				throw new InternalError(
					"E2EEGroupKey",
					"LINE answered the group key request without a key",
				);
			} catch (error) {
				// Only "this group has no key" allows plain; anything else,
				// a restriction included, ends the send unchanged.
				if (
					!(error instanceof InternalError &&
						error.data?.code === "NOT_FOUND")
				) {
					throw error;
				}
			}
			// A message received meanwhile may have unwrapped a key. That
			// unwrap stores the key, then drops a plain record; this side
			// writes the record, then looks for a key. In any order one of
			// the two sees the other, so a stale "no key" cannot stay. The
			// write ignores the signal so a cancel cannot skip the look.
			// A listed plain group never downgrades sealing evidence seen meanwhile.
			if (this.plainGroups.has(to) && this.sealingKnown(to)) return "encrypt";
			await this.rememberPeerE2EE(to, false);
			if (await this.client.storage.get(`e2eeGroupKeys:${to}`)) {
				await this.forgetPeerE2EE(to);
				signal?.throwIfAborted();
				return "encrypt";
			}
			signal?.throwIfAborted();
			return "plain";
		}
		return "plain";
	}

	public async getE2EELocalPublicKey(
		mid: string,
		keyId?: string | number | undefined,
		signal?: AbortSignal,
	): Promise<Buffer | GroupKey> {
		signal?.throwIfAborted();
		const toType = this.client.getToType(mid);

		if (toType === LINETypes.enums.MIDType.USER) {
			// Without a key id the caller wants the peer's current key, and
			// enil's media preflight relies on this asking LINE every time: a
			// plain media upload sends in the same request, so a stale cached
			// "unsupported" could never be corrected by the server.
			if (keyId === undefined) {
				return (await this.negotiatePeer(mid, signal)).key;
			}
			// Cache keys must include the mid: LINE key ids are small
			// per-account counters (each user's first key is typically 1 or 2),
			// so a keyId-only cache key collides across contacts and returns
			// one contact's public key for another — producing wrong ECDH
			// shared secrets and undecryptable messages.
			const key = (await abortable(
				() => this.client.storage.get(`e2eePublicKeys:${mid}:${keyId}`),
				signal,
			)) as string;
			signal?.throwIfAborted();
			if (key) return Buffer.from(key, "base64");
			const current = await this.negotiatePeer(mid, signal);
			if (current.keyId != keyId) {
				throw new InternalError(
					"No E2EEKey",
					`E2EE key id ${keyId} not found on ${mid}, key id should be ${current.keyId}`,
				);
			}
			return current.key;
		} else {
			// `keyId` is the groupKeyId taken from the message envelope; the
			// signature also allows the string form, so normalise it once.
			let requestedKeyId = keyId === undefined ? undefined : Number(keyId);
			if (
				requestedKeyId !== undefined &&
				!Number.isFinite(requestedKeyId)
			) {
				// A key id that is not a number names no generation, and
				// passing it on would put NaN on the wire; ask for the current
				// key instead, which is what happened before key ids were used
				// to pick the generation.
				this.e2eeLog("getE2EELocalPublicKeyInvalidGroupKeyId", mid);
				requestedKeyId = undefined;
			}
			// The envelope already establishes sealing, even on a cache hit.
			if (requestedKeyId !== undefined && /^[cr]/.test(mid)) {
				this.sealedRooms.add(mid);
			}
			const cached = await this.getCachedE2EEGroupKey(
				mid,
				requestedKeyId,
				signal,
			);
			signal?.throwIfAborted();
			if (cached) {
				return cached;
			}
			let e2eeGroupSharedKey: LINETypes.Pb1_U3 | undefined;
			if (requestedKeyId !== undefined) {
				// LINE rotates a group's shared key whenever the membership
				// changes, so a message must be decrypted with the generation
				// it was encrypted under. Asking for the last key here decrypts
				// every older message with the wrong key and the GCM tag check
				// fails ("unable to authenticate data") for the whole group.
				try {
					e2eeGroupSharedKey = await this.client.talk
						.getE2EEGroupSharedKey({
							keyVersion: 2,
							chatMid: mid,
							groupKeyId: requestedKeyId,
						}, signal);
				} catch (error) {
					if (
						error instanceof InternalError &&
						error.data.code == "NOT_FOUND"
					) {
						// The server no longer serves that generation; the last
						// key is still the best guess, as it was before.
						this.e2eeLog(
							"getE2EELocalPublicKeyGroupKeyIdNotFound",
							mid,
						);
					} else {
						throw error;
					}
				}
			}
			if (!e2eeGroupSharedKey) {
				// A lookup, including a history read, must never change the group's key.
				e2eeGroupSharedKey = await this.client.talk.getLastE2EEGroupSharedKey({
					keyVersion: 2,
					chatMid: mid,
				}, signal);
			}
			signal?.throwIfAborted();
			// Publish before unwrap or persistence can yield to a plain send.
			if (e2eeGroupSharedKey && /^[cr]/.test(mid)) this.sealedRooms.add(mid);
			return await this.unwrapE2EEGroupSharedKey(
				mid,
				e2eeGroupSharedKey,
				signal,
			);
		}
	}

	private async getCachedE2EEGroupKey(
		mid: string,
		keyId: number | undefined,
		signal?: AbortSignal,
	): Promise<GroupKey | undefined> { // Without a requested generation the caller wants whatever key is
		// current, and only the server knows that.
		if (keyId === undefined) {
			return undefined;
		}
		// `e2eeGroupKeys:${mid}` held a single key per group, so two
		// generations of a rotated key kept evicting each other and every
		// lookup went back to the server for the wrong one. The per-keyId slot
		// is the real cache; the unsuffixed one is read for storages written
		// by earlier versions.
		for (
			const cacheKey of [
				`e2eeGroupKeys:${mid}:${keyId}`,
				`e2eeGroupKeys:${mid}`,
			]
		) {
			const cached = (await abortable(
				() => this.client.storage.get(cacheKey),
				signal,
			)) as string;
			signal?.throwIfAborted();
			if (!cached) {
				continue;
			}
			const groupKey = JSON.parse(cached) as GroupKey;
			if (Number(groupKey.keyId) === keyId) {
				return groupKey;
			}
			this.e2eeLog("getE2EELocalPublicKeykeyIdMismatch", mid);
		}
		return undefined;
	}

	/** ECDH against the key creator's public key, then AES-256-CBC over the
	 *  wrapped shared key — the same for a keyed and for a last-key fetch. */
	private async unwrapE2EEGroupSharedKey(
		mid: string,
		e2eeGroupSharedKey: LINETypes.Pb1_U3,
		signal?: AbortSignal,
	): Promise<GroupKey> {
		signal?.throwIfAborted();
		const groupKeyId = e2eeGroupSharedKey.groupKeyId;
		const creator = e2eeGroupSharedKey.creator;
		const creatorKeyId = e2eeGroupSharedKey.creatorKeyId;
		const receiverKeyId = e2eeGroupSharedKey.receiverKeyId;
		const encryptedSharedKey = Buffer.from(
			e2eeGroupSharedKey.encryptedSharedKey,
		);
		const selfKeyEntry = await this.getE2EESelfKeyDataByKeyId(
			receiverKeyId,
			signal,
		);
		// The old code indexed the result directly; a missing entry crashed
		// with the same TypeError, which the non-null assertion preserves.
		const selfKey = Buffer.from(selfKeyEntry!.privKey, "base64");
		signal?.throwIfAborted();
		const creatorKey = await this.getE2EELocalPublicKey(
			creator,
			creatorKeyId,
			signal,
		);

		const aesKey = this.generateSharedSecret(
			selfKey,
			creatorKey as Buffer,
		);
		const aes_key = this.getSHA256Sum(Buffer.from(aesKey), "Key");
		const aes_iv = this.xor(
			this.getSHA256Sum(Buffer.from(aesKey), "IV"),
		);

		this.e2eeLog("getE2EELocalPublicKeyAESInfo", {
			aes_key,
			aes_iv,
			encryptedSharedKey,
		});
		const decipher = crypto.createDecipheriv(
			"aes-256-cbc",
			aes_key,
			aes_iv,
		);
		const plainText = Buffer.concat([
			decipher.update(encryptedSharedKey),
			decipher.final(),
		]);
		this.e2eeLog(
			"getE2EELocalPublicKeyDecryptedLength",
			plainText.length,
		);
		const decrypted = plainText.toString("base64");
		this.e2eeLog("getE2EELocalPublicKeyDecrypted", decrypted);
		const data: GroupKey = {
			privKey: decrypted,
			keyId: groupKeyId,
		};
		const key = JSON.stringify(data);
		await abortable(
			() =>
				this.client.storage.set(
					`e2eeGroupKeys:${mid}:${groupKeyId}`,
					key,
				),
			signal,
		);
		signal?.throwIfAborted();
		// Consumers that predate the per-keyId slot only know the unsuffixed
		// one, so keep it pointing at the key used most recently.
		try {
			await abortable(
				() => this.client.storage.set(`e2eeGroupKeys:${mid}`, key),
				signal,
			);
		} finally {
			// A key from LINE means the group takes encrypted messages, so a
			// record left by an earlier "no key" answer must not keep its sends
			// plain. This runs after the key is stored (peerSendMode relies on
			// that order) and also on a cancel, which can land the write anyway.
			// A send that LINE then answers with a plain code records it again.
			const record = await this.readPeerRecord(mid);
			if (record && !record.supported) await this.forgetPeerE2EE(mid);
		}
		signal?.throwIfAborted();
		return data;
	}
	/**
	 * {@link getE2EELocalPublicKey} resolves a *user* mid to the peer's raw
	 * E2EE public key bytes; `GroupKey` objects are only ever produced for
	 * group mids. The old any-typed code fed the union straight into the
	 * ECDH (which then failed GCM auth downstream); this check fails loudly
	 * at the same call site instead. No change on any reachable path.
	 */
	private async getUserE2EEPublicKey(
		mid: string,
		keyId: number | string | undefined,
		signal?: AbortSignal,
	): Promise<Buffer> {
		const key = await this.getE2EELocalPublicKey(mid, keyId, signal);
		if (key instanceof Buffer) return key;
		throw new InternalError(
			"NoE2EEKey",
			`expected a user E2EE public key for ${mid}, got a group key`,
		);
	}

	public async tryRegisterE2EEGroupKey(
		chatMid: string,
		signal?: AbortSignal,
	): Promise<LINETypes.Pb1_U3> {
		const e2eePublicKeys = await this.client.talk.getLastE2EEPublicKeys({
			chatMid,
		}, signal);
		signal?.throwIfAborted();
		const members: string[] = [];
		const keyIds: number[] = [];
		const encryptedSharedKeys: Buffer[] = [];
		const selfKeyId = e2eePublicKeys[this.client.profile!.mid].keyId;
		const selfKeyData = await this.getE2EESelfKeyDataByKeyId(selfKeyId, signal);
		signal?.throwIfAborted();
		if (!selfKeyData) {
			throw new InternalError(
				"NoE2EEKey",
				"E2EE Key has not been saved, try register `saveE2EESelfKeyDataByKeyId` or use E2EE Login",
			);
		}
		const selfKey = Buffer.from(selfKeyData.privKey, "base64");
		// Clamp the key like every key the LINE apps create. They run X25519
		// over all 256 bits of the scalar without clamping, so an unclamped key
		// gives them different message keys than linejs (#301).
		const private_key = clampX25519(crypto.randomBytes(32));
		for (const mid in e2eePublicKeys) {
			if (Object.prototype.hasOwnProperty.call(e2eePublicKeys, mid)) {
				const key = e2eePublicKeys[mid];
				members.push(mid);
				const { keyId, keyData } = key;
				keyIds.push(keyId);

				const aesKey = this.generateSharedSecret(
					selfKey,
					Buffer.from(keyData),
				);
				const aes_key = this.getSHA256Sum(Buffer.from(aesKey), "Key");
				const aes_iv = this.xor(
					this.getSHA256Sum(Buffer.from(aesKey), "IV"),
				);
				const cipher = crypto.createCipheriv(
					"aes-256-cbc",
					aes_key,
					aes_iv,
				);
				const encryptedSharedKey = Buffer.concat([
					cipher.update(private_key),
					cipher.final(),
				]);
				encryptedSharedKeys.push(encryptedSharedKey);
			}
		}
		return this.client.talk.registerE2EEGroupKey({
			keyVersion: 1,
			chatMid,
			keyIds,
			members,
			encryptedSharedKeys,
		}, signal);
	}
	public generateSharedSecret(
		privateKey: Buffer,
		publicKey: Buffer,
	): Uint8Array {
		this.e2eeLog("generateSharedSecretKeyInfo", {
			privateKey: privateKey.length,
			publicKey: publicKey.length,
		});
		return sharedKey(
			Uint8Array.from(privateKey),
			Uint8Array.from(publicKey),
		);
	}

	/**
	 * ECDH with a group private key, as the LINE apps compute it: over the raw
	 * scalar, without clamping. For a clamped key (every key the LINE apps
	 * create) this is plain X25519. Group keys created by linejs before #301
	 * were not clamped, and this makes them readable by the LINE apps again.
	 *
	 * Only group keys take this path. A linejs account key is used with the
	 * public key it registered, which was derived with clamping.
	 */
	public generateGroupSharedSecret(
		groupPrivateKey: Buffer,
		publicKey: Buffer,
	): Uint8Array {
		if (groupPrivateKey.length === 32 && !isClampedX25519(groupPrivateKey)) {
			return x25519Unclamped(groupPrivateKey, publicKey);
		}
		return this.generateSharedSecret(groupPrivateKey, publicKey);
	}

	/**
	 * Shared secrets to try when decrypting. Messages linejs itself sent under
	 * an unclamped group key before #301 used clamped X25519, so that one is
	 * tried second.
	 */
	#decryptionSecrets(
		privateKey: Buffer,
		publicKey: Buffer,
		isGroupKey: boolean,
	): Uint8Array[] {
		if (!isGroupKey) return [this.generateSharedSecret(privateKey, publicKey)];
		const secret = this.generateGroupSharedSecret(privateKey, publicKey);
		if (privateKey.length === 32 && !isClampedX25519(privateKey)) {
			return [secret, this.generateSharedSecret(privateKey, publicKey)];
		}
		return [secret];
	}

	public xor(buf: Buffer): Buffer {
		const bufLength = Math.floor(buf.length / 2);
		const buf2 = Buffer.alloc(bufLength);
		for (let i = 0; i < bufLength; i++) {
			buf2[i] = buf[i] ^ buf[bufLength + i];
		}
		return buf2;
	}

	public getSHA256Sum(...args: (string | Buffer)[]): Buffer {
		const hash = crypto.createHash("sha256");
		for (let arg of args) {
			if (typeof arg === "string") {
				arg = Buffer.from(arg);
			}
			hash.update(arg);
		}
		return hash.digest();
	}

	public encryptAESECB(aesKey: Buffer, plainData: Buffer): Buffer {
		const cipher = crypto.createCipheriv(
			"aes-256-ecb",
			aesKey,
			new Uint8Array(0),
		);
		cipher.setAutoPadding(false);
		return Buffer.concat([cipher.update(plainData), cipher.final()]);
	}

	public async decodeE2EEKeyV1(
		data: unknown,
		secret: Buffer,
	): Promise<E2EEKeyChainDecodeResult | undefined> {
		if (!isE2EEKeyChainPayload(data)) {
			return undefined;
		}
		const encryptedKeyChain = keyChainBytes(data.encryptedKeyChain);
		const keyId = data.keyId;
		const publicKey = keyChainBytes(data.publicKey);
		const e2eeVersion = data.e2eeVersion;
		const keys = this.decryptKeyChainEntries(
			publicKey,
			secret,
			encryptedKeyChain,
		);
		const selected = keys.find((key) => String(key.keyId) === String(keyId));
		if (!selected) {
			throw new InternalError(
				"NoE2EEKey",
				"Requested keyId is absent from the login keychain",
			);
		}
		const { privKey, pubKey } = selected;
		// Server verification is deferred until the login token is installed.
		this.loginKey = { keyId, privKey };
		// Keep historical generations under their own IDs, never the selected ID.
		for (const key of keys) {
			await this.client.storage.set(
				"e2eeKeys:" + key.keyId,
				JSON.stringify({
					keyId: key.keyId,
					privKey: key.privKey.toString("base64"),
					pubKey: key.pubKey.toString("base64"),
					e2eeVersion,
				}),
			);
		}
		return {
			keyId,
			privKey,
			pubKey,
			e2eeVersion,
		};
	}
	public decryptKeyChain(
		publicKey: Buffer,
		privateKey: Buffer,
		encryptedKeyChain: Buffer,
		keyId?: number | string,
	): Buffer[] {
		const keys = this.decryptKeyChainEntries(
			publicKey,
			privateKey,
			encryptedKeyChain,
		);
		const selected = keyId === undefined
			? (keys.length === 1 ? keys[0] : undefined)
			: keys.find((key) => String(key.keyId) === String(keyId));
		if (!selected) {
			throw new InternalError(
				"NoE2EEKey",
				"A matching keyId is required for the login keychain",
			);
		}
		return [selected.privKey, selected.pubKey];
	}

	private decryptKeyChainEntries(
		publicKey: Buffer,
		privateKey: Buffer,
		encryptedKeyChain: Buffer,
	): Array<{ keyId: number; privKey: Buffer; pubKey: Buffer }> {
		const sharedSecret = this.generateSharedSecret(privateKey, publicKey);
		const aesKey = this.getSHA256Sum(Buffer.from(sharedSecret), "Key");
		const aesIv = this.xor(
			this.getSHA256Sum(Buffer.from(sharedSecret), "IV"),
		);
		const decipher = crypto.createDecipheriv("aes-256-cbc", aesKey, aesIv);
		decipher.setAutoPadding(false);
		const keychainData = Buffer.concat([
			decipher.update(encryptedKeyChain),
			decipher.final(),
		]);
		const entries = this.client.thrift.readThriftStruct(keychainData)[1];
		if (!Array.isArray(entries) || entries.length === 0) {
			throw new InternalError(
				"NoE2EEKey",
				"Login keychain is empty or malformed",
			);
		}
		const seen = new Set<number>();
		return entries.map((entry) => {
			const keyId = entry[2];
			if (!Number.isInteger(keyId) || seen.has(keyId)) {
				throw new InternalError(
					"NoE2EEKey",
					"Login keychain contains an invalid or duplicate keyId",
				);
			}
			seen.add(keyId);
			const pubKey = Buffer.from(entry[4]);
			const privKey = Buffer.from(entry[5]);
			if (
				privKey.length !== 32 || pubKey.length !== 32 ||
				!this.verifyE2EEKeyPair(privKey, pubKey)
			) {
				throw new InternalError(
					"NoE2EEKey",
					"Login keychain contains an invalid key pair",
				);
			}
			return { keyId, privKey, pubKey };
		});
	}

	public encryptDeviceSecret(
		publicKey: Buffer,
		privateKey: Buffer,
		encryptedKeyChain: Buffer,
	): Buffer {
		const sharedSecret = this.generateSharedSecret(privateKey, publicKey);
		const aesKey = this.getSHA256Sum(Buffer.from(sharedSecret), "Key");
		encryptedKeyChain = this.xor(this.getSHA256Sum(encryptedKeyChain));
		const cipher = crypto.createCipheriv(
			"aes-256-ecb",
			aesKey,
			new Uint8Array(0),
		);
		cipher.setAutoPadding(false);
		const keychainData = Buffer.concat([
			cipher.update(encryptedKeyChain),
			cipher.final(),
		]);
		return keychainData;
	}

	public generateAAD(
		a: string,
		b: string,
		c: number,
		d: number,
		e = 2,
		f = 0,
	): Buffer {
		let aad = Buffer.alloc(0);
		aad = Buffer.concat([aad, Buffer.from(a)]);
		aad = Buffer.concat([aad, Buffer.from(b)]);
		aad = Buffer.concat([aad, this.getIntBytes(c)]);
		aad = Buffer.concat([aad, this.getIntBytes(d)]);
		aad = Buffer.concat([aad, this.getIntBytes(e)]);
		aad = Buffer.concat([aad, this.getIntBytes(f)]);
		return aad;
	}
	public getIntBytes(i: number): Uint8Array {
		const j = 4;
		let res: Uint8Array;

		if (j ** 2 === 16) {
			const buffer = new ArrayBuffer(4);
			const view = new DataView(buffer);
			view.setInt32(0, i);
			res = new Uint8Array(buffer);
		} else {
			const buffer = new ArrayBuffer(8);
			const view = new DataView(buffer);
			view.setBigInt64(0, BigInt(i));
			res = new Uint8Array(buffer);
		}
		return res;
	}

	public async encryptE2EEMessage(
		to: string,
		data: string | Location | Record<string, unknown>,
		contentType: LINETypes.ContentType = 0,
		specVersion = 2,
	): Promise<Buffer[]> {
		contentType = ContentType(contentType) ?? 0;
		const _from = this.client.profile?.mid as string;
		const selfKeyData = await this.getE2EESelfKeyData(_from);

		if (
			to.length === 0 ||
			![0, 1, 2].includes(this.client.getToType(to) ?? -1)
		) {
			throw new InternalError("Invalid mid", to);
		}

		const senderKeyId = selfKeyData.keyId;
		let receiverKeyId, keyData;

		if (this.client.getToType(to) === LINETypes.enums.MIDType.USER) {
			const privateKey = Buffer.from(selfKeyData.privKey, "base64");
			const receiver = await this.peerPublicKey(to);
			specVersion = receiver.specVersion;
			receiverKeyId = receiver.keyId;
			keyData = this.generateSharedSecret(privateKey, receiver.key);
		} else {
			const groupK = await this.groupSendKey(to);
			const privK = Buffer.from(groupK.privKey, "base64");
			const pubK = Buffer.from(selfKeyData.pubKey, "base64");
			receiverKeyId = groupK.keyId;
			keyData = this.generateGroupSharedSecret(privK, pubK);
		}
		if (
			contentType === LINETypes.enums.ContentType.LOCATION &&
			typeof data === "object"
		) {
			return this.encryptE2EELocationMessage(
				senderKeyId,
				receiverKeyId,
				Buffer.from(keyData),
				specVersion,
				data as Location,
				to,
				_from,
			);
		} else if (typeof data === "string" || data instanceof Buffer) {
			return this.encryptE2EETextMessage(
				senderKeyId,
				receiverKeyId,
				Buffer.from(keyData),
				specVersion,
				data,
				to,
				_from,
			);
		} else {
			return this.encryptE2EEMessageByData(
				senderKeyId,
				receiverKeyId,
				Buffer.from(keyData),
				specVersion,
				data,
				to,
				_from,
				contentType,
			);
		}
	}

	public encryptE2EETextMessage(
		senderKeyId: number,
		receiverKeyId: number,
		keyData: Buffer,
		specVersion: number,
		text: string | Buffer,
		to: string,
		_from: string,
	): Buffer[] {
		const salt = crypto.randomBytes(16);
		const gcmKey = this.getSHA256Sum(keyData, salt, Buffer.from("Key"));
		const aad = this.generateAAD(
			to,
			_from,
			senderKeyId,
			receiverKeyId,
			specVersion,
			0,
		);
		const sign = crypto.randomBytes(12);
		const data = Buffer.from(JSON.stringify({ text: text.toString() }));
		const encData = this.encryptE2EEMessageV2(data, gcmKey, sign, aad);

		const bSenderKeyId = Buffer.from(this.getIntBytes(senderKeyId));
		const bReceiverKeyId = Buffer.from(this.getIntBytes(receiverKeyId));

		this.e2eeLog(
			"encryptE2EETextMessageSenderKeyId",
			`${senderKeyId} (${bSenderKeyId.toString("hex")})`,
		);
		this.e2eeLog(
			"encryptE2EETextMessageReceiverKeyId",
			`${receiverKeyId} (${bReceiverKeyId.toString("hex")})`,
		);

		return [salt, encData, sign, bSenderKeyId, bReceiverKeyId];
	}

	public encryptE2EEMessageByData(
		senderKeyId: number,
		receiverKeyId: number,
		keyData: Buffer,
		specVersion: number,
		rawdata: Location | Record<string, unknown>,
		to: string,
		_from: string,
		contentType: number,
	): Buffer[] {
		const salt = crypto.randomBytes(16);
		const gcmKey = this.getSHA256Sum(keyData, salt, Buffer.from("Key"));
		const aad = this.generateAAD(
			to,
			_from,
			senderKeyId,
			receiverKeyId,
			specVersion,
			contentType,
		);
		const sign = crypto.randomBytes(12);
		const data = Buffer.from(JSON.stringify(rawdata));
		const encData = this.encryptE2EEMessageV2(data, gcmKey, sign, aad);

		const bSenderKeyId = Buffer.from(this.getIntBytes(senderKeyId));
		const bReceiverKeyId = Buffer.from(this.getIntBytes(receiverKeyId));

		this.e2eeLog(
			"encryptE2EEDataMessageSenderKeyId",
			`${senderKeyId} (${bSenderKeyId.toString("hex")})`,
		);
		this.e2eeLog(
			"encryptE2EEDataMessageReceiverKeyId",
			`${receiverKeyId} (${bReceiverKeyId.toString("hex")})`,
		);

		return [salt, encData, sign, bSenderKeyId, bReceiverKeyId];
	}

	public encryptE2EELocationMessage(
		senderKeyId: number,
		receiverKeyId: number,
		keyData: Buffer,
		specVersion: number,
		location: Location,
		to: string,
		_from: string,
	): Buffer[] {
		const salt = crypto.randomBytes(16);
		const gcmKey = this.getSHA256Sum(keyData, salt, Buffer.from("Key"));
		const aad = this.generateAAD(
			to,
			_from,
			senderKeyId,
			receiverKeyId,
			specVersion,
			15,
		);
		const sign = crypto.randomBytes(12);
		const data = Buffer.from(JSON.stringify({ location: location }));
		const encData = this.encryptE2EEMessageV2(data, gcmKey, sign, aad);

		const bSenderKeyId = Buffer.from(this.getIntBytes(senderKeyId));
		const bReceiverKeyId = Buffer.from(this.getIntBytes(receiverKeyId));

		this.e2eeLog(
			"encryptE2EELocationMessageSenderKeyId",
			`${senderKeyId} (${bSenderKeyId.toString("hex")})`,
		);
		this.e2eeLog(
			"encryptE2EELocationMessageReceiverKeyId",
			`${receiverKeyId} (${bReceiverKeyId.toString("hex")})`,
		);

		return [salt, encData, sign, bSenderKeyId, bReceiverKeyId];
	}

	public encryptE2EEMessageV2(
		data: Buffer,
		gcmKey: Buffer,
		nonce: Buffer,
		aad: Buffer,
	): Buffer {
		this.e2eeLog("createCipheriv", { data, gcmKey, nonce, aad });
		const cipher = crypto.createCipheriv("aes-256-gcm", gcmKey, nonce);
		cipher.setAAD(aad);
		const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
		const tag = cipher.getAuthTag();
		return Buffer.concat([encrypted, tag]);
	}

	// Even a failed or delayed self-key lookup must not leave a room plain.
	private noteEnvelope(message: Message): void {
		if (/^[cr]/.test(message.to ?? "") && message.chunks?.length) {
			this.sealedRooms.add(message.to);
		}
	}

	// A listed plain group that shows a sealed envelope must stay strict after
	// a restart too, even when its key cannot be unwrapped. Best effort: the
	// in-memory latch above already holds for this client.
	private async persistEnvelope(message: Message): Promise<void> {
		const to = message.to;
		if (
			!to || !this.plainGroups.has(to) || !message.chunks?.length ||
			(await this.readPeerRecord(to).catch(() => undefined))?.supported
		) return;
		await this.rememberPeerE2EE(to, true).catch(() => {});
	}

	public async decryptE2EEMessage(messageObj: Message): Promise<Message> {
		this.noteEnvelope(messageObj);
		await this.persistEnvelope(messageObj);
		if (
			(messageObj.contentType === "NONE" ||
				messageObj.contentType === LINETypes.enums.ContentType.NONE) &&
			messageObj.chunks
		) {
			const [text, meta] = await this.decryptE2EETextMessage(messageObj);
			messageObj.text = text;
			messageObj.contentMetadata = {
				...messageObj.contentMetadata,
				...meta,
			};
		} else if (
			(messageObj.contentType === "LOCATION" ||
				messageObj.contentType ===
					LINETypes.enums.ContentType.LOCATION) &&
			messageObj.chunks
		) {
			// Decrypting may find no location payload; keep whatever the
			// message already carried in that case (it starts unset), which
			// is exactly what the old `location || undefined` assignment did.
			messageObj.location = (await this.decryptE2EELocationMessage(
				messageObj,
			)) ?? messageObj.location;
		}

		return messageObj;
	}

	public async decryptE2EETextMessage(
		messageObj: Message,
		isSelf = false,
	): Promise<[string, Record<string, string>]> {
		this.noteEnvelope(messageObj);
		await this.persistEnvelope(messageObj);
		const _from = messageObj.from;
		const to = messageObj.to;
		if (_from === this.client.profile?.mid) {
			isSelf = true;
		}
		const toType = messageObj.toType;
		const metadata = messageObj.contentMetadata;
		const specVersion = metadata.e2eeVersion || "2";
		const contentType = messageObj.contentType;
		const chunks = messageObj.chunks.map((chunk) =>
			typeof chunk === "string" ? Buffer.from(chunk, "utf-8") : chunk
		);
		const senderKeyId = byte2int(chunks[3]);
		const receiverKeyId = byte2int(chunks[4]);
		this.e2eeLog("decryptE2EETextMessageSenderKeyId", senderKeyId);
		this.e2eeLog("decryptE2EETextMessageReceiverKeyId", receiverKeyId);

		let privK: Buffer;
		let pubK: Buffer;
		let selfPubKey: Buffer | undefined;

		if (toType === LINETypes.enums.MIDType.USER || toType === "USER") {
			// #88: pin self-key by id from envelope.
			const selfKeyId = isSelf ? senderKeyId : receiverKeyId;
			let selfKey = await this.getE2EESelfKeyDataByKeyId(selfKeyId);
			if (!selfKey) {
				selfKey = await this.getE2EESelfKeyData(this.client.profile!.mid);
			}
			privK = Buffer.from(selfKey.privKey, "base64");
			selfPubKey = Buffer.from(selfKey.pubKey, "base64");
			pubK = await this.getUserE2EEPublicKey(
				isSelf ? to : _from,
				isSelf ? receiverKeyId : senderKeyId,
			);
		} else {
			const selfKey = await this.getE2EESelfKeyData(this.client.profile!.mid);
			selfPubKey = Buffer.from(selfKey.pubKey, "base64");
			const groupK = await this.getE2EELocalPublicKey(
				to,
				receiverKeyId,
			) as GroupKey;
			privK = Buffer.from(groupK.privKey, "base64");
			pubK = selfPubKey;
			if (_from !== this.client.profile?.mid) {
				pubK = await this.getUserE2EEPublicKey(_from, senderKeyId);
			}
		}

		const isGroupKey =
			!(toType === LINETypes.enums.MIDType.USER || toType === "USER");
		let decrypted;
		if (specVersion === "2") {
			decrypted = this.decryptE2EEMessageV2(
				to,
				_from,
				chunks,
				privK,
				pubK,
				parseInt(specVersion),
				contentType as number,
				isGroupKey,
				Number(messageObj.createdTime),
			);
		} else {
			decrypted = this.decryptE2EEMessageV1(chunks, privK, pubK, isGroupKey);
		}
		const text: string = typeof decrypted.text === "string"
			? decrypted.text
			: "";
		const meta: Record<string, string> = {};
		for (const key in decrypted) {
			if (key === "text") {
				continue;
			}
			if (Object.prototype.hasOwnProperty.call(decrypted, key)) {
				const val = decrypted[key];
				if (typeof val === "string") {
					meta[key] = val;
				} else {
					meta[key] = JSON.stringify(val);
				}
			}
		}
		return [text, meta];
	}
	public async decryptE2EELocationMessage(
		messageObj: Message,
		isSelf = false,
	): Promise<Location | undefined> {
		this.noteEnvelope(messageObj);
		await this.persistEnvelope(messageObj);
		const _from = messageObj.from;
		if (_from === this.client.profile?.mid) {
			isSelf = true;
		}
		const to = messageObj.to;
		const toType = messageObj.toType;
		const metadata = messageObj.contentMetadata;
		const specVersion = metadata.e2eeVersion || "2";
		// Incoming messages carry the enum *name* (e.g. "LOCATION") because
		// rename_thrift maps numeric enums back to strings. The AAD needs the
		// numeric value (LOCATION = 15) — passing the string through produced
		// NaN → 0 in getIntBytes, so decryption always failed GCM auth.
		const contentType = typeof messageObj.contentType === "string"
			? LINETypes.enums.ContentType[messageObj.contentType]
			: messageObj.contentType;
		const chunks = messageObj.chunks.map((chunk) =>
			typeof chunk === "string" ? Buffer.from(chunk, "utf-8") : chunk
		);

		const senderKeyId = byte2int(chunks[3]);
		const receiverKeyId = byte2int(chunks[4]);
		this.e2eeLog("decryptE2EELocationMessageSenderKeyId", senderKeyId);
		this.e2eeLog("decryptE2EELocationMessageReceiverKeyId", receiverKeyId);

		let privK: Buffer;
		let pubK: Buffer;

		if (toType === LINETypes.enums.MIDType.USER || toType === "USER") {
			// #88: pin self-key by id from envelope.
			const selfKeyId = isSelf ? senderKeyId : receiverKeyId;
			let selfKey = await this.getE2EESelfKeyDataByKeyId(selfKeyId);
			if (!selfKey) {
				selfKey = await this.getE2EESelfKeyData(
					this.client.profile!.mid as string,
				);
			}
			privK = Buffer.from(selfKey.privKey, "base64");
			pubK = await this.getUserE2EEPublicKey(
				isSelf ? to : _from,
				isSelf ? receiverKeyId : senderKeyId,
			);
		} else {
			const selfKey = await this.getE2EESelfKeyData(
				this.client.profile?.mid as string,
			);
			const groupK = await this.getE2EELocalPublicKey(
				to,
				receiverKeyId,
			) as GroupKey;
			privK = Buffer.from(groupK.privKey, "base64");
			pubK = Buffer.from(selfKey.pubKey, "base64");
			if (_from !== this.client.profile?.mid) {
				pubK = await this.getUserE2EEPublicKey(_from, senderKeyId);
			}
		}

		const isGroupKey =
			!(toType === LINETypes.enums.MIDType.USER || toType === "USER");
		let decrypted;
		if (specVersion === "2") {
			decrypted = this.decryptE2EEMessageV2(
				to,
				_from,
				chunks,
				privK,
				pubK,
				parseInt(specVersion),
				contentType as number,
				isGroupKey,
				Number(messageObj.createdTime),
			);
		} else {
			decrypted = this.decryptE2EEMessageV1(chunks, privK, pubK, isGroupKey);
		}

		// Old behavior: `decrypted.location || undefined` — a location
		// payload is a JSON object; anything non-object counts as absent.
		const location: unknown = decrypted.location;
		return isLocationValue(location) ? location : undefined;
	}
	public async decryptE2EEDataMessage(
		messageObj: Message,
		isSelf = false,
		signal?: AbortSignal,
	): Promise<Record<string, unknown>> {
		signal?.throwIfAborted();
		this.noteEnvelope(messageObj);
		await this.persistEnvelope(messageObj);
		const _from = messageObj.from;
		const to = messageObj.to;
		if (_from === this.client.profile?.mid) {
			isSelf = true;
		}
		const toType = messageObj.toType;
		const metadata = messageObj.contentMetadata;
		const specVersion = metadata.e2eeVersion || "2";
		const contentType = typeof messageObj.contentType === "string"
			? LINETypes.enums.ContentType[messageObj.contentType]
			: messageObj.contentType;
		const chunks = messageObj.chunks.map((chunk) =>
			typeof chunk === "string" ? Buffer.from(chunk, "utf-8") : chunk
		);

		const senderKeyId = byte2int(chunks[3]);
		const receiverKeyId = byte2int(chunks[4]);

		let privK: Buffer;
		let pubK: Buffer;

		if (toType === LINETypes.enums.MIDType.USER || toType === "USER") {
			// #88: pin self-key by id from envelope.
			const selfKeyId = isSelf ? senderKeyId : receiverKeyId;
			let selfKey = await this.getE2EESelfKeyDataByKeyId(
				selfKeyId,
				signal,
			);
			if (!selfKey) {
				selfKey = await this.getE2EESelfKeyData(
					this.client.profile?.mid as string,
					signal,
				);
			}
			signal?.throwIfAborted();
			privK = Buffer.from(selfKey.privKey, "base64");
			pubK = await this.getUserE2EEPublicKey(
				isSelf ? to : _from,
				isSelf ? receiverKeyId : senderKeyId,
				signal,
			);
		} else {
			const selfKey = await this.getE2EESelfKeyData(
				this.client.profile?.mid as string,
				signal,
			);
			signal?.throwIfAborted();
			privK = Buffer.from(selfKey.privKey, "base64");
			const groupK = await this.getE2EELocalPublicKey(
				to,
				receiverKeyId,
				signal,
			) as GroupKey;
			privK = Buffer.from(groupK.privKey, "base64");
			pubK = Buffer.from(selfKey.pubKey, "base64");
			if (_from !== this.client.profile?.mid) {
				pubK = await this.getUserE2EEPublicKey(
					_from,
					senderKeyId,
					signal,
				);
			}
		}
		signal?.throwIfAborted();

		const isGroupKey =
			!(toType === LINETypes.enums.MIDType.USER || toType === "USER");
		let decrypted;
		if (specVersion === "2") {
			decrypted = this.decryptE2EEMessageV2(
				to,
				_from,
				chunks,
				privK,
				pubK,
				parseInt(specVersion),
				contentType as number,
				isGroupKey,
				Number(messageObj.createdTime),
			);
		} else {
			decrypted = this.decryptE2EEMessageV1(chunks, privK, pubK, isGroupKey);
		}

		return decrypted || {};
	}

	public decryptE2EEMessageV1(
		chunks: Buffer[],
		privK: Buffer,
		pubK: Buffer,
		/** True when `privK` is a group shared key. */
		isGroupKey = false,
	): Record<string, unknown> {
		this.e2eeLog("decryptE2EEMessageV1_arg", {
			chunks,
			privK,
			pubK,
		});
		const salt = chunks[0];
		const message = chunks[1];
		const _sign = chunks[2];
		const [aesKey, ...fallbacks] = this.#decryptionSecrets(
			privK,
			pubK,
			isGroupKey,
		);
		if (fallbacks.length) {
			try {
				return this.#decryptV1WithSecret(salt, message, aesKey);
			} catch (error) {
				this.e2eeLog("decryptE2EEMessageV1UnclampedFailed", String(error));
				return this.#decryptV1WithSecret(salt, message, fallbacks[0]);
			}
		}
		return this.#decryptV1WithSecret(salt, message, aesKey);
	}

	#decryptV1WithSecret(
		salt: Buffer,
		message: Buffer,
		aesKey: Uint8Array,
	): Record<string, unknown> {
		const aes_key = this.getSHA256Sum(Buffer.from(aesKey), salt, "Key");
		const aes_iv = this.xor(
			this.getSHA256Sum(Buffer.from(aesKey), salt, "IV"),
		);
		this.e2eeLog("decryptE2EEMessageV1", {
			aes_key,
			aes_iv,
			message,
		});

		let decrypted: Buffer | undefined;

		// 最初の試行
		try {
			const decipher = crypto.createDecipheriv(
				"aes-256-cbc",
				aes_key,
				aes_iv,
			);
			decrypted = Buffer.concat([
				decipher.update(message),
				decipher.final(),
			]);
		} catch (_error) {
			// エラー時は新しい decipher オブジェクトを作成
			const decipher2 = crypto.createDecipheriv(
				"aes-256-cbc",
				aes_key,
				aes_iv,
			);
			decipher2.setAutoPadding(false);
			decrypted = Buffer.concat([
				decipher2.update(message),
				decipher2.final(),
			]);
		}

		this.e2eeLog(
			"decryptE2EEMessageV1DecryptedMessage",
			decrypted.toString("utf-8"),
		);
		return JSON.parse(decrypted.toString("utf-8"));
	}

	public decryptE2EEMessageV2(
		to: string,
		_from: string,
		chunks: Buffer[],
		privK: Buffer,
		pubK: Buffer,
		specVersion = 2,
		contentType = 0,
		/** True when `privK` is a group shared key. */
		isGroupKey = false,
		createdTime?: number,
	): Record<string, unknown> {
		const salt = chunks[0];
		const message = chunks[1];
		const sign = chunks[2];
		const senderKeyId = byte2int(chunks[3]);
		const receiverKeyId = byte2int(chunks[4]);
		const aad = this.generateAAD(
			to,
			_from,
			senderKeyId,
			receiverKeyId,
			specVersion,
			contentType,
		);

		const [aesKey, ...fallbacks] = this.#decryptionSecrets(
			privK,
			pubK,
			isGroupKey,
		);
		let result: Record<string, unknown>;
		let mode = 1;
		try {
			result = this.#decryptV2WithSecret(salt, message, sign, aad, aesKey);
		} catch (error) {
			if (!fallbacks.length) throw error;
			result = this.#decryptV2WithSecret(
				salt,
				message,
				sign,
				aad,
				fallbacks[0],
			);
			mode = 2;
		}
		// Count only authenticated reads. A failed tag is not evidence of a mode.
		if (isGroupKey && createdTime !== undefined && /^[cr]/.test(to)) {
			this.observeGroup(
				to,
				receiverKeyId,
				createdTime,
				fallbacks.length > 0,
				mode,
			);
		}
		return result;
	}

	#decryptV2WithSecret(
		salt: Buffer,
		message: Buffer,
		sign: Buffer,
		aad: Buffer,
		aesKey: Uint8Array,
	): Record<string, unknown> {
		const ciphertext = message.subarray(0, -16);
		const tag = message.subarray(-16);
		const gcmKey = this.getSHA256Sum(Buffer.from(aesKey), salt, "Key");

		let decrypted;

		this.e2eeLog("decryptE2EEMessageV2Info", {
			iv: sign.length,
			key: gcmKey.length,
			tag: tag.length,
			aad: aad.length,
			encrypted: ciphertext.length,
		});

		// 最初の試行
		try {
			const decipher = crypto.createDecipheriv(
				"aes-256-gcm",
				gcmKey,
				sign,
			);
			decipher.setAuthTag(tag);
			decipher.setAAD(aad);
			decrypted = Buffer.concat([
				decipher.update(ciphertext),
				decipher.final(),
			]);
		} catch (error) {
			if (error instanceof Error) {
				this.e2eeLog(
					"decryptE2EEMessageV2DecryptionFailed",
					error.message,
				);
			}
			// エラー時は新しい decipher オブジェクトを作成
			try {
				const decipher2 = crypto.createDecipheriv(
					"aes-256-gcm",
					gcmKey,
					sign,
				);
				decipher2.setAuthTag(tag);
				decipher2.setAAD(aad);
				decipher2.setAutoPadding(false);
				decrypted = Buffer.concat([
					decipher2.update(ciphertext),
					decipher2.final(),
				]);
			} catch (retryError) {
				if (retryError instanceof Error) {
					this.e2eeLog(
						"decryptE2EEMessageV2DecryptionFailed",
						retryError.message,
					);
				}
				throw retryError;
			}
		}

		this.e2eeLog("decryptE2EEMessageV2DecryptedMessage", decrypted);
		return JSON.parse(decrypted.toString());
	}

	private e2eeLog(type: string, message: unknown) {
		this.client.log("e2ee", { type, message });
	}

	public createSqrSecret(
		base64Only: boolean = false,
	): [Uint8Array, string] {
		const { secretKey, publicKey } = nacl.box.keyPair();
		const secret = encodeURIComponent(
			Buffer.from(publicKey).toString("base64"),
		);
		const version = 1;

		if (base64Only) {
			return [
				Buffer.from(secretKey),
				Buffer.from(publicKey).toString("base64"),
			];
		}
		return [
			Buffer.from(secretKey),
			`?secret=${secret}&e2eeVersion=${version}`,
		];
	}

	public async registerE2EEKeyPair(): Promise<
		| { keyId: number; privKey: Buffer; pubKey: Buffer; e2eeVersion: number }
		| undefined
	> {
		const keyPair = nacl.box.keyPair();
		const privKey = Buffer.from(keyPair.secretKey);
		const pubKey = Buffer.from(keyPair.publicKey);
		try {
			const registered = await this.client.talk.registerE2EEPublicKey({
				publicKey: {
					version: 1,
					keyId: 0,
					keyData: pubKey,
					createdTime: 0,
				},
			});
			const keyId = registered.keyId;
			const keyData = {
				keyId,
				privKey: privKey.toString("base64"),
				pubKey: pubKey.toString("base64"),
				e2eeVersion: 1,
			};
			await this.client.storage.set(
				"e2eeKeys:" + keyId,
				JSON.stringify(keyData),
			);
			await this.saveE2EESelfKeyData(keyData);
			this.e2eeLog("registerE2EEKeyPairSuccess", { keyId });
			return { keyId, privKey, pubKey, e2eeVersion: 1 };
		} catch (e) {
			this.e2eeLog("registerE2EEKeyPairFailed", e);
			return undefined;
		}
	}

	// for e2ee next

	_encryptAESCTR(aesKey: Buffer, nonce: Buffer, data: Buffer): Buffer {
		// deno not support ctr !
		const cipher = crypto.createCipheriv("aes-256-ctr", aesKey, nonce);
		const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
		return encrypted;
	}

	async __encryptAESCTR(
		aesKey: Buffer,
		nonce: Buffer,
		data: Buffer,
	): Promise<Buffer> {
		const aesKeyArrayBuffer = aesKey.buffer.slice(
			aesKey.byteOffset,
			aesKey.byteOffset + aesKey.byteLength,
		);
		const dataArrayBuffer = data.buffer.slice(
			data.byteOffset,
			data.byteOffset + data.byteLength,
		);

		return Buffer.from(
			await globalThis.crypto.subtle.encrypt(
				{
					name: "AES-CTR",
					// @ts-expect-error: will fix cuz typescript version change
					counter: nonce,
					length: 32,
				},
				await globalThis.crypto.subtle.importKey(
					"raw",
					new Uint8Array(aesKeyArrayBuffer as ArrayBuffer),
					"AES-CTR",
					false,
					["encrypt"],
				),
				new Uint8Array(dataArrayBuffer as ArrayBuffer),
			),
		);
	}

	___encryptAESCTR(aesKey: Buffer, nonce: Buffer, data: Buffer): Buffer {
		// Convert Buffer to WordArray
		const key = CryptoJS.lib.WordArray.create(aesKey);
		const iv = CryptoJS.lib.WordArray.create(nonce);
		const plaintext = CryptoJS.lib.WordArray.create(data);

		// Encrypt using AES-CTR
		const encrypted = CryptoJS.AES.encrypt(plaintext, key, {
			iv: iv,
			mode: CryptoJS.mode.CTR,
			padding: CryptoJS.pad.NoPadding, // No padding for AES-CTR
		});

		// Convert WordArray ciphertext back to Buffer
		const ciphertext = Buffer.from(
			encrypted.ciphertext.toString(CryptoJS.enc.Hex),
			"hex",
		);

		return ciphertext;
	}

	_decryptAESCTR(aesKey: Buffer, nonce: Buffer, data: Buffer): Buffer {
		const decipher = crypto.createDecipheriv("aes-256-ctr", aesKey, nonce);
		const decrypted = Buffer.concat([
			decipher.update(data),
			decipher.final(),
		]);
		return decrypted;
	}

	async ___decryptAESCTR(
		aesKey: Buffer,
		nonce: Buffer,
		data: Buffer,
	): Promise<Buffer> {
		return Buffer.from(
			await globalThis.crypto.subtle.decrypt(
				{
					name: "AES-CTR",
					// @ts-expect-error: will fix cuz typescript version change
					counter: nonce,
					length: 32,
				},
				// @ts-expect-error: will fix cuz typescript version change
				await globalThis.crypto.subtle.importKey(
					"raw",
					aesKey,
					"AES-CTR",
					false,
					["decrypt"],
				),
				data,
			),
		);
	}

	__decryptAESCTR(aesKey: Buffer, nonce: Buffer, data: Buffer): Buffer {
		const keyWordArray = CryptoJS.lib.WordArray.create(aesKey);
		const nonceWordArray = CryptoJS.lib.WordArray.create(nonce);

		const encryptedData = CryptoJS.lib.WordArray.create(data);

		const decrypted = CryptoJS.AES.decrypt(
			{
				ciphertext: encryptedData,
			},
			keyWordArray,
			{
				mode: CryptoJS.mode.CTR,
				iv: nonceWordArray,
				padding: CryptoJS.pad.NoPadding, // No padding
			},
		);

		return Buffer.from(decrypted.toString(CryptoJS.enc.Hex), "hex");
	}

	signData(data: Buffer, key: Buffer): Buffer {
		const hmac = crypto.createHmac("sha256", key);
		hmac.update(data);
		return hmac.digest();
	}

	async deriveKeyMaterial(
		keyMaterial: Buffer,
	): Promise<{ encKey: Buffer; macKey: Buffer; nonce: Buffer }> {
		const derived = await new Promise<Buffer>((resolve, reject) => {
			// ???
			crypto.hkdf(
				"sha256",
				keyMaterial,
				new Uint8Array(0),
				"FileEncryption",
				76,
				(err, derivedKey) => {
					if (err) {
						reject(err);
					}
					resolve(Buffer.from(derivedKey));
				},
			);
		});
		return {
			encKey: derived.slice(0, 32),
			macKey: derived.slice(32, 64),
			// ???
			nonce: Buffer.concat([derived.slice(64, 76), new Uint8Array(4)]),
		};
	}

	async encryptByKeyMaterial(
		rawData: Buffer,
		keyMaterial?: Buffer,
		options: {
			/**
			 * Tag the ciphertext the way LINE tags videos: an HMAC over the
			 * SHA-256 of each 128 KiB chunk instead of over the ciphertext.
			 */
			chunked?: boolean;
		} = {},
	): Promise<{ keyMaterial: string; encryptedData: Buffer }> {
		// Encrypt file for E2EE Next
		if (!keyMaterial) {
			keyMaterial = crypto.randomBytes(32);
		}
		const keys = await this.deriveKeyMaterial(keyMaterial);
		const encData = await this.__encryptAESCTR(
			keys.encKey,
			keys.nonce,
			rawData,
		);
		const sign = this.signData(
			options.chunked ? chunkDigests(encData) : encData,
			keys.macKey,
		);

		return {
			keyMaterial: keyMaterial.toString("base64"),
			encryptedData: Buffer.concat([encData, sign]),
		};
	}

	async decryptByKeyMaterial(
		rawData: Buffer,
		keyMaterial: Buffer | string,
	): Promise<Buffer> {
		// Decrypt file for E2EE Next
		if (typeof keyMaterial === "string") {
			keyMaterial = Buffer.from(keyMaterial, "base64");
		}
		const keys = await this.deriveKeyMaterial(keyMaterial);
		if (rawData.length < 32) {
			throw new InternalError(
				"E2EEMediaError",
				`encrypted data too short (${rawData.length} bytes) to contain HMAC`,
			);
		}
		const encData = rawData.subarray(0, -32);
		const sign = rawData.subarray(-32);
		const expected = this.signData(encData, keys.macKey);
		if (
			!crypto.timingSafeEqual(sign, expected) &&
			!crypto.timingSafeEqual(
				sign,
				this.signData(chunkDigests(encData), keys.macKey),
			)
		) {
			throw new InternalError(
				"E2EEMediaError",
				"HMAC verification failed: ciphertext was tampered with or keyMaterial is wrong",
			);
		}
		return await this.___decryptAESCTR(keys.encKey, keys.nonce, encData);
	}

	/**
	 * AES-GCM-SIV authenticated decryption. RFC 8452.
	 *
	 * Used as a low-level primitive by {@link decryptEncryptedQrIdentifier}
	 * (LINE's newer secure-login / QR-identity flow). Matches CHRLINE-Patch's
	 * `e2ee._decryptAESGCMSIV`.
	 *
	 * @param gcmsivKey - 16 or 32-byte symmetric key.
	 * @param nonce     - 12-byte nonce.
	 * @param data      - ciphertext concatenated with the 16-byte tag.
	 * @param aad       - optional additional authenticated data.
	 */
	decryptAESGCMSIV(
		gcmsivKey: Buffer,
		nonce: Buffer,
		data: Buffer,
		aad?: Buffer,
	): Buffer {
		const aead = gcmsiv(
			toU8(gcmsivKey),
			toU8(nonce),
			aad ? toU8(aad) : undefined,
		);
		return Buffer.from(aead.decrypt(toU8(data)));
	}

	/**
	 * Decrypt an encrypted QR identifier received during LINE's
	 * secure-login / secondary-device handshake.
	 *
	 * The wire layout is `<12-byte nonce><ciphertext+16-byte tag>` keyed by
	 * an ECDH-derived shared secret over Curve25519 (the same shared-secret
	 * helper {@link generateSharedSecret} returns).
	 *
	 * Mirrors CHRLINE-Patch's `e2ee.decryptEncryptedQrIdentifier`.
	 */
	decryptEncryptedQrIdentifier(
		encryptedQrIdentifier: Buffer,
		privateKey: Buffer,
		publicKey: Buffer,
	): Buffer {
		const sharedSecret = this.generateSharedSecret(privateKey, publicKey);
		const NONCE_SIZE = 12;
		return this.decryptAESGCMSIV(
			Buffer.from(sharedSecret),
			encryptedQrIdentifier.subarray(0, NONCE_SIZE),
			encryptedQrIdentifier.subarray(NONCE_SIZE),
		);
	}
}

// Coerce a Node Buffer (subclass of Uint8Array but flagged by TS as a
// distinct type) into the plain Uint8Array view that @noble/ciphers expects.
function toU8(b: Buffer | Uint8Array): Uint8Array {
	return new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
}

export default E2EE;

function byte2int(t: Buffer) {
	let e = 0;
	const s = t.length;
	for (let i = 0; i < s; i++) {
		e = 256 * e + t[i];
	}
	return e;
}

function _bin2bytes(k: string) {
	const e: number[] = [];
	for (let i = 0; i < k.length / 2; i++) {
		const _i = parseInt(k.substring(i * 2, i * 2 + 2), 16);
		e.push(_i);
	}
	return new Uint8Array(e);
}
