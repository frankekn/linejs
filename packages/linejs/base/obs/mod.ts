import { Buffer } from "node:buffer";
import { type BaseClient, InternalError } from "../core/mod.ts";
import { markNeverDispatched } from "../core/utils/error.ts";
import { chunkDigests } from "../e2ee/mod.ts";
import { MimeType } from "./mime.ts";
import crypto from "node:crypto";
import type { Message } from "@frankekn/linejs-types";
import { writeStruct } from "../thrift/readwrite/write.ts";
// @ts-types="thrift-types"
import * as thrift from "thrift";
import { abortable } from "../core/utils/abort.ts";

export type ObjType = "image" | "gif" | "video" | "audio" | "file";

function toBodyBytes(buf: Buffer): Uint8Array<ArrayBuffer> {
	return buf.buffer instanceof ArrayBuffer
		? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
		: new Uint8Array(buf);
}
export interface ObsMetadata {
	status: string;
	name: string;
	mime: string;
	type: string;
	hash: string;
	cksum: string;
	size: number | string;
	ctimeMillis: number;
	imageDetails?: {
		format: string;
		height: number;
		width: number;
		signature: string;
	};
	videoMp4Details?: {
		size: number;
		durationMillis: number;
		height: number;
		width: number;
		format: string;
		status: string;
	};
	audioM4aDetails?: {
		size: number;
		durationMillis: number;
		format: string;
		status: string;
	};
	svc: string;
	offset: number;
	ctime: string;
	oid: string;
	userid: string;
	sid: string;
}

export class LineObs {
	client: BaseClient;
	prefix = "https://obs.line-apps.com/";
	constructor(client: BaseClient) {
		this.client = client;
	}

	/**
	 * Obs answers a failed download with a plain HTTP error status and an empty,
	 * HTML or JSON error body. Passing that body on as if it were the object
	 * turns an expired (FILE_EXPIRE_TIMESTAMP) or unsent object into an
	 * unrelated "encrypted data too short" / "Unexpected end of JSON input", so
	 * every download stops at the status instead. The body is left out of the
	 * message on purpose: obs error pages embed signed urls.
	 */
	#ensureOk(response: Response, what: string): Response {
		if (!response.ok) {
			void response.body?.cancel().catch(() => {});
			throw new InternalError(
				"ObsError",
				`${what}: HTTP ${response.status}`,
				{ status: response.status },
			);
		}
		return response;
	}

	/**
	 * Gets a message image URI by appending the given message ID to the prefixSticker
	 * @param {string} [messageId] - The message ID to use in the URLSticker
	 * @param {boolean} [isPreview=false] - Whether to append '/preview' to the URL.
	 * @return {string} The getted message image
	 */
	public getMessageDataUrl(
		messageId: string,
		isPreview: boolean = false,
		square: boolean = false,
	): string {
		return `${this.prefix}r/${square ? "g2" : "talk"}/m/${messageId}${
			isPreview ? "/preview" : ""
		}`;
	}

	/**
	 * Gets a message image URI by appending the given message ID to the prefixSticker
	 * @param {string} [messageId] - The message ID to use in the URLSticker
	 * @return {string} The getted message image
	 */
	public getMessageMetadataUrl(
		messageId: string,
		square: boolean = false,
	): string {
		return `${this.prefix}r/${
			square ? "g2" : "talk"
		}/m/${messageId}/object_info.obs`;
	}

	/**
	 * @description Gets the message's data from LINE Obs.
	 */
	public async downloadMessageData(options: {
		messageId: string;
		isPreview?: boolean;
		isSquare?: boolean;
		signal?: AbortSignal;
	}): Promise<File> {
		if (!this.client.authToken) {
			throw new InternalError(
				"Not setup yet",
				"Please call 'login()' first",
			);
		}
		const { messageId, isPreview, isSquare, signal } = {
			isPreview: false,
			isSquare: false,
			...options,
		};
		const response = await this.client.fetch(
			this.getMessageDataUrl(messageId, isPreview, isSquare),
			{
				signal,
				headers: {
					accept: "application/json, text/plain, */*",
					"x-line-application": this.client.request.systemType,
					"x-Line-access": this.client.authToken,
				},
			},
		);
		const blob = await this.#ensureOk(
			response,
			"Message data download failed",
		).blob();
		const fileInfo = await this.getMessageObsMetadata({
			messageId,
			isSquare,
			signal,
		});
		return new File([blob], fileInfo.name, { type: blob.type });
	}

	/**
	 * @description Gets the message's data from LINE Obs.
	 */
	public async getMessageObsMetadata(options: {
		messageId: string;
		isSquare?: boolean;
		signal?: AbortSignal;
	}): Promise<ObsMetadata> {
		if (!this.client.authToken) {
			throw new InternalError(
				"Not setup yet",
				"Please call 'login()' first",
			);
		}
		const { messageId, isSquare, signal } = {
			isSquare: false,
			...options,
		};
		const r = await this.client.fetch(
			this.getMessageMetadataUrl(messageId, isSquare),
			{
				signal,
				headers: {
					accept: "application/json, text/plain, */*",
					"x-line-application": this.client.request.systemType,
					"x-Line-access": this.client.authToken,
				},
			},
		);
		return this.#ensureOk(r, "Message metadata request failed").json();
	}

	/**
	 * @description Upload obs message to talk.
	 */
	public async uploadObjTalk(
		to: string,
		type: ObjType,
		data: Blob,
		oid?: string,
		filename?: string,
		durationMs?: number,
	): Promise<{
		objId: string;
		objHash: string;
		headers: Headers;
	}> {
		if (!this.client.authToken) {
			throw new InternalError(
				"Not setup yet",
				"Please call 'login()' first",
			);
		}
		const ext = MimeType[data.type as keyof typeof MimeType];
		const reqseqValue = await this.client.getReqseq("talk");
		const param: {
			oid: string;
			reqseq?: string;
			tomid?: string;
			ver: string;
			name: string;
			type: string;
			cat?: string;
			duration?: string;
		} = {
			ver: "2.0",
			name: filename || "linejs." + ext,
			type,
			...oid ? { oid: oid } : {
				oid: "reqseq",
				tomid: to,
				reqseq: reqseqValue.toString(),
			},
		};
		if (type === "image") {
			param.cat = "original";
		} else if (type === "gif") {
			param.cat = "original";
			param.type = "image";
		} else if (type === "audio" || type === "video") {
			// LINE uses this obs param verbatim as the displayed length (it does not
			// recompute it from the uploaded file), so a caller-supplied real duration
			// must be honoured; keep the historical value as the fallback.
			param.duration = (durationMs ?? 1919).toString();
		}
		const toType: "talk" | "g2" = to[0] === "m" || to[0] === "t"
			? "g2"
			: "talk";
		return await this.uploadObjectForService({
			data,
			oType: type,
			obsPath: `${toType}/m/${oid ?? "reqseq"}`,
			filename: param.name,
			params: param,
		});
	}

	async uploadObjectForService(options: {
		data: Blob;
		oType?: ObjType;
		obsPath?: string;
		params?: Record<string, string | undefined>;
		filename?: string;
		addHeaders?: Record<string, string>;
	}): Promise<
		{ objId: string; objHash: string; headers: Headers }
	> {
		this.client.log("Obs.uploadObjectForService", options);
		let {
			data,
			oType,
			obsPath,
			params,
			filename,
			addHeaders,
		} = {
			oType: "image",
			obsPath: "myhome/h",
			...options,
		};
		const obsPathFinal = `r/${obsPath}`;
		oType = oType.toLowerCase();

		filename = filename || crypto.randomUUID();
		const baseParams = {
			type: oType,
			ver: "2.0",
			name: filename,
		};

		params = { ...baseParams, ...(params || {}) };

		if (!data || data.size === 0) {
			throw new InternalError("ObsError", "No data to send.");
		}
		let headers: Record<string, string> = this.client.request
			.getHeader("POST");
		headers["content-type"] = "application/octet-stream";
		headers["X-Obs-Params"] = Buffer.from(JSON.stringify(params)).toString(
			"base64",
		);

		if (addHeaders) {
			headers = { ...headers, ...addHeaders };
		}

		const response = await this.client.fetch(
			this.prefix + obsPathFinal,
			{ method: "POST", headers, body: data },
		);
		this.#ensureOk(response, "Object upload failed");

		const objId = response.headers.get("x-obs-oid") ?? "";
		const objHash = response.headers.get("x-obs-hash") ?? "";
		await response.body?.cancel().catch(() => {});
		this.client.log("Obs.uploadObjectForServiceResponse", {
			objId,
			objHash,
			headers: response.headers.toString(),
		});

		return { objId, objHash, headers: response.headers };
	}

	async #fetchObjectForService(options: {
		obsPath: string;
		oid: string;
		addHeaders?: Record<string, string>;
		signal?: AbortSignal;
	}): Promise<Response> {
		let { obsPath, oid, addHeaders, signal } = {
			addHeaders: {},
			...options,
		};
		if (obsPath.includes("{oid}")) {
			obsPath = obsPath.replace("{oid}", oid);
		} else {
			obsPath += "/" + oid;
		}
		let headers: Record<string, string> = this.client.request
			.getHeader("GET");
		headers = { ...headers, ...addHeaders };

		const obsPathFinal = "r/" + obsPath;
		const response = await this.client.fetch(
			this.prefix + obsPathFinal,
			{ method: "GET", headers, signal },
		);
		return this.#ensureOk(response, "Object download failed");
	}

	async downloadObjectForService(options: {
		obsPath: string;
		oid: string;
		addHeaders?: Record<string, string>;
		signal?: AbortSignal;
	}): Promise<Blob> {
		return (await this.#fetchObjectForService(options)).blob();
	}

	public async uploadMediaByE2EE(options: {
		data: Blob;
		oType: ObjType;
		to: string;
		filename?: string;
		/** Optional thumbnail; encrypted with the same keyMaterial. #103. */
		preview?: Blob;
		/**
		 * Clip length in milliseconds, rounded to an integer for video `DURATION`.
		 * Omitted unless the rounded value is a positive safe integer. Ignored for
		 * other media types. The duration is caller-supplied, not inferred from data.
		 */
		durationMs?: number;
		/** Extra message metadata preserved alongside OBS-managed fields. */
		contentMetadata?: Record<string, string>;
	}): Promise<Message> {
		const {
			data,
			oType,
			to,
			filename,
			preview,
			durationMs,
			contentMetadata,
		} = options;
		const typeSet: {
			image: [string, 1];
			video: [string, 2];
			audio: [string, 3];
			file: [string, 14];
			gif: [string, 1];
		} = {
			"image": ["emi", 1],
			"video": ["emv", 2],
			"audio": ["ema", 3],
			"file": ["emf", 14],
			"gif": ["emi", 1],
		};

		const ext = (filename && filename.split(".").at(-1)) ||
			MimeType[data.type];

		const serviceName = "talk";
		const [obsNamespace, contentType] = typeSet[oType];
		const params: Record<string, string> = { "type": "file" };

		if (oType === "gif") {
			params["cat"] = "original";
		}
		if (!(to[0] === "u" || to[0] === "c")) {
			throw markNeverDispatched(
				new InternalError("ObsError", "Invalid mid"),
			);
		}
		let keyMaterial!: string;
		let edata: Blob | null = null;
		let edataSize = 0;
		let videoDigests: Uint8Array<ArrayBuffer> | null = null;
		{
			let plainBuf: ArrayBuffer | null = await data.arrayBuffer();
			// LINE clients verify videos chunk by chunk while streaming them and
			// refuse to play one tagged over the whole ciphertext (#291).
			const encrypted = await this.client.e2ee.encryptByKeyMaterial(
				Buffer.from(plainBuf),
				undefined,
				oType === "video" ? { chunked: true } : {},
			);
			plainBuf = null;
			keyMaterial = encrypted.keyMaterial;
			if (oType === "video" && encrypted.encryptedData.length > 32) {
				// LINE official clients require the __ud-hash sidecar (concatenated
				// 32-byte SHA-256 digests of each 128 KiB ciphertext chunk) to stream
				// and verify E2EE videos (#291). Compute it before releasing the
				// encrypted buffer so large videos do not stay retained in memory.
				videoDigests = toBodyBytes(
					chunkDigests(
						encrypted.encryptedData.subarray(
							0,
							encrypted.encryptedData.length - 32,
						),
					),
				);
			}
			edata = new Blob([toBodyBytes(encrypted.encryptedData)]);
			edataSize = edata.size;
		}
		const tempId = "reqid-" + crypto.randomUUID();
		const mediaName = filename || "line." + ext;
		const { objId } = await this.uploadObjectForService({
			data: edata,
			oType: "file",
			obsPath: `${serviceName}/${obsNamespace}/${tempId}`,
			params,
			// LINE clients stream a video straight from obs and give up on an
			// object stored as an anonymous application/octet-stream attachment.
			// The LINE app stores it under its file name and video MIME type (#291).
			...(oType === "video"
				? {
					filename: mediaName,
					addHeaders: { "content-type": data.type || "video/mp4" },
				}
				: {}),
		});
		if (!objId) {
			throw new InternalError(
				"ObsError",
				"Object upload returned no objId",
			);
		}
		// Skip __ud-preview for videos without a preview image: the video itself
		// uses chunked HMAC, so uploading edata as an image preview fails
		// decryption on official clients (#291).
		if (
			oType === "image" || oType === "gif" || (oType === "video" && preview)
		) {
			let previewEdata: Blob;
			if (preview) {
				edata = null;
				let previewBuf: ArrayBuffer | null = await preview.arrayBuffer();
				const enc = await this.client.e2ee.encryptByKeyMaterial(
					Buffer.from(previewBuf),
					Buffer.from(keyMaterial, "base64"),
				);
				previewBuf = null;
				previewEdata = new Blob([toBodyBytes(enc.encryptedData)]);
			} else {
				previewEdata = edata;
			}
			const { objId: objId2 } = await this
				.uploadObjectForService({
					data: previewEdata,
					oType: "file",
					obsPath: `${serviceName}/${obsNamespace}/${objId}__ud-preview`,
					params,
				});
			if (objId !== objId2) {
				// The response headers stay out: they can carry the next access
				// token. Object IDs are no credential; fetching one needs the token.
				throw new InternalError("ObsError", "objId not match", {
					objId,
					previewObjId: objId2,
				});
			}
		}
		edata = null;
		if (videoDigests) {
			await this.uploadObjectForService({
				data: new Blob([videoDigests]),
				oType: "file",
				filename: "hash",
				obsPath: `${serviceName}/${obsNamespace}/${objId}__ud-hash`,
				params,
			});
		}

		const chunks = await this.client.e2ee.encryptE2EEMessage(
			to,
			{ keyMaterial, fileName: mediaName },
			contentType,
		);

		// obs only ever sees the encrypted blob here, so it cannot read the length
		// out of the container the way it does for a plain upload; without this
		// LINE clients render the video as a 0:00 clip.
		const roundedDuration = typeof durationMs === "number"
			? Math.round(durationMs)
			: NaN;
		const durationMetadata: Record<string, string> =
			oType === "video" && Number.isSafeInteger(roundedDuration) &&
				roundedDuration > 0
				? { DURATION: roundedDuration.toString() }
				: {};
		const callerMetadata = { ...contentMetadata };
		// DURATION is managed by the validated durationMs path above. A caller
		// must not inject it for non-video media or bypass its numeric checks.
		// Download routing is likewise derived from the encrypted object/chunks;
		// preserving caller URLs would make receivers bypass E2EE retrieval.
		delete callerMetadata.DURATION;
		delete callerMetadata.DOWNLOAD_URL;
		delete callerMetadata.PREVIEW_URL;

		// The LINE app reports a video's ciphertext length without the 32-byte
		// tag; other media keep the historical full length.
		const fileSize = oType === "video" ? edataSize - 32 : edataSize;

		return await this.client.talk.sendMessage({
			to,
			chunks,
			contentType: contentType,
			contentMetadata: {
				...callerMetadata,
				SID: obsNamespace,
				OID: objId,
				FILE_SIZE: fileSize.toString(),
				e2eeVersion: "2",
				// The LINE app marks an E2EE video like this and sends no
				// MEDIA_CONTENT_INFO for it (#291).
				...(oType === "video" ? { e2eeMark: "2", contentType: "2" } : {}),
				...(oType === "image" || oType === "gif")
					? {
						MEDIA_CONTENT_INFO: JSON.stringify(
							{
								category: "original",
								fileSize,
								extension: ext,
								animated: oType == "gif",
							},
						),
					}
					: {},
				...durationMetadata,
			},
		});
	}

	public async downloadMediaByE2EE(
		message: Message,
		signal?: AbortSignal,
	): Promise<File | null> {
		if (!(message.to[0] === "u" || message.to[0] === "c")) {
			throw new InternalError("ObsError", "Invalid mid");
		}
		const { id, contentMetadata, chunks } = message;
		if (!chunks || !chunks.length) {
			return null;
		}
		signal?.throwIfAborted();
		const { keyMaterial, fileName } = await this.client.e2ee
			.decryptE2EEDataMessage(message, false, signal);
		if (typeof keyMaterial !== "string" && !Buffer.isBuffer(keyMaterial)) {
			// Unreachable for messages linejs itself encrypted (it always
			// writes a base64 string); guards the wire boundary explicitly
			// instead of trusting it.
			throw new InternalError(
				"ObsError",
				"message keyMaterial is missing or malformed",
			);
		}
		signal?.throwIfAborted();
		const talkMeta = Buffer.from(JSON.stringify({
			message: Buffer.from(
				writeStruct(
					[[11, 4, id], [15, 27, [12, []]]],
					thrift.TBinaryProtocol,
				),
			).toString("base64"),
		})).toString("base64");
		let rawBytes: ArrayBuffer | null;
		if (
			this.downloadObjectForService ===
				LineObs.prototype.downloadObjectForService
		) {
			const response = await this.#fetchObjectForService({
				oid: contentMetadata.OID,
				obsPath: "talk/" + contentMetadata.SID,
				addHeaders: { "X-Talk-Meta": talkMeta },
				signal,
			});
			signal?.throwIfAborted();
			rawBytes = await abortable(() => response.arrayBuffer(), signal);
		} else {
			const data = await this.downloadObjectForService({
				oid: contentMetadata.OID,
				obsPath: "talk/" + contentMetadata.SID,
				addHeaders: { "X-Talk-Meta": talkMeta },
				signal,
			});
			signal?.throwIfAborted();
			rawBytes = await abortable(() => data.arrayBuffer(), signal);
		}
		signal?.throwIfAborted();
		const encrypted = Buffer.from(rawBytes);
		rawBytes = null;
		const decrypted = await abortable(
			() =>
				this.client.e2ee.decryptByKeyMaterial(
					encrypted,
					keyMaterial,
				),
			signal,
		);
		signal?.throwIfAborted();
		return new File(
			[toBodyBytes(decrypted)],
			typeof fileName === "string" ? fileName : "",
		);
	}
}
