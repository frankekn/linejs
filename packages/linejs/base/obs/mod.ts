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

const OBS_ERROR_BODY_LIMIT = 8 * 1024;
const OBS_ERROR_BODY_TIMEOUT_MS = 2_000;
const OBS_RESTRICTION_CODE = /\b(ABUSE_BLOCK|BANNED|EXCESSIVE_ACCESS)\b/;
const OBS_EXACT_RESTRICTION_CODE = /^(ABUSE_BLOCK|BANNED|EXCESSIVE_ACCESS)$/;
const OBS_MAX_CODE_LEN = 16;
// Single-quoted URLs allow internal apostrophes unless followed by a closing
// delimiter, end of segment, or an HTML-like attribute (`alt=`).
const OBS_URL_PATTERN =
	/'(?:[a-z][a-z0-9+.-]*:\/\/(?:[^\s'<>"]|'(?![\s<>"}\]):,;]|$|[a-z_][a-z0-9_-]*=))+|\/\/[a-z0-9_~%@[\]-]+(?:[.:][a-z0-9._~%:@[\]-]*(?:[/?#](?:[^\s'<>"]|'(?![\s<>"}\]):,;]|$|[a-z_][a-z0-9_-]*=))*)?|[/?#](?:[^\s'<>"]|'(?![\s<>"}\]):,;]|$|[a-z_][a-z0-9_-]*=))*))'?|(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*:\/\/[^\s"<>]+|(?:^|[\s"(\[{<=,;])\/\/[a-z0-9_~%@[\]-]+(?:[.:][a-z0-9._~%:@[\]-]*(?:[/?#][^\s"<>]*)?|[/?#][^\s"<>]*)/gi;

function isJsonWs(ch: string): boolean {
	return ch === " " || ch === "\t" || ch === "\n" || ch === "\r";
}

function isPlainBoundary(ch: string): boolean {
	return (
		ch === " " ||
		ch === "\t" ||
		ch === "\n" ||
		ch === "\r" ||
		ch === "<" ||
		ch === ">" ||
		ch === '"'
	);
}

function isWordCode(code: number): boolean {
	return (
		(code >= 0x30 && code <= 0x39) ||
		(code >= 0x41 && code <= 0x5a) ||
		code === 0x5f ||
		(code >= 0x61 && code <= 0x7a)
	);
}

function isAsciiDigit(code: number): boolean {
	return code >= 0x30 && code <= 0x39;
}

function isHexDigit(code: number): boolean {
	return (
		(code >= 0x30 && code <= 0x39) ||
		(code >= 0x41 && code <= 0x46) ||
		(code >= 0x61 && code <= 0x66)
	);
}

function isAllowlistedCode(word: string): boolean {
	return (
		word === "ABUSE_BLOCK" ||
		word === "BANNED" ||
		word === "EXCESSIVE_ACCESS"
	);
}

function isValidJsonEscape(ch: string): boolean {
	return (
		ch === '"' ||
		ch === "\\" ||
		ch === "/" ||
		ch === "b" ||
		ch === "f" ||
		ch === "n" ||
		ch === "r" ||
		ch === "t"
	);
}

type JsonFrame =
	| {
		kind: "object";
		state: "key_or_end" | "key" | "colon" | "value" | "comma_or_end";
		key?: string;
	}
	| {
		kind: "array";
		state: "value_or_end" | "value" | "comma_or_end";
	};

type JsonTokenState =
	| {
		kind: "string";
		escaped: boolean;
		unicodeLeft: number;
		forKey: boolean;
		capture: boolean;
		chunks: string[];
	}
	| {
		kind: "number";
		stage:
			| "sign"
			| "zero"
			| "int"
			| "frac_start"
			| "frac"
			| "exp_start"
			| "exp_sign"
			| "exp";
	}
	| {
		kind: "literal";
		literal: "true" | "false" | "null";
		offset: number;
	};

class RestrictionCodeScanner {
	#mode: "start" | "json" | "malformed_json" | "plain" = "start";
	#foundCode: string | undefined;

	// Incremental JSON parser state (O(n) across chunk boundaries)
	#stack: JsonFrame[] = [];
	#expectValue = true;
	#token: JsonTokenState | null = null;
	#committedJson = false;
	#rawRootChunks: string[] = [];

	// Incremental plain-text scanner state (bounded to current whitespace/quote segment)
	#plainSegment = "";
	#plainWord = "";
	#plainWordTooLong = false;
	#plainInsideUnquotedUrl = false;

	get code(): string | undefined {
		return this.#foundCode;
	}

	feed(chunk: string): void {
		let offset = 0;
		while (
			offset < chunk.length &&
			!this.#foundCode &&
			this.#mode !== "malformed_json"
		) {
			if (this.#mode === "plain") {
				this.#feedPlain(offset === 0 ? chunk : chunk.slice(offset));
				return;
			}
			if (this.#mode === "json") {
				const next = this.#feedJson(chunk, offset);
				if (next === null) return;
				offset = next;
				continue;
			}
			offset = this.#feedStart(chunk, offset);
		}
	}

	needsEofProbe(): boolean {
		if (
			this.#mode !== "plain" ||
			this.#foundCode ||
			this.#plainSegment.length === 0 ||
			this.#plainInsideUnquotedUrl ||
			this.#plainWordTooLong ||
			!isAllowlistedCode(this.#plainWord)
		) {
			return false;
		}
		return this.#scanPlainSegment(this.#plainSegment, true) !== undefined;
	}

	finish(eof: boolean): string | undefined {
		if (this.#foundCode) return this.#foundCode;
		if (this.#mode === "plain" && this.#plainSegment.length > 0) {
			return this.#scanPlainSegment(this.#plainSegment, eof);
		}
		return undefined;
	}

	#feedStart(chunk: string, startIndex: number): number {
		let i = startIndex;
		while (i < chunk.length) {
			const ch = chunk[i];
			if (isJsonWs(ch)) {
				i++;
				continue;
			}
			if (ch === "{" || ch === "[" || ch === '"') {
				this.#mode = "json";
				this.#stack = [];
				this.#expectValue = true;
				this.#token = null;
				this.#committedJson = false;
				this.#rawRootChunks = [];
				return i;
			}
			this.#mode = "plain";
			this.#resetPlainSegment();
			return i;
		}
		return i;
	}

	#resetPlainSegment(): void {
		this.#plainSegment = "";
		this.#plainWord = "";
		this.#plainWordTooLong = false;
		this.#plainInsideUnquotedUrl = false;
	}

	#finishJsonValue(scalarString?: string): void {
		if (this.#stack.length === 0) {
			this.#mode = "start";
			this.#committedJson = false;
			this.#rawRootChunks = [];
			this.#token = null;
			this.#expectValue = true;
			return;
		}
		const parent = this.#stack[this.#stack.length - 1];
		if (parent.kind === "object") {
			if (
				scalarString !== undefined &&
				(parent.key === "code" || parent.key === "errorCode") &&
				!this.#foundCode
			) {
				const match = OBS_EXACT_RESTRICTION_CODE.exec(scalarString.trim());
				if (match) this.#foundCode = match[1];
			}
			parent.key = undefined;
		}
		parent.state = "comma_or_end";
		this.#expectValue = false;
	}

	#abortJsonToMalformedOrPlain(chunk: string, rootChunkStart: number): void {
		this.#token = null;
		this.#stack = [];
		if (this.#committedJson) {
			// Once JSON structure is established (`:` after key or `,` after element),
			// later syntax errors never fall back to plain-text scanning of `message`.
			this.#mode = "malformed_json";
			this.#rawRootChunks = [];
			return;
		}
		const buffered = this.#rawRootChunks.join("") + chunk.slice(rootChunkStart);
		this.#rawRootChunks = [];
		this.#mode = "plain";
		this.#resetPlainSegment();
		this.#feedPlain(buffered);
	}

	#commitJson(): void {
		if (!this.#committedJson) {
			this.#committedJson = true;
			this.#rawRootChunks = [];
		}
	}

	#feedJson(chunk: string, startIndex: number): number | null {
		let i = startIndex;
		const rootChunkStart = startIndex;

		while (i < chunk.length && !this.#foundCode) {
			if (this.#token) {
				if (this.#token.kind === "string") {
					const tok = this.#token;
					const strStart = i;
					let closed = false;
					let invalid = false;
					while (i < chunk.length) {
						const code = chunk.charCodeAt(i);
						if (tok.unicodeLeft > 0) {
							if (!isHexDigit(code)) {
								invalid = true;
								break;
							}
							tok.unicodeLeft--;
							i++;
							continue;
						}
						if (tok.escaped) {
							tok.escaped = false;
							const esc = chunk[i];
							if (esc === "u") {
								tok.unicodeLeft = 4;
								i++;
								continue;
							}
							if (!isValidJsonEscape(esc)) {
								invalid = true;
								break;
							}
							i++;
							continue;
						}
						if (code < 0x20) {
							invalid = true;
							break;
						}
						if (code === 0x5c) {
							tok.escaped = true;
							i++;
							continue;
						}
						if (code === 0x22) {
							closed = true;
							break;
						}
						i++;
					}
					if (invalid) {
						this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
						return null;
					}
					if (!closed) {
						if ((tok.forKey || tok.capture) && strStart < chunk.length) {
							tok.chunks.push(chunk.slice(strStart));
						}
						break;
					}
					let decoded: string | undefined;
					if (tok.forKey || tok.capture) {
						tok.chunks.push(chunk.slice(strStart, i + 1));
						try {
							decoded = JSON.parse(tok.chunks.join("")) as string;
						} catch {
							this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
							return null;
						}
					}
					i++;
					this.#token = null;
					if (tok.forKey) {
						const top = this.#stack[this.#stack.length - 1];
						if (top && top.kind === "object") {
							top.key = decoded;
							top.state = "colon";
						}
					} else {
						this.#finishJsonValue(decoded);
						if (this.#mode === "start" && !this.#foundCode) {
							return i;
						}
					}
					continue;
				}

				if (this.#token.kind === "literal") {
					const tok = this.#token;
					let invalid = false;
					while (i < chunk.length && tok.offset < tok.literal.length) {
						if (chunk[i] !== tok.literal[tok.offset]) {
							invalid = true;
							break;
						}
						tok.offset++;
						i++;
					}
					if (invalid) {
						this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
						return null;
					}
					if (tok.offset < tok.literal.length) break;
					this.#token = null;
					this.#finishJsonValue(undefined);
					if (this.#mode === "start" && !this.#foundCode) {
						return i;
					}
					continue;
				}

				// #token.kind === "number"
				const tok = this.#token;
				let invalid = false;
				let completed = false;
				while (i < chunk.length) {
					const ch = chunk[i];
					const code = chunk.charCodeAt(i);
					switch (tok.stage) {
						case "sign":
							if (ch === "0") {
								tok.stage = "zero";
								i++;
							} else if (isAsciiDigit(code)) {
								tok.stage = "int";
								i++;
							} else {
								invalid = true;
							}
							break;
						case "zero":
							if (isAsciiDigit(code)) invalid = true;
							else if (ch === ".") {
								tok.stage = "frac_start";
								i++;
							} else if (ch === "e" || ch === "E") {
								tok.stage = "exp_start";
								i++;
							} else completed = true;
							break;
						case "int":
							if (isAsciiDigit(code)) i++;
							else if (ch === ".") {
								tok.stage = "frac_start";
								i++;
							} else if (ch === "e" || ch === "E") {
								tok.stage = "exp_start";
								i++;
							} else completed = true;
							break;
						case "frac_start":
							if (isAsciiDigit(code)) {
								tok.stage = "frac";
								i++;
							} else invalid = true;
							break;
						case "frac":
							if (isAsciiDigit(code)) i++;
							else if (ch === "e" || ch === "E") {
								tok.stage = "exp_start";
								i++;
							} else completed = true;
							break;
						case "exp_start":
							if (ch === "+" || ch === "-") {
								tok.stage = "exp_sign";
								i++;
							} else if (isAsciiDigit(code)) {
								tok.stage = "exp";
								i++;
							} else invalid = true;
							break;
						case "exp_sign":
							if (isAsciiDigit(code)) {
								tok.stage = "exp";
								i++;
							} else invalid = true;
							break;
						case "exp":
							if (isAsciiDigit(code)) i++;
							else completed = true;
							break;
					}
					if (invalid || completed) break;
				}
				if (invalid) {
					this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
					return null;
				}
				if (!completed) break;
				this.#token = null;
				this.#finishJsonValue(undefined);
				if (this.#mode === "start" && !this.#foundCode) {
					return i;
				}
				continue;
			}

			while (i < chunk.length && isJsonWs(chunk[i])) i++;
			if (i >= chunk.length) break;
			const ch = chunk[i];

			if (this.#expectValue) {
				if (ch === "{") {
					this.#stack.push({ kind: "object", state: "key_or_end" });
					this.#expectValue = false;
					i++;
					continue;
				}
				if (ch === "[") {
					this.#stack.push({ kind: "array", state: "value_or_end" });
					this.#expectValue = false;
					i++;
					continue;
				}
				if (ch === '"') {
					const parent = this.#stack.length > 0
						? this.#stack[this.#stack.length - 1]
						: null;
					const capture = Boolean(
						parent &&
							parent.kind === "object" &&
							(parent.key === "code" || parent.key === "errorCode") &&
							!this.#foundCode,
					);
					this.#token = {
						kind: "string",
						escaped: false,
						unicodeLeft: 0,
						forKey: false,
						capture,
						chunks: capture ? ['"'] : [],
					};
					i++;
					continue;
				}
				const code = chunk.charCodeAt(i);
				if (ch === "-") {
					this.#token = { kind: "number", stage: "sign" };
					i++;
					continue;
				}
				if (ch === "0") {
					this.#token = { kind: "number", stage: "zero" };
					i++;
					continue;
				}
				if (isAsciiDigit(code)) {
					this.#token = { kind: "number", stage: "int" };
					i++;
					continue;
				}
				if (ch === "t") {
					this.#token = { kind: "literal", literal: "true", offset: 1 };
					i++;
					continue;
				}
				if (ch === "f") {
					this.#token = { kind: "literal", literal: "false", offset: 1 };
					i++;
					continue;
				}
				if (ch === "n") {
					this.#token = { kind: "literal", literal: "null", offset: 1 };
					i++;
					continue;
				}
				this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
				return null;
			}

			const top = this.#stack[this.#stack.length - 1];
			if (top.kind === "object") {
				if (top.state === "key_or_end") {
					if (ch === "}") {
						this.#stack.pop();
						i++;
						this.#finishJsonValue(undefined);
						if (this.#mode === "start" && !this.#foundCode) {
							return i;
						}
						continue;
					}
					top.state = "key";
				}
				if (top.state === "key") {
					if (ch !== '"') {
						this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
						return null;
					}
					this.#token = {
						kind: "string",
						escaped: false,
						unicodeLeft: 0,
						forKey: true,
						capture: false,
						chunks: ['"'],
					};
					i++;
					continue;
				}
				if (top.state === "colon") {
					if (ch !== ":") {
						this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
						return null;
					}
					this.#commitJson();
					i++;
					top.state = "value";
					this.#expectValue = true;
					continue;
				}
				if (ch === ",") {
					i++;
					top.state = "key";
					top.key = undefined;
					continue;
				}
				if (ch === "}") {
					this.#stack.pop();
					i++;
					this.#finishJsonValue(undefined);
					if (this.#mode === "start" && !this.#foundCode) {
						return i;
					}
					continue;
				}
				this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
				return null;
			}

			if (top.state === "value_or_end") {
				if (ch === "]") {
					this.#stack.pop();
					i++;
					this.#finishJsonValue(undefined);
					if (this.#mode === "start" && !this.#foundCode) {
						return i;
					}
					continue;
				}
				top.state = "value";
				this.#expectValue = true;
				continue;
			}
			if (ch === ",") {
				this.#commitJson();
				i++;
				top.state = "value";
				this.#expectValue = true;
				continue;
			}
			if (ch === "]") {
				this.#stack.pop();
				i++;
				this.#finishJsonValue(undefined);
				if (this.#mode === "start" && !this.#foundCode) {
					return i;
				}
				continue;
			}
			this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
			return null;
		}

		if (
			this.#mode === "json" &&
			!this.#committedJson &&
			!this.#foundCode &&
			rootChunkStart < chunk.length
		) {
			this.#rawRootChunks.push(chunk.slice(rootChunkStart));
		}
		return null;
	}

	#feedPlain(chunk: string): void {
		let segStart = 0;
		for (let i = 0; i < chunk.length; i++) {
			const ch = chunk[i];
			const code = chunk.charCodeAt(i);
			if (isWordCode(code)) {
				if (!this.#plainWordTooLong) {
					if (this.#plainWord.length < OBS_MAX_CODE_LEN) {
						this.#plainWord += ch;
					} else {
						this.#plainWordTooLong = true;
					}
				}
				continue;
			}
			if (isPlainBoundary(ch)) {
				if (
					!this.#plainInsideUnquotedUrl &&
					!this.#plainWordTooLong &&
					isAllowlistedCode(this.#plainWord)
				) {
					this.#plainSegment += chunk.slice(segStart, i);
					const hit = this.#scanPlainSegment(this.#plainSegment, true);
					if (hit) {
						this.#foundCode = hit;
						return;
					}
				}
				this.#resetPlainSegment();
				segStart = i + 1;
				continue;
			}
			if (
				!this.#plainInsideUnquotedUrl &&
				!this.#plainWordTooLong &&
				isAllowlistedCode(this.#plainWord)
			) {
				this.#plainSegment += chunk.slice(segStart, i + 1);
				segStart = i + 1;
				const hit = this.#scanPlainSegment(this.#plainSegment, false);
				if (hit) {
					this.#foundCode = hit;
					return;
				}
			}
			this.#plainWord = "";
			this.#plainWordTooLong = false;
		}
		if (segStart < chunk.length) {
			this.#plainSegment += chunk.slice(segStart);
		}
	}

	#scanPlainSegment(
		segment: string,
		finalCheck: boolean,
	): string | undefined {
		const normalized = segment.replaceAll("\\/", "/");
		OBS_URL_PATTERN.lastIndex = 0;
		let cursor = 0;
		let scrubbed = "";
		let match: RegExpExecArray | null;
		while ((match = OBS_URL_PATTERN.exec(normalized)) !== null) {
			scrubbed += normalized.slice(cursor, match.index) + " ";
			cursor = match.index + match[0].length;
			if (
				!finalCheck &&
				cursor === normalized.length &&
				match[0][0] !== "'" &&
				(match[0].includes("://") || /[/?#]/.test(match[0]))
			) {
				this.#plainInsideUnquotedUrl = true;
			}
		}
		if (cursor === 0) scrubbed = normalized;
		else if (cursor < normalized.length) {
			scrubbed += normalized.slice(cursor);
		}
		const found = OBS_RESTRICTION_CODE.exec(scrubbed);
		if (!found) return undefined;
		// Without EOF or a hard boundary, a match touching the end of the buffer could
		// be a truncated prefix such as BANNED_USER cut at 8 KiB.
		if (!finalCheck && found.index + found[0].length === scrubbed.length) {
			return undefined;
		}
		return found[1];
	}
}

export async function readRestrictionCode(
	response: Response,
	signal?: AbortSignal,
	bodyTimeoutMs = OBS_ERROR_BODY_TIMEOUT_MS,
): Promise<string | undefined> {
	if (!response.body || signal?.aborted) {
		void response.body?.cancel().catch(() => {});
		return undefined;
	}
	const reader = typeof response.body.getReader === "function"
		? response.body.getReader()
		: null;
	if (!reader) {
		void response.body.cancel?.().catch(() => {});
		return undefined;
	}
	const controller = new AbortController();
	const onCallerAbort = () => controller.abort(signal?.reason);
	signal?.addEventListener("abort", onCallerAbort, { once: true });
	const deadline = performance.now() + bodyTimeoutMs;
	const timeoutError = new Error("OBS error body timeout");
	const timer = setTimeout(
		() => controller.abort(timeoutError),
		bodyTimeoutMs,
	);
	const decoder = new TextDecoder();
	const scanner = new RestrictionCodeScanner();
	let total = 0;
	let eof = false;
	let truncatedBySlice = false;
	try {
		while (total < OBS_ERROR_BODY_LIMIT) {
			if (performance.now() >= deadline) {
				controller.abort(timeoutError);
				break;
			}
			const { done, value } = await abortable(
				() => reader.read(),
				controller.signal,
			);
			if (done) {
				eof = true;
				break;
			}
			if (!value || value.byteLength === 0) continue;
			const remaining = OBS_ERROR_BODY_LIMIT - total;
			let slice = value;
			if (value.byteLength > remaining) {
				slice = value.subarray(0, remaining);
				truncatedBySlice = true;
			}
			total += slice.byteLength;
			scanner.feed(decoder.decode(slice, { stream: true }));
			if (scanner.code) break;
		}
		if (!scanner.code && total > 0) {
			scanner.feed(decoder.decode());
		}
		if (
			!scanner.code &&
			!eof &&
			!truncatedBySlice &&
			total >= OBS_ERROR_BODY_LIMIT &&
			scanner.needsEofProbe()
		) {
			while (performance.now() < deadline && !controller.signal.aborted) {
				const { done, value } = await abortable(
					() => reader.read(),
					controller.signal,
				);
				if (done) {
					eof = true;
					break;
				}
				if (!value || value.byteLength === 0) continue;
				break;
			}
		}
	} catch {
		// Body read, abort, or timeout errors must not mask the HTTP status failure.
		if (!scanner.code && total > 0) {
			scanner.feed(decoder.decode());
		}
	} finally {
		clearTimeout(timer);
		signal?.removeEventListener("abort", onCallerAbort);
		// Do not await cancel(): a stalled response stream's cancel() may hang.
		void reader.cancel().catch(() => {});
	}
	return scanner.finish(eof);
}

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
	 * every download stops at the status instead. Only the allowlisted account
	 * restriction codes are extracted; raw body bytes stay out of the message
	 * on purpose because obs error pages embed signed urls.
	 */
	async #ensureOk(
		response: Response,
		what: string,
		signal?: AbortSignal,
	): Promise<Response> {
		if (!response.ok) {
			const code = await readRestrictionCode(response, signal);
			throw new InternalError(
				"ObsError",
				`${what}: HTTP ${response.status}${code ? ` / ${code}` : ""}`,
				code ? { status: response.status, code } : { status: response.status },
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
		const blob = await (await this.#ensureOk(
			response,
			"Message data download failed",
			signal,
		)).blob();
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
		return (await this.#ensureOk(
			r,
			"Message metadata request failed",
			signal,
		)).json();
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
		await this.#ensureOk(response, "Object upload failed");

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
		return await this.#ensureOk(response, "Object download failed", signal);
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
		if (data.size === 0) {
			throw markNeverDispatched(
				new InternalError("ObsError", "No data to send."),
			);
		}
		let objId!: string;
		let edataSize = 0;
		let chunks!: Buffer[];
		try {
			let keyMaterial!: string;
			let edata: Blob | null = null;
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
			({ objId } = await this.uploadObjectForService({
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
			}));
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

			chunks = await this.client.e2ee.encryptE2EEMessage(
				to,
				{ keyMaterial, fileName: mediaName },
				contentType,
			);
		} catch (error) {
			// Every staging/upload/encryption step above happens before Talk
			// sendMessage, so no chat message could have been created yet.
			throw markNeverDispatched(error);
		}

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
		if (oType === "video") {
			delete callerMetadata.MEDIA_CONTENT_INFO;
		}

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
