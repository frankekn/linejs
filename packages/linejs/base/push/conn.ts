import type { BaseClient } from "../core/mod.ts";
import {
	LegyH2PingFrame,
	LegyH2PingFrameType,
	LegyH2PushFrame,
	LegyH2PushFrameType,
	LegyH2SignOnResponseFrame,
} from "./connData.ts";
import type { ConnManager, ReadableStreamWriter } from "./connManager.ts";

export class Conn {
	manager: ConnManager;

	h2Headers: Array<[string, string]> = [];
	isNotFinished = false;
	cacheData: Uint8Array = new Uint8Array(0);
	notFinPayloads: Record<number, Uint8Array> = {};
	reqStream?: ReadableStreamWriter<Uint8Array> & { abort: AbortController };
	resStream?: ReadableStream<Uint8Array>;
	private _lastSendTime = 0;
	private _closed = false;
	#settleHeaders!: () => void;
	#headers = new Promise<void>((resolve) => {
		this.#settleHeaders = resolve;
	});
	#reader?: ReadableStreamDefaultReader<Uint8Array>;

	constructor(manager: ConnManager) {
		this.manager = manager;
	}

	get client(): BaseClient {
		return this.manager.client;
	}

	createAsyncReadableStream(): {
		stream: ReadableStream<Uint8Array<ArrayBufferLike>>;
		enqueue(chunk: string | Uint8Array): void;
		close(): void;
		error(err: unknown): void;
		renew(): void;
	} {
		let controller: ReadableStreamDefaultController<Uint8Array> | null = null;

		const chunks: Uint8Array[] = [];
		const encoder = new TextEncoder();
		const stream = new ReadableStream<Uint8Array>({
			start(c) {
				controller = c;
			},
			pull(c) {
				if (chunks.length) {
					c.enqueue(chunks.shift()!);
				}
			},
			cancel() {
				controller = null;
			},
		}, {
			highWaterMark: 200,
			size() {
				return 1;
			},
		});

		return {
			stream,
			enqueue(chunk: string | Uint8Array) {
				const data = typeof chunk === "string" ? encoder.encode(chunk) : chunk;
				if (controller && (controller.desiredSize ?? 0) > 0) {
					controller.enqueue(data);
				} else {
					chunks.push(data);
				}
			},
			close() {
				controller?.close();
				controller = null;
			},
			error(err: unknown) {
				controller?.error(err);
				controller = null;
			},
			renew() {
				new ReadableStream<Uint8Array>({
					start(c) {
						controller = c;
					},
					pull(c) {
						if (chunks.length) {
							c.enqueue(chunks.shift()!);
						}
					},
					cancel() {
						controller = null;
					},
				}, {
					highWaterMark: 200,
					size() {
						return 1;
					},
				});
			},
		};
	}

	async new(
		host: string,
		_port: number,
		path: string,
		headers: Record<string, string> = {},
	) {
		// BaseClient scopes Node's HTTP/2 dispatcher and connect timeout.
		const fetchFn = this.client.fetchPush ?? this.client.fetch;
		const bodystream = this.createAsyncReadableStream();
		const abort = new AbortController();
		this.reqStream = { ...bodystream, abort };
		// The peer may wait for the initial frames before returning headers.
		// Let the writer start after 300ms, but keep waiting for the same fetch.
		await new Promise<void>((resolve) => {
			const timer = setTimeout(resolve, 300);
			this.#headers.then(() => {
				clearTimeout(timer);
				resolve();
			});
			(async () => {
				const socket = await fetchFn(`https://${host}${path}`, {
					method: "POST",
					headers,
					body: bodystream.stream,
					signal: abort.signal,
					// @ts-expect-error: https://github.com/evex-dev/linejs/issues/109
					duplex: "half",
				});
				if (!socket.body) {
					throw new Error("no body");
				}
				if (this._closed) {
					await socket.body.cancel();
					return;
				}
				this.resStream = socket.body;
			})().catch((error) => {
				if (abort.signal.aborted && error === abort.signal.reason) return;
				try {
					this.client.log("LegyPusherError", { error });
				} catch {
					// A user log listener must not reject this background task.
				}
			}).finally(this.#settleHeaders);
		});
	}

	async writeByte(data: Uint8Array) {
		if (!this.reqStream) {
			await new Promise<void>((resolve) => {
				setTimeout(resolve, 500);
			});
			if (!this.reqStream) {
				throw new Error("no reqStream");
			}
		}
		if (this._closed) throw new Error("push connection closed");
		this.manager.log("writeByte", data);
		this.reqStream.enqueue(data);
	}

	async writeRequest(requestType: number, data: Uint8Array) {
		const d = this.manager.buildRequest(requestType, data);
		await this.writeByte(d);
	}

	async read() {
		if (!this.resStream && !this._closed) {
			// Bound custom transports that have no header timeout of their own.
			const timer = setTimeout(
				() => void this.close(),
				this.client.config.timeout,
			);
			try {
				await this.#headers;
			} finally {
				clearTimeout(timer);
			}
		}
		if (!this.resStream) throw new Error("no resStream");
		if (this._closed) return;
		const reader = this.#reader = this.resStream.getReader();
		try {
			while (!this._closed) {
				const { value, done } = await reader.read();
				if (done || this._closed) break;
				this.manager.log("readByte", value);
				this.onDataReceived(value);
			}
		} finally {
			reader.releaseLock();
			this.#reader = undefined;
		}
	}

	isAble2Request(): boolean {
		if (this.client.authToken && !this._closed) {
			if (Date.now() / 1000 - this._lastSendTime > 0.5) return true;
		}
		return false;
	}

	readPacketHeader(
		data: Uint8Array,
	): { dt: number; dd: Uint8Array; dl: number } {
		const dl = (data[0] << 8) | data[1];
		const dt = data[2];
		const dd = data.subarray(3); // WHAT:
		return { dt, dd, dl };
	}

	onDataReceived(data: Uint8Array): void {
		// An earlier frame in this chunk may have triggered a restriction halt.
		if (this._closed) return;
		if (this.isNotFinished) {
			const concat = new Uint8Array(this.cacheData.length + data.length);
			concat.set(this.cacheData);
			concat.set(data, this.cacheData.length);
			data = concat;
		}
		this.manager.log(
			`[H2][PUSH] receives packet. raw:${bytesToHex(data)}`,
			true,
		);
		const { dt, dd, dl } = this.readPacketHeader(data);
		if (dl > dd.length) {
			this.isNotFinished = true;
			this.cacheData = data;
			return;
		} else {
			this.isNotFinished = false;
			if (dd.length > dl) {
				this.onPacketReceived(dt, dd.subarray(0, dl));
				const rest = dd.subarray(dl);
				this.manager.log(
					`[PUSH] extra data ${bytesToHex(rest).slice(0, 50)}...`,
					true,
				);
				return this.onDataReceived(rest);
			}
		}
		this.onPacketReceived(dt, dd);
	}

	onPacketReceived(dt: number, dd: Uint8Array) {
		const debugOnly = true;
		if (dt === 1) {
			const pingType = dd[0];
			const pingId = (dd[1] << 8) | dd[2];
			const packet = new LegyH2PingFrame(pingType, pingId);
			this.manager.log(
				`[PUSH] receives ping frame. pingId:${packet.pingId}`,
				debugOnly,
			);
			if (packet.pingType === LegyH2PingFrameType.ACK_REQUIRED) {
				this.writeByte(packet.ackPacket());
				this.manager.log(`[PUSH] send ping ack. pingId:${pingId}`, debugOnly);
				this.manager.onPingCallback(pingId);
			} else {
				throw new Error(`ping type not Implemented: ${pingType}`);
			}
		} else if (dt === 3) {
			const req = (dd[0] << 8) | dd[1];
			const requestId = req & 0x7fff;
			const isFin = (req & 0x8000) !== 0;
			let responsePayload = dd.subarray(2);
			const packet = new LegyH2SignOnResponseFrame(
				requestId,
				isFin,
				responsePayload,
			);
			if (packet.isFin) {
				if (this.notFinPayloads[requestId]) {
					const a = this.notFinPayloads[requestId];
					const newPayload = new Uint8Array(a.length + responsePayload.length);
					newPayload.set(a);
					newPayload.set(responsePayload, a.length);
					responsePayload = newPayload;
					delete this.notFinPayloads[requestId];
				}
				this.manager.onSignOnResponse(requestId, isFin, responsePayload);
			} else {
				this.manager.log(
					`[PUSH] receives long data. requestId: ${requestId}, req=${req}`,
					debugOnly,
				);
				if (!this.notFinPayloads[requestId]) {
					this.notFinPayloads[requestId] = new Uint8Array(0);
				}
				const prev = this.notFinPayloads[requestId];
				const combined = new Uint8Array(prev.length + responsePayload.length);
				combined.set(prev);
				combined.set(responsePayload, prev.length);
				this.notFinPayloads[requestId] = combined;
			}
		} else if (dt === 4) {
			const pushType = dd[0];
			const serviceType = dd[1];
			const pushId = (dd[2] << 24) | (dd[3] << 16) | (dd[4] << 8) | dd[5];
			const pushPayload = dd.subarray(6);
			const packet = new LegyH2PushFrame(
				pushType,
				serviceType,
				pushId,
				pushPayload,
			);
			this.manager.log(
				`[PUSH] receives push frame. service:${packet.serviceType}`,
				debugOnly,
			);
			if (
				[LegyH2PushFrameType.NONE, LegyH2PushFrameType.ACK_REQUIRED].includes(
					packet.pushType!,
				)
			) {
				if (packet.pushType === LegyH2PushFrameType.ACK_REQUIRED) {
					this.writeByte(packet.ackPacket());
					this.manager.log(
						`[PUSH] send push ack. service:${serviceType}`,
						debugOnly,
					);
				}
				this.manager.onPushResponse(packet);
			} else {
				throw new Error(`push type not Implemented: ${pushType}`);
			}
		} else {
			throw new Error(
				`PUSH not Implemented: type:${dt}, payloads:${
					bytesToHex(dd).slice(0, 30)
				}, len:${dd.length}`,
			);
		}
	}

	async close() {
		if (this._closed) return;
		this._closed = true;
		this.#settleHeaders();
		this.reqStream?.abort.abort();
		try {
			this.reqStream?.close();
		} catch {
			// The transport may already have cancelled the upload.
		}
		try {
			await (this.#reader ?? this.resStream)?.cancel();
		} catch {
			// An aborted fetch may already have errored the response body.
		}
	}
}

/* helpers */
function bytesToHex(b: Uint8Array) {
	return Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
}
