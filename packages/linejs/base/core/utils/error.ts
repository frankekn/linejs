export class InternalError extends Error {
	constructor(
		readonly type: string,
		override readonly message: string,
		readonly data: Record<string, unknown> = {},
	) {
		super(message);
		this.name = type;
		this.data = data;
	}
}

/** Send failures known to have left no request on the wire. */
const neverDispatched = new WeakSet<object>();

/** Marks a send failure that happened before the send request left. */
export function markNeverDispatched(error: unknown): unknown {
	if (error && typeof error === "object") neverDispatched.add(error);
	return error;
}

/**
 * True when `TalkService.sendMessage` threw before its last attempt left this
 * client (a key lookup, local encryption, the request sequence, or a closed
 * client). Every earlier attempt was refused by LINE, so no message was
 * stored. The error itself is unchanged, restriction codes included.
 */
export function sendNeverDispatched(error: unknown): boolean {
	return !!error && typeof error === "object" && neverDispatched.has(error);
}
