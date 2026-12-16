import { assertEquals, assertRejects, assertStrictEquals } from "@std/assert";
import { BaseClient, InternalError } from "../../core/mod.ts";
import { Protocols } from "../../thrift/mod.ts";
import { writeThrift } from "../../thrift/readwrite/write.ts";
import { AuthService } from "./mod.ts";

function makeStubClient(rotated: boolean) {
	const store = new Map<string, string>([
		["refreshToken", "rt-old"],
	]);
	return {
		store,
		client: {
			authToken: "authtoken",
			config: { timeout: 10_000 },
			emit() {},
			storage: {
				get(k: string) {
					return Promise.resolve(store.get(k) ?? null);
				},
				set(k: string, v: string) {
					store.set(k, v);
					return Promise.resolve();
				},
			},
			request: {
				request() {
					return Promise.resolve({
						accessToken: "at-new",
						tokenIssueTimeEpochSec: 1000,
						durationUntilRefreshInSec: 3600,
						...(rotated ? { refreshToken: "rt-new" } : {}),
					});
				},
			},
		},
	};
}

// RefreshAccessTokenResponse carries a `refreshToken` field because the
// server may rotate it. Dropping it meant the next refresh reused the stale
// token and failed.
Deno.test("tryRefreshToken persists a rotated refreshToken", async () => {
	const stub = makeStubClient(true);
	const auth = new AuthService(stub.client as never);

	await auth.tryRefreshToken();

	assertEquals(stub.store.get("refreshToken"), "rt-new");
	assertEquals(String(stub.store.get("expire")), "4600");
});

Deno.test("tryRefreshToken keeps the stored refreshToken when not rotated", async () => {
	const stub = makeStubClient(false);
	const auth = new AuthService(stub.client as never);

	await auth.tryRefreshToken();

	assertEquals(stub.store.get("refreshToken"), "rt-old");
});

Deno.test("tryRefreshToken aborts its refresh request before mutating credentials", async () => {
	const controller = new AbortController();
	const reason = new DOMException("caller stopped", "AbortError");
	let receivedSignal: AbortSignal | undefined;
	const writes: string[] = [];
	const client = {
		authToken: "at-old",
		config: { timeout: 10_000 },
		emit() {},
		storage: {
			get: () => Promise.resolve("rt-old"),
			set(key: string) {
				writes.push(key);
				return Promise.resolve();
			},
		},
		request: {
			request(
				_value: unknown,
				_method: string,
				_protocol: unknown,
				_parse: unknown,
				_path: unknown,
				_headers: unknown,
				_timeout: unknown,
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
	const refresh = new AuthService(client as never).tryRefreshToken(
		controller.signal,
	);
	for (let i = 0; i < 10 && !receivedSignal; i++) await Promise.resolve();
	assertStrictEquals(receivedSignal, controller.signal);
	controller.abort(reason);
	try {
		await refresh;
		throw new Error("token refresh resolved after cancellation");
	} catch (error) {
		assertStrictEquals(error, reason);
	}
	assertEquals(client.authToken, "at-old");
	assertEquals(writes, []);
});

Deno.test("a completed refresh persists rotated credentials before cancellation is published", async () => {
	const controller = new AbortController();
	const reason = new DOMException("listener stopped", "AbortError");
	const store = new Map<string, string>([["refreshToken", "rt-old"]]);
	const client = {
		authToken: "at-old",
		config: { timeout: 10_000 },
		emit(event: string) {
			if (event === "update:authtoken") controller.abort(reason);
		},
		storage: {
			get: (key: string) => Promise.resolve(store.get(key) ?? null),
			set(key: string, value: string) {
				store.set(key, String(value));
				return Promise.resolve();
			},
		},
		request: {
			request: () =>
				Promise.resolve({
					accessToken: "at-new",
					refreshToken: "rt-new",
					tokenIssueTimeEpochSec: 1000,
					durationUntilRefreshInSec: 3600,
				}),
		},
	};
	try {
		await new AuthService(client as never).tryRefreshToken(controller.signal);
		throw new Error("refresh did not report listener cancellation");
	} catch (error) {
		assertStrictEquals(error, reason);
	}
	assertEquals(store.get("refreshToken"), "rt-new");
	assertEquals(store.get("expire"), "4600");
	assertEquals(client.authToken, "at-new");
});

Deno.test("concurrent tryRefreshToken calls share one refresh request", async () => {
	const store = new Map<string, string>([["refreshToken", "rt-old"]]);
	let calls = 0;
	let release!: (res: unknown) => void;
	const pending = new Promise((r) => release = r);
	const client = {
		authToken: "at-old",
		config: { timeout: 10_000 },
		emit() {},
		storage: {
			get: (key: string) => Promise.resolve(store.get(key) ?? null),
			set(key: string, value: string) {
				store.set(key, String(value));
				return Promise.resolve();
			},
		},
		request: {
			request() {
				calls++;
				return pending;
			},
		},
	};
	const auth = new AuthService(client as never);
	const first = auth.tryRefreshToken(undefined, "at-old");
	const second = auth.tryRefreshToken(undefined, "at-old");
	release({
		accessToken: "at-new",
		refreshToken: "rt-new",
		tokenIssueTimeEpochSec: 1000,
		durationUntilRefreshInSec: 3600,
	});
	await Promise.all([first, second]);
	assertEquals(calls, 1);
	assertEquals(client.authToken, "at-new");
	assertEquals(store.get("refreshToken"), "rt-new");
});

Deno.test("tryRefreshToken skips refresh when failedAuthToken already rotated", async () => {
	const stub = makeStubClient(true);
	let calls = 0;
	stub.client.request.request = () => {
		calls++;
		return Promise.reject(new Error("should not refresh"));
	};
	stub.client.authToken = "at-new";
	const auth = new AuthService(stub.client as never);

	await auth.tryRefreshToken(undefined, "at-old");

	assertEquals(calls, 0);
	assertEquals(stub.client.authToken, "at-new");
});

Deno.test("waiter takes over cleanly if leader aborts before rotating", async () => {
	const leader = new AbortController();
	const reason = new DOMException("leader stopped", "AbortError");
	const store = new Map<string, string>([["refreshToken", "rt-old"]]);
	let calls = 0;
	let firstStarted!: () => void;
	const ready = new Promise<void>((r) => firstStarted = r);
	const client = {
		authToken: "at-old",
		config: { timeout: 10_000 },
		emit() {},
		storage: {
			get: (key: string) => Promise.resolve(store.get(key) ?? null),
			set(key: string, value: string) {
				store.set(key, String(value));
				return Promise.resolve();
			},
		},
		request: {
			request(
				_value: unknown,
				_method: string,
				_protocol: unknown,
				_parse: unknown,
				_path: unknown,
				_headers: unknown,
				_timeout: unknown,
				signal?: AbortSignal,
			) {
				calls++;
				if (calls === 1) {
					firstStarted();
					return new Promise((_resolve, reject) => {
						signal?.addEventListener("abort", () => reject(signal.reason), {
							once: true,
						});
					});
				}
				return Promise.resolve({
					accessToken: "at-new",
					refreshToken: "rt-new",
					tokenIssueTimeEpochSec: 1000,
					durationUntilRefreshInSec: 3600,
				});
			},
		},
	};
	const auth = new AuthService(client as never);
	const p1 = auth.tryRefreshToken(leader.signal, "at-old");
	await ready;
	const p2 = auth.tryRefreshToken(undefined, "at-old");
	leader.abort(reason);
	try {
		await p1;
		throw new Error("leader should reject");
	} catch (error) {
		assertStrictEquals(error, reason);
	}
	await p2;
	assertEquals(calls, 2);
	assertEquals(client.authToken, "at-new");
});

Deno.test("waiter resolves without duplicate refresh if leader aborts after persisting rotation", async () => {
	const leader = new AbortController();
	const reason = new DOMException("leader listener stopped", "AbortError");
	const store = new Map<string, string>([["refreshToken", "rt-old"]]);
	let calls = 0;
	let release!: (res: unknown) => void;
	const gate = new Promise((r) => release = r);
	const client = {
		authToken: "at-old",
		config: { timeout: 10_000 },
		emit(event: string) {
			if (event === "update:authtoken") leader.abort(reason);
		},
		storage: {
			get: (key: string) => Promise.resolve(store.get(key) ?? null),
			set(key: string, value: string) {
				store.set(key, String(value));
				return Promise.resolve();
			},
		},
		request: {
			request() {
				calls++;
				return gate;
			},
		},
	};
	const auth = new AuthService(client as never);
	const p1 = auth.tryRefreshToken(leader.signal, "at-old");
	await Promise.resolve();
	const p2 = auth.tryRefreshToken(undefined, "at-old");
	release({
		accessToken: "at-new",
		refreshToken: "rt-new",
		tokenIssueTimeEpochSec: 1000,
		durationUntilRefreshInSec: 3600,
	});
	try {
		await p1;
		throw new Error("leader should report listener cancellation");
	} catch (error) {
		assertStrictEquals(error, reason);
	}
	await p2;
	assertEquals(calls, 1);
	assertEquals(client.authToken, "at-new");
});

for (
	const [code, expected] of [
		[1000, "INVALID_REQUEST"],
		[1001, "RETRY_REQUIRED"],
	] as const
) {
	Deno.test(`/EXT/auth/tokenrefresh/v1 decodes AccessTokenRefreshException ${expected}`, async () => {
		const body = writeThrift(
			[[12, 1, [[8, 1, code]]]],
			"refresh",
			Protocols[4],
		);
		const base = new BaseClient({
			device: "IOSIPAD",
			fetch: () => Promise.resolve(new Response(Uint8Array.from(body))),
		});

		const parsedErr = await assertRejects(
			() => base.auth.refresh({ request: { refreshToken: "rt" } }),
			InternalError,
		);
		assertEquals(parsedErr.data, {
			accessTokenRefreshException: { errorCode: expected },
		});

		const exceptionTypeErr = await assertRejects(
			() =>
				base.request.request(
					[[12, 1, [[11, 2, "rt"]]]],
					"refresh",
					4,
					"RefreshAccessTokenResponse",
					"/EXT/auth/tokenrefresh/v1",
				),
			InternalError,
		);
		assertEquals(
			exceptionTypeErr.data,
			{ errorCode: expected },
		);
	});
}
