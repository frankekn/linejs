import { assertEquals } from "@std/assert";
import { Buffer } from "node:buffer";
import {
	Login,
	registrationAuthEndpoint,
	registrationAuthProtocol,
} from "./mod.ts";
import type { BaseClient } from "../mod.ts";
import type { Device } from "../core/utils/devices.ts";

function makeRegistrationClient(device: Device) {
	const calls: { methodName: string; protocol: number; path: string }[] = [];
	const client = {
		device,
		request: {
			request: (
				_value: unknown,
				methodName: string,
				protocol: number,
				_parse: unknown,
				path: string,
			) => {
				calls.push({ methodName, protocol, path });
				return Promise.resolve({});
			},
		},
	} as unknown as BaseClient;
	return { calls, login: new Login(client) };
}

function callLoginV2(login: Login, device: Device) {
	return (
		login as unknown as { loginV2: (...args: unknown[]) => Promise<unknown> }
	).loginV2(
		"keynm",
		"encrypted",
		device,
		undefined,
		undefined,
		undefined,
		"loginV2",
	);
}

Deno.test("registration auth protocol is compact on /api/v4p/rs and binary on /api/v3p/rs", () => {
	assertEquals(registrationAuthProtocol("ANDROID"), 4);
	assertEquals(registrationAuthProtocol("ANDROIDSECONDARY"), 4);
	assertEquals(registrationAuthProtocol("DESKTOPWIN"), 3);
	assertEquals(registrationAuthProtocol("DESKTOPMAC"), 3);
	assertEquals(registrationAuthProtocol("IOS"), 3);
	assertEquals(registrationAuthProtocol("IOSIPAD"), 3);
});

for (
	const [device, path, protocol] of [
		["ANDROID", "/api/v4p/rs", 4],
		["ANDROIDSECONDARY", "/api/v4p/rs", 4],
		["DESKTOPWIN", "/api/v3p/rs", 3],
		["IOS", "/api/v3p/rs", 3],
	] as const
) {
	Deno.test(`registration auth calls on ${device} use ${path} with protocol ${protocol}`, async () => {
		const { calls, login } = makeRegistrationClient(device);
		await callLoginV2(login, device);
		await login.confirmE2EELogin("verifier", Buffer.from("secret"));
		assertEquals(calls, [
			{ methodName: "loginV2", protocol, path },
			{ methodName: "confirmE2EELogin", protocol, path },
		]);
	});
}

Deno.test("registration auth endpoint uses v4 for Android devices", () => {
	assertEquals(registrationAuthEndpoint("ANDROID"), "/api/v4p/rs");
	assertEquals(registrationAuthEndpoint("ANDROIDSECONDARY"), "/api/v4p/rs");
});

Deno.test("registration auth endpoint keeps v3 for existing desktop and iOS logins", () => {
	assertEquals(registrationAuthEndpoint("DESKTOPWIN"), "/api/v3p/rs");
	assertEquals(registrationAuthEndpoint("DESKTOPMAC"), "/api/v3p/rs");
	assertEquals(registrationAuthEndpoint("IOS"), "/api/v3p/rs");
	assertEquals(registrationAuthEndpoint("IOSIPAD"), "/api/v3p/rs");
});
